"""
Ejecución de trabajos en background: escaneo SAST y remediación automática.

Los escaneos se lanzan en hilos daemon para no bloquear la API. Los intentos
de parche encadenan Capa 1 (IA + validación sintáctica) y Capa 2 (re-escaneo
Bearer) antes de persistir el resultado en ``fix_attempts``.
"""

from __future__ import annotations

from pathlib import Path
from threading import Lock, Thread

from src.config import REPORTS_DIR, REPOS_DIR
from src.db import Database, now_iso
from src.findings import flatten_supported_findings, load_report
from src.fixer import ensure_original_line, propose_and_validate
from src.github_ops import revert_one_line_patch
from src.repository import clone_repository, detect_default_branch, safe_project_slug
from src.sast_validation import verify_remediation_with_bearer
from src.scanner import run_bearer_scan


class JobRunner:
    """Coordina jobs de escaneo y generación de parches sobre la base de datos compartida."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._lock = Lock()

    def launch_scan_job(self, scan_id: int, project_id: int, repo_url: str) -> None:
        """Encola un escaneo Bearer en un hilo en background."""
        thread = Thread(target=self._run_scan_job, args=(scan_id, project_id, repo_url), daemon=True)
        thread.start()

    def _update_scan_progress(self, scan_id: int, status: str, pct: int, message: str) -> None:
        """Actualiza estado, porcentaje y mensaje visible en la barra de progreso."""
        self.db.execute(
            """
            UPDATE scans
            SET status=?, progress_pct=?, progress_message=?
            WHERE id=?
            """,
            (status, pct, message, scan_id),
        )

    def _run_scan_job(self, scan_id: int, project_id: int, repo_url: str) -> None:
        """
        Clona el repositorio, ejecuta Bearer e ingiere hallazgos soportados.

        Actualiza ``scans`` con rutas del clon e informe, o registra el error
        en ``error_message`` si el job falla.
        """
        project_slug = safe_project_slug(repo_url, project_id)
        clone_path = REPOS_DIR / project_slug
        report_path = REPORTS_DIR / f"scan-{scan_id}.json"

        try:
            self._update_scan_progress(scan_id, "running", 5, "Preparando escaneo…")
            self._update_scan_progress(scan_id, "running", 15, "Clonando repositorio…")
            clone_repository(repo_url=repo_url, destination=clone_path)
            default_branch = detect_default_branch(clone_path)
            if default_branch:
                self.db.execute(
                    "UPDATE projects SET default_branch=? WHERE id=?",
                    (default_branch, project_id),
                )

            self._update_scan_progress(scan_id, "running", 45, "Repositorio clonado")
            self._update_scan_progress(scan_id, "running", 55, "Analizando código con Bearer…")
            run_bearer_scan(scope_path=clone_path, output_json=report_path)
            self._update_scan_progress(scan_id, "running", 75, "Análisis SAST completado")
            report_data = load_report(report_path)
            findings = flatten_supported_findings(report_data)
            self._update_scan_progress(scan_id, "running", 88, "Importando hallazgos…")
            with self._lock:
                for finding in findings:
                    self.db.execute(
                        """
                        INSERT OR IGNORE INTO findings
                        (scan_id, fingerprint, severity, cwe, title, filename, full_filename, line_number, code_extract, raw_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            finding["fingerprint"],
                            finding["severity"],
                            finding["cwe"],
                            finding["title"],
                            finding["filename"],
                            finding["full_filename"],
                            finding["line_number"],
                            finding["code_extract"],
                            finding["raw_json"],
                        ),
                    )

            self.db.execute(
                """
                UPDATE scans
                SET status=?, cloned_path=?, report_path=?, finished_at=?,
                    progress_pct=?, progress_message=?
                WHERE id=?
                """,
                (
                    "completed",
                    str(clone_path),
                    str(report_path),
                    now_iso(),
                    100,
                    f"Escaneo finalizado — {len(findings)} hallazgos importados",
                    scan_id,
                ),
            )
        except Exception as exc:  # noqa: BLE001
            self.db.execute(
                """
                UPDATE scans
                SET status=?, error_message=?, finished_at=?, progress_message=?
                WHERE id=?
                """,
                ("failed", str(exc), now_iso(), "El escaneo ha fallado", scan_id),
            )

    def run_fix_attempt(self, finding_id: int, model_name: str) -> int:
        """
        Genera y valida un parche para el hallazgo indicado.

        Estados posibles en ``fix_attempts.status``:
        - ``rejected``: fallo en Capa 1 (granularidad, AST o no-op del modelo).
        - ``rejected_by_sast``: Capa 1 superada pero Bearer sigue reportando el hallazgo.
        - ``ready_for_review``: parche aceptado por ambas capas de validación.
        - ``failed``: excepción no controlada durante el pipeline.

        Returns:
            Identificador del registro creado en ``fix_attempts``.
        """
        finding = self.db.fetch_one("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not finding:
            raise ValueError("finding not found")

        scan = self.db.fetch_one("SELECT * FROM scans WHERE id=?", (finding["scan_id"],))
        if not scan:
            raise ValueError("scan clone path unavailable")
        cloned_path = scan.get("cloned_path")
        if not cloned_path:
            # Recuperación: proyectos antiguos pueden carecer de cloned_path en scans.
            project = self.db.fetch_one("SELECT * FROM projects WHERE id=?", (scan["project_id"],))
            if not project:
                raise ValueError("project not found for scan")
            fallback_path = REPOS_DIR / safe_project_slug(project["repo_url"], int(project["id"]))
            if fallback_path.exists():
                cloned_path = str(fallback_path)
                self.db.execute(
                    "UPDATE scans SET cloned_path=? WHERE id=?",
                    (cloned_path, scan["id"]),
                )
            else:
                raise ValueError("scan clone path unavailable")

        abs_file = Path(cloned_path) / (finding["filename"] or "")
        if not abs_file.exists():
            raise ValueError("target file no longer exists")

        status = "failed"
        validation_output = ""
        original_line = ""
        proposed_line = ""
        relative_file = finding["filename"] or ""
        try:
            ast_ok, validation_output, original_line, proposed_line = propose_and_validate(
                model_name=model_name,
                file_path=abs_file,
                line_number=int(finding["line_number"]),
                cwe=str(finding["cwe"]),
                code_extract=finding.get("code_extract") or "",
            )
            original_line = ensure_original_line(original_line, finding.get("code_extract") or "")
            if not ast_ok:
                status = "rejected"
            else:
                sast_ok, sast_message = verify_remediation_with_bearer(
                    repo_path=Path(cloned_path),
                    relative_file=relative_file,
                    line_number=int(finding["line_number"]),
                    patched_line=proposed_line,
                    original_line=original_line,
                    fingerprint=str(finding.get("fingerprint") or ""),
                    cwe=str(finding["cwe"]),
                    finding_id=finding_id,
                )
                validation_output = f"{validation_output}\n{sast_message}"
                status = "ready_for_review" if sast_ok else "rejected_by_sast"
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            validation_output = str(exc)
            # Revierte el parche en disco si la Capa 1 lo aplicó parcialmente.
            if relative_file and original_line:
                try:
                    revert_one_line_patch(
                        repo_path=Path(cloned_path),
                        relative_file=relative_file,
                        line_number=int(finding["line_number"]),
                        original_line=original_line,
                    )
                except Exception:  # noqa: BLE001
                    pass

        return self.db.execute(
            """
            INSERT INTO fix_attempts
            (finding_id, status, proposed_line, original_line, validation_output, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (finding_id, status, proposed_line, original_line, validation_output, now_iso()),
        )
