"""
Capa HTTP de Remedi: API REST e interfaz web Jinja2.

Registra proyectos GitHub, lanza escaneos Bearer, expone hallazgos filtrados,
orquesta AutoFix con IA y habilita la creación de Pull Requests tras validación
multicapa (granularidad, AST, re-escaneo SAST).
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from src.config import DB_PATH, REPORTS_DIR, REPOS_DIR, ensure_directories
from src.db import Database, now_iso
from src.findings import flatten_supported_findings, load_report
from src.github_ops import apply_one_line_patch, run_repo_tests
from src.github_service import create_pull_request_for_fix
from src.jobs import JobRunner
from src.repository import clone_repository, safe_project_slug
from src.schemas import (
    FixCreate,
    FixOut,
    FindingOut,
    PreparePrOut,
    ProjectCreate,
    ProjectOut,
    ScanCreate,
    ScanOut,
)


def build_app() -> FastAPI:
    """Construye y configura la aplicación FastAPI con rutas UI y REST."""
    ensure_directories()
    db = Database(DB_PATH)
    db.init_schema()
    jobs = JobRunner(db)

    app = FastAPI(
        title="Remedi API",
        version="1.0.0",
        description=(
            "Localhost backend for repository intake, Bearer scans, vulnerability triage, "
            "and one-line AI patch proposals for CWE-89, CWE-22, CWE-79, CWE-78."
        ),
    )
    templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
    static_dir = Path(__file__).resolve().parent.parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    def _ingest_findings_for_scan(scan_id: int) -> None:
        """
        Importa hallazgos desde el JSON de Bearer si aún no están en SQLite.

        Permite completar escaneos cuyo informe existe en disco pero cuya
        ingestión falló o quedó pendiente al cargar la página del proyecto.
        """
        report_file = REPORTS_DIR / f"scan-{scan_id}.json"
        if not report_file.exists():
            return
        existing_count = db.fetch_one("SELECT COUNT(*) AS cnt FROM findings WHERE scan_id=?", (scan_id,))
        if existing_count and int(existing_count["cnt"]) > 0:
            return
        report_data = load_report(report_file)
        findings = flatten_supported_findings(report_data)
        for finding in findings:
            db.execute(
                """
                INSERT OR IGNORE INTO findings
                (scan_id, fingerprint, severity, cwe, title, filename, full_filename, line_number, code_extract, remediated, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    0,
                    finding["raw_json"],
                ),
            )
        db.execute(
            """
            UPDATE scans
            SET status=?, report_path=?, finished_at=?
            WHERE id=? AND status!='completed'
            """,
            ("completed", str(report_file), now_iso(), scan_id),
        )

    # ------------------------------------------------------------------
    # Interfaz web (server-side rendering)
    # ------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    def home_page(request: Request) -> HTMLResponse:
        projects = db.fetch_all("SELECT * FROM projects ORDER BY id DESC")
        return templates.TemplateResponse(
            request=request,
            name="home.html",
            context={"projects": projects},
        )

    @app.post("/projects/new")
    def create_project_ui(
        name: str = Form(...),
        repo_url: str = Form(...),
    ) -> RedirectResponse:
        existing = db.fetch_one("SELECT * FROM projects WHERE repo_url=?", (repo_url,))
        if existing:
            return RedirectResponse(url=f"/projects/{existing['id']}", status_code=303)

        project_id = db.execute(
            """
            INSERT INTO projects (name, repo_url, default_branch, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (name.strip(), repo_url.strip(), None, now_iso()),
        )
        clone_path = REPOS_DIR / safe_project_slug(repo_url, project_id)
        try:
            clone_repository(repo_url=repo_url.strip(), destination=clone_path)
        except Exception as exc:  # noqa: BLE001
            db.execute("DELETE FROM projects WHERE id=?", (project_id,))
            raise HTTPException(
                status_code=400,
                detail=(
                    "No se pudo clonar el repositorio. Verifica que la URL es correcta "
                    "y que GITHUB_TOKEN (en el archivo .env) tiene permiso de lectura "
                    "sobre el repo. Si el repo es privado, GitHub ya no permite usuario "
                    "y contraseña: se necesita un Personal Access Token en .env. "
                    f"Detalle: {exc}"
                ),
            ) from exc
        return RedirectResponse(url=f"/projects/{project_id}", status_code=303)

    @app.get("/projects/{project_id}", response_class=HTMLResponse)
    def project_page(
        request: Request,
        project_id: int,
        severity: str | None = None,
        cwe: str | None = None,
        file: str | None = None,
        finding_id: str | None = None,
    ) -> HTMLResponse:
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (project_id,))
        if not project:
            raise HTTPException(status_code=404, detail="project not found")

        scans = db.fetch_all("SELECT * FROM scans WHERE project_id=? ORDER BY id DESC", (project_id,))
        for scan in scans:
            _ingest_findings_for_scan(int(scan["id"]))
        scans = db.fetch_all("SELECT * FROM scans WHERE project_id=? ORDER BY id DESC", (project_id,))
        latest_completed = db.fetch_one(
            "SELECT * FROM scans WHERE project_id=? AND status='completed' ORDER BY id DESC LIMIT 1",
            (project_id,),
        )

        findings: list[dict] = []
        files: list[str] = []
        cwes: list[str] = []
        selected_finding: dict | None = None
        selected_fixes: list[dict] = []
        parsed_finding_id: int | None = None
        if finding_id:
            try:
                parsed_finding_id = int(finding_id)
            except ValueError:
                parsed_finding_id = None
        if latest_completed:
            filters = ["scan_id=?"]
            params: list[object] = [latest_completed["id"]]
            if severity:
                filters.append("severity=?")
                params.append(severity)
            if cwe:
                filters.append("cwe=?")
                params.append(cwe)
            if file:
                filters.append("filename=?")
                params.append(file)
            where_clause = " AND ".join(filters)
            findings = db.fetch_all(
                f"SELECT * FROM findings WHERE {where_clause} ORDER BY severity ASC, id ASC",
                tuple(params),
            )
            files = [row["filename"] for row in db.fetch_all(
                "SELECT DISTINCT filename FROM findings WHERE scan_id=? ORDER BY filename ASC",
                (latest_completed["id"],),
            )]
            cwes = [row["cwe"] for row in db.fetch_all(
                "SELECT DISTINCT cwe FROM findings WHERE scan_id=? ORDER BY cwe ASC",
                (latest_completed["id"],),
            )]
            if parsed_finding_id:
                selected_finding = db.fetch_one(
                    "SELECT * FROM findings WHERE id=? AND scan_id=?",
                    (parsed_finding_id, latest_completed["id"]),
                )
                if selected_finding:
                    selected_fixes = db.fetch_all(
                        "SELECT * FROM fix_attempts WHERE finding_id=? ORDER BY id DESC",
                        (parsed_finding_id,),
                    )

        return templates.TemplateResponse(
            request=request,
            name="project.html",
            context={
                "project": project,
                "scans": scans,
                "latest_completed": latest_completed,
                "findings": findings,
                "severity_filter": severity or "",
                "cwe_filter": cwe or "",
                "file_filter": file or "",
                "available_files": files,
                "available_cwes": cwes,
                "selected_finding": selected_finding,
                "selected_fixes": selected_fixes,
            },
        )

    @app.post("/projects/{project_id}/scan-launch")
    def launch_scan_ui(project_id: int) -> RedirectResponse:
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (project_id,))
        if not project:
            raise HTTPException(status_code=404, detail="project not found")

        scan_id = db.execute(
            """
            INSERT INTO scans (project_id, status, scanner, started_at, progress_pct, progress_message)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (project_id, "queued", "bearer", now_iso(), 0, "En cola…"),
        )
        jobs.launch_scan_job(scan_id=scan_id, project_id=project_id, repo_url=project["repo_url"])
        return RedirectResponse(url=f"/projects/{project_id}", status_code=303)

    @app.post("/projects/{project_id}/delete")
    def delete_project_ui(project_id: int) -> RedirectResponse:
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (project_id,))
        if not project:
            raise HTTPException(status_code=404, detail="project not found")

        scans = db.fetch_all("SELECT id, report_path FROM scans WHERE project_id=?", (project_id,))
        for scan in scans:
            report_candidates = []
            if scan.get("report_path"):
                report_candidates.append(Path(scan["report_path"]))
            report_candidates.append(REPORTS_DIR / f"scan-{scan['id']}.json")
            for report_file in report_candidates:
                try:
                    if report_file.exists():
                        report_file.unlink()
                except OSError:
                    pass

        db.execute(
            """
            DELETE FROM fix_attempts
            WHERE finding_id IN (
                SELECT f.id
                FROM findings f
                JOIN scans s ON s.id = f.scan_id
                WHERE s.project_id=?
            )
            """,
            (project_id,),
        )
        db.execute(
            """
            DELETE FROM findings
            WHERE scan_id IN (SELECT id FROM scans WHERE project_id=?)
            """,
            (project_id,),
        )
        db.execute("DELETE FROM scans WHERE project_id=?", (project_id,))
        db.execute("DELETE FROM projects WHERE id=?", (project_id,))
        return RedirectResponse(url="/", status_code=303)

    @app.get("/health")
    def health() -> dict[str, str]:
        """Comprobación de disponibilidad para monitorización local."""
        return {"status": "ok"}

    # ------------------------------------------------------------------
    # API REST (integración programática)
    # ------------------------------------------------------------------

    @app.post("/projects", response_model=ProjectOut)
    def create_project(payload: ProjectCreate) -> ProjectOut:
        existing = db.fetch_one("SELECT * FROM projects WHERE repo_url=?", (str(payload.repo_url),))
        if existing:
            return ProjectOut(**existing)

        project_id = db.execute(
            """
            INSERT INTO projects (name, repo_url, default_branch, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (payload.name, str(payload.repo_url), None, now_iso()),
        )
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (project_id,))
        return ProjectOut(**project)

    @app.get("/projects", response_model=list[ProjectOut])
    def list_projects() -> list[ProjectOut]:
        rows = db.fetch_all("SELECT * FROM projects ORDER BY id DESC")
        return [ProjectOut(**row) for row in rows]

    @app.post("/projects/{project_id}/scans", response_model=ScanOut)
    def launch_scan(project_id: int, payload: ScanCreate) -> ScanOut:
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (project_id,))
        if not project:
            raise HTTPException(status_code=404, detail="project not found")
        if payload.scanner != "bearer":
            raise HTTPException(status_code=400, detail="only bearer scanner is currently supported")

        scan_id = db.execute(
            """
            INSERT INTO scans (project_id, status, scanner, started_at, progress_pct, progress_message)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (project_id, "queued", payload.scanner, now_iso(), 0, "En cola…"),
        )
        jobs.launch_scan_job(scan_id=scan_id, project_id=project_id, repo_url=project["repo_url"])
        scan = db.fetch_one("SELECT * FROM scans WHERE id=?", (scan_id,))
        return ScanOut(**scan)

    @app.get("/projects/{project_id}/scans", response_model=list[ScanOut])
    def list_project_scans(project_id: int) -> list[ScanOut]:
        rows = db.fetch_all("SELECT * FROM scans WHERE project_id=? ORDER BY id DESC", (project_id,))
        return [ScanOut(**row) for row in rows]

    @app.get("/scans/{scan_id}", response_model=ScanOut)
    def get_scan(scan_id: int) -> ScanOut:
        scan = db.fetch_one("SELECT * FROM scans WHERE id=?", (scan_id,))
        if not scan:
            raise HTTPException(status_code=404, detail="scan not found")
        return ScanOut(**scan)

    @app.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
    def list_findings(scan_id: int) -> list[FindingOut]:
        rows = db.fetch_all("SELECT * FROM findings WHERE scan_id=? ORDER BY id ASC", (scan_id,))
        return [FindingOut(**row) for row in rows]

    @app.post("/findings/{finding_id}/fix", response_model=FixOut)
    def generate_fix(finding_id: int, payload: FixCreate) -> FixOut:
        finding = db.fetch_one("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not finding:
            raise HTTPException(status_code=404, detail="finding not found")
        fix_id = jobs.run_fix_attempt(finding_id=finding_id, model_name=payload.model_name)
        fix = db.fetch_one("SELECT * FROM fix_attempts WHERE id=?", (fix_id,))
        return FixOut(**fix)

    @app.get("/findings/{finding_id}/fixes", response_model=list[FixOut])
    def list_fixes(finding_id: int) -> list[FixOut]:
        rows = db.fetch_all("SELECT * FROM fix_attempts WHERE finding_id=? ORDER BY id DESC", (finding_id,))
        return [FixOut(**row) for row in rows]

    @app.post("/fixes/{fix_id}/prepare-pr", response_model=PreparePrOut)
    async def prepare_pr(fix_id: int) -> PreparePrOut:
        """
        Aplica el parche validado, ejecuta tests y crea Pull Request en GitHub.

        Solo admite fixes en estado ``ready_for_review``. Marca el hallazgo
        como remediado si el PR se crea con éxito.
        """
        fix = db.fetch_one("SELECT * FROM fix_attempts WHERE id=?", (fix_id,))
        if not fix:
            raise HTTPException(status_code=404, detail="fix not found")
        if fix["status"] != "ready_for_review":
            raise HTTPException(status_code=400, detail="fix is not ready_for_review")

        finding = db.fetch_one("SELECT * FROM findings WHERE id=?", (fix["finding_id"],))
        scan = db.fetch_one("SELECT * FROM scans WHERE id=?", (finding["scan_id"],))
        project = db.fetch_one("SELECT * FROM projects WHERE id=?", (scan["project_id"],)) if scan else None
        if not scan or not scan["cloned_path"]:
            raise HTTPException(status_code=400, detail="repository clone is unavailable")
        if not project:
            raise HTTPException(status_code=400, detail="project not found for scan")

        try:
            apply_one_line_patch(
                repo_path=Path(scan["cloned_path"]),
                relative_file=finding["filename"],
                line_number=int(finding["line_number"]),
                replacement_line=fix["proposed_line"] or "",
            )
            tests_passed, test_output = run_repo_tests(Path(scan["cloned_path"]))
            if not tests_passed:
                return PreparePrOut(
                    fix_id=fix_id,
                    branch_name=f"auto-fix-{fix_id}",
                    tests_passed=False,
                    test_output=test_output,
                    next_step="Fix was applied locally but tests failed. Review patch before creating PR.",
                    pr_url=None,
                )

            pushed_branch, pr_url = await create_pull_request_for_fix(
                repo_path=Path(scan["cloned_path"]),
                relative_file=finding["filename"],
                repo_url=project["repo_url"],
                fix_id=fix_id,
                cwe=str(finding["cwe"]),
                validation_output=fix.get("validation_output") or "AST validation passed.",
            )
            db.execute("UPDATE findings SET remediated=1 WHERE id=?", (finding["id"],))
            return PreparePrOut(
                fix_id=fix_id,
                branch_name=pushed_branch,
                tests_passed=True,
                test_output=test_output,
                next_step=(
                    "Pull Request creado correctamente desde la rama automática."
                ),
                pr_url=pr_url,
            )
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=str(exc))

    return app
