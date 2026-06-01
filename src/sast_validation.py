"""
Validación de seguridad objetiva mediante re-escaneo Bearer (Capa 2).

Tras superar la Capa 1 (granularidad, AST y compilación), aplica el parche de
forma temporal sobre el clon, ejecuta Bearer sobre el repositorio completo y
comprueba si el hallazgo original sigue presente en el informe resultante.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from src.config import SAST_RESCAN_DIR
from src.findings import flatten_supported_findings, load_report
from src.github_ops import apply_one_line_patch, revert_one_line_patch
from src.scanner import run_bearer_scan


def _normalize_path(value: str | None) -> str:
    """Unifica separadores de ruta para comparar nombres de fichero del informe."""
    if not value:
        return ""
    return str(value).replace("\\", "/").lstrip("./")


def _paths_match(report_filename: str | None, target_filename: str | None) -> bool:
    """
    Determina si la ruta del informe Bearer corresponde al fichero objetivo.

    Tolera coincidencias por sufijo cuando Bearer reporta rutas relativas o
    absolutas con distinto prefijo.
    """
    left = _normalize_path(report_filename)
    right = _normalize_path(target_filename)
    if not left or not right:
        return False
    return left == right or left.endswith("/" + right) or right.endswith("/" + left)


def finding_still_present(
    report_data: dict[str, Any],
    *,
    fingerprint: str,
    cwe: str,
    filename: str,
    line_number: int | None,
) -> bool:
    """
    Indica si el informe Bearer sigue reportando la vulnerabilidad original.

    Se considera presente si persiste el mismo ``fingerprint`` o si coincide
    el par CWE + fichero + número de línea.
    """
    for item in flatten_supported_findings(report_data):
        if fingerprint and item.get("fingerprint") == fingerprint:
            return True
        if (
            str(item.get("cwe") or "") == str(cwe)
            and _paths_match(item.get("filename"), filename)
            and line_number is not None
            and item.get("line_number") == line_number
        ):
            return True
    return False


@contextmanager
def temporary_line_patch(
    repo_path: Path,
    relative_file: str,
    line_number: int,
    patched_line: str,
    original_line: str,
) -> Iterator[Path]:
    """
    Aplica el parche en disco para el re-escaneo y revierte siempre al salir.

    Garantiza que el clon quede en su estado previo aunque falle Bearer o la
    comparación de hallazgos.
    """
    target = repo_path / relative_file
    apply_one_line_patch(
        repo_path=repo_path,
        relative_file=relative_file,
        line_number=line_number,
        replacement_line=patched_line,
    )
    try:
        yield target
    finally:
        revert_one_line_patch(
            repo_path=repo_path,
            relative_file=relative_file,
            line_number=line_number,
            original_line=original_line,
        )


def verify_remediation_with_bearer(
    repo_path: Path,
    relative_file: str,
    line_number: int,
    patched_line: str,
    original_line: str,
    *,
    fingerprint: str,
    cwe: str,
    finding_id: int | None = None,
) -> tuple[bool, str]:
    """
    Verifica objetivamente si el parche elimina el hallazgo según Bearer.

    El re-escaneo se ejecuta sobre el clon completo para que fingerprints y
    rutas de fichero coincidan con el escaneo inicial del repositorio.

    Returns:
        ``(remediado, mensaje)`` — ``remediado=True`` si el hallazgo ya no aparece.
    """
    SAST_RESCAN_DIR.mkdir(parents=True, exist_ok=True)
    suffix = finding_id if finding_id is not None else uuid.uuid4().hex[:8]
    report_path = SAST_RESCAN_DIR / f"rescan-{suffix}-{uuid.uuid4().hex[:6]}.json"

    with temporary_line_patch(
        repo_path=repo_path,
        relative_file=relative_file,
        line_number=line_number,
        patched_line=patched_line,
        original_line=original_line,
    ):
        # Re-escaneo del clon completo: alinea fingerprints con el scan inicial del repo.
        run_bearer_scan(scope_path=repo_path, output_json=report_path, quiet=True)
        report_data = load_report(report_path)

    if finding_still_present(
        report_data,
        fingerprint=fingerprint,
        cwe=cwe,
        filename=relative_file,
        line_number=line_number,
    ):
        return (
            False,
            "SAST re-scan: vulnerability still reported by Bearer (patch compiles but is not secure).",
        )

    return (
        True,
        "SAST re-scan: original finding no longer reported by Bearer.",
    )
