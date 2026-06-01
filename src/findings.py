"""
Normalización de informes Bearer y filtrado por CWE soportados.

Traduce el JSON de salida del escáner a una lista plana de hallazgos
consumible por la API, los jobs en background y la validación SAST.
"""

import json
from pathlib import Path
from typing import Any


# CWE admitidos por el pipeline de remediación automática en la fase actual.
SUPPORTED_CWES = {"89", "22", "79", "78", "327", "328"}


def load_report(report_path: Path) -> dict[str, Any]:
    """Carga un informe Bearer serializado en JSON desde disco."""
    with report_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def flatten_supported_findings(report_data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Extrae hallazgos de todas las severidades y descarta CWE no soportados.

    Devuelve diccionarios homogéneos con los campos necesarios para persistencia
    en SQLite y para la interfaz de revisión de parches.
    """
    items: list[dict[str, Any]] = []
    for severity in ("critical", "high", "medium", "low"):
        for finding in report_data.get(severity, []):
            cwes = finding.get("cwe_ids", [])
            main_cwe = str(cwes[0]) if cwes else None
            if main_cwe not in SUPPORTED_CWES:
                continue
            items.append(
                {
                    "fingerprint": finding.get("fingerprint", ""),
                    "severity": severity,
                    "cwe": main_cwe,
                    "title": finding.get("title"),
                    "filename": finding.get("filename"),
                    "full_filename": finding.get("full_filename"),
                    "line_number": finding.get("line_number"),
                    "code_extract": finding.get("code_extract"),
                    "raw_json": json.dumps(finding, ensure_ascii=True),
                }
            )
    return items
