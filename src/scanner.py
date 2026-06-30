"""
Integración con Bearer CLI para análisis estático (SAST).

Encapsula la invocación del escáner y el manejo de códigos de salida, de modo
que los hallazgos se interpreten siempre a partir del JSON generado.
"""

import subprocess
from pathlib import Path


def run_bearer_scan(scope_path: Path, output_json: Path, *, quiet: bool = False) -> Path:
    """
    Ejecuta Bearer sobre un repositorio, directorio o archivo concreto.

    ``scope_path`` puede ser la raíz del clon o un único fichero Python para
    re-escaneos puntuales. Se fuerza ``--exit-code 0`` porque Bearer devuelve
    un código distinto de cero cuando detecta vulnerabilidades; el orquestador
    analiza el JSON resultante y no debe interrumpir el flujo por ese motivo.
    """
    output_json.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "bearer",
        "scan",
        str(scope_path),
        "--format",
        "json",
        "--output",
        str(output_json),
        "--hide-progress-bar",
        "--exit-code",
        "0",
    ]
    if quiet:
        cmd.append("--quiet")
    result = subprocess.run(cmd, capture_output=True, text=True, shell=False)
    if result.returncode != 0:
        stderr = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"bearer scan failed (rc={result.returncode}): {stderr}")
    return output_json
