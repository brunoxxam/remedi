"""
Benchmark offline del orquestador de remediación (TFG).

Lee vulnerabilidades desde ``reports/scan-test.json``, ejecuta la lógica de
prompts (``src.fixer``) y validación AST (``src.validator``) por cada modelo
Ollama configurado, y exporta métricas a ``resultados_benchmark.csv``.

No utiliza Git, Pull Requests ni base de datos: mide únicamente la calidad
sintáctica de los parches generados en un sandbox Python mínimo.
"""

from __future__ import annotations

import csv
import json
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from pathlib import Path

from tqdm import tqdm

from src.fixer import _normalize_line, propose_single_line_fix
from src.validator import validate_line_patch

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------

# Modelos locales evaluados en cada caso del benchmark.
MODELS: list[str] = [
    "qwen2.5-coder:1.5b",
    "qwen2.5-coder:3b",
    "llama3.2:1b",
    "phi3",
    "deepseek-coder:1.3b",
]

SCAN_TEST_JSON = Path("reports/scan-test.json")
OUTPUT_CSV = Path("resultados_benchmark.csv")
SANDBOX_DIR = Path("workspace/benchmark_sandbox")

# Tiempo máximo por inferencia Ollama; evita bloquear el bucle ante modelos colgados.
INFERENCE_TIMEOUT_SEC = 180

CSV_COLUMNS = [
    "CWE",
    "Fingerprint",
    "Modelo",
    "Tiempo_Segundos",
    "AST_Pass",
    "Parche_Original",
    "Parche_Generado",
]


# ---------------------------------------------------------------------------
# Carga de casos desde scan-test.json
# ---------------------------------------------------------------------------


def load_cases_from_scan_test(json_path: Path) -> list[dict]:
    """Carga y normaliza los casos de prueba definidos en el JSON del benchmark."""
    if not json_path.exists():
        raise FileNotFoundError(f"No se encontró el archivo de pruebas: {json_path}")

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    findings = payload.get("findings", [])
    if not findings:
        raise ValueError(f"El archivo {json_path} no contiene entradas en 'findings'.")

    cases: list[dict] = []
    for entry in findings:
        snippet = str(entry.get("snippet") or "").rstrip("\n")
        if not snippet.strip():
            continue
        cases.append(
            {
                "fingerprint": str(entry.get("fingerprint") or "unknown"),
                "cwe": str(entry.get("cwe") or ""),
                "filename": str(entry.get("filename") or "sandbox.py"),
                "title": str(entry.get("title") or ""),
                "snippet": snippet,
                "code_context": snippet,
            }
        )
    return cases


def build_sandbox_file(case: dict, sandbox_dir: Path) -> tuple[Path, int]:
    """
    Materializa un fichero Python mínimo con la línea vulnerable del JSON.

    El contexto incluye ``import os/subprocess`` y una función contenedora para
    que ``ast.parse`` refleje el uso en producción. Devuelve ruta y número de
    línea vulnerable (índice base 1).
    """
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    vulnerable_line = case["snippet"]
    if not vulnerable_line.startswith((" ", "\t")):
        vulnerable_line = "    " + vulnerable_line.lstrip()

    source_lines = [
        "import os",
        "import subprocess",
        "",
        "def benchmark_target():",
        vulnerable_line,
        "    return None",
        "",
    ]
    file_path = sandbox_dir / f"{case['fingerprint']}.py"
    file_path.write_text("\n".join(source_lines), encoding="utf-8")
    # Línea vulnerable: justo después de "def benchmark_target():"
    vulnerable_line_number = source_lines.index(vulnerable_line) + 1
    return file_path, vulnerable_line_number


# ---------------------------------------------------------------------------
# Ejecución de un caso (modelo × vulnerabilidad)
# ---------------------------------------------------------------------------


def _generate_fix_with_timeout(
    model_name: str,
    cwe: str,
    code_context: str,
    vulnerable_line: str,
    *,
    force_change: bool = False,
    temperature: float = 0.0,
) -> str:
    """Ejecuta la inferencia Ollama con límite temporal para evitar bloqueos."""
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            propose_single_line_fix,
            model_name,
            cwe,
            code_context,
            vulnerable_line,
            force_change,
            temperature,
        )
        return future.result(timeout=INFERENCE_TIMEOUT_SEC)


def run_single_benchmark(model_name: str, case: dict, file_path: Path, line_number: int) -> dict:
    """Ejecuta un caso (modelo × vulnerabilidad) y devuelve la fila CSV resultante."""
    vulnerable_line = file_path.read_text(encoding="utf-8").splitlines()[line_number - 1]
    cwe = case["cwe"]
    context = case["code_context"] or vulnerable_line

    start = time.perf_counter()
    proposed_raw = _generate_fix_with_timeout(
        model_name=model_name,
        cwe=cwe,
        code_context=context,
        vulnerable_line=vulnerable_line,
        temperature=0.0,
    )

    # Reintento con force_change si el modelo devuelve la misma línea (como en producción).
    if _normalize_line(proposed_raw) == _normalize_line(vulnerable_line):
        proposed_raw = _generate_fix_with_timeout(
            model_name=model_name,
            cwe=cwe,
            code_context=context,
            vulnerable_line=vulnerable_line,
            force_change=True,
            temperature=0.0,
        )

    inference_seconds = time.perf_counter() - start

    ast_ok, _message, original_line, final_line = validate_line_patch(
        file_path=file_path,
        line_num=line_number,
        fixed_line=proposed_raw,
    )

    return {
        "CWE": cwe,
        "Fingerprint": case["fingerprint"],
        "Modelo": model_name,
        "Tiempo_Segundos": f"{inference_seconds:.3f}",
        "AST_Pass": ast_ok,
        "Parche_Original": original_line or vulnerable_line,
        "Parche_Generado": final_line or proposed_raw,
    }


def error_row(model_name: str, case: dict, detail: str) -> dict:
    """Construye una fila de error homogénea para el CSV de resultados."""
    return {
        "CWE": case.get("cwe", ""),
        "Fingerprint": case.get("fingerprint", ""),
        "Modelo": model_name,
        "Tiempo_Segundos": "Error",
        "AST_Pass": "Error",
        "Parche_Original": "Error",
        "Parche_Generado": detail[:500],
    }


# ---------------------------------------------------------------------------
# Exportación CSV
# ---------------------------------------------------------------------------


def write_csv(rows: list[dict], output_path: Path) -> None:
    """Persiste todas las filas del benchmark en formato CSV delimitado."""
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS, quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "CWE": row["CWE"],
                    "Fingerprint": row["Fingerprint"],
                    "Modelo": row["Modelo"],
                    "Tiempo_Segundos": row["Tiempo_Segundos"],
                    "AST_Pass": row["AST_Pass"],
                    "Parche_Original": row["Parche_Original"],
                    "Parche_Generado": row["Parche_Generado"],
                }
            )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Punto de entrada: prepara sandbox, ejecuta todas las combinaciones y exporta CSV."""
    print("[benchmark] Cargando casos desde scan-test.json ...")
    cases = load_cases_from_scan_test(SCAN_TEST_JSON)
    print(f"[benchmark] {len(cases)} vulnerabilidades × {len(MODELS)} modelos = {len(cases) * len(MODELS)} ejecuciones")

    sandbox_files: dict[str, tuple[Path, int]] = {}
    for case in cases:
        sandbox_files[case["fingerprint"]] = build_sandbox_file(case, SANDBOX_DIR)

    results: list[dict] = []
    total_runs = len(cases) * len(MODELS)

    with tqdm(total=total_runs, desc="Benchmark LLM", unit="run") as progress:
        for model_name in MODELS:
            for case in cases:
                file_path, line_number = sandbox_files[case["fingerprint"]]
                progress.set_postfix(model=model_name, cwe=case["cwe"], fp=case["fingerprint"][:12])
                try:
                    row = run_single_benchmark(model_name, case, file_path, line_number)
                except FuturesTimeoutError:
                    row = error_row(model_name, case, "Ollama inference timeout")
                except Exception as exc:  # noqa: BLE001
                    row = error_row(model_name, case, f"Error: {exc}")

                results.append(row)
                progress.update(1)

    write_csv(results, OUTPUT_CSV)

    ok_count = sum(1 for r in results if r["AST_Pass"] is True)
    err_count = sum(1 for r in results if r["AST_Pass"] == "Error")
    print(f"[benchmark] Finalizado. Filas: {len(results)} | AST Pass: {ok_count} | Errores: {err_count}")
    print(f"[benchmark] Resultados guardados en: {OUTPUT_CSV.resolve()}")


if __name__ == "__main__":
    main()
