"""
Validación sintáctica y de granularidad de parches propuestos (Capa 1).

Comprueba que la IA no introduzca más de una línea nueva, que el fichero
resultante sea parseable por AST y compilable con ``py_compile``, sin
modificar el repositorio clonado hasta que el parche sea aceptado.
"""

from __future__ import annotations

import ast
import difflib
import py_compile
import tempfile
from pathlib import Path

# Máximo de líneas lexicográficas añadidas permitidas por el filtro de granularidad.
MAX_ADDED_LINES = 1


def read_target_line(file_path: Path, line_num: int) -> str:
    """Lee una línea concreta del fichero fuente (índice base 1)."""
    lines = file_path.read_text(encoding="utf-8").splitlines()
    if line_num < 1 or line_num > len(lines):
        raise ValueError("line number outside file range")
    return lines[line_num - 1]


def _build_patched_lines(original_lines: list[str], line_num: int, fixed_line: str) -> tuple[str, str, str]:
    """
    Construye en memoria el fichero resultante de sustituir una sola línea.

    Preserva la indentación original de la línea vulnerable. Devuelve la línea
    original, la línea final con indentación y el texto completo parcheado.
    """
    original_line = original_lines[line_num - 1]
    indent = original_line[: len(original_line) - len(original_line.lstrip())]
    final_line = indent + fixed_line.strip()

    patched = list(original_lines)
    patched[line_num - 1] = final_line
    patched_text = "\n".join(patched) + "\n"
    return original_line, final_line, patched_text


def count_lexical_additions(original_lines: list[str], patched_lines: list[str]) -> int:
    """
    Cuenta líneas introducidas por el parche mediante ``difflib.ndiff``.

    Cada entrada que comienza por ``'+ '`` se considera una adición léxica.
    """
    added = 0
    for diff_line in difflib.ndiff(original_lines, patched_lines):
        if diff_line.startswith("+ "):
            added += 1
    return added


def validate_granularity(original_lines: list[str], patched_lines: list[str]) -> tuple[bool, str]:
    """
    Filtro fail-fast de granularidad lógica (primera subcapa de la Capa 1).

    Rechaza parches que añadan más de ``MAX_ADDED_LINES`` según el diff textual,
    evitando wrappers multilínea generados por el modelo de lenguaje.
    """
    added = count_lexical_additions(original_lines, patched_lines)
    if added > MAX_ADDED_LINES:
        return (
            False,
            "Granularity validation failed: patch adds "
            f"{added} lexical lines (+ in diff); maximum allowed is {MAX_ADDED_LINES}.",
        )
    return True, "granularity checks passed"


def validate_line_patch(file_path: Path, line_num: int, fixed_line: str) -> tuple[bool, str, str, str]:
    """
    Valida un reemplazo de una línea sin persistir cambios en disco.

    Orden de evaluación: granularidad (difflib) → ``ast.parse`` → ``py_compile``.

    Returns:
        Tupla ``(es_válido, mensaje, línea_original, línea_final)``.
    """
    original_lines = file_path.read_text(encoding="utf-8").splitlines()
    if line_num < 1 or line_num > len(original_lines):
        return False, "line number outside file range", "", ""

    original_line, final_line, patched_text = _build_patched_lines(original_lines, line_num, fixed_line)
    patched_lines = patched_text.splitlines()

    gran_ok, gran_message = validate_granularity(original_lines, patched_lines)
    if not gran_ok:
        return False, gran_message, original_line, final_line

    try:
        ast.parse(patched_text)
    except SyntaxError as exc:
        return False, f"AST syntax validation failed: {exc}", original_line, final_line

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir) / file_path.name
        tmp_path.write_text(patched_text, encoding="utf-8")
        try:
            py_compile.compile(str(tmp_path), doraise=True)
        except py_compile.PyCompileError as exc:
            return False, f"py_compile validation failed: {exc}", original_line, final_line

    return True, "syntax checks passed", original_line, final_line
