"""
Generación de parches de una línea mediante Ollama (Capa de IA).

Construye prompts específicos por CWE, invoca el modelo local y delega la
validación sintáctica en ``src.validator``. Incluye resolución de línea
vulnerable cuando el clon local está desincronizado respecto al informe Bearer.
"""

from __future__ import annotations

import re
from pathlib import Path

import ollama

from src.validator import validate_line_patch


# Instrucciones de remediación por CWE utilizadas en el prompt al modelo.
PROMPTS = {
    "89": "Fix SQL Injection using parameterized queries.",
    "22": "Fix Path Traversal by sanitizing user-controlled paths.",
    "79": "Fix XSS by escaping untrusted output.",
    "78": "Fix Command Injection by avoiding shell=True and unsafe command concatenation.",
    "327": "Replace the broken or risky cryptographic algorithm with a strong modern alternative (e.g. SHA-256 or higher).",
    "328": "Replace the weak hashing algorithm (MD5/SHA1) with SHA-256 or a stronger modern hash.",
}


def _extract_code_block(raw_text: str) -> str:
    """Extrae el contenido del primer bloque markdown Python de la respuesta del LLM."""
    fenced = re.search(r"```(?:python)?\s*(.*?)```", raw_text, re.DOTALL | re.IGNORECASE)
    if fenced:
        return fenced.group(1).strip()
    return raw_text.strip()


def _normalize_line(text: str) -> str:
    """Normaliza espacios en blanco para comparar si dos líneas son equivalentes."""
    return " ".join((text or "").strip().split())


def resolve_vulnerable_line(file_path: Path, line_number: int, code_extract: str) -> str:
    """
    Determina la línea a parchear priorizando el fichero en disco.

    Si la ranura indicada está vacía (p. ej. clon desincronizado tras un parche
    multilínea previo), utiliza ``code_extract`` del informe Bearer como respaldo.
    """
    lines = file_path.read_text(encoding="utf-8").splitlines()
    if line_number < 1 or line_number > len(lines):
        raise ValueError("line number outside file range")

    from_file = lines[line_number - 1]
    if from_file.strip():
        return from_file

    fallback = (code_extract or "").rstrip("\n")
    if fallback.strip():
        return fallback

    return from_file


def ensure_original_line(original_line: str, code_extract: str) -> str:
    """
    Garantiza un valor no vacío para la columna ``original_line`` en UI y BD.

    Evita mostrar un diff "Before" en blanco cuando el clon no refleja la línea
    reportada por Bearer.
    """
    if (original_line or "").strip():
        return original_line
    fallback = (code_extract or "").rstrip("\n")
    return fallback if fallback.strip() else original_line


def propose_single_line_fix(
    model_name: str,
    cwe: str,
    code_context: str,
    vulnerable_line: str,
    force_change: bool = False,
    temperature: float = 0.1,
) -> str:
    """
    Solicita al modelo una única línea de reemplazo para la vulnerabilidad dada.

    El prompt exige salida en bloque markdown Python y prohíbe comentarios
    explicativos. Con ``force_change=True`` se añade la restricción de que la
    línea devuelta debe diferir de la original.
    """
    instruction = PROMPTS.get(cwe, "Fix the vulnerability with secure Python code.")
    extra_rule = ""
    if force_change:
        extra_rule = "4) The returned line MUST be different from the vulnerable line while preserving functionality.\n"
    prompt = (
        "You patch vulnerable Python code.\n"
        f"Goal: {instruction}\n"
        "Constraints:\n"
        "1) Return only ONE replacement line.\n"
        "2) Do not include comments or explanation.\n"
        "3) Wrap output in a python markdown block.\n\n"
        f"{extra_rule}"
        "Context:\n"
        f"```python\n{code_context}\n```\n\n"
        "Vulnerable line:\n"
        f"```python\n{vulnerable_line}\n```\n"
    )
    response = ollama.generate(model=model_name, prompt=prompt, options={"temperature": temperature})
    return _extract_code_block(response["response"])


def propose_and_validate(
    model_name: str,
    file_path: Path,
    line_number: int,
    cwe: str,
    code_extract: str,
) -> tuple[bool, str, str, str]:
    """
    Orquesta generación IA + validación Capa 1 sobre el fichero clonado.

    Reintenta una vez con ``force_change`` si el modelo devuelve un no-op.
    Devuelve ``(válido, mensaje, línea_original, línea_propuesta)``.
    """
    vulnerable_line = resolve_vulnerable_line(file_path, line_number, code_extract)
    proposed_line = propose_single_line_fix(model_name, cwe, code_extract or vulnerable_line, vulnerable_line)
    if _normalize_line(proposed_line) == _normalize_line(vulnerable_line):
        proposed_line = propose_single_line_fix(
            model_name=model_name,
            cwe=cwe,
            code_context=code_extract or vulnerable_line,
            vulnerable_line=vulnerable_line,
            force_change=True,
        )
    if _normalize_line(proposed_line) == _normalize_line(vulnerable_line):
        original_line = ensure_original_line(vulnerable_line, code_extract)
        return False, "AI proposed a no-op change (same vulnerable line).", original_line, original_line

    is_valid, validation_output, original_line, final_line = validate_line_patch(
        file_path=file_path,
        line_num=line_number,
        fixed_line=proposed_line,
    )
    original_line = ensure_original_line(original_line, code_extract)
    return is_valid, validation_output, original_line, final_line
