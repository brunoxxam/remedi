"""
Operaciones Git locales sobre el clon del repositorio.

Incluye aplicación y reversión de parches de una línea, así como ejecución
básica de tests antes de confirmar una remediación para Pull Request.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


def apply_one_line_patch(repo_path: Path, relative_file: str, line_number: int, replacement_line: str) -> None:
    """
    Sustituye una línea del fichero objetivo preservando la indentación original.

    Raises:
        ValueError: si el fichero no existe o el número de línea está fuera de rango.
    """
    target = repo_path / relative_file
    if not target.exists():
        raise ValueError("target file does not exist in repository")

    lines = target.read_text(encoding="utf-8").splitlines()
    if line_number < 1 or line_number > len(lines):
        raise ValueError("line number outside target file range")

    original_line = lines[line_number - 1]
    indent = original_line[: len(original_line) - len(original_line.lstrip())]
    lines[line_number - 1] = indent + replacement_line.strip()
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")


def revert_one_line_patch(
    repo_path: Path,
    relative_file: str,
    line_number: int,
    original_line: str,
) -> None:
    """Restaura la línea original tras un parche temporal (p. ej. re-escaneo SAST)."""
    target = repo_path / relative_file
    if not target.exists():
        raise ValueError("target file does not exist in repository")

    lines = target.read_text(encoding="utf-8").splitlines()
    if line_number < 1 or line_number > len(lines):
        raise ValueError("line number outside target file range")

    lines[line_number - 1] = original_line
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_repo_tests(repo_path: Path) -> tuple[bool, str]:
    """
    Ejecuta la batería de tests del repositorio clonado.

    Intenta ``pytest`` en primer lugar; si no está instalado, recurre a
    ``unittest discover``. Devuelve éxito y las últimas líneas de salida.
    """
    pytest_run = subprocess.run(
        ["python", "-m", "pytest", "-q"],
        cwd=repo_path,
        capture_output=True,
        text=True,
    )
    if pytest_run.returncode == 0:
        return True, pytest_run.stdout[-4000:]
    if "No module named pytest" in pytest_run.stderr:
        unittest_run = subprocess.run(
            ["python", "-m", "unittest", "discover"],
            cwd=repo_path,
            capture_output=True,
            text=True,
        )
        return unittest_run.returncode == 0, (unittest_run.stdout + unittest_run.stderr)[-4000:]
    return False, (pytest_run.stdout + pytest_run.stderr)[-4000:]


def create_branch_commit(repo_path: Path, branch_name: str, commit_message: str, relative_file: str) -> None:
    """
    Crea o resetea una rama local y confirma el fichero parcheado.

    Reservado para flujos Git alternativos; el PR principal usa
    ``github_service.create_pull_request_for_fix``.
    """
    subprocess.run(
        ["git", "checkout", "-B", branch_name], cwd=repo_path, check=True, shell=False
    )
    subprocess.run(["git", "add", relative_file], cwd=repo_path, check=True, shell=False)
    subprocess.run(
        ["git", "commit", "-m", commit_message], cwd=repo_path, check=True, shell=False
    )
