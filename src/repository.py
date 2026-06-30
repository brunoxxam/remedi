"""
Clonado de repositorios GitHub y utilidades de identificación local.

Gestiona la autenticación HTTPS mediante ``GITHUB_TOKEN`` y genera slugs
estables para directorios de clon asociados a cada proyecto registrado.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote, urlparse

from dotenv import load_dotenv

load_dotenv()


def safe_project_slug(repo_url: str, project_id: int) -> str:
    """
    Construye un nombre de directorio único y seguro para el clon local.

    Combina el identificador interno del proyecto con el nombre del repositorio
    extraído de la URL.
    """
    tail = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
    clean = "".join(ch for ch in tail if ch.isalnum() or ch in ("-", "_")).strip()
    clean = clean or f"project-{project_id}"
    return f"{project_id}-{clean}"


def _mask_token(text: str, token: str | None) -> str:
    """Enmascara el token de GitHub en mensajes de error expuestos al usuario."""
    if not token or not text:
        return text
    return text.replace(token, "***")


def _resolved_under_parent(parent: Path, child: Path) -> Path:
    """Valida que la ruta resuelta de ``child`` permanece bajo ``parent``."""
    resolved = child.resolve()
    base = parent.resolve()
    if resolved != base and not resolved.is_relative_to(base):
        raise ValueError("path escapes allowed directory")
    return resolved


def _authenticated_clone_url(repo_url: str) -> tuple[str, str | None]:
    """
    Inyecta ``GITHUB_TOKEN`` en URLs HTTPS de GitHub para ``git clone``.

    Para otros hosts o esquemas (SSH, ``git@``) devuelve la URL sin modificar.
    """
    parsed = urlparse(repo_url)
    if parsed.scheme not in ("http", "https"):
        return repo_url, None
    if "github.com" not in (parsed.netloc or ""):
        return repo_url, None
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        return repo_url, None
    safe_token = quote(token, safe="")
    netloc = parsed.netloc
    authed = f"{parsed.scheme}://x-access-token:{safe_token}@{netloc}{parsed.path}"
    return authed, token


def clone_repository(repo_url: str, destination: Path) -> None:
    """
    Clona un repositorio remoto en ``destination``, sobrescribiendo si existe.

    Desactiva prompts interactivos de Git para entornos desatendidos.
    """
    if destination.exists():
        safe_dest = _resolved_under_parent(destination.parent, destination)
        shutil.rmtree(safe_dest)
    destination.parent.mkdir(parents=True, exist_ok=True)

    auth_url, token = _authenticated_clone_url(repo_url)
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    result = subprocess.run(
        ["git", "clone", auth_url, str(destination)],
        capture_output=True,
        text=True,
        env=env,
        shell=False,
    )
    if result.returncode != 0:
        stderr = (result.stderr or result.stdout or "git clone failed").strip()
        stderr = _mask_token(stderr, token)
        raise RuntimeError(f"git clone failed: {stderr}")


def detect_default_branch(repo_path: Path) -> str | None:
    """Detecta la rama por defecto del remoto ``origin`` tras el clonado."""
    result = subprocess.run(
        ["git", "-C", str(repo_path), "symbolic-ref", "refs/remotes/origin/HEAD"],
        capture_output=True,
        text=True,
        shell=False,
    )
    if result.returncode != 0:
        return None
    marker = result.stdout.strip().split("/")[-1]
    return marker or None
