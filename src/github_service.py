"""
Integración con la API REST de GitHub para publicación de Pull Requests.

Tras validar un parche, crea rama, commit, push autenticado y PR contra la
rama por defecto del repositorio de origen.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx
from dotenv import load_dotenv


load_dotenv()


def _run_git(repo_path: Path, args: list[str]) -> str:
    """Ejecuta un subcomando Git en el clon y devuelve stdout, o lanza excepción."""
    result = subprocess.run(
        ["git", *args],
        cwd=repo_path,
        capture_output=True,
        text=True,
        shell=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip() or f"git {' '.join(args)} failed")
    return (result.stdout or "").strip()


def _run_git_env(repo_path: Path, args: list[str], env: dict[str, str]) -> str:
    """Variante de ``_run_git`` con variables de entorno adicionales para el push."""
    runtime_env = os.environ.copy()
    runtime_env.update(env)
    result = subprocess.run(
        ["git", *args],
        cwd=repo_path,
        capture_output=True,
        text=True,
        env=runtime_env,
        shell=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip() or f"git {' '.join(args)} failed")
    return (result.stdout or "").strip()


def _default_branch(repo_path: Path) -> str:
    """
    Resuelve la rama base del PR (``main``, ``master`` o la detectada en origin).
    """
    try:
        ref = _run_git(repo_path, ["symbolic-ref", "refs/remotes/origin/HEAD"])
        branch = ref.split("/")[-1]
        if branch:
            return branch
    except RuntimeError:
        pass
    for branch in ("main", "master"):
        result = subprocess.run(
            ["git", "show-ref", "--verify", f"refs/heads/{branch}"],
            cwd=repo_path,
            shell=False,
        )
        if result.returncode == 0:
            return branch
    return "main"


def _repo_owner_name(repo_url: str) -> tuple[str, str]:
    """Extrae propietario y nombre del repositorio desde URL HTTPS o SSH."""
    if repo_url.startswith("git@github.com:"):
        cleaned = repo_url.replace("git@github.com:", "").replace(".git", "")
        owner, name = cleaned.split("/", 1)
        return owner, name
    parsed = urlparse(repo_url)
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("invalid GitHub repository URL")
    return parts[0], parts[1].replace(".git", "")


async def create_pull_request_for_fix(
    repo_path: Path,
    repo_url: str,
    fix_id: int,
    relative_file: str,
    cwe: str,
    validation_output: str,
) -> tuple[str, str]:
    """
    Publica una rama con el parche validado y abre un Pull Request en GitHub.

    En caso de error intenta restaurar la rama base local. Requiere
    ``GITHUB_TOKEN`` con permisos de escritura sobre el repositorio.

    Returns:
        Tupla ``(nombre_rama, url_pr)``.
    """
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        raise ValueError("GITHUB_TOKEN is not configured in environment")

    base_branch = _default_branch(repo_path)
    branch_name = f"auto-fix-{fix_id}"
    commit_message = "Auto-fix: Remediación validada por AST"
    owner, repo = _repo_owner_name(repo_url)
    safe_token = quote(token, safe="")
    authed_remote = f"https://x-access-token:{safe_token}@github.com/{owner}/{repo}.git"
    no_prompt_env = {"GIT_TERMINAL_PROMPT": "0"}

    try:
        _run_git(repo_path, ["config", "user.name", "Remedi Bot"])
        _run_git(repo_path, ["config", "user.email", "bot@remedi.local"])
        _run_git(repo_path, ["checkout", base_branch])
        _run_git(repo_path, ["checkout", "-b", branch_name])
        _run_git(repo_path, ["add", relative_file])
        _run_git(repo_path, ["commit", "-m", commit_message])
        _run_git_env(repo_path, ["push", authed_remote, branch_name], env=no_prompt_env)
        pr_title = f"AutoFix: CWE-{cwe} remediación validada"
        pr_body = (
            "## Resumen\n"
            f"- Se aplica remediación automática para `CWE-{cwe}`.\n"
            f"- Archivo modificado: `{relative_file}`.\n"
            "- El parche ha superado la validación sintáctica por AST.\n\n"
            "## Validación\n"
            f"```\n{validation_output}\n```"
        )
        api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls"
        payload = {
            "title": pr_title,
            "head": branch_name,
            "base": base_branch,
            "body": pr_body,
        }
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(api_url, json=payload, headers=headers)
        if response.status_code not in (200, 201):
            raise RuntimeError(f"GitHub API error: {response.status_code} {response.text}")
        pr_url = response.json().get("html_url")
        if not pr_url:
            raise RuntimeError("GitHub API did not return PR URL")
        _run_git(repo_path, ["checkout", base_branch])
        return branch_name, pr_url
    except Exception:
        subprocess.run(
            ["git", "checkout", base_branch],
            cwd=repo_path,
            capture_output=True,
            text=True,
            shell=False,
        )
        raise
