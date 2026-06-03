"""
Contratos Pydantic de la API REST y de la capa de presentación.

Define los modelos de entrada y salida utilizados por los endpoints FastAPI
para validar peticiones y serializar respuestas de forma tipada.
"""

from pydantic import BaseModel, Field, HttpUrl


class ProjectCreate(BaseModel):
    """Datos necesarios para registrar un nuevo repositorio GitHub."""

    name: str = Field(min_length=2, max_length=100)
    repo_url: HttpUrl


class ScanCreate(BaseModel):
    """Parámetros de lanzamiento de un escaneo SAST."""

    scanner: str = "bearer"


class FixCreate(BaseModel):
    """Opciones de generación de parche asistido por IA."""

    model_name: str = "qwen2.5-coder:1.5b"


class ProjectOut(BaseModel):
    """Proyección pública de un proyecto persistido."""

    id: int
    name: str
    repo_url: str
    default_branch: str | None = None
    created_at: str


class ScanOut(BaseModel):
    """Estado y metadatos de un job de escaneo."""

    id: int
    project_id: int
    status: str
    scanner: str
    cloned_path: str | None = None
    report_path: str | None = None
    error_message: str | None = None
    started_at: str
    finished_at: str | None = None
    progress_pct: int = 0
    progress_message: str | None = None


class FindingOut(BaseModel):
    """Hallazgo de vulnerabilidad asociado a un escaneo completado."""

    id: int
    scan_id: int
    fingerprint: str
    severity: str
    cwe: str | None = None
    title: str | None = None
    filename: str | None = None
    full_filename: str | None = None
    line_number: int | None = None
    code_extract: str | None = None
    remediated: int = 0


class FixOut(BaseModel):
    """Resultado de un intento de remediación automática sobre un hallazgo."""

    id: int
    finding_id: int
    status: str
    proposed_line: str | None = None
    original_line: str | None = None
    validation_output: str | None = None
    created_at: str


class PreparePrOut(BaseModel):
    """Respuesta del flujo de creación de Pull Request tras un parche validado."""

    fix_id: int
    branch_name: str
    tests_passed: bool
    test_output: str
    next_step: str
    pr_url: str | None = None
