"""
Configuración de rutas y directorios del orquestador.

Centraliza las ubicaciones persistentes del workspace (base de datos, informes,
clones de repositorios y artefactos de re-escaneo SAST) relativas a la raíz
del proyecto.
"""

from pathlib import Path


# Directorio raíz del repositorio (un nivel por encima de ``src/``).
ROOT_DIR = Path(__file__).resolve().parent.parent

# Datos de ejecución: SQLite, parches temporales y re-escaneos SAST.
DATA_DIR = ROOT_DIR / "workspace"

# Clones locales de los repositorios registrados por el usuario.
REPOS_DIR = ROOT_DIR / "benchmarks"

# Informes JSON generados por Bearer CLI.
REPORTS_DIR = ROOT_DIR / "reports"

# Parches propuestos antes de aplicarse al clon (reservado para extensiones).
PATCHES_DIR = DATA_DIR / "patches"

# Salida de los re-escaneos Bearer ejecutados durante la validación SAST.
SAST_RESCAN_DIR = DATA_DIR / "sast_rescans"

# Base de datos SQLite del orquestador.
DB_PATH = DATA_DIR / "remedi.db"


def ensure_directories() -> None:
    """Crea en disco los directorios de trabajo si aún no existen."""
    for path in (DATA_DIR, REPOS_DIR, REPORTS_DIR, PATCHES_DIR, SAST_RESCAN_DIR):
        path.mkdir(parents=True, exist_ok=True)
