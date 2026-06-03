"""
Capa de persistencia SQLite del orquestador.

Gestiona el esquema relacional (proyectos, escaneos, hallazgos e intentos de
parche) y proporciona operaciones de acceso mínimas utilizadas por la API y
los jobs en background.
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator


def now_iso() -> str:
    """Devuelve la marca temporal UTC actual en formato ISO 8601 con sufijo Z."""
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def _dict_factory(cursor: sqlite3.Cursor, row: sqlite3.Row) -> dict[str, Any]:
    """Adapta cada fila SQLite a un diccionario clave-valor por nombre de columna."""
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


class Database:
    """Wrapper ligero sobre SQLite con transacciones por operación."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Abre una conexión, confirma al salir con éxito y cierra siempre al finalizar."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = _dict_factory
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_schema(self) -> None:
        """
        Crea las tablas de dominio si no existen y aplica migraciones ligeras.

        La columna ``remediated`` en ``findings`` se añade mediante ALTER TABLE
        para mantener compatibilidad con bases de datos creadas en versiones
        anteriores del esquema.
        """
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    repo_url TEXT NOT NULL UNIQUE,
                    default_branch TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    scanner TEXT NOT NULL,
                    cloned_path TEXT,
                    report_path TEXT,
                    error_message TEXT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    FOREIGN KEY(project_id) REFERENCES projects(id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cwe TEXT,
                    title TEXT,
                    filename TEXT,
                    full_filename TEXT,
                    line_number INTEGER,
                    code_extract TEXT,
                    remediated INTEGER NOT NULL DEFAULT 0,
                    raw_json TEXT NOT NULL,
                    UNIQUE(scan_id, fingerprint),
                    FOREIGN KEY(scan_id) REFERENCES scans(id)
                )
                """
            )
            columns = conn.execute("PRAGMA table_info(findings)").fetchall()
            column_names = {col["name"] for col in columns}
            if "remediated" not in column_names:
                conn.execute("ALTER TABLE findings ADD COLUMN remediated INTEGER NOT NULL DEFAULT 0")
            scan_columns = conn.execute("PRAGMA table_info(scans)").fetchall()
            scan_column_names = {col["name"] for col in scan_columns}
            if "progress_pct" not in scan_column_names:
                conn.execute("ALTER TABLE scans ADD COLUMN progress_pct INTEGER NOT NULL DEFAULT 0")
            if "progress_message" not in scan_column_names:
                conn.execute("ALTER TABLE scans ADD COLUMN progress_message TEXT")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fix_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    proposed_line TEXT,
                    original_line TEXT,
                    validation_output TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(finding_id) REFERENCES findings(id)
                )
                """
            )

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> int:
        """Ejecuta una sentencia de escritura y devuelve el ``lastrowid`` generado."""
        with self.connect() as conn:
            cur = conn.execute(query, params)
            return int(cur.lastrowid)

    def fetch_one(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        """Obtiene la primera fila que cumple la consulta, o ``None`` si no hay resultados."""
        with self.connect() as conn:
            return conn.execute(query, params).fetchone()

    def fetch_all(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        """Devuelve todas las filas que satisfacen la consulta."""
        with self.connect() as conn:
            return conn.execute(query, params).fetchall()
