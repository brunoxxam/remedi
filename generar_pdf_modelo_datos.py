"""
Generación del PDF de modelo de datos SQLite para la memoria del TFG.

Produce ``modelo_datos_y_diseno_conceptual.pdf`` con diccionario de datos,
relaciones, reglas de negocio y mapeo a la API REST del orquestador.
"""

from __future__ import annotations

from pathlib import Path

from fpdf import FPDF

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "modelo_datos_y_diseno_conceptual.pdf"
FONT_REGULAR = Path(r"C:\Windows\Fonts\arial.ttf")
FONT_BOLD = Path(r"C:\Windows\Fonts\arialbd.ttf")


class MemoriaPDF(FPDF):
    """Wrapper de FPDF con estilos y utilidades de maquetación para la memoria."""
    def __init__(self) -> None:
        super().__init__(format="A4")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(15, 15, 15)
        self.add_font("Arial", "", str(FONT_REGULAR))
        self.add_font("Arial", "B", str(FONT_BOLD))

    def usable_width(self) -> float:
        """Ancho útil de la página respetando márgenes laterales."""
        return self.w - self.l_margin - self.r_margin

    def section_title(self, title: str) -> None:
        """Encabezado de sección principal del documento."""
        self.ln(4)
        self.set_font("Arial", "B", 13)
        self.multi_cell(self.usable_width(), 7, title)
        self.ln(1)

    def subsection_title(self, title: str) -> None:
        """Encabezado de subsección."""
        self.ln(2)
        self.set_font("Arial", "B", 11)
        self.multi_cell(self.usable_width(), 6, title)
        self.ln(1)

    def body(self, text: str) -> None:
        """Párrafo de cuerpo con interlineado estándar."""
        self.set_font("Arial", "", 10)
        self.multi_cell(self.usable_width(), 5, text)
        self.ln(1)

    def bullet(self, text: str) -> None:
        """Elemento de lista con viñeta."""
        self.set_font("Arial", "", 10)
        self.multi_cell(self.usable_width(), 5, f"- {text}")

    def table(self, headers: list[str], rows: list[list[str]], widths: list[float]) -> None:
        """Tabla con celdas multilínea y salto de página automático por fila."""
        self.set_font("Arial", "B", 9)
        for header, width in zip(headers, widths):
            self.cell(width, 7, header, border=1)
        self.ln()
        self.set_font("Arial", "", 8)
        for row in rows:
            x0 = self.get_x()
            y0 = self.get_y()
            heights: list[float] = []
            cells: list[list[str]] = []
            for value, width in zip(row, widths):
                lines = self.multi_cell(width, 4, value, border=0, split_only=True)
                cells.append(lines)
                heights.append(4 * max(1, len(lines)))
            row_height = max(heights)
            if y0 + row_height > self.page_break_trigger:
                self.add_page()
                x0 = self.l_margin
                y0 = self.get_y()
            x = x0
            for lines, width in zip(cells, widths):
                self.rect(x, y0, width, row_height)
                self.set_xy(x + 1, y0 + 1)
                self.multi_cell(width - 2, 4, "\n".join(lines))
                x += width
            self.set_xy(x0, y0 + row_height)


def build_pdf() -> None:
    """Compone todas las secciones del PDF y lo escribe en ``OUTPUT``."""
    pdf = MemoriaPDF()
    pdf.add_page()

    pdf.set_font("Arial", "B", 16)
    pdf.multi_cell(pdf.usable_width(), 8, "Modelo de datos SQLite y diseno conceptual")
    pdf.set_font("Arial", "", 11)
    pdf.multi_cell(pdf.usable_width(), 6, "Remedi — modelo de datos SQLite")
    pdf.ln(2)

    pdf.section_title("1. Proposito del documento")
    pdf.body(
        "Este documento describe el modelo persistente de Remedi: "
        "tablas SQLite, columnas, relaciones, dominios de valores y reglas de negocio. "
        "Sirve como base para el Diccionario de Datos y el Diseno Conceptual de la memoria."
    )

    pdf.section_title("2. Base de datos")
    pdf.bullet("Motor: SQLite 3.")
    pdf.bullet("Fichero: workspace/remedi.db.")
    pdf.bullet("Inicializacion: Database.init_schema() en src/db.py al arrancar la API.")
    pdf.bullet("Tablas de dominio: projects, scans, findings, fix_attempts.")
    pdf.bullet("Tabla interna de SQLite: sqlite_sequence (autoincrementos; fuera del modelo conceptual).")

    pdf.section_title("3. Inventario de tablas")
    pdf.table(
        ["Tabla", "Rol"],
        [
            ["projects", "Repositorio GitHub registrado en la herramienta."],
            ["scans", "Ejecucion de analisis estatico sobre un proyecto."],
            ["findings", "Hallazgo de vulnerabilidad asociado a un escaneo."],
            ["fix_attempts", "Intento de parche automatico sobre un hallazgo."],
        ],
        [35, 145],
    )

    pdf.section_title("4. Diccionario de datos")

    pdf.subsection_title("4.1 Tabla projects")
    pdf.table(
        ["Columna", "Tipo", "Restricciones", "Descripcion"],
        [
            ["id", "INTEGER", "PK, autoincremento", "Identificador interno del proyecto."],
            ["name", "TEXT", "NOT NULL", "Nombre mostrado en la interfaz."],
            ["repo_url", "TEXT", "NOT NULL, UNIQUE", "URL del repositorio GitHub."],
            ["default_branch", "TEXT", "nullable", "Rama por defecto detectada al clonar o escanear."],
            ["created_at", "TEXT", "NOT NULL", "Alta en ISO 8601 UTC con sufijo Z."],
        ],
        [28, 22, 38, 92],
    )

    pdf.subsection_title("4.2 Tabla scans")
    pdf.table(
        ["Columna", "Tipo", "Restricciones", "Descripcion"],
        [
            ["id", "INTEGER", "PK, autoincremento", "Identificador del escaneo."],
            ["project_id", "INTEGER", "NOT NULL, FK", "Referencia a projects.id."],
            ["status", "TEXT", "NOT NULL", "Estado del job de escaneo."],
            ["scanner", "TEXT", "NOT NULL", "Motor usado; en la practica bearer."],
            ["cloned_path", "TEXT", "nullable", "Ruta local del clon del repositorio."],
            ["report_path", "TEXT", "nullable", "Ruta del JSON de salida del escaner."],
            ["error_message", "TEXT", "nullable", "Detalle si el escaneo falla."],
            ["started_at", "TEXT", "NOT NULL", "Inicio del job en ISO UTC."],
            ["finished_at", "TEXT", "nullable", "Fin del job en ISO UTC."],
        ],
        [28, 22, 38, 92],
    )

    pdf.subsection_title("4.3 Tabla findings")
    pdf.table(
        ["Columna", "Tipo", "Restricciones", "Descripcion"],
        [
            ["id", "INTEGER", "PK, autoincremento", "Identificador del hallazgo."],
            ["scan_id", "INTEGER", "NOT NULL, FK", "Referencia a scans.id."],
            ["fingerprint", "TEXT", "NOT NULL", "Huella del informe Bearer."],
            ["severity", "TEXT", "NOT NULL", "critical, high, medium o low."],
            ["cwe", "TEXT", "nullable", "CWE principal, por ejemplo 89, 22, 79 o 78."],
            ["title", "TEXT", "nullable", "Titulo del hallazgo."],
            ["filename", "TEXT", "nullable", "Ruta relativa en el repositorio."],
            ["full_filename", "TEXT", "nullable", "Ruta completa segun el informe."],
            ["line_number", "INTEGER", "nullable", "Linea vulnerable."],
            ["code_extract", "TEXT", "nullable", "Fragmento de codigo del informe."],
            ["remediated", "INTEGER", "NOT NULL, DEFAULT 0", "0 pendiente; 1 remediado tras PR exitoso."],
            ["raw_json", "TEXT", "NOT NULL", "Objeto original del informe Bearer serializado."],
        ],
        [28, 22, 38, 92],
    )
    pdf.body("Unicidad: UNIQUE(scan_id, fingerprint). Migracion: remediated se anade con ALTER TABLE si falta.")

    pdf.subsection_title("4.4 Tabla fix_attempts")
    pdf.table(
        ["Columna", "Tipo", "Restricciones", "Descripcion"],
        [
            ["id", "INTEGER", "PK, autoincremento", "Identificador del intento de correccion."],
            ["finding_id", "INTEGER", "NOT NULL, FK", "Referencia a findings.id."],
            ["status", "TEXT", "NOT NULL", "Resultado del intento de parche."],
            ["proposed_line", "TEXT", "nullable", "Linea propuesta por el modelo."],
            ["original_line", "TEXT", "nullable", "Linea vulnerable leida del fichero."],
            ["validation_output", "TEXT", "nullable", "Salida de validacion AST o error."],
            ["created_at", "TEXT", "NOT NULL", "Momento del intento en ISO UTC."],
        ],
        [28, 22, 38, 92],
    )

    pdf.section_title("5. Diseno conceptual")
    pdf.body(
        "Relaciones: un proyecto tiene muchos escaneos; un escaneo genera muchos hallazgos; "
        "un hallazgo recibe muchos intentos de correccion. La interfaz de detalle usa normalmente "
        "el ultimo escaneo completado del proyecto para listar hallazgos."
    )
    pdf.body("Cardinalidades: projects 1:N scans; scans 1:N findings; findings 1:N fix_attempts.")
    pdf.body(
        "Integridad referencial: las claves foraneas estan declaradas en el DDL. "
        "Al borrar un proyecto, la API elimina en cascada fix_attempts, findings, scans y projects."
    )

    pdf.section_title("6. Dominios y reglas de negocio")
    pdf.subsection_title("6.1 scans.status")
    pdf.bullet("queued: fila creada al lanzar el escaneo.")
    pdf.bullet("completed: clon, Bearer, ingestión de hallazgos y rutas actualizadas.")
    pdf.bullet("failed: excepcion; error_message y finished_at rellenados.")

    pdf.subsection_title("6.2 fix_attempts.status")
    pdf.bullet("ready_for_review: parche validado; habilita prepare-pr.")
    pdf.bullet("rejected: validacion fallida o cambio no-op.")
    pdf.bullet("failed: excepcion en el pipeline de correccion.")

    pdf.subsection_title("6.3 Otras reglas")
    pdf.bullet("findings.remediated pasa a 1 solo cuando el PR se crea con exito tras tests en el clon.")
    pdf.bullet("En ingestión se conservan CWE 89, 22, 79 y 78.")
    pdf.bullet("fingerprint evita duplicados dentro del mismo escaneo mediante INSERT OR IGNORE.")
    pdf.bullet("Las fechas se almacenan como texto ISO en UTC, no como DATETIME nativo de SQLite.")

    pdf.section_title("7. Artefactos fuera de SQLite")
    pdf.table(
        ["Artefacto", "Ubicacion", "Relacion con tablas"],
        [
            ["Clon del repositorio", "benchmarks/{slug}", "scans.cloned_path"],
            ["Informe Bearer", "reports/scan-{scan_id}.json", "scans.report_path"],
            ["Parches y workspace", "workspace/patches y workspace/", "no modelado en tablas"],
        ],
        [45, 55, 80],
    )
    pdf.body(
        "Si existe el JSON del informe pero aun no hay filas en findings, la carga de la pagina "
        "del proyecto puede completar la ingestión y marcar el escaneo como completed."
    )

    pdf.section_title("8. Flujo funcional")
    pdf.bullet("Alta de proyecto con repo_url unico y clon inicial.")
    pdf.bullet("Escaneo en hilo: clon, Bearer, ingestión filtrada por CWE y actualizacion de scans.")
    pdf.bullet("Hallazgos en tabla con filtros; detalle con historial de fix_attempts.")
    pdf.bullet("AutoFix: Ollama propone una linea; validacion AST; nuevo registro en fix_attempts.")
    pdf.bullet("PR: solo con ready_for_review; parche local, tests, rama auto-fix-{fix_id}, PR en GitHub.")
    pdf.bullet("Borrado de proyecto: cascada en base de datos y borrado de informes asociados en disco.")

    pdf.section_title("9. Mapeo API REST")
    pdf.table(
        ["Recurso", "Tabla principal"],
        [
            ["POST/GET /projects", "projects"],
            ["POST/GET /projects/{id}/scans, GET /scans/{id}", "scans"],
            ["GET /scans/{id}/findings", "findings"],
            ["POST /findings/{id}/fix, GET /findings/{id}/fixes", "fix_attempts"],
            ["POST /fixes/{id}/prepare-pr", "fix_attempts y findings.remediated"],
        ],
        [95, 85],
    )
    pdf.body("La interfaz HTML en / y /projects/{id} consulta las mismas tablas.")

    pdf.section_title("10. Ingenieria de prompts (fase siguiente)")
    pdf.body(
        "La ingenieria de prompts no forma parte del diccionario relacional, pero se enlaza con "
        "fix_attempts y findings.cwe. Los prompts por CWE estan en src/fixer.py; la restriccion "
        "es una sola linea de reemplazo; la salida va en bloque markdown Python; la temperatura "
        "es baja en generacion y 0 en benchmark; la validacion AST y py_compile esta en src/validator.py."
    )

    pdf.output(str(OUTPUT))


if __name__ == "__main__":
    build_pdf()
    print(f"PDF generado: {OUTPUT}")
