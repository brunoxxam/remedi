# Remedi

Orquestador DevSecOps local para remediar vulnerabilidades en repositorios Python.

Remedi clona proyectos desde GitHub, analiza el código con **Bearer SAST**, propone parches de una línea con **Ollama** y valida cada cambio en dos capas: sintaxis (AST) y re-escaneo de seguridad. Si el parche es aceptado, puede abrir un Pull Request automáticamente.

Proyecto desarrollado para TFG de Ingeniería Informática.

---

## Vulnerabilidades soportadas

- CWE-89 — SQL Injection
- CWE-22 — Path Traversal
- CWE-79 — XSS
- CWE-78 — Command Injection

---

## Arquitectura

- **Backend**: FastAPI
- **Frontend**: plantillas Jinja2 (server-side)
- **Base de datos**: SQLite (`workspace/remedi.db`)
- **Escáner SAST**: Bearer CLI
- **IA**: Ollama (`qwen2.5-coder:1.5b` por defecto)
- **Validación**: granularidad (`difflib`) + `ast.parse` + `py_compile` + re-escaneo Bearer sobre el clon
- **Git/GitHub**: `subprocess` + API REST GitHub (`httpx`)

```
main.py              → entrada ASGI
src/api.py           → rutas UI + REST
src/jobs.py          → escaneos y AutoFix en background
src/fixer.py         → generación de parches con IA
src/validator.py     → Capa 1 (granularidad + AST)
src/sast_validation.py → Capa 2 (re-escaneo Bearer)
templates/ + static/ → interfaz web
reports/scan-test.json → fixture del benchmark offline
```

---

## Requisitos

- Python 3.10+
- Git, Bearer CLI y Ollama en PATH
- Token de GitHub con permisos de lectura/escritura y PR

---

## Instalación

```bash
git clone https://github.com/brunoxxam/remedi.git
cd remedi
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env       # editar GITHUB_TOKEN
uvicorn main:app --reload
```

Interfaz: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)  
API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

---

## Flujo en la UI

1. Registrar proyecto (nombre + URL GitHub).
2. **Lanzar escaneo** con Bearer.
3. Filtrar hallazgos por severidad, CWE o fichero.
4. Abrir un hallazgo abierto → **AutoFix**.
5. Si el estado es `ready_for_review` → **Suggest PR**.

Los hallazgos ya remediados no son clicables.

---

## Benchmark offline

```bash
python run_benchmark.py
```

Genera `resultados_benchmark.csv` a partir de `reports/scan-test.json`.

---

## Seguridad

- El token GitHub solo vive en `.env` (nunca en el repositorio).
- Los clones locales van a `benchmarks/` (ignorado por git).
- Los informes de runtime van a `workspace/` y `reports/scan-*.json` (ignorados).

---

## Licencia

Uso académico — TFG UCLM.
