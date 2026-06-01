"""
Punto de entrada ASGI de Remedi.

Expone la instancia FastAPI construida por ``src.api.build_app`` para su
ejecución mediante uvicorn u otro servidor compatible.
"""

from fastapi import FastAPI

from src.api import build_app


app: FastAPI = build_app()
