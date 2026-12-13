"""FastAPI application entrypoint for TrustVault."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.db import init_db
from app.routes_audit import router as audit_router
from app.routes_auth import router as auth_router
from app.routes_documents import router as documents_router

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db(get_settings())
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

    app.include_router(auth_router)
    app.include_router(documents_router)
    app.include_router(audit_router)

    @app.get("/api/health")
    def health() -> JSONResponse:
        return JSONResponse(content={"status": "ok", "app": settings.app_name})

    # Static assets are strictly for frontend UI code (HTML/CSS/JS) — NEVER uploaded documents.
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app


app = create_app()
