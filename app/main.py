"""FastAPI application entrypoint for TrustVault with observability, SLO telemetry, and resilience."""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.db import check_db_health, close_pg_pool, init_db
from app.observability import slo_metrics
from app.routes_audit import router as audit_router
from app.routes_auth import router as auth_router
from app.routes_documents import router as documents_router

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db(get_settings())
    try:
        yield
    finally:
        close_pg_pool()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

    @app.middleware("http")
    async def observability_and_resilience_middleware(request: Request, call_next):
        request_id = str(uuid.uuid4())
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = (time.perf_counter() - start) * 1000.0
            slo_metrics.record(status.HTTP_500_INTERNAL_SERVER_ERROR, duration_ms)
            logger.exception("Unhandled error for request_id=%s path=%s", request_id, request.url.path)
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"detail": "Internal server error", "request_id": request_id},
                headers={
                    "X-Request-ID": request_id,
                    "X-Response-Time-Ms": f"{duration_ms:.2f}",
                },
            )

        duration_ms = (time.perf_counter() - start) * 1000.0
        slo_metrics.record(response.status_code, duration_ms)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time-Ms"] = f"{duration_ms:.2f}"
        return response

    app.include_router(auth_router)
    app.include_router(documents_router)
    app.include_router(audit_router)

    @app.get("/api/health")
    def health() -> JSONResponse:
        db_status = check_db_health(get_settings())
        http_status = status.HTTP_200_OK if db_status["healthy"] else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=http_status,
            content={
                "status": "ok" if db_status["healthy"] else "degraded",
                "app": settings.app_name,
                "database": db_status,
            },
        )

    @app.get("/api/slo")
    def slo_report() -> JSONResponse:
        db_status = check_db_health(get_settings())
        snap = slo_metrics.snapshot()
        http_status = status.HTTP_200_OK if db_status["healthy"] else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=http_status,
            content={
                "app": settings.app_name,
                "status": "healthy" if db_status["healthy"] else "degraded",
                "database": db_status,
                **snap,
            },
        )

    # Static assets are strictly for frontend UI code (HTML/CSS/JS) — NEVER uploaded documents.
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app


app = create_app()
