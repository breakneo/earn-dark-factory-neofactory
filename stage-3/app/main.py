"""ASGI application factory and lifecycle wiring for Exposure Stage 1."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import AsyncIterator

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.errors import ApiError, error_payload
from app.routes import ROUTES
from app.service import ExposureService
from app.storage import SQLiteStore

DEFAULT_DB_PATH = "/data/exposure.db"


async def _api_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ApiError)
    return JSONResponse(exc.to_payload(), status_code=exc.status_code)


async def _http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, HTTPException)
    code_map = {
        404: "not_found",
        405: "method_not_allowed",
        400: "validation_failed",
    }
    code = code_map.get(exc.status_code, "error")
    detail = exc.detail if isinstance(exc.detail, str) else "HTTP error"
    return JSONResponse(error_payload(code, detail), status_code=exc.status_code)


def create_app(db_path: str | None = None) -> Starlette:
    resolved_db = db_path or os.environ.get("EXPOSURE_DB_PATH", DEFAULT_DB_PATH)

    @asynccontextmanager
    async def lifespan(app_instance: Starlette) -> AsyncIterator[None]:
        store = SQLiteStore(resolved_db)
        service = ExposureService(store)
        app_instance.state.service = service
        try:
            yield
        finally:
            service.close()

    return Starlette(
        debug=False,
        routes=ROUTES,
        lifespan=lifespan,
        exception_handlers={
            ApiError: _api_error_handler,
            HTTPException: _http_exception_handler,
        },
    )


app = create_app()
