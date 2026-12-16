"""Container-local static asset serving for the Stage 2 Operations Dashboard."""

from __future__ import annotations

from pathlib import Path

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

_STATIC_DIR = Path(__file__).resolve().parent / "static"


def _read_asset(filename: str) -> bytes:
    return (_STATIC_DIR / filename).read_bytes()


async def dashboard_html(request: Request) -> Response:
    return HTMLResponse(
        content=_read_asset("dashboard.html").decode("utf-8"),
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


async def dashboard_css(request: Request) -> Response:
    return Response(
        content=_read_asset("dashboard.css"),
        status_code=200,
        media_type="text/css; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


async def dashboard_js(request: Request) -> Response:
    return Response(
        content=_read_asset("dashboard.js"),
        status_code=200,
        media_type="application/javascript; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )
