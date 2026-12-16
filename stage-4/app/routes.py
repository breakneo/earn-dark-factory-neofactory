"""Thin Starlette HTTP route handlers for Exposure Stage 4."""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from app.dashboard import dashboard_css, dashboard_html, dashboard_js
from app.service import ExposureService, ResponseTuple


def _to_http_response(result: ResponseTuple) -> Response:
    status_code, payload = result
    if status_code == 204 or payload is None:
        return Response(status_code=status_code)
    return JSONResponse(content=payload, status_code=status_code)


def _service(request: Request) -> ExposureService:
    return request.app.state.service


def _auth_headers(request: Request) -> list[str]:
    return request.headers.getlist("authorization")


def _idem_headers(request: Request) -> list[str]:
    return request.headers.getlist("idempotency-key")


async def health(request: Request) -> Response:
    return JSONResponse({"status": "ok"}, status_code=200)


async def test_reset(request: Request) -> Response:
    return _to_http_response(await _service(request).reset(await request.body()))


async def test_export(request: Request) -> Response:
    return _to_http_response(await _service(request).export_state())


async def test_import(request: Request) -> Response:
    return _to_http_response(await _service(request).import_state(await request.body()))


async def post_tokens(request: Request) -> Response:
    return _to_http_response(
        await _service(request).rotate_token(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_releases(request: Request) -> Response:
    return _to_http_response(
        await _service(request).create_release(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_yanks(request: Request) -> Response:
    return _to_http_response(
        await _service(request).yank_release(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_freezes(request: Request) -> Response:
    return _to_http_response(
        await _service(request).create_freeze(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_acceptances(request: Request) -> Response:
    return _to_http_response(
        await _service(request).create_acceptance(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_advisories(request: Request) -> Response:
    return _to_http_response(
        await _service(request).create_advisory(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_advisory_amendments(request: Request) -> Response:
    advisory_id = request.path_params["advisory_id"]
    return _to_http_response(
        await _service(request).amend_advisory(
            advisory_id, _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_advisory_withdrawal(request: Request) -> Response:
    advisory_id = request.path_params["advisory_id"]
    return _to_http_response(
        await _service(request).withdraw_advisory(
            advisory_id, _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def post_advisory_exploited(request: Request) -> Response:
    advisory_id = request.path_params["advisory_id"]
    return _to_http_response(
        await _service(request).flag_exploited(
            advisory_id, _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def get_advisory(request: Request) -> Response:
    advisory_id = request.path_params["advisory_id"]
    return _to_http_response(
        await _service(request).get_advisory(advisory_id, _auth_headers(request))
    )


async def post_deployment_scans(request: Request) -> Response:
    deployment_id = request.path_params["deployment_id"]
    return _to_http_response(
        await _service(request).report_scan(
            deployment_id, _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def get_deployment(request: Request) -> Response:
    deployment_id = request.path_params["deployment_id"]
    query_items = list(request.query_params.multi_items())
    return _to_http_response(
        await _service(request).get_deployment(
            deployment_id, _auth_headers(request), query_items
        )
    )


async def post_deployment_changes(request: Request) -> Response:
    deployment_id = request.path_params["deployment_id"]
    return _to_http_response(
        await _service(request).change_deployment(
            deployment_id, _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def get_exposures(request: Request) -> Response:
    query_items = list(request.query_params.multi_items())
    return _to_http_response(
        await _service(request).list_exposures(_auth_headers(request), query_items)
    )


async def post_plans(request: Request) -> Response:
    return _to_http_response(
        await _service(request).create_plan(
            _auth_headers(request), _idem_headers(request), await request.body()
        )
    )


async def get_summary(request: Request) -> Response:
    query_items = list(request.query_params.multi_items())
    return _to_http_response(
        await _service(request).get_summary(_auth_headers(request), query_items)
    )


ROUTES = [
    Route("/health", health, methods=["GET"]),
    Route("/dashboard", dashboard_html, methods=["GET"]),
    Route("/dashboard/styles.css", dashboard_css, methods=["GET"]),
    Route("/dashboard/app.js", dashboard_js, methods=["GET"]),
    Route("/_test/reset", test_reset, methods=["POST"]),
    Route("/_test/export", test_export, methods=["GET"]),
    Route("/_test/import", test_import, methods=["POST"]),
    Route("/tokens", post_tokens, methods=["POST"]),
    Route("/releases", post_releases, methods=["POST"]),
    Route("/yanks", post_yanks, methods=["POST"]),
    Route("/freezes", post_freezes, methods=["POST"]),
    Route("/acceptances", post_acceptances, methods=["POST"]),
    Route("/advisories", post_advisories, methods=["POST"]),
    Route("/advisories/{advisory_id}/amendments", post_advisory_amendments, methods=["POST"]),
    Route("/advisories/{advisory_id}/withdrawal", post_advisory_withdrawal, methods=["POST"]),
    Route("/advisories/{advisory_id}/exploited", post_advisory_exploited, methods=["POST"]),
    Route("/advisories/{advisory_id}", get_advisory, methods=["GET"]),
    Route("/deployments/{deployment_id}/scans", post_deployment_scans, methods=["POST"]),
    Route("/deployments/{deployment_id}", get_deployment, methods=["GET"]),
    Route("/deployments/{deployment_id}/changes", post_deployment_changes, methods=["POST"]),
    Route("/exposures", get_exposures, methods=["GET"]),
    Route("/plans", post_plans, methods=["POST"]),
    Route("/summary", get_summary, methods=["GET"]),
]
