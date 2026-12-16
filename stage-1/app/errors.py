"""API error definitions and envelope helpers."""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    """Structured HTTP API error matching the Exposure error contract."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_payload(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def error_payload(code: str, message: str) -> dict[str, Any]:
    """Build a standard error response body."""
    return {"error": {"code": code, "message": message}}
