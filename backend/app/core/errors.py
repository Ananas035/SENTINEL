"""Application errors and the one JSON error format the API returns.

Every error response has the shape `{"error": "<machine_code>", "detail": "<readable text>"}`
(`detail` is left out when there is nothing to add), so the frontend handles all failures the
same way.

- `AppError(code, status_code, detail)`: raised by services and endpoints for expected
  failures (not found, not authenticated, invalid upload, and so on).
- `register_error_handlers(app)`: turns `AppError`, FastAPI request-validation errors
  (code `validation_error`, status 422, reports only the first problem) and generic HTTP errors
  (404 becomes `not_found`) into that format.

Messages are written for the user; stack traces and internal details are not put in responses.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException


class AppError(Exception):
    def __init__(self, code: str, status_code: int = 400, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code
        self.detail = detail


def _body(code: str, detail: str | None) -> dict:
    return {"error": code, **({"detail": detail} if detail else {})}


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(_body(exc.code, exc.detail), status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        detail = f"{where}: {first.get('msg', 'invalid request')}".strip(": ")
        return JSONResponse(_body("validation_error", detail), status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = "not_found" if exc.status_code == 404 else "http_error"
        return JSONResponse(_body(code, str(exc.detail)), status_code=exc.status_code)
