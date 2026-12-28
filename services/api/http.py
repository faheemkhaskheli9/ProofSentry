"""Shared HTTP rules: request IDs, RFC 9457 errors and the guard in front of every private write."""

import logging
import os
import secrets
import time
from http import HTTPStatus

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException

from packages.media.validation import MAX_BYTES
from services.api.sessions import require_trusted_origin

NO_STORE = {"Cache-Control": "no-store"}
JSON_LIMIT = 256 * 1024
MULTIPART_LIMIT = MAX_BYTES + 64 * 1024
log = logging.getLogger("proofsentry.api")


class PrivateRoute(APIRoute):
    """Check origin, content type and size before any submitted byte is parsed."""

    accepts = {"application/json": JSON_LIMIT}

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request: Request):
            if request.method in {"GET", "HEAD"}:
                return await handler(request)
            # Removing or stopping something must keep working while new intake is switched off.
            if request.method == "POST" and self.path_format.endswith(("/v1/assessments", "/corrections")) \
                    and os.environ.get("ENABLE_ASSESSMENT_INTAKE") != "1":
                raise HTTPException(503, "Assessment intake disabled", headers=NO_STORE)
            require_trusted_origin(request)
            limit = 0
            if self.body_field or self.openapi_extra:
                content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
                accepts = self.accepts | (self.openapi_extra or {}).get("x-accepts", {})
                if content_type not in accepts:
                    raise HTTPException(415, "Unsupported content type", headers=NO_STORE)
                limit = accepts[content_type]
            size = 0

            async def receive():
                nonlocal size
                message = await request.receive()
                size += len(message.get("body", b""))
                if size > limit:
                    raise HTTPException(413, "Submission too large", headers=NO_STORE)
                return message

            return await handler(Request(request.scope, receive))

        return bounded


def problem(status: int, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        {"type": "about:blank", "title": HTTPStatus(status).phrase, "status": status, "detail": detail},
        status, NO_STORE | dict(headers or {}), "application/problem+json")


class RequestContext:
    """Give each response an ID and log it without paths, bodies, addresses or credentials."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request_id, started, status = secrets.token_hex(16), time.monotonic(), 500

        async def tagged(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        try:
            await self.app(scope, receive, tagged)
        finally:
            route = getattr(scope.get("route"), "path_format", "unmatched")
            if route != "/healthz":
                log.info("request=%s method=%s route=%s status=%d ms=%d", request_id, scope["method"], route,
                         status, (time.monotonic() - started) * 1000)


def install(app: FastAPI) -> None:
    app.add_middleware(RequestContext)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        return problem(exc.status_code, str(exc.detail), exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError):
        # The submitted value is never echoed.
        status = 400 if any(e["type"] == "json_invalid" for e in exc.errors()) else 422
        return problem(status, "Invalid submission or idempotency key")

    @app.exception_handler(psycopg.OperationalError)
    async def unavailable(_: Request, exc: psycopg.OperationalError):
        log.error("database_error type=%s", type(exc).__name__)
        return problem(503, "Service temporarily unavailable", {"Retry-After": "5"})

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception):
        log.error("unexpected_error type=%s", type(exc).__name__)
        return problem(500, "Unexpected error")
