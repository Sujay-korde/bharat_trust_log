"""FastAPI app factory for isolated TB-1 mock department services."""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from btl_dept.adapter import OutboxAdapter
from btl_dept.config import DeptSettings, load_dept_settings_from_env
from btl_dept.demo_session import DemoSessionStore
from btl_dept.errors import DeptError
from btl_dept.routes import router as dept_router
from btl_dept.store import DeptStore, init_dept_db
from btl_dept.workflows import DeptWorkflowService

_SAFE_REQUEST_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CSP_HEADER: Final[bytes] = b"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"
_PERMISSIONS_POLICY: Final[bytes] = (
    b"camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()"
)
_HSTS_HEADER: Final[bytes] = b"max-age=31536000; includeSubDomains"


def _sanitize_request_id(raw: str | None) -> str:
    if raw is None:
        return str(uuid.uuid4())
    cleaned = "".join(ch for ch in raw if 32 <= ord(ch) <= 126).strip()
    return cleaned if _SAFE_REQUEST_ID_RE.fullmatch(cleaned) else str(uuid.uuid4())


class _HeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = list(scope.get("headers") or [])
        raw_rid = None
        is_https = str(scope.get("scheme", "")).lower() == "https"
        for k, v in headers:
            lk = k.lower()
            if lk == b"x-request-id":
                raw_rid = v.decode("latin-1", errors="ignore")
            elif lk == b"x-forwarded-proto":
                is_https = is_https or (
                    v.decode("latin-1", errors="ignore").split(",", 1)[0].strip().lower() == "https"
                )
        rid = _sanitize_request_id(raw_rid)
        scope.setdefault("state", {})["request_id"] = rid
        rid_b = rid.encode("ascii")

        async def _send(message: Message) -> None:
            if message["type"] == "http.response.start":
                out = [
                    (k, v)
                    for k, v in (message.get("headers") or [])
                    if k.lower()
                    not in {
                        b"x-request-id",
                        b"x-content-type-options",
                        b"content-security-policy",
                        b"referrer-policy",
                        b"permissions-policy",
                        b"strict-transport-security",
                        b"cache-control",
                    }
                ]
                out.extend(
                    [
                        (b"x-request-id", rid_b),
                        (b"x-content-type-options", b"nosniff"),
                        (b"content-security-policy", _CSP_HEADER),
                        (b"referrer-policy", b"no-referrer"),
                        (b"permissions-policy", _PERMISSIONS_POLICY),
                        (b"cache-control", b"no-store"),
                    ]
                )
                if is_https:
                    out.append((b"strict-transport-security", _HSTS_HEADER))
                message = {**message, "headers": out}
            await send(message)

        await self._app(scope, receive, _send)


def _redacted(request: Request, status: int, code: str, message: str) -> JSONResponse:
    rid = str(getattr(request.state, "request_id", _sanitize_request_id(None)))
    return JSONResponse(
        status_code=status,
        content={"error_code": code, "message": message, "request_id": rid},
        headers={"X-Request-ID": rid, "Cache-Control": "no-store"},
    )


def create_dept_app(
    settings: DeptSettings | None = None,
    *,
    enable_worker_loop: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    """Build a hardened FastAPI app for a single isolated TB-1 mock department."""
    resolved = settings or load_dept_settings_from_env()

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        init_dept_db(resolved.db_path)
        store = DeptStore(resolved.db_path)
        adapter = OutboxAdapter(settings=resolved, store=store, transport=transport)
        workflow = DeptWorkflowService(
            settings=resolved,
            store=store,
            adapter=adapter,
            transport=transport,
        )
        app.state.store = store
        app.state.adapter = adapter
        app.state.workflow = workflow

        task: asyncio.Task[None] | None = None
        if enable_worker_loop:
            interval = resolved.worker_poll_interval_sec

            async def _worker() -> None:
                while True:
                    await asyncio.sleep(interval)
                    with contextlib.suppress(sqlite3.Error, OSError, httpx.HTTPError):
                        await asyncio.to_thread(adapter.poll_once)

            task = asyncio.create_task(_worker())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title=f"BTL Mock Department ({resolved.service_name})",
        version="0.1.0",
        description=(
            "Workflow-inspired synthetic government department emulator (TB-1, COMP-01/02/12). "
            "SYNTHETIC DEMO ONLY — zero real PII or live government APIs (NF02)."
        ),
        lifespan=_lifespan,
    )
    app.state.settings = resolved
    app.state.store = None
    app.state.adapter = None
    app.state.workflow = None
    app.state.demo_sessions = DemoSessionStore()
    app.add_middleware(_HeadersMiddleware)

    async def _handle_dept_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, DeptError):
            return _redacted(request, exc.http_status, exc.code, exc.message)
        return _redacted(request, 500, "INTERNAL_ERROR", "An unexpected internal error occurred.")

    async def _handle_validation(request: Request, exc: Exception) -> JSONResponse:
        del exc
        return _redacted(request, 422, "SCHEMA_VALIDATION_ERROR", "Invalid request payload.")

    async def _handle_http(request: Request, exc: Exception) -> JSONResponse:
        status = exc.status_code if isinstance(exc, StarletteHTTPException) else 500
        return _redacted(request, status, f"HTTP_{status}", "Request could not be completed.")

    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        del exc
        return _redacted(request, 500, "INTERNAL_ERROR", "An unexpected internal error occurred.")

    app.add_exception_handler(DeptError, _handle_dept_error)
    app.add_exception_handler(RequestValidationError, _handle_validation)
    app.add_exception_handler(StarletteHTTPException, _handle_http)
    app.add_exception_handler(Exception, _handle_unexpected)

    app.include_router(dept_router)
    return app
