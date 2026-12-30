"""FastAPI app factories for COMP-09 Record Monitor (8301) & COMP-10 Log Monitor (8302).

Read-only monitoring surfaces only — zero mutation endpoints, zero clock-override
or fork/fault HTTP backdoors, strict CSP/security headers, and redacted errors (NF05).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Final

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from btl_monitors.alert_store import init_monitor_db
from btl_monitors.config import (
    LogMonitorSettings,
    RecordMonitorSettings,
    load_log_monitor_settings_from_env,
    load_record_monitor_settings_from_env,
)
from btl_monitors.errors import MonitorError
from btl_monitors.log_monitor import LogMonitor
from btl_monitors.record_monitor import RecordMonitor
from btl_monitors.routes import router as monitor_router

ClockFn = Callable[[], datetime]
_SAFE_REQ_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CSP_HEADER: Final[bytes] = b"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"
_PERMISSIONS_POLICY: Final[bytes] = (
    b"camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()"
)
_HSTS_HEADER: Final[bytes] = b"max-age=31536000; includeSubDomains"


def _sanitize_req_id(raw: str | None) -> str:
    if raw is None:
        return str(uuid.uuid4())
    cleaned = "".join(ch for ch in raw if 32 <= ord(ch) <= 126).strip()
    return cleaned if _SAFE_REQ_ID_RE.fullmatch(cleaned) else str(uuid.uuid4())


def _extract_header(headers: list[tuple[bytes, bytes]], name: bytes) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v.decode("latin-1", errors="ignore")
    return None


def _upsert_header(
    headers: list[tuple[bytes, bytes]],
    name: bytes,
    value: bytes,
) -> list[tuple[bytes, bytes]]:
    return [*[(k, v) for k, v in headers if k.lower() != name], (name, value)]


class _SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = list(scope.get("headers") or [])
        req_id = _sanitize_req_id(_extract_header(headers, b"x-request-id"))
        xfp = _extract_header(headers, b"x-forwarded-proto")
        is_https = str(scope.get("scheme", "")).lower() == "https" or (
            xfp is not None and xfp.split(",", 1)[0].strip().lower() == "https"
        )
        scope.setdefault("state", {})["request_id"] = req_id
        req_id_bytes = req_id.encode("ascii")

        async def _send(message: Message) -> None:
            if message["type"] == "http.response.start":
                out = list(message.get("headers") or [])
                out = _upsert_header(out, b"x-request-id", req_id_bytes)
                out = _upsert_header(out, b"x-content-type-options", b"nosniff")
                out = _upsert_header(out, b"content-security-policy", _CSP_HEADER)
                out = _upsert_header(out, b"referrer-policy", b"no-referrer")
                out = _upsert_header(out, b"permissions-policy", _PERMISSIONS_POLICY)
                out = _upsert_header(out, b"cache-control", b"no-store")
                if is_https:
                    out = _upsert_header(out, b"strict-transport-security", _HSTS_HEADER)
                message = {**message, "headers": out}
            await send(message)

        await self._app(scope, receive, _send)


def _install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(MonitorError)
    async def _monitor_err(request: Request, exc: MonitorError) -> JSONResponse:
        req_id = str(getattr(request.state, "request_id", uuid.uuid4()))
        return JSONResponse(
            status_code=exc.http_status,
            content={"error_code": exc.code, "message": exc.message, "request_id": req_id},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_err(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        req_id = str(getattr(request.state, "request_id", uuid.uuid4()))
        code = "NOT_FOUND" if exc.status_code == 404 else "INVALID_REQUEST"
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": code,
                "message": "Request could not be processed.",
                "request_id": req_id,
            },
        )

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, _exc: Exception) -> JSONResponse:
        req_id = str(getattr(request.state, "request_id", uuid.uuid4()))
        return JSONResponse(
            status_code=500,
            content={
                "error_code": "INTERNAL_ERROR",
                "message": "Internal monitor error.",
                "request_id": req_id,
            },
        )


def _make_app(
    *,
    title: str,
    settings: Any,
    monitor: Any,
    enable_poll_loop: bool,
    poll_interval_sec: float,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        task: asyncio.Task[None] | None = None
        if enable_poll_loop:

            async def _loop() -> None:
                while True:
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(monitor.poll_once)
                    await asyncio.sleep(poll_interval_sec)

            task = asyncio.create_task(_loop())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title=title,
        version="0.1.0",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.monitor = monitor
    app.add_middleware(_SecurityHeadersMiddleware)
    _install_error_handlers(app)
    app.include_router(monitor_router)
    return app


def create_record_monitor_app(
    settings: RecordMonitorSettings | None = None,
    *,
    enable_poll_loop: bool = False,
    clock_fn: ClockFn | None = None,
    transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    """Create the COMP-09 Record Monitor FastAPI app (TB-3, port 8301)."""
    cfg = settings if settings is not None else load_record_monitor_settings_from_env()
    init_monitor_db(cfg.db_path)
    monitor = RecordMonitor(settings=cfg, clock_fn=clock_fn, transport=transport)
    return _make_app(
        title="BTL Record Monitor (COMP-09, TB-3, Synthetic Demo Only)",
        settings=cfg,
        monitor=monitor,
        enable_poll_loop=enable_poll_loop or (settings is None),
        poll_interval_sec=cfg.poll_interval_sec,
    )


def create_log_monitor_app(
    settings: LogMonitorSettings | None = None,
    *,
    enable_poll_loop: bool = False,
    clock_fn: ClockFn | None = None,
    transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    """Create the COMP-10 2nd Independent Log Monitor FastAPI app (TB-3, port 8302)."""
    cfg = settings if settings is not None else load_log_monitor_settings_from_env()
    init_monitor_db(cfg.db_path)
    monitor = LogMonitor(settings=cfg, clock_fn=clock_fn, transport=transport)
    return _make_app(
        title="BTL Log Monitor (COMP-10, TB-3, Synthetic Demo Only)",
        settings=cfg,
        monitor=monitor,
        enable_poll_loop=enable_poll_loop or (settings is None),
        poll_interval_sec=cfg.poll_interval_sec,
    )


__all__ = ["create_log_monitor_app", "create_record_monitor_app", "json"]
