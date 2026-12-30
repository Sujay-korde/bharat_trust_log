"""Hardened raw-ASGI middleware, rate limiting, and redacted error handlers (TB-2).

Security guarantees:
- Streaming byte-cap enforced on actual received chunks (ignores Content-Length)
  to defeat chunked transfer bypasses (TEST-12 -> HTTP 413 PAYLOAD_TOO_LARGE).
- Strict correlation ID sanitization (X-Request-ID).
- Baseline security headers (nosniff, strict CSP, no-store on writes/auth/errors).
- Redacted JSON error envelope on ALL 4xx/5xx:
  {"error_code": "...", "message": "...", "request_id": "..."}
  Zero Pydantic input echoes, raw payloads, tracebacks, tokens, nonces N, or keys.
- Security audit persistence for rejected 400/401/403/409/413/422/429 requests.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from limits import parse as parse_rate_limit
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from btl_core.db import connect_sqlite, write_tx
from btl_core.errors import BtlCoreError
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)

AUDITED_HTTP_STATUSES: Final[frozenset[int]] = frozenset({400, 401, 403, 409, 413, 422, 429})
MUTATING_METHODS: Final[frozenset[str]] = frozenset({"POST", "PUT", "PATCH"})
_SAFE_REQUEST_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CSP_HEADER: Final[bytes] = b"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"
_PERMISSIONS_POLICY: Final[bytes] = (
    b"camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()"
)
_HSTS_HEADER: Final[bytes] = b"max-age=31536000; includeSubDomains"
_NO_STORE_GET_PREFIXES: Final[tuple[str, ...]] = (
    "/v1/checkpoints/",
    "/v1/records/",
    "/v1/proofs/",
    "/v1/entries",
    "/v1/organizations/",
    "/monitor/v1/",
    "/dept/",
)


def _is_https_scope(scope: Scope, req_headers: list[tuple[bytes, bytes]]) -> bool:
    if str(scope.get("scheme", "")).lower() == "https":
        return True
    xfp = _extract_header(req_headers, b"x-forwarded-proto")
    return xfp is not None and xfp.split(",", 1)[0].strip().lower() == "https"

_HTTP_STATUS_CODE_MAP: Final[dict[int, tuple[str, str]]] = {
    400: ("INVALID_REQUEST", "Request could not be processed."),
    401: ("UNAUTHENTICATED", "Authentication credentials are invalid or missing."),
    403: ("FORBIDDEN", "Principal is not authorized for this operation."),
    404: ("NOT_FOUND", "Requested resource was not found."),
    405: ("METHOD_NOT_ALLOWED", "HTTP method is not permitted for this route."),
    409: ("CONFLICT", "Resource conflict or invalid state transition."),
    413: ("PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed payload size."),
    415: ("UNSUPPORTED_MEDIA_TYPE", "Unsupported request content type."),
    422: ("SCHEMA_VALIDATION_ERROR", "Request failed strict schema validation."),
    429: ("RATE_LIMITED", "Rate limit exceeded; retry later."),
}


def sanitize_request_id(raw_value: str | None) -> str:
    """Validate inbound X-Request-ID or generate a safe UUIDv4."""
    if raw_value is None:
        return str(uuid.uuid4())
    cleaned = "".join(ch for ch in raw_value if 32 <= ord(ch) <= 126).strip()
    if _SAFE_REQUEST_ID_RE.fullmatch(cleaned):
        return cleaned
    return str(uuid.uuid4())


def get_request_id(request: Request) -> str:
    """Retrieve sanitized correlation ID stored on request.state."""
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, str) and rid:
        return rid
    generated = sanitize_request_id(request.headers.get("x-request-id"))
    request.state.request_id = generated
    return generated


def record_http_audit(
    db_path: Path,
    *,
    request_id: str,
    http_status: int,
    error_code: str,
    route: str,
    reason: str,
    org_id: str | None = None,
    event_type: str | None = None,
) -> None:
    """Persist a redacted security audit entry on an isolated SQLite WAL connection."""
    if http_status not in AUDITED_HTTP_STATUSES:
        return
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_sqlite(db_path)
        with write_tx(conn):
            registry = TrustRegistry(
                org_repo=SqliteOrgRepo(conn),
                token_repo=SqliteTokenRepo(conn),
                key_repo=SqliteKeyRepo(conn),
                audit_repo=SqliteAuditRepo(conn),
            )
            registry.record_audit_event(
                request_id=request_id,
                http_status=http_status,
                error_code=error_code,
                route=route[:128],
                org_id=org_id,
                event_type=event_type,
                reason=reason,
            )
    except (sqlite3.Error, OSError):
        # Never mask the primary HTTP error if audit storage is temporarily unavailable.
        return
    finally:
        if conn is not None:
            conn.close()


def _error_json_bytes(error_code: str, message: str, request_id: str) -> bytes:
    payload = {
        "error_code": error_code,
        "message": message,
        "request_id": request_id,
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _extract_header(headers: list[tuple[bytes, bytes]], name_lower: bytes) -> str | None:
    for key, val in headers:
        if key.lower() == name_lower:
            return val.decode("latin-1", errors="ignore")
    return None


def _upsert_header(
    headers: list[tuple[bytes, bytes]],
    name_lower: bytes,
    value: bytes,
) -> list[tuple[bytes, bytes]]:
    filtered = [(k, v) for k, v in headers if k.lower() != name_lower]
    filtered.append((name_lower, value))
    return filtered


class RequestIdAndSecurityHeadersMiddleware:
    """Raw ASGI middleware enforcing X-Request-ID and baseline security headers."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        req_headers = list(scope.get("headers") or [])
        request_id = sanitize_request_id(_extract_header(req_headers, b"x-request-id"))
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        is_https = _is_https_scope(scope, req_headers)
        must_no_store = (
            method in MUTATING_METHODS
            or path.startswith(_NO_STORE_GET_PREFIXES)
        )
        req_id_bytes = request_id.encode("ascii")

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = list(message.get("headers") or [])
                headers = _upsert_header(headers, b"x-request-id", req_id_bytes)
                headers = _upsert_header(headers, b"x-content-type-options", b"nosniff")
                headers = _upsert_header(headers, b"content-security-policy", _CSP_HEADER)
                headers = _upsert_header(headers, b"referrer-policy", b"no-referrer")
                headers = _upsert_header(headers, b"permissions-policy", _PERMISSIONS_POLICY)
                if is_https:
                    headers = _upsert_header(headers, b"strict-transport-security", _HSTS_HEADER)
                if must_no_store or status_code >= 400:
                    headers = _upsert_header(headers, b"cache-control", b"no-store")
                message = {**message, "headers": headers}
            await send(message)

        await self._app(scope, receive, _send_with_headers)


class StreamingBodySizeLimitMiddleware:
    """Raw ASGI middleware capping actual streamed request bytes (ignores Content-Length)."""

    def __init__(self, app: ASGIApp, *, max_bytes: int, db_path: Path) -> None:
        self._app = app
        self._max_bytes = max_bytes
        self._db_path = db_path

    async def _send_413(self, send: Send, request_id: str, route: str) -> None:
        record_http_audit(
            self._db_path,
            request_id=request_id,
            http_status=413,
            error_code="PAYLOAD_TOO_LARGE",
            route=route,
            reason="Streamed request body exceeded MAX_PAYLOAD_BYTES.",
        )
        body = _error_json_bytes(
            "PAYLOAD_TOO_LARGE",
            "Request body exceeds maximum allowed payload size.",
            request_id,
        )
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method not in MUTATING_METHODS:
            await self._app(scope, receive, send)
            return

        state = scope.get("state") or {}
        request_id = str(state.get("request_id") or sanitize_request_id(None))
        route = str(scope.get("path", "/"))

        # Buffer chunks up to max_bytes while refusing to trust Content-Length.
        buffered_chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = bytes(message.get("body", b""))
            total_bytes += len(chunk)
            if total_bytes > self._max_bytes:
                await self._send_413(send, request_id, route)
                return
            if chunk:
                buffered_chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        full_body = b"".join(buffered_chunks)
        sent = False

        async def _replay_receive() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self._app(scope, _replay_receive, send)


def create_limiter() -> Limiter:
    """Create a per-app slowapi Limiter keyed by remote client address."""
    return Limiter(key_func=get_remote_address, headers_enabled=False)


class BucketRateLimitMiddleware:
    """Raw ASGI middleware enforcing separate slowapi rate-limit buckets per route class.

    Buckets:
    - write: /v1/events, /v1/disputes*, /v1/organizations/*/keys*, /registration-requests, /approve
    - history: /v1/records/*/history
    - read: /v1/proofs/*, /v1/entries, /v1/checkpoints/*, /v1/verify
    Health probes (/healthz, /readyz) and /openapi.json are excluded.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiter: Limiter,
        db_path: Path,
        write_limit: str = "60/minute",
        history_limit: str = "30/minute",
        read_limit: str = "120/minute",
    ) -> None:
        self._app = app
        self._limiter = limiter
        self._db_path = db_path
        self._write_item = parse_rate_limit(write_limit)
        self._history_item = parse_rate_limit(history_limit)
        self._read_item = parse_rate_limit(read_limit)

    def _classify(self, method: str, path: str) -> tuple[str, Any] | None:
        if path in {"/healthz", "/readyz", "/openapi.json", "/docs", "/redoc"}:
            return None
        if method in MUTATING_METHODS and (
            path == "/v1/events"
            or path.startswith("/v1/disputes")
            or "/keys" in path
            or path == "/v1/organizations/registration-requests"
            or path.endswith("/approve")
        ):
            return ("write", self._write_item)
        if path.startswith("/v1/records/") and path.endswith("/history"):
            return ("history", self._history_item)
        if (
            path.startswith("/v1/proofs/")
            or path == "/v1/entries"
            or path.startswith("/v1/checkpoints/")
            or path == "/v1/verify"
        ):
            return ("read", self._read_item)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        bucket = self._classify(method, path)
        if bucket is None:
            await self._app(scope, receive, send)
            return

        bucket_name, rate_item = bucket
        client = scope.get("client")
        client_key = str(client[0]) if client and client[0] else "unknown"
        allowed = self._limiter.limiter.hit(rate_item, f"btl:{bucket_name}:{client_key}")
        if not allowed:
            state = scope.get("state") or {}
            request_id = str(state.get("request_id") or sanitize_request_id(None))
            retry_after = max(1, int(rate_item.get_expiry()))
            record_http_audit(
                self._db_path,
                request_id=request_id,
                http_status=429,
                error_code="RATE_LIMITED",
                route=path,
                reason=f"Rate limit bucket '{bucket_name}' exhausted.",
            )
            body = _error_json_bytes(
                "RATE_LIMITED",
                "Rate limit exceeded; retry later.",
                request_id,
            )
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"retry-after", str(retry_after).encode("ascii")),
                        (b"x-request-id", request_id.encode("ascii")),
                        (b"x-content-type-options", b"nosniff"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        await self._app(scope, receive, send)


def _redacted_response(
    *,
    request: Request,
    db_path: Path,
    http_status: int,
    error_code: str,
    message: str,
    audit_reason: str,
    headers: dict[str, str] | None = None,
    org_id: str | None = None,
) -> JSONResponse:
    request_id = get_request_id(request)
    route = request.url.path
    record_http_audit(
        db_path,
        request_id=request_id,
        http_status=http_status,
        error_code=error_code,
        route=route,
        org_id=org_id,
        reason=audit_reason,
    )
    resp_headers = {"X-Request-ID": request_id, "Cache-Control": "no-store"}
    if headers:
        resp_headers.update(headers)
    return JSONResponse(
        status_code=http_status,
        content={
            "error_code": error_code,
            "message": message,
            "request_id": request_id,
        },
        headers=resp_headers,
    )


def install_error_handlers(app: FastAPI, *, db_path: Path) -> None:
    """Register redacted exception handlers for all domain, HTTP, and validation errors."""

    async def _handle_btl_error(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, BtlCoreError):
            return _redacted_response(
                request=request,
                db_path=db_path,
                http_status=500,
                error_code="INTERNAL_ERROR",
                message="An unexpected internal error occurred.",
                audit_reason="Unexpected non-BtlCoreError exception.",
            )
        org_id = getattr(request.state, "audit_org_id", None)
        return _redacted_response(
            request=request,
            db_path=db_path,
            http_status=exc.http_status,
            error_code=exc.error_code,
            message=exc.safe_message,
            audit_reason=exc.safe_message,
            org_id=org_id if isinstance(org_id, str) else None,
        )

    async def _handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
        del exc
        # NEVER echo Pydantic error details or attacker input values (TEST-11 / NF05).
        return _redacted_response(
            request=request,
            db_path=db_path,
            http_status=422,
            error_code="SCHEMA_VALIDATION_ERROR",
            message="Request failed strict schema validation.",
            audit_reason="Request validation failed (details redacted).",
        )

    async def _handle_rate_limit(request: Request, exc: Exception) -> JSONResponse:
        del exc
        retry_after = "60"
        return _redacted_response(
            request=request,
            db_path=db_path,
            http_status=429,
            error_code="RATE_LIMITED",
            message="Rate limit exceeded; retry later.",
            audit_reason="Rate limit bucket exhausted.",
            headers={"Retry-After": retry_after},
        )

    async def _handle_http_exception(request: Request, exc: Exception) -> JSONResponse:
        status_code = exc.status_code if isinstance(exc, StarletteHTTPException) else 500
        code, safe_msg = _HTTP_STATUS_CODE_MAP.get(
            status_code,
            ("INTERNAL_ERROR", "An unexpected internal error occurred."),
        )
        return _redacted_response(
            request=request,
            db_path=db_path,
            http_status=status_code,
            error_code=code,
            message=safe_msg,
            audit_reason=safe_msg,
        )

    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        del exc
        return _redacted_response(
            request=request,
            db_path=db_path,
            http_status=500,
            error_code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            audit_reason="Unhandled server exception (traceback suppressed).",
        )

    app.add_exception_handler(BtlCoreError, _handle_btl_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(RateLimitExceeded, _handle_rate_limit)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(Exception, _handle_unexpected)
