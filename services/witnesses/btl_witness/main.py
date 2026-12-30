"""FastAPI app factory & hardened raw-ASGI middleware for C2SP witness services (TB-3).

Zero clock-override or fork HTTP backdoor endpoints are exposed.
All errors return redacted ``{error_code, message, request_id}`` bodies (NF05).
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from limits import parse as parse_rate_limit
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from btl_witness.config import WitnessSettings, load_witness_settings_from_env
from btl_witness.errors import WitnessError
from btl_witness.routes import router as witness_router
from btl_witness.service import WitnessService
from btl_witness.store import WitnessStore, init_witness_db

ClockFn = Callable[[], int]
_SAFE_REQUEST_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CSP_HEADER: Final[bytes] = b"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"

_STATUS_MAP: Final[dict[int, tuple[str, str]]] = {
    400: ("INVALID_REQUEST", "Request could not be processed."),
    401: ("UNAUTHENTICATED", "Authentication credentials are invalid or missing."),
    403: ("FORBIDDEN", "Caller is not authorized for this operation."),
    404: ("NOT_FOUND", "Requested resource was not found."),
    405: ("METHOD_NOT_ALLOWED", "HTTP method is not permitted for this route."),
    409: ("CONFLICT", "Conflict with persisted witness state."),
    413: ("PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed payload size."),
    422: ("SCHEMA_VALIDATION_ERROR", "Request failed strict validation."),
    429: ("RATE_LIMITED", "Rate limit exceeded; retry later."),
}


def _sanitize_request_id(raw_value: str | None) -> str:
    if raw_value is None:
        return str(uuid.uuid4())
    cleaned = "".join(ch for ch in raw_value if 32 <= ord(ch) <= 126).strip()
    if _SAFE_REQUEST_ID_RE.fullmatch(cleaned):
        return cleaned
    return str(uuid.uuid4())


def _error_bytes(error_code: str, message: str, request_id: str) -> bytes:
    return json.dumps(
        {"error_code": error_code, "message": message, "request_id": request_id},
        separators=(",", ":"),
    ).encode("utf-8")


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


def _load_witness_private_key(path: Path) -> Ed25519PrivateKey:
    if not path.exists():
        raise FileNotFoundError("Witness Ed25519 private key file is missing.")
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Configured witness private key must be an Ed25519 key.")
    return loaded


class _RequestIdAndHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = list(scope.get("headers") or [])
        request_id = _sanitize_request_id(_extract_header(headers, b"x-request-id"))
        scope.setdefault("state", {})["request_id"] = request_id
        req_id_bytes = request_id.encode("ascii")
        method = str(scope.get("method", "GET")).upper()

        async def _send(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                out_headers = list(message.get("headers") or [])
                out_headers = _upsert_header(out_headers, b"x-request-id", req_id_bytes)
                out_headers = _upsert_header(out_headers, b"x-content-type-options", b"nosniff")
                out_headers = _upsert_header(out_headers, b"content-security-policy", _CSP_HEADER)
                out_headers = _upsert_header(out_headers, b"referrer-policy", b"no-referrer")
                if method == "POST" or status_code >= 400:
                    out_headers = _upsert_header(out_headers, b"cache-control", b"no-store")
                message = {**message, "headers": out_headers}
            await send(message)

        await self._app(scope, receive, _send)


class _StreamingBodyLimitMiddleware:
    """Enforce MAX_PAYLOAD_BYTES on actual streamed bytes (defeats chunked bypass)."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or str(scope.get("method", "GET")).upper() != "POST":
            await self._app(scope, receive, send)
            return

        state = scope.get("state") or {}
        request_id = str(state.get("request_id") or _sanitize_request_id(None))

        chunks: list[bytes] = []
        total = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = bytes(message.get("body", b""))
            total += len(chunk)
            if total > self._max_bytes:
                body = _error_bytes(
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
                return
            if chunk:
                chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        full_body = b"".join(chunks)
        sent = False

        async def _replay() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self._app(scope, _replay, send)


class _CosignRateLimitMiddleware:
    def __init__(self, app: ASGIApp, *, limiter: Limiter, rate_limit: str) -> None:
        self._app = app
        self._limiter = limiter
        self._item = parse_rate_limit(rate_limit)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or str(scope.get("path", "")) != "/witness/v1/cosign"
            or str(scope.get("method", "GET")).upper() != "POST"
        ):
            await self._app(scope, receive, send)
            return

        client = scope.get("client")
        client_key = str(client[0]) if client and client[0] else "unknown"
        if not self._limiter.limiter.hit(self._item, f"witness:cosign:{client_key}"):
            state = scope.get("state") or {}
            request_id = str(state.get("request_id") or _sanitize_request_id(None))
            retry_after = max(1, int(self._item.get_expiry()))
            body = _error_bytes(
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


def _redacted_json(
    request: Request,
    *,
    http_status: int,
    error_code: str,
    message: str,
) -> JSONResponse:
    request_id = str(getattr(request.state, "request_id", _sanitize_request_id(None)))
    return JSONResponse(
        status_code=http_status,
        content={"error_code": error_code, "message": message, "request_id": request_id},
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


def create_witness_app(
    settings: WitnessSettings | None = None,
    *,
    clock_fn: ClockFn | None = None,
    witness_private_key: Ed25519PrivateKey | None = None,
    rate_limit: str = "120/minute",
) -> FastAPI:
    """Create a standalone hardened C2SP v1.1.0 witness FastAPI application."""
    resolved = settings or load_witness_settings_from_env()
    limiter = Limiter(key_func=get_remote_address, headers_enabled=False)

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        init_witness_db(resolved.db_path)
        priv = witness_private_key or _load_witness_private_key(resolved.witness_key_path)
        store = WitnessStore(resolved.db_path)
        service = WitnessService(
            settings=resolved,
            witness_private_key=priv,
            store=store,
            clock_fn=clock_fn,
        )
        app.state.witness_private_key = priv
        app.state.witness_store = store
        app.state.witness_service = service
        yield

    app = FastAPI(
        title=f"BTL Independent Witness ({resolved.witness_name})",
        version="0.1.0",
        description=(
            "Standalone C2SP tlog-cosignature v1.1.0 witness service (COMP-08, TB-3). "
            "SYNTHETIC DEMO ONLY — single-host simulated independence (A02)."
        ),
        lifespan=_lifespan,
    )
    app.state.settings = resolved
    app.state.witness_private_key = witness_private_key
    app.state.witness_store = None
    app.state.witness_service = None

    # LIFO order: RequestId runs outermost, then rate limit, then streaming body cap.
    app.add_middleware(_StreamingBodyLimitMiddleware, max_bytes=resolved.max_payload_bytes)
    app.add_middleware(_CosignRateLimitMiddleware, limiter=limiter, rate_limit=rate_limit)
    app.add_middleware(_RequestIdAndHeadersMiddleware)

    async def _handle_witness_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, WitnessError):
            return _redacted_json(
                request,
                http_status=exc.http_status,
                error_code=exc.code,
                message=exc.message,
            )
        return _redacted_json(
            request,
            http_status=500,
            error_code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
        )

    async def _handle_validation(request: Request, exc: Exception) -> JSONResponse:
        del exc
        return _redacted_json(
            request,
            http_status=422,
            error_code="SCHEMA_VALIDATION_ERROR",
            message="Request failed strict validation.",
        )

    async def _handle_http(request: Request, exc: Exception) -> JSONResponse:
        status = exc.status_code if isinstance(exc, StarletteHTTPException) else 500
        code, msg = _STATUS_MAP.get(
            status,
            ("INTERNAL_ERROR", "An unexpected internal error occurred."),
        )
        return _redacted_json(request, http_status=status, error_code=code, message=msg)

    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        del exc
        return _redacted_json(
            request,
            http_status=500,
            error_code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
        )

    app.add_exception_handler(WitnessError, _handle_witness_error)
    app.add_exception_handler(RequestValidationError, _handle_validation)
    app.add_exception_handler(StarletteHTTPException, _handle_http)
    app.add_exception_handler(Exception, _handle_unexpected)

    app.include_router(witness_router)
    return app
