"""IF-EXT-18, IF-EXT-19, and IF-INT-02 routes for standalone C2SP witness (TB-3)."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from btl_witness.service import WitnessService
from btl_witness.store import connect_witness_db

router = APIRouter()


@router.post(
    "/witness/v1/cosign",
    status_code=200,
    summary="Verify checkpoint consistency + clock skew and return C2SP v1.1.0 cosig (IF-EXT-18)",
    responses={
        200: {"description": "Witness cosignature issued (or idempotent cached return)."},
        400: {"description": "Malformed request or invalid base64/checkpoint."},
        401: {"description": "Missing or malformed operator bearer token."},
        403: {"description": "Invalid token, wrong origin, or bad operator signature."},
        409: {"description": "Non-monotonic tree, split view, or inconsistent proof."},
        413: {"description": "Payload exceeded 16,384 bytes."},
        422: {"description": "Clock skew > 300s or strict schema failure."},
        429: {"description": "Rate limit exceeded."},
    },
)
async def cosign_checkpoint(request: Request) -> dict[str, Any]:
    """Cosign an operator-signed checkpoint after strict RFC 9162 & skew checks."""
    service: WitnessService = request.app.state.witness_service
    raw_body = await request.body()
    request_id = str(getattr(request.state, "request_id", "unknown"))
    return service.cosign(
        raw_body,
        auth_header=request.headers.get("authorization"),
        request_id=request_id,
    )


@router.get(
    "/witness/v1/latest",
    status_code=200,
    summary="Return latest checkpoint cosigned by this witness (IF-EXT-19)",
    responses={404: {"description": "No checkpoint cosigned yet."}},
)
async def get_latest_witnessed(request: Request) -> dict[str, Any]:
    """Public read endpoint for COMP-10 2nd Log Monitor cross-checks."""
    service: WitnessService = request.app.state.witness_service
    return service.get_latest()


@router.get("/healthz", status_code=200, summary="Witness liveness probe (IF-INT-02)")
async def healthz() -> dict[str, str]:
    """Return liveness status without touching DB or exposing secrets."""
    return {"status": "ok"}


@router.get(
    "/readyz",
    summary="Witness readiness probe: DB + Ed25519 key loaded (IF-INT-02)",
    responses={503: {"description": "Witness not ready."}},
)
async def readyz(request: Request) -> JSONResponse:
    """Verify witness SQLite WAL database and private signing key readiness."""
    settings = request.app.state.settings
    key_ready = getattr(request.app.state, "witness_private_key", None) is not None
    service_ready = getattr(request.app.state, "witness_service", None) is not None
    db_ready = False
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_witness_db(settings.db_path)
        row = conn.execute("SELECT 1;").fetchone()
        db_ready = row is not None and int(row[0]) == 1
    except (sqlite3.Error, OSError):
        db_ready = False
    finally:
        if conn is not None:
            conn.close()

    checks = {
        "db_ready": db_ready,
        "witness_key_ready": key_ready,
        "service_ready": service_ready,
    }
    ready = db_ready and key_ready and service_ready
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "not_ready", "checks": checks},
    )
