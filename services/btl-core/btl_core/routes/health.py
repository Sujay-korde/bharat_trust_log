"""IF-INT-02 liveness and readiness health probes (zero secrets exposed)."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from btl_core.db import connect_sqlite

router = APIRouter(tags=["health"])


@router.get("/healthz", summary="Process liveness probe (IF-INT-02)")
async def healthz() -> dict[str, str]:
    """Return process liveness status without touching external dependencies."""
    return {"status": "ok"}


@router.get(
    "/readyz",
    summary="Readiness probe: DB + operator key loaded (IF-INT-02)",
    responses={503: {"description": "Service is not ready."}},
)
async def readyz(request: Request) -> JSONResponse:
    """Verify SQLite WAL accessibility and operator signing key availability."""
    settings = request.app.state.settings
    operator_ready = getattr(request.app.state, "operator_private_key", None) is not None
    log_engine_ready = getattr(request.app.state, "log_engine", None) is not None
    db_ready = False
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_sqlite(settings.db_path)
        row = conn.execute("SELECT 1;").fetchone()
        db_ready = row is not None and int(row[0]) == 1
    except (sqlite3.Error, OSError):
        db_ready = False
    finally:
        if conn is not None:
            conn.close()

    checks: dict[str, Any] = {
        "db_ready": db_ready,
        "operator_key_ready": operator_ready,
        "log_engine_ready": log_engine_ready,
    }
    all_ready = db_ready and operator_ready and log_engine_ready
    status_code = 200 if all_ready else 503
    return JSONResponse(
        status_code=status_code,
        content={"status": "ready" if all_ready else "not_ready", "checks": checks},
    )
