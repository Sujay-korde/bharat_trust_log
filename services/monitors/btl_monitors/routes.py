"""Read-only HTTP routes for TB-3 monitors (COMP-09 / COMP-10, IF-INT-02)."""

from __future__ import annotations

import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from btl_monitors.alert_store import connect_monitor_db

router = APIRouter()


@router.get(
    "/monitor/v1/alerts",
    status_code=200,
    summary="List redacted DM-11 alerts emitted by this monitor",
)
async def list_alerts(
    request: Request,
    alert_code: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    monitor = request.app.state.monitor
    alerts = monitor.store.list_alerts(alert_code=alert_code)
    return {"count": len(alerts), "alerts": alerts}


@router.get(
    "/monitor/v1/status",
    status_code=200,
    summary="Return monitor health, coverage state (OK/ALERTS/DEGRADED), and disclaimer",
)
async def get_status(request: Request) -> dict[str, Any]:
    status: dict[str, Any] = request.app.state.monitor.get_status()
    return status


@router.get("/healthz", status_code=200, summary="Monitor liveness probe (IF-INT-02)")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get(
    "/readyz",
    summary="Monitor readiness probe: SQLite WAL DM-11 accessible (IF-INT-02)",
    responses={503: {"description": "Monitor not ready."}},
)
async def readyz(request: Request) -> JSONResponse:
    settings = request.app.state.settings
    db_ready = False
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_monitor_db(settings.db_path)
        row = conn.execute("SELECT 1;").fetchone()
        db_ready = row is not None and int(row[0]) == 1
    except (sqlite3.Error, OSError):
        db_ready = False
    finally:
        if conn is not None:
            conn.close()
    monitor_ready = getattr(request.app.state, "monitor", None) is not None
    ok = db_ready and monitor_ready
    return JSONResponse(
        status_code=200 if ok else 503,
        content={
            "status": "ready" if ok else "not_ready",
            "checks": {"db_ready": db_ready, "monitor_ready": monitor_ready},
        },
    )
