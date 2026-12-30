"""IF-INT-01, IF-INT-02, COMP-12 inbox, dispute helper & reconciliation routes (TB-1)."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from btl_dept.adapter import OutboxAdapter
from btl_dept.config import DeptSettings
from btl_dept.errors import DeptError
from btl_dept.store import DeptStore, connect_dept_db
from btl_dept.workflows import DeptWorkflowService

router = APIRouter()


class DisputeSubmitRequest(BaseModel):
    """Strict demo helper payload for ADR-02 ephemeral-holder dispute submission."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    target_event_id: str = Field(min_length=1, max_length=128)
    reason_code: str = Field(min_length=1, max_length=64)
    dispute_id: str | None = Field(default=None, max_length=128)


class IssueCertRequest(BaseModel):
    """Strict demo payload for non-blocking local MH Revenue certificate issuance."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_type: str = Field(min_length=1, max_length=64)
    mock_inbox_handle: str = Field(min_length=1, max_length=128)
    synthetic_claims: dict[str, Any]
    submission_class: str = "NORMAL"


def _verify_monitor_export_token(request: Request, settings: DeptSettings) -> None:
    auth_header = request.headers.get("authorization")
    if not auth_header:
        raise DeptError("UNAUTHENTICATED", "Missing Record Monitor bearer token.", 401)
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise DeptError("UNAUTHENTICATED", "Malformed Authorization bearer header.", 401)
    candidate_sha = hashlib.sha256(parts[1].strip().encode("utf-8")).hexdigest()
    if not hmac.compare_digest(candidate_sha, settings.monitor_token_sha256):
        raise DeptError("FORBIDDEN", "Caller is not authorized for read-only export.", 403)


@router.get(
    "/dept-export/v1/snapshot",
    status_code=200,
    summary="Confidential read-only snapshot export for COMP-09 Record Monitor (IF-INT-01)",
    responses={
        401: {"description": "Missing or malformed Record Monitor token."},
        403: {"description": "Invalid or wrong-scope bearer token."},
    },
)
async def export_snapshot(
    request: Request,
    since: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """Return DM-01 rows (incl. nonce_b64 & parcel_raw) ONLY to Record Monitor token."""
    settings: DeptSettings = request.app.state.settings
    _verify_monitor_export_token(request, settings)
    store: DeptStore = request.app.state.store
    rows = store.list_snapshot_since(settings.org_id, since_utc=since)
    return {
        "org_id": settings.org_id,
        "domain": settings.domain,
        "count": len(rows),
        "records": [
            {
                "org_id": r.org_id,
                "record_ref": r.record_ref,
                "version": r.version,
                "domain": r.domain,
                "record_type": r.record_type,
                "payload_json": r.payload_json,
                "workflow_status": r.workflow_status,
                "nonce_b64": r.nonce_b64,
                "parcel_raw": r.parcel_raw,
                "holder_pubkey_b64": r.holder_pubkey_b64,
                "created_at_utc": r.created_at_utc,
                "decision_time_utc": r.decision_time_utc,
                "linked_event_id": r.linked_event_id,
            }
            for r in rows
        ],
    }


@router.post(
    "/dept/disputes/submit",
    status_code=202,
    summary="Demo helper: sign gov.record.dispute.raised with ephemeral holder key (ADR-02)",
)
async def submit_dispute(request: Request, payload: DisputeSubmitRequest) -> dict[str, Any]:
    """Sign and submit a parallel dispute to TB-2 using the record's bound holder key."""
    wf: DeptWorkflowService = request.app.state.workflow
    return wf.submit_dispute(
        record_ref=payload.record_ref,
        target_event_id=payload.target_event_id,
        reason_code=payload.reason_code,
        dispute_id=payload.dispute_id,
    )


@router.post(
    "/dept/records/issue",
    status_code=202,
    summary="Issue synthetic MH Revenue certificate locally (non-blocking outbox enqueue)",
)
async def issue_certificate(request: Request, payload: IssueCertRequest) -> dict[str, Any]:
    """Commit DM-01 + DM-02(Pending) + DM-03/COMP-12 locally without calling TB-2."""
    settings: DeptSettings = request.app.state.settings
    if settings.domain != "certificate":
        raise DeptError("DOMAIN_NOT_SUPPORTED", "Endpoint only available on MH Revenue.", 404)
    wf: DeptWorkflowService = request.app.state.workflow
    return wf.issue_certificate(
        record_type=payload.record_type,
        mock_inbox_handle=payload.mock_inbox_handle,
        synthetic_claims=payload.synthetic_claims,
        submission_class=payload.submission_class,
    )


@router.get(
    "/dept/bundles/{event_id}",
    status_code=200,
    summary="Demo holder-wallet download for signed DM-12 proof bundle (TB-1 only)",
    responses={
        200: {"description": "Included DM-12 proof bundle JSON."},
        202: {"description": "Outbox event queued/submitted; proof bundle pending quorum."},
        404: {"description": "Event not found in local department outbox."},
    },
)
async def get_proof_bundle(request: Request, event_id: str) -> JSONResponse:
    """Return unmodified DM-12 proof bundle once Included (synthetic demo helper).

    Confidential nonce_b64 stays strictly inside TB-1/holder wallet and is never
    sent to TB-2 or written to logs/errors.
    """
    store: DeptStore = request.app.state.store
    item = store.get_outbox_item(event_id)
    if item is None:
        raise DeptError("EVENT_NOT_FOUND", "Outbox event was not found.", 404)
    if item.state != "Included" or not item.bundle_json:
        return JSONResponse(
            status_code=202,
            content={"event_id": event_id, "state": item.state},
            headers={"Retry-After": "2", "Cache-Control": "no-store"},
        )
    import json

    return JSONResponse(
        status_code=200,
        content=json.loads(item.bundle_json),
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


@router.get(
    "/dept/inbox/{mock_inbox_handle}",
    status_code=200,
    summary="Read local off-log mock citizen alert inbox messages (COMP-12)",
)
async def get_mock_inbox(request: Request, mock_inbox_handle: str) -> dict[str, Any]:
    """Return local off-log alerts strictly inside TB-1 (never shared with TB-2)."""
    store: DeptStore = request.app.state.store
    msgs = store.list_inbox_messages(mock_inbox_handle)
    return {
        "mock_inbox_handle": mock_inbox_handle,
        "count": len(msgs),
        "messages": [
            {
                "msg_id": m.msg_id,
                "record_ref": m.record_ref,
                "event_type": m.event_type,
                "summary": m.summary,
                "event_id": m.event_id,
                "created_at_utc": m.created_at_utc,
            }
            for m in msgs
        ],
    }


@router.get(
    "/dept/reconcile",
    status_code=200,
    summary="Merged local outbox + TB-2 IF-EXT-08 reconciliation counts",
)
async def reconcile(request: Request) -> dict[str, Any]:
    """Return combined local DM-02 counts and remote TB-2 submission-status."""
    adapter: OutboxAdapter = request.app.state.adapter
    return adapter.reconcile_status()


@router.get("/dept/alerts", status_code=200, summary="List local outbox SLA/DLQ alerts")
async def list_alerts(request: Request) -> dict[str, Any]:
    """Return deduplicated QUEUE_AGE_EXCEEDED / DEAD_LETTER_ISOLATED / RECEIPT_TIMEOUT alerts."""
    store: DeptStore = request.app.state.store
    alerts = store.list_alerts()
    return {
        "count": len(alerts),
        "alerts": [
            {
                "alert_id": a.alert_id,
                "event_id": a.event_id,
                "alert_code": a.alert_code,
                "created_at_utc": a.created_at_utc,
            }
            for a in alerts
        ],
    }


@router.get("/healthz", status_code=200, summary="Department liveness probe (IF-INT-02)")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get(
    "/readyz",
    summary="Department readiness probe: DB + keys loaded (IF-INT-02)",
    responses={503: {"description": "Department service not ready."}},
)
async def readyz(request: Request) -> JSONResponse:
    settings: DeptSettings = request.app.state.settings
    db_ready = False
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_dept_db(settings.db_path)
        row = conn.execute("SELECT 1;").fetchone()
        db_ready = row is not None and int(row[0]) == 1
    except (sqlite3.Error, OSError):
        db_ready = False
    finally:
        if conn is not None:
            conn.close()
    adapter_ready = getattr(request.app.state, "adapter", None) is not None
    checks = {"db_ready": db_ready, "adapter_ready": adapter_ready}
    ok = db_ready and adapter_ready
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ready" if ok else "not_ready", "checks": checks},
    )
