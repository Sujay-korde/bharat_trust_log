"""IF-EXT-06..10 event ingestion, lookup, submission-status, and dispute routes."""

from __future__ import annotations

import json
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from btl_core.errors import ForbiddenError, NotFoundError
from btl_core.middleware import get_request_id
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteIdempotencyRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
)
from btl_core.routes.deps import (
    authenticate_bearer,
    extract_bearer_token,
    get_db_conn,
    get_ingestion_service,
)

router = APIRouter(prefix="/v1", tags=["events-and-disputes"])


@router.post(
    "/events",
    summary="Submit signed CloudEvent to 10-step ingestion pipeline (IF-EXT-06)",
    responses={
        200: {"description": "Idempotent replay returning original signed receipt."},
        202: {"description": "Accepted; returns signed receipt with 60s inclusion deadline."},
    },
)
async def submit_event(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Pass raw bytes directly to COMP-03 IngestionService (no fault hooks exposed)."""
    token = extract_bearer_token(request)
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    result = get_ingestion_service(request).submit_event(
        raw_bytes,
        token,
        request_id,
        conn=conn,
    )
    return JSONResponse(status_code=result.http_status, content=result.body)


@router.get(
    "/events/{event_id}",
    status_code=200,
    summary="Retrieve event metadata, leaf_index, and signed receipt (IF-EXT-07)",
)
async def get_event(
    request: Request,
    event_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return event metadata to owning department or onboarding/auditor principals."""
    token_rec = authenticate_bearer(request, conn)
    log_repo = SqliteLogRepo(conn)
    leaf = log_repo.get_by_event_id(event_id)
    if leaf is None:
        raise NotFoundError("EVENT_NOT_FOUND", "Event was not found.")

    org_repo = SqliteOrgRepo(conn)
    caller_org = org_repo.get_by_id(token_rec.org_id)
    onboarding_org_id: str = request.app.state.onboarding_org_id
    is_privileged = (
        token_rec.org_id == onboarding_org_id
        or token_rec.principal_role in {"onboarding_auth", "auditor"}
    )
    if not is_privileged and (caller_org is None or caller_org.source_uri != leaf.source):
        raise ForbiddenError(
            "EVENT_SCOPE_MISMATCH",
            "Principal is not authorized to read events from another organization.",
        )

    idem = SqliteIdempotencyRepo(conn).get(leaf.source, leaf.event_id)
    receipt = json.loads(idem.receipt_json) if idem is not None else None
    return {
        "event_id": leaf.event_id,
        "source": leaf.source,
        "event_type": leaf.event_type,
        "subject": leaf.subject,
        "leaf_index": leaf.leaf_index,
        "canonical_hash": leaf.canonical_hash,
        "submission_class": leaf.submission_class,
        "decision_time": leaf.decision_time,
        "submission_time": leaf.submission_time,
        "accepted_at": leaf.accepted_at,
        "receipt": receipt,
    }


@router.get(
    "/organizations/{org_id}/submission-status",
    status_code=200,
    summary="Server-side submission reconciliation counts (IF-EXT-08)",
    description=(
        "Returns TB-2 server-side counts (pending_inclusion, included, rejected_4xx_count, "
        "receipt_timeouts). Local outbox pending/retrying/dead_letter state merge occurs "
        "inside COMP-02 Integration Adapter during Phase E3."
    ),
)
async def get_submission_status(
    request: Request,
    org_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return server-side ingestion/inclusion counts for the owning organization."""
    token_rec = authenticate_bearer(request, conn)
    if token_rec.org_id != org_id:
        raise ForbiddenError(
            "ORG_SCOPE_MISMATCH",
            "Principal may only view submission status for its own organization.",
        )
    org = SqliteOrgRepo(conn).get_by_id(org_id)
    if org is None:
        raise NotFoundError("ORG_NOT_FOUND", "Organization does not exist.")

    counts = SqliteIdempotencyRepo(conn).count_by_source_status(org.source_uri)
    rejected_4xx_count = SqliteAuditRepo(conn).count_rejected_by_org(org_id)
    return {
        "org_id": org_id,
        "pending_inclusion": counts.get("pending", 0),
        "included": counts.get("included", 0),
        "rejected_4xx_count": rejected_4xx_count,
        "receipt_timeouts": 0,
        "outbox_merge_note": (
            "Client-side local outbox states (pending, retrying, dead_letter) are merged "
            "by COMP-02 Integration Adapter in Phase E3."
        ),
    }


@router.post(
    "/disputes",
    status_code=202,
    summary="Raise non-mutating record dispute with ephemeral holder key (IF-EXT-09)",
)
async def raise_dispute(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Append gov.record.dispute.raised verified by bound ephemeral holder Ed25519 key."""
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    result = get_ingestion_service(request).raise_dispute(
        raw_bytes,
        request_id,
        conn=conn,
    )
    return JSONResponse(status_code=result.http_status, content=result.body)


@router.post(
    "/disputes/{dispute_id}/resolve",
    status_code=202,
    summary="Resolve dispute with 2 distinct Review Authority keys (IF-EXT-10)",
)
async def resolve_dispute(
    request: Request,
    dispute_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Append gov.record.dispute.resolved (reviewer + approver distinct keys)."""
    token = extract_bearer_token(request)
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    result = get_ingestion_service(request).resolve_dispute(
        dispute_id,
        raw_bytes,
        token,
        request_id,
        conn=conn,
    )
    return JSONResponse(status_code=result.http_status, content=result.body)
