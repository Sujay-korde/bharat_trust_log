"""IF-EXT-01..05 organization onboarding, approval, and issuer key lifecycle routes."""

from __future__ import annotations

import json
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from packages.btl_contracts.errors import ContractError
from packages.btl_contracts.errors import PayloadTooLargeError as ContractPayloadTooLargeError
from packages.btl_contracts.safe_json import parse_safe_json_object
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from btl_core.db import write_tx
from btl_core.errors import (
    ForbiddenError,
    InvalidJsonError,
    NotFoundError,
    PayloadTooLargeError,
    SchemaValidationError,
)
from btl_core.middleware import get_request_id
from btl_core.repositories.sqlite import SqliteKeyRepo, SqliteOrgRepo
from btl_core.routes.deps import (
    authenticate_bearer,
    extract_bearer_token,
    get_db_conn,
    get_ingestion_service,
    make_registry,
)

router = APIRouter(prefix="/v1/organizations", tags=["organizations-and-keys"])


class OrgRegistrationRequest(BaseModel):
    """Strict request schema for IF-EXT-01 organization registration."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    org_id: str = Field(min_length=1, max_length=128)
    source_uri: str = Field(min_length=1, max_length=128)
    allowed_event_types: list[str] = Field(min_length=1, max_length=24)
    coverage_start_date: str = Field(min_length=10, max_length=10)
    reinstatement_allowed: bool = False


def _serialize_org(org_row: Any, active_key_count: int) -> dict[str, Any]:
    return {
        "org_id": org_row.org_id,
        "source_uri": org_row.source_uri,
        "status": org_row.status,
        "allowed_event_types": json.loads(org_row.allowed_event_types_json),
        "coverage_start_date": org_row.coverage_start_date,
        "reinstatement_allowed": org_row.reinstatement_allowed,
        "created_at_utc": org_row.created_at_utc,
        "active_key_count": active_key_count,
    }


def _require_onboarding_principal(request: Request, conn: sqlite3.Connection) -> str:
    token_rec = authenticate_bearer(request, conn)
    onboarding_org_id: str = request.app.state.onboarding_org_id
    if token_rec.org_id != onboarding_org_id and token_rec.principal_role != "onboarding_auth":
        raise ForbiddenError(
            "ONBOARDING_AUTH_REQUIRED",
            "Only onboarding_auth principal may perform this governance action.",
        )
    return token_rec.org_id


@router.post(
    "/registration-requests",
    status_code=201,
    summary="Register a Pending organization with zero active keys (IF-EXT-01)",
)
async def register_organization(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Create a Pending organization record strictly separate from key activation."""
    raw_bytes = await request.body()
    try:
        parsed = parse_safe_json_object(raw_bytes)
    except ContractPayloadTooLargeError as exc:
        raise PayloadTooLargeError() from exc
    except ContractError as exc:
        raise InvalidJsonError(code=exc.code, message=exc.message) from exc
    try:
        payload = OrgRegistrationRequest.model_validate(parsed)
    except PydanticValidationError as exc:
        raise SchemaValidationError(
            "Organization registration payload failed strict validation."
        ) from exc
    with write_tx(conn):
        _require_onboarding_principal(request, conn)
        registry = make_registry(conn)
        org = registry.register_org_pending(
            org_id=payload.org_id,
            source_uri=payload.source_uri,
            allowed_event_types=payload.allowed_event_types,
            coverage_start_date=payload.coverage_start_date,
            reinstatement_allowed=payload.reinstatement_allowed,
        )
    return JSONResponse(status_code=201, content=_serialize_org(org, active_key_count=0))


@router.post(
    "/{org_id}/approve",
    status_code=200,
    summary="Approve Pending org to Active, still 0 active keys (UC-01 step 3 helper)",
    description=(
        "Governance helper completing UC-01 step 3 strictly separate from key activation. "
        "Restricted exclusively to the onboarding_auth principal."
    ),
)
async def approve_organization(
    request: Request,
    org_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Transition an organization from Pending to Active with zero keys added."""
    with write_tx(conn):
        _require_onboarding_principal(request, conn)
        registry = make_registry(conn)
        org = registry.approve_org(org_id)
        active_keys = sum(
            1 for k in SqliteKeyRepo(conn).list_by_org(org_id) if k.state in {"Active", "Retiring"}
        )
    return JSONResponse(status_code=200, content=_serialize_org(org, active_key_count=active_keys))


@router.get(
    "/{org_id}",
    status_code=200,
    summary="Get organization status, allowed event types, and coverage date (IF-EXT-02)",
)
async def get_organization(
    request: Request,
    org_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return organization metadata to onboarding_auth or the org itself."""
    token_rec = authenticate_bearer(request, conn)
    onboarding_org_id: str = request.app.state.onboarding_org_id
    if (
        token_rec.org_id != org_id
        and token_rec.org_id != onboarding_org_id
        and token_rec.principal_role != "onboarding_auth"
    ):
        raise ForbiddenError(
            "ORG_SCOPE_MISMATCH",
            "Principal is not authorized to read another organization.",
        )
    org = SqliteOrgRepo(conn).get_by_id(org_id)
    if org is None:
        raise NotFoundError("ORG_NOT_FOUND", "Organization does not exist.")
    active_keys = sum(
        1 for k in SqliteKeyRepo(conn).list_by_org(org_id) if k.state in {"Active", "Retiring"}
    )
    return _serialize_org(org, active_key_count=active_keys)


@router.post(
    "/{org_id}/keys",
    status_code=202,
    summary="Register an issuer signing key (IF-EXT-03, key_admin + onboarding_auth)",
)
async def register_key(
    request: Request,
    org_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Append gov.issuer.key.registered and return reg_log_index."""
    token = extract_bearer_token(request)
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    request.state.audit_org_id = org_id
    result = get_ingestion_service(request).register_key(
        org_id,
        raw_bytes,
        token,
        request_id,
        conn=conn,
    )
    body = {**result.body}
    if result.leaf is not None:
        body["reg_log_index"] = result.leaf.leaf_index
    return JSONResponse(status_code=result.http_status, content=body)


@router.post(
    "/{org_id}/keys/{key_id}/rotate",
    status_code=202,
    summary="Rotate an issuer signing key (IF-EXT-04, old_admin + new_key_pop)",
)
async def rotate_key(
    request: Request,
    org_id: str,
    key_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Append gov.issuer.key.rotated transitioning old key to Retiring/Retired."""
    token = extract_bearer_token(request)
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    request.state.audit_org_id = org_id
    result = get_ingestion_service(request).rotate_key(
        org_id,
        raw_bytes,
        token,
        request_id,
        expected_old_key_id=key_id,
        conn=conn,
    )
    return JSONResponse(status_code=result.http_status, content=result.body)


@router.post(
    "/{org_id}/keys/{key_id}/revoke",
    status_code=202,
    summary="Revoke an issuer signing key (IF-EXT-05, 1 key per ADR-04)",
)
async def revoke_key(
    request: Request,
    org_id: str,
    key_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Append gov.issuer.key.revoked with optional compromise_start_index."""
    token = extract_bearer_token(request)
    raw_bytes = await request.body()
    request_id = get_request_id(request)
    request.state.audit_org_id = org_id
    result = get_ingestion_service(request).revoke_key(
        org_id,
        key_id,
        raw_bytes,
        token,
        request_id,
        conn=conn,
    )
    return JSONResponse(status_code=result.http_status, content=result.body)
