"""IF-INT-01, IF-INT-02, COMP-12 inbox, dispute helper & reconciliation routes (TB-1)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from btl_dept.adapter import OutboxAdapter
from btl_dept.attack_lab import list_lab_drills, run_lab_drill
from btl_dept.config import DeptSettings
from btl_dept.demo_session import DEMO_SESSION_NOTICE, DemoRole, DemoSessionStore
from btl_dept.errors import DeptError
from btl_dept.sandbox_inspector import SandboxAction, SandboxDomain, run_sandbox_comparison
from btl_dept.store import DeptStore, connect_dept_db
from btl_dept.workflows import DeptWorkflowService

router = APIRouter()


class DemoSessionRequest(BaseModel):
    """Strict payload to mint a short-lived synthetic demo role session token."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    role: DemoRole


class AuditSandboxRequest(BaseModel):
    """Strict payload for the isolated Side-by-Side Audit Ledger Sandbox Inspector."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    domain: SandboxDomain = "certificate"
    action: SandboxAction = "clean"
    edited_value: str | None = Field(default=None, max_length=64)


class DisputeSubmitRequest(BaseModel):
    """Strict demo helper payload for ADR-02 ephemeral-holder dispute submission."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    target_event_id: str = Field(min_length=1, max_length=128)
    reason_code: str = Field(min_length=1, max_length=64)
    dispute_id: str | None = Field(default=None, max_length=128)


class DisputeResolveRequest(BaseModel):
    """Strict demo payload for 2-key dispute resolution."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    dispute_id: str = Field(min_length=1, max_length=128)
    dispute_event_id: str = Field(min_length=1, max_length=128)
    outcome_code: str = Field(min_length=1, max_length=64)
    linked_corrective_event_id: str | None = Field(default=None, max_length=128)
    sync_submit: bool = False


class IssueCertRequest(BaseModel):
    """Strict demo payload for MH Revenue certificate issuance."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_type: str = Field(min_length=1, max_length=64)
    mock_inbox_handle: str = Field(min_length=1, max_length=128)
    synthetic_claims: dict[str, Any]
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class CorrectCertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    synthetic_claims: dict[str, Any]
    correction_reason_code: str = Field(min_length=1, max_length=64)
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class RevokeCertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    revocation_reason_code: str = Field(min_length=1, max_length=64)
    effective_date: str = Field(min_length=10, max_length=10)
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class ReinstateCertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    reinstatement_reason_code: str = Field(min_length=1, max_length=64)
    order_ref: str = Field(min_length=1, max_length=128)
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class RtiReceiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    mock_inbox_handle: str = Field(min_length=1, max_length=128)
    office_code: str = Field(default="RTI_MH_01", min_length=1, max_length=64)
    synthetic_body: dict[str, Any] | None = None
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class RtiAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    cpio_office_code: str = Field(default="CPIO_MH_01", min_length=1, max_length=64)
    sync_submit: bool = False


class RtiTransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    target_authority_code: str = Field(default="DEPT_MH_02", min_length=1, max_length=64)
    transfer_ref: str | None = Field(default=None, max_length=64)
    sync_submit: bool = False


class RtiRespondRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    synthetic_reply: dict[str, Any] | None = None
    sync_submit: bool = False


class RtiSupplementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    response_version: int = Field(default=2, ge=2, le=100)
    synthetic_reply: dict[str, Any] | None = None
    sync_submit: bool = False


class RtiAppealRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    appeal_basis_code: str = Field(default="RESPONSE", min_length=1, max_length=64)
    appeal_ref: str | None = Field(default=None, max_length=64)
    sync_submit: bool = False


class RtiAppealDecideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    outcome_code: str = Field(default="ALLOWED", min_length=1, max_length=64)
    synthetic_decision: dict[str, Any] | None = None
    sync_submit: bool = False


class LandRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    mock_inbox_handle: str = Field(min_length=1, max_length=128)
    parcel_raw: str = Field(min_length=1, max_length=128)
    sro_code: str = Field(default="SRO_MH_01", min_length=1, max_length=64)
    submission_class: str = "NORMAL"
    sync_submit: bool = False


class LandInitiateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    tehsil_code: str = Field(default="TEH_MH_01", min_length=1, max_length=64)
    sync_submit: bool = False


class LandStepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    sync_submit: bool = False


class LandObjectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    objection_class: str = Field(default="BOUNDARY_DISPUTE", min_length=1, max_length=64)
    sync_submit: bool = False


class LandRorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    parcel_raw: str = Field(min_length=1, max_length=128)
    record_version: int = Field(default=1, ge=1, le=100)
    sync_submit: bool = False


class LandCorrectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    record_ref: str = Field(min_length=1, max_length=128)
    record_version: int = Field(default=2, ge=2, le=100)
    sync_submit: bool = False


def _require_domain(request: Request, expected: str, label: str) -> DeptWorkflowService:
    settings: DeptSettings = request.app.state.settings
    if settings.domain != expected:
        raise DeptError("DOMAIN_NOT_SUPPORTED", f"Endpoint only available on {label}.", 404)
    return request.app.state.workflow  # type: ignore[no-any-return]


def _require_attack_lab(request: Request) -> None:
    settings: DeptSettings = request.app.state.settings
    if not settings.attack_lab_enabled:
        raise DeptError(
            "ATTACK_LAB_DISABLED",
            "Insider Attack Lab is disabled. Set BTL_ENABLE_ATTACK_LAB=1 in sandbox demo mode.",
            403,
        )


def _get_demo_session_store(request: Request) -> DemoSessionStore:
    store = getattr(request.app.state, "demo_sessions", None)
    if store is None:
        store = DemoSessionStore()
        request.app.state.demo_sessions = store
    return store  # type: ignore[no-any-return]


def _require_demo_session(request: Request, allowed_roles: frozenset[DemoRole]) -> DemoRole:
    auth_header = request.headers.get("authorization")
    if not auth_header:
        raise DeptError("UNAUTHENTICATED", "Demo session bearer token is required.", 401)
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise DeptError("UNAUTHENTICATED", "Malformed Authorization bearer header.", 401)
    role = _get_demo_session_store(request).verify(parts[1].strip())
    if role is None:
        raise DeptError("UNAUTHENTICATED", "Demo session token is invalid or expired.", 401)
    if role not in allowed_roles:
        raise DeptError("FORBIDDEN", "Demo session role is not permitted for this action.", 403)
    return role


_OFFICER_ONLY: frozenset[DemoRole] = frozenset({"officer"})
_OFFICER_OR_AUDITOR: frozenset[DemoRole] = frozenset({"officer", "auditor"})


@router.post(
    "/dept/demo-session",
    status_code=200,
    summary="Issue short-lived scoped demo bearer token (synthetic walkthrough only)",
    responses={429: {"description": "Demo session rate limit exceeded."}},
)
async def create_demo_session(request: Request, payload: DemoSessionRequest) -> JSONResponse:
    client_host = request.client.host if request.client else "unknown"
    store = _get_demo_session_store(request)
    if not store.check_rate_limit(client_host):
        raise DeptError(
            "RATE_LIMITED",
            "Too many demo session requests; wait before retrying.",
            429,
        )
    token, ttl_sec = store.issue(payload.role)
    return JSONResponse(
        status_code=200,
        content={
            "token": token,
            "role": payload.role,
            "expires_in_sec": ttl_sec,
            "notice": DEMO_SESSION_NOTICE,
        },
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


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
    _require_demo_session(request, _OFFICER_ONLY)
    wf: DeptWorkflowService = request.app.state.workflow
    return wf.submit_dispute(
        record_ref=payload.record_ref,
        target_event_id=payload.target_event_id,
        reason_code=payload.reason_code,
        dispute_id=payload.dispute_id,
    )


@router.post(
    "/dept/disputes/resolve",
    status_code=202,
    summary="Resolve an open dispute with 2 distinct keys (reviewer + approver)",
)
async def resolve_dispute(request: Request, payload: DisputeResolveRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "certificate", "MH Revenue")
    return wf.resolve_dispute(
        record_ref=payload.record_ref,
        dispute_id=payload.dispute_id,
        dispute_event_id=payload.dispute_event_id,
        outcome_code=payload.outcome_code,
        linked_corrective_event_id=payload.linked_corrective_event_id,
        sync_submit=payload.sync_submit,
    )


# ------------------------------------------------------------------
# MH Revenue (Aaple Sarkar-style synthetic certificate routes)
# ------------------------------------------------------------------
@router.post(
    "/dept/records/issue",
    status_code=202,
    summary="Issue synthetic MH Revenue certificate (outbox or sync validation)",
)
async def issue_certificate(request: Request, payload: IssueCertRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "certificate", "MH Revenue")
    return wf.issue_certificate(
        record_type=payload.record_type,
        mock_inbox_handle=payload.mock_inbox_handle,
        synthetic_claims=payload.synthetic_claims,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


@router.post(
    "/dept/records/correct",
    status_code=202,
    summary="Correct synthetic MH Revenue certificate (links previous version as Superseded)",
)
async def correct_certificate(request: Request, payload: CorrectCertRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "certificate", "MH Revenue")
    return wf.correct_certificate(
        record_ref=payload.record_ref,
        synthetic_claims=payload.synthetic_claims,
        correction_reason_code=payload.correction_reason_code,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


@router.post(
    "/dept/records/revoke",
    status_code=202,
    summary="Revoke synthetic MH Revenue certificate (dual-signed)",
)
async def revoke_certificate(request: Request, payload: RevokeCertRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "certificate", "MH Revenue")
    return wf.revoke_certificate(
        record_ref=payload.record_ref,
        revocation_reason_code=payload.revocation_reason_code,
        effective_date=payload.effective_date,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


@router.post(
    "/dept/records/reinstate",
    status_code=202,
    summary="Reinstate revoked MH Revenue certificate (keeps revocation visible)",
)
async def reinstate_certificate(request: Request, payload: ReinstateCertRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "certificate", "MH Revenue")
    return wf.reinstate_certificate(
        record_ref=payload.record_ref,
        reinstatement_reason_code=payload.reinstatement_reason_code,
        order_ref=payload.order_ref,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


# ------------------------------------------------------------------
# RTI Online MH v2.0-style synthetic routes (zero text in TB-2)
# ------------------------------------------------------------------
@router.post("/dept/rti/receive", status_code=202, summary="Receive synthetic RTI application")
async def rti_receive(request: Request, payload: RtiReceiveRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.receive_rti_application(
        mock_inbox_handle=payload.mock_inbox_handle,
        office_code=payload.office_code,
        synthetic_body=payload.synthetic_body,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/rti/assign", status_code=202, summary="Assign RTI application to CPIO")
async def rti_assign(request: Request, payload: RtiAssignRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.assign_rti(
        payload.record_ref,
        cpio_office_code=payload.cpio_office_code,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/rti/transfer", status_code=202, summary="Transfer RTI application")
async def rti_transfer(request: Request, payload: RtiTransferRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.transfer_rti(
        payload.record_ref,
        target_authority_code=payload.target_authority_code,
        transfer_ref=payload.transfer_ref,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/rti/respond", status_code=202, summary="Issue RTI response (commitment only)")
async def rti_respond(request: Request, payload: RtiRespondRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.issue_rti_response(
        payload.record_ref,
        synthetic_reply=payload.synthetic_reply,
        sync_submit=payload.sync_submit,
    )


@router.post(
    "/dept/rti/supplement", status_code=202, summary="Issue supplementary RTI response"
)
async def rti_supplement(request: Request, payload: RtiSupplementRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.supplement_rti_response(
        payload.record_ref,
        response_version=payload.response_version,
        synthetic_reply=payload.synthetic_reply,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/rti/appeal", status_code=202, summary="Receive RTI first appeal")
async def rti_appeal(request: Request, payload: RtiAppealRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.receive_rti_appeal(
        payload.record_ref,
        appeal_basis_code=payload.appeal_basis_code,
        appeal_ref=payload.appeal_ref,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/rti/appeal/decide", status_code=202, summary="Decide RTI first appeal (2-key)")
async def rti_appeal_decide(request: Request, payload: RtiAppealDecideRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "rti", "RTI Service")
    return wf.decide_rti_appeal(
        payload.record_ref,
        outcome_code=payload.outcome_code,
        synthetic_decision=payload.synthetic_decision,
        sync_submit=payload.sync_submit,
    )


# ------------------------------------------------------------------
# Mahabhumi / e-Ferfar-style synthetic land mutation routes
# ------------------------------------------------------------------
@router.post("/dept/land/register", status_code=202, summary="Register synthetic land deed")
async def land_register(request: Request, payload: LandRegisterRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.register_deed(
        mock_inbox_handle=payload.mock_inbox_handle,
        parcel_raw=payload.parcel_raw,
        sro_code=payload.sro_code,
        submission_class=payload.submission_class,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/land/initiate", status_code=202, summary="Initiate land mutation")
async def land_initiate(request: Request, payload: LandInitiateRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.initiate_mutation(
        payload.record_ref,
        tehsil_code=payload.tehsil_code,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/land/notice/issue", status_code=202, summary="Issue land mutation notice")
async def land_issue_notice(request: Request, payload: LandStepRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.issue_notice(payload.record_ref, sync_submit=payload.sync_submit)


@router.post("/dept/land/notice/serve", status_code=202, summary="Serve land mutation notice")
async def land_serve_notice(request: Request, payload: LandStepRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.serve_notice(payload.record_ref, sync_submit=payload.sync_submit)


@router.post("/dept/land/objection", status_code=202, summary="Record land objection")
async def land_objection(request: Request, payload: LandObjectionRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.record_objection(
        payload.record_ref,
        objection_class=payload.objection_class,
        sync_submit=payload.sync_submit,
    )


@router.post(
    "/dept/land/certify", status_code=202, summary="Certify land mutation (2-key; enforces notice)"
)
async def land_certify(request: Request, payload: LandStepRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.certify_mutation(payload.record_ref, sync_submit=payload.sync_submit)


@router.post(
    "/dept/land/ror",
    status_code=202,
    summary="Update Record of Rights (2-key + mandatory HMAC parcel uniqueness tag)",
)
async def land_update_ror(request: Request, payload: LandRorRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.update_ror(
        payload.record_ref,
        parcel_raw=payload.parcel_raw,
        record_version=payload.record_version,
        sync_submit=payload.sync_submit,
    )


@router.post("/dept/land/correct", status_code=202, summary="Correct land mutation (2-key)")
async def land_correct(request: Request, payload: LandCorrectRequest) -> dict[str, Any]:
    _require_demo_session(request, _OFFICER_ONLY)
    wf = _require_domain(request, "land", "Land Service")
    return wf.correct_mutation(
        payload.record_ref,
        record_version=payload.record_version,
        sync_submit=payload.sync_submit,
    )


# ------------------------------------------------------------------
# Sandboxed Insider Attack Lab (strictly gated by BTL_ENABLE_ATTACK_LAB=1)
# ------------------------------------------------------------------
@router.get(
    "/dept/attack-lab/status",
    status_code=200,
    summary="List sandboxed Insider Attack Lab drills (gated by BTL_ENABLE_ATTACK_LAB=1)",
)
async def attack_lab_status(request: Request) -> dict[str, Any]:
    _require_attack_lab(request)
    _require_demo_session(request, _OFFICER_OR_AUDITOR)
    return {
        "enabled": True,
        "mode": "sandboxed_synthetic_drill",
        "gate_env": "BTL_ENABLE_ATTACK_LAB=1",
        "disclaimer": (
            "SANDBOXED SYNTHETIC DRILL — runs against isolated temporary SQLite WAL "
            "databases with zero effect on live seeded records. Disabled in production."
        ),
        "drills": list_lab_drills(),
    }


@router.post(
    "/dept/attack-lab/drills/{drill_id}",
    status_code=200,
    summary="Execute one isolated Insider Attack Lab drill against real TB-1/TB-2/TB-3 code",
)
async def attack_lab_run_drill(request: Request, drill_id: str) -> dict[str, Any]:
    _require_attack_lab(request)
    _require_demo_session(request, _OFFICER_OR_AUDITOR)
    import asyncio

    return await asyncio.to_thread(run_lab_drill, drill_id)


@router.post(
    "/dept/audit-sandbox/compare",
    status_code=200,
    summary="Run isolated side-by-side Department DB vs. Public Log comparison (sandbox only)",
)
async def audit_sandbox_compare(
    request: Request, payload: AuditSandboxRequest
) -> dict[str, Any]:
    _require_attack_lab(request)
    _require_demo_session(request, _OFFICER_OR_AUDITOR)
    import asyncio

    return await asyncio.to_thread(
        run_sandbox_comparison,
        domain=payload.domain,
        action=payload.action,
        edited_value=payload.edited_value,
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
    _require_demo_session(request, _OFFICER_ONLY)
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
    _require_demo_session(request, _OFFICER_ONLY)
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
