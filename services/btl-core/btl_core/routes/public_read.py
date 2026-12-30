"""IF-EXT-11..17 public zero-login read, proof, checkpoint, and online verify routes."""

from __future__ import annotations

import base64
import json
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from packages.btl_contracts.errors import ContractError
from packages.btl_contracts.errors import PayloadTooLargeError as ContractPayloadTooLargeError
from packages.btl_contracts.events import PROHIBITED_FIELD_NAMES
from packages.btl_contracts.safe_json import parse_safe_json_object
from packages.btl_crypto.canonical import public_key_raw_bytes
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from btl_core.errors import (
    InvalidJsonError,
    InvalidRangeError,
    NotFoundError,
    PayloadTooLargeError,
    SchemaValidationError,
)
from btl_core.lifecycle import is_rti_overdue_30d
from btl_core.log_engine import NON_LEGAL_DISCLAIMER
from btl_core.models import CheckpointRecord, MerkleLeafRecord
from btl_core.repositories.sqlite import (
    SqliteCheckpointRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
)
from btl_core.routes.deps import (
    get_db_conn,
    get_log_engine,
    get_settings,
    make_registry,
    serialize_checkpoint,
)

router = APIRouter(prefix="/v1", tags=["public-read-and-verify"])


class VerifyBundleRequest(BaseModel):
    """Strict online convenience verification request body (IF-EXT-17)."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    record_doc: dict[str, Any]
    nonce_b64: str = Field(min_length=1, max_length=128)


def _version_state_for_leaf(
    leaf: MerkleLeafRecord,
    *,
    is_latest_version: bool,
    current_head_state: str,
) -> str:
    if leaf.event_type == "gov.record.revoked":
        return "Revoked"
    if leaf.event_type == "gov.record.reinstated":
        return "Reinstated" if is_latest_version else "Superseded"
    if leaf.event_type in {"gov.record.issued", "gov.record.corrected"}:
        if is_latest_version:
            return current_head_state
        return "Superseded"
    return current_head_state if is_latest_version else "Superseded"


def _leaf_has_suspect_signer(
    leaf: MerkleLeafRecord,
    *,
    conn: sqlite3.Connection,
) -> bool:
    org = SqliteOrgRepo(conn).get_by_source_uri(leaf.source)
    if org is None:
        return False
    registry = make_registry(conn)
    try:
        event_obj = json.loads(leaf.envelope_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    for sig in event_obj.get("signatures", []):
        key_id = sig.get("key_id")
        if isinstance(key_id, str) and registry.is_leaf_suspect(
            org.org_id, key_id, leaf.leaf_index
        ):
            return True
    return False


def _pick_witnessed_covering_checkpoint(
    checkpoints: list[CheckpointRecord],
    leaf_index: int,
) -> CheckpointRecord | None:
    witnessed = [cp for cp in checkpoints if cp.is_witnessed and cp.tree_size > leaf_index]
    return witnessed[-1] if witnessed else None


@router.get(
    "/records/{record_ref}/history",
    status_code=200,
    summary="Get ordered lineage history, disputes, suspect & RTI flags (IF-EXT-11)",
)
async def get_record_history(
    request: Request,
    record_ref: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return ordered lineage for a high-entropy record reference (ADR-03)."""
    lineage = SqliteLineageRepo(conn).get(record_ref)
    leaves = SqliteLogRepo(conn).list_by_subject(record_ref)
    if lineage is None and not leaves:
        raise NotFoundError("RECORD_NOT_FOUND", "Record reference was not found.")

    org_repo = SqliteOrgRepo(conn)
    domain_leaves = [lf for lf in leaves if not lf.event_type.startswith("gov.record.dispute.")]
    dispute_leaves = [lf for lf in leaves if lf.event_type.startswith("gov.record.dispute.")]

    versions: list[dict[str, Any]] = []
    any_suspect = False
    coverage_start_date: str | None = None
    last_idx = len(domain_leaves) - 1
    head_state = lineage.current_state if lineage is not None else "Unknown"

    for i, lf in enumerate(domain_leaves):
        org = org_repo.get_by_source_uri(lf.source)
        event_obj = json.loads(lf.envelope_bytes.decode("utf-8"))
        data = event_obj.get("data", {})
        cov = data.get("coverage_start_date") or (
            org.coverage_start_date if org is not None else None
        )
        if coverage_start_date is None and isinstance(cov, str):
            coverage_start_date = cov
        leaf_suspect = _leaf_has_suspect_signer(lf, conn=conn)
        if leaf_suspect:
            any_suspect = True
        versions.append(
            {
                "leaf_index": lf.leaf_index,
                "event_id": lf.event_id,
                "event_type": lf.event_type,
                "version_state": _version_state_for_leaf(
                    lf,
                    is_latest_version=(i == last_idx),
                    current_head_state=head_state,
                ),
                "submission_class": lf.submission_class,
                "decision_time": lf.decision_time,
                "submission_time": lf.submission_time,
                "accepted_at": lf.accepted_at,
                "coverage_start_date": cov,
                "suspect": leaf_suspect,
            }
        )

    disputes = [
        {
            "leaf_index": dl.leaf_index,
            "event_id": dl.event_id,
            "event_type": dl.event_type,
            "accepted_at": dl.accepted_at,
        }
        for dl in dispute_leaves
    ]
    clock_fn = request.app.state.clock
    return {
        "record_ref": record_ref,
        "domain": lineage.domain if lineage is not None else None,
        "current_state": head_state,
        "version": lineage.version if lineage is not None else len(domain_leaves),
        "dispute_state": lineage.dispute_state if lineage is not None else "No Dispute",
        "objection_flag": lineage.objection_flag if lineage is not None else False,
        "coverage_start_date": coverage_start_date,
        "suspect": any_suspect,
        "rti_overdue_30d": is_rti_overdue_30d(leaves, clock_fn()),
        "versions": versions,
        "disputes": disputes,
        "disclaimer": NON_LEGAL_DISCLAIMER,
    }


@router.get(
    "/proofs/{event_id}",
    summary="Get RFC 9162 inclusion proof + witnessed checkpoint (IF-EXT-12)",
    responses={
        200: {"description": "Witnessed inclusion proof available."},
        202: {"description": "Leaf accepted; waiting for witnessed checkpoint (>=2/3 cosigs)."},
    },
)
async def get_proof(
    request: Request,
    event_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> JSONResponse:
    """Fail-closed proof endpoint: returns 202 + Retry-After: 5 until witnessed."""
    leaf = SqliteLogRepo(conn).get_by_event_id(event_id)
    if leaf is None:
        raise NotFoundError("EVENT_NOT_FOUND", "Event was not found.")

    all_cps = SqliteCheckpointRepo(conn).list_all()
    cp = _pick_witnessed_covering_checkpoint(all_cps, leaf.leaf_index)
    if cp is None:
        return JSONResponse(
            status_code=202,
            content={
                "status": "pending_witnessed_checkpoint",
                "event_id": leaf.event_id,
                "leaf_index": leaf.leaf_index,
            },
            headers={"Retry-After": "5"},
        )

    engine = get_log_engine(request)
    audit_path = engine.get_inclusion_proof(leaf.leaf_index, cp.tree_size)
    event_obj = json.loads(leaf.envelope_bytes.decode("utf-8"))
    return JSONResponse(
        status_code=200,
        content={
            "event_id": leaf.event_id,
            "leaf_index": leaf.leaf_index,
            "inclusion_proof": [base64.b64encode(node).decode("ascii") for node in audit_path],
            "canonical_event": event_obj,
            "checkpoint": serialize_checkpoint(cp),
            "suspect": _leaf_has_suspect_signer(leaf, conn=conn),
            "disclaimer": NON_LEGAL_DISCLAIMER,
        },
    )


@router.get(
    "/entries",
    status_code=200,
    summary="Fetch paginated canonical Merkle leaves, max 500 per page (IF-EXT-13)",
)
async def get_entries(
    request: Request,
    start: Annotated[int, Query()],
    end: Annotated[int, Query()],
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return ordered canonical leaf envelopes with zero PII or nonces."""
    engine = get_log_engine(request)
    rows = engine.get_entries(start, end, log_repo=SqliteLogRepo(conn))
    entries: list[dict[str, Any]] = []
    for row in rows:
        entries.append(
            {
                "leaf_index": row.leaf_index,
                "event_id": row.event_id,
                "source": row.source,
                "event_type": row.event_type,
                "canonical_hash": row.canonical_hash,
                "envelope_bytes_b64": base64.b64encode(row.envelope_bytes).decode("ascii"),
                "leaf_hash_b64": base64.b64encode(row.leaf_hash).decode("ascii"),
                "submission_class": row.submission_class,
                "accepted_at": row.accepted_at,
            }
        )
    return {"start": start, "end": end, "count": len(entries), "entries": entries}


@router.get(
    "/checkpoints/latest",
    status_code=200,
    summary="Get latest witnessed C2SP checkpoint (IF-EXT-14)",
)
async def get_latest_checkpoint(
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
    include_unwitnessed: Annotated[bool, Query()] = False,
) -> dict[str, Any]:
    """Return latest witnessed checkpoint (or unwitnessed if explicitly requested)."""
    cp_repo = SqliteCheckpointRepo(conn)
    cp = cp_repo.get_latest() if include_unwitnessed else cp_repo.get_latest_witnessed()
    if cp is None:
        raise NotFoundError("CHECKPOINT_NOT_FOUND", "No matching checkpoint exists yet.")
    return serialize_checkpoint(cp)


@router.get(
    "/checkpoints/{tree_size}",
    status_code=200,
    summary="Get historical checkpoint snapshot by tree size (IF-EXT-15)",
)
async def get_checkpoint_by_size(
    tree_size: int,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Return stored checkpoint snapshot for the requested ``tree_size``."""
    if tree_size < 0:
        raise InvalidRangeError("INVALID_RANGE", "tree_size must be non-negative.")
    cp = SqliteCheckpointRepo(conn).get_by_tree_size(tree_size)
    if cp is None:
        raise NotFoundError("CHECKPOINT_NOT_FOUND", "Checkpoint was not found.")
    return serialize_checkpoint(cp)


@router.get(
    "/checkpoints/{old_size}/consistency/{new_size}",
    status_code=200,
    summary="Get RFC 9162 consistency proof between two tree sizes (IF-EXT-16)",
)
async def get_consistency_proof(
    request: Request,
    old_size: int,
    new_size: int,
) -> dict[str, Any]:
    """Return base64-encoded RFC 9162 consistency proof array."""
    if old_size < 0 or new_size < 0 or old_size > new_size:
        raise InvalidRangeError(
            "INVALID_RANGE",
            "Consistency range must satisfy 0 <= old_size <= new_size.",
        )
    engine = get_log_engine(request)
    if new_size > engine.tree_size:
        raise NotFoundError("CHECKPOINT_NOT_FOUND", "Requested tree_size exceeds current log.")
    proof = engine.get_consistency_proof(old_size, new_size)
    return {
        "old_size": old_size,
        "new_size": new_size,
        "consistency_proof": [base64.b64encode(node).decode("ascii") for node in proof],
    }


def _contains_prohibited_key(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in PROHIBITED_FIELD_NAMES:
                return True
            if _contains_prohibited_key(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_prohibited_key(item) for item in obj)
    return False


@router.post(
    "/verify",
    status_code=200,
    summary="Online convenience verifier for commitment + proof (IF-EXT-17)",
)
async def verify_online(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_db_conn)],
) -> dict[str, Any]:
    """Verify BTL:v1 commitment, signatures at leaf_index, inclusion, and >=2/3 witnesses."""
    raw_bytes = await request.body()
    try:
        parsed = parse_safe_json_object(raw_bytes)
    except ContractPayloadTooLargeError as exc:
        raise PayloadTooLargeError() from exc
    except ContractError as exc:
        raise InvalidJsonError(code=exc.code, message=exc.message) from exc
    try:
        payload = VerifyBundleRequest.model_validate(parsed)
    except PydanticValidationError as exc:
        raise SchemaValidationError("Verify request payload failed strict validation.") from exc
    if _contains_prohibited_key(payload.record_doc):
        # Strictly reject prohibited metadata keys without echoing them.
        raise InvalidJsonError(
            code="PROHIBITED_FIELD",
            message="record_doc contains prohibited field names.",
        )
    settings = get_settings(request)
    engine = get_log_engine(request)
    operator_priv = request.app.state.operator_private_key
    operator_pub_b64 = base64.b64encode(public_key_raw_bytes(operator_priv.public_key())).decode(
        "ascii"
    )
    res = engine.verify_bundle_online(
        event_id=payload.event_id,
        record_doc=payload.record_doc,
        nonce_b64=payload.nonce_b64,
        operator_public_key=operator_pub_b64,
        pinned_witness_pubkeys=settings.pinned_witness_pubkeys,
        org_repo=SqliteOrgRepo(conn),
        registry=make_registry(conn),
        operator_key_id=settings.operator_key_id,
        now_utc=request.app.state.clock(),
        log_repo=SqliteLogRepo(conn),
        checkpoint_repo=SqliteCheckpointRepo(conn),
    )
    return {
        "result": "Match" if res["verified"] else "Fail",
        **res,
    }
