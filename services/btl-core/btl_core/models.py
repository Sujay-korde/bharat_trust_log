"""Immutable record dataclasses shared across repositories, registry, and log engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

OrgStatus = Literal["Pending", "Active", "Suspended"]
KeyState = Literal["Pending", "Active", "Retiring", "Retired", "Revoked"]
InclusionStatus = Literal["pending", "included"]


@dataclass(frozen=True, slots=True)
class OrganizationRecord:
    """DM-04 organization registry row."""

    org_id: str
    source_uri: str
    status: OrgStatus
    allowed_event_types_json: str
    coverage_start_date: str
    reinstatement_allowed: bool
    created_at_utc: str


@dataclass(frozen=True, slots=True)
class ServiceTokenRecord:
    """Hash-only service bearer token metadata (NF05: never contains raw token)."""

    token_id: str
    org_id: str
    principal_role: str
    token_sha256: str
    revoked_at_utc: str | None = None


@dataclass(frozen=True, slots=True)
class IssuerKeyRecord:
    """DM-05 issuer signing key record with log-position lifecycle indices."""

    org_id: str
    key_id: str
    public_key_b64: str
    role: str
    state: KeyState
    reg_log_index: int
    retired_log_index: int | None = None
    revoked_log_index: int | None = None
    compromise_start_index: int | None = None


@dataclass(frozen=True, slots=True)
class MerkleLeafRecord:
    """DM-06 append-only Merkle leaf row."""

    leaf_index: int
    event_id: str
    source: str
    event_type: str
    subject: str
    canonical_hash: str
    envelope_bytes: bytes
    leaf_hash: bytes
    submission_class: str
    decision_time: str | None
    submission_time: str | None
    accepted_at: str


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """DM-07 idempotency index row."""

    source: str
    event_id: str
    canonical_hash: str
    receipt_json: str
    leaf_index: int | None
    inclusion_status: InclusionStatus


@dataclass(frozen=True, slots=True)
class LineageHeadRecord:
    """DM-08 rebuildable lineage head projection row."""

    record_ref: str
    domain: str
    latest_event_id: str
    current_state: str
    version: int
    active_uniqueness_tag: str | None = None
    dispute_state: str = "No Dispute"
    open_dispute_id: str | None = None
    objection_flag: bool = False


@dataclass(frozen=True, slots=True)
class CheckpointRecord:
    """DM-09 append-only checkpoint row (cosignatures_json & is_witnessed updatable)."""

    tree_size: int
    log_id: str
    root_hash_b64: str
    timestamp_unix: int
    checkpoint_text: str
    operator_sig_line: str
    cosignatures_json: str = "[]"
    is_witnessed: bool = False


@dataclass(frozen=True, slots=True)
class AuditLogRecord:
    """NFR-OBS-02 redacted security audit log row."""

    timestamp_utc: str
    request_id: str
    http_status: int
    error_code: str
    route: str
    reason: str
    org_id: str | None = None
    event_type: str | None = None
    audit_id: int | None = None


@dataclass(frozen=True, slots=True)
class KeyCheckResult:
    """Result of evaluating issuer key validity at a specific Merkle log index."""

    valid: bool
    status: str
    reason: str
    key: IssuerKeyRecord | None = None
