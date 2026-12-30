"""COMP-05 Lifecycle Engine — full D2 v2 superset state machines & projection replay.

Pure validation + projection-update helpers usable identically both live inside
``BEGIN IMMEDIATE`` and during ``LogEngine.rebuild_projections()``.
Enforces ADR-07 (uniqueness tags), ADR-09 (reinstatement policy), and ADR-02
(non-mutating parallel dispute lane).
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final

from packages.btl_contracts.events import (
    CloudEventEnvelope,
    IssuerKeyRegisteredData,
    IssuerKeyRevokedData,
    IssuerKeyRotatedData,
    LandMutationCertifiedData,
    LandMutationCorrectedData,
    LandMutationInitiatedData,
    LandNoticeIssuedData,
    LandNoticeServedData,
    LandObjectionRecordedData,
    LandRegistrationRecordedData,
    LandRorUpdatedData,
    RecordCorrectedData,
    RecordDisputeRaisedData,
    RecordDisputeResolvedData,
    RecordIssuedData,
    RecordReinstatedData,
    RecordRevokedData,
    RtiAppealDecidedData,
    RtiAppealReceivedData,
    RtiApplicationAssignedData,
    RtiApplicationReceivedData,
    RtiApplicationTransferredData,
    RtiResponseIssuedData,
    RtiResponseSupplementedData,
    parse_cloud_event_bytes,
)

from btl_core.errors import (
    DuplicateUniquenessTagError,
    ForbiddenError,
    InvalidTransitionError,
    NotFoundError,
    ValidationError,
)
from btl_core.models import LineageHeadRecord, MerkleLeafRecord, OrganizationRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.protocols import KeyRepo, LineageRepo, LogRepo, OrgRepo

KEY_LIFECYCLE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "gov.issuer.key.registered",
        "gov.issuer.key.rotated",
        "gov.issuer.key.revoked",
    }
)
DISPUTE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "gov.record.dispute.raised",
        "gov.record.dispute.resolved",
    }
)
RTI_OVERDUE_THRESHOLD: Final[timedelta] = timedelta(days=30)


def parse_utc_timestamp(value: str) -> datetime:
    """Parse an RFC 3339 UTC timestamp string into an aware UTC ``datetime``."""
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def is_rti_overdue_30d(
    record_history: Sequence[MerkleLeafRecord],
    now_utc: datetime | str,
) -> bool:
    """Return True iff >30 days elapsed since RTI receipt without an issued response.

    Uses ``accepted_at`` for ``NORMAL`` submissions (prevents issuer clock gaming);
    allows ``decision_time`` for ``BACKFILL`` / ``LATE_SUBMISSION`` demo flows.
    Factual elapsed-date computation only; never asserts or labels legal breach.
    """
    now_dt = parse_utc_timestamp(now_utc) if isinstance(now_utc, str) else now_utc.astimezone(UTC)
    received_dt: datetime | None = None
    for leaf in record_history:
        if leaf.event_type == "gov.rti.response.issued":
            return False
        if leaf.event_type == "gov.rti.application.received":
            ref_ts = (
                leaf.accepted_at
                if leaf.submission_class == "NORMAL"
                else (leaf.decision_time or leaf.accepted_at)
            )
            candidate = parse_utc_timestamp(ref_ts)
            if received_dt is None or candidate < received_dt:
                received_dt = candidate
    if received_dt is None:
        return False
    return (now_dt - received_dt) > RTI_OVERDUE_THRESHOLD


def _lookup_issued_uniqueness_tag(
    subject: str,
    log_repo: LogRepo,
) -> str | None:
    """Return the original uniqueness_tag committed in ``gov.record.issued`` for ``subject``."""
    for leaf in log_repo.list_by_subject(subject):
        if leaf.event_type == "gov.record.issued":
            try:
                obj = json.loads(leaf.envelope_bytes.decode("utf-8"))
                tag = obj.get("data", {}).get("uniqueness_tag")
                if isinstance(tag, str) and tag:
                    return tag
            except (UnicodeDecodeError, ValueError):
                return None
    return None


def _ensure_tag_available(
    tag: str,
    subject: str,
    lineage_repo: LineageRepo,
) -> None:
    holder = lineage_repo.get_by_active_uniqueness_tag(tag)
    if holder is not None and holder.record_ref != subject:
        raise DuplicateUniquenessTagError()


def _require_head(head: LineageHeadRecord | None, expected_domain: str) -> LineageHeadRecord:
    if head is None or head.domain != expected_domain:
        raise InvalidTransitionError()
    return head


def _require_prev(head: LineageHeadRecord, prev_id: str) -> None:
    if head.latest_event_id != prev_id:
        raise InvalidTransitionError()


def _compute_certificate_transition(
    envelope: CloudEventEnvelope,
    head: LineageHeadRecord | None,
    *,
    org: OrganizationRecord | None,
    lineage_repo: LineageRepo,
    log_repo: LogRepo,
) -> LineageHeadRecord:
    data = envelope.data
    subject = envelope.subject

    if isinstance(data, RecordIssuedData):
        if head is not None or data.previous_event_id is not None or data.record_version != 1:
            raise InvalidTransitionError()
        if data.uniqueness_tag is not None:
            _ensure_tag_available(data.uniqueness_tag, subject, lineage_repo)
        return LineageHeadRecord(
            record_ref=subject,
            domain="certificate",
            latest_event_id=envelope.id,
            current_state="Active",
            version=1,
            active_uniqueness_tag=data.uniqueness_tag,
        )

    if isinstance(data, RecordCorrectedData):
        cur = _require_head(head, "certificate")
        if cur.current_state not in {"Active", "Reinstated"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        if data.record_version != cur.version + 1:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="certificate",
            latest_event_id=envelope.id,
            current_state="Active",
            version=data.record_version,
            active_uniqueness_tag=cur.active_uniqueness_tag,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RecordRevokedData):
        cur = _require_head(head, "certificate")
        if cur.current_state not in {"Active", "Reinstated"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="certificate",
            latest_event_id=envelope.id,
            current_state="Revoked",
            version=cur.version,
            active_uniqueness_tag=None,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RecordReinstatedData):
        cur = _require_head(head, "certificate")
        if cur.current_state != "Revoked":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        if org is not None and not org.reinstatement_allowed:
            raise ForbiddenError(
                code="REINSTATEMENT_NOT_ALLOWED",
                message="Organization policy does not allow record reinstatement.",
            )
        restored_tag = _lookup_issued_uniqueness_tag(subject, log_repo)
        if restored_tag is not None:
            _ensure_tag_available(restored_tag, subject, lineage_repo)
        return LineageHeadRecord(
            record_ref=subject,
            domain="certificate",
            latest_event_id=envelope.id,
            current_state="Reinstated",
            version=cur.version,
            active_uniqueness_tag=restored_tag,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    raise InvalidTransitionError()


def _compute_land_transition(
    envelope: CloudEventEnvelope,
    head: LineageHeadRecord | None,
    *,
    lineage_repo: LineageRepo,
    log_repo: LogRepo,
) -> LineageHeadRecord:
    data = envelope.data
    subject = envelope.subject

    if isinstance(data, LandRegistrationRecordedData):
        if head is not None:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Registered",
            version=1,
        )

    if isinstance(data, LandMutationInitiatedData):
        cur = _require_head(head, "land")
        if cur.current_state != "Registered":
            raise InvalidTransitionError()
        reg_leaf = log_repo.get_by_event_id(data.registration_event_id)
        if reg_leaf is None or reg_leaf.event_type != "gov.land.registration.recorded":
            raise InvalidTransitionError()
        _require_prev(cur, data.registration_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Mutation Initiated",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, LandNoticeIssuedData):
        cur = _require_head(head, "land")
        if cur.current_state != "Mutation Initiated":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Notice Issued",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, LandNoticeServedData):
        cur = _require_head(head, "land")
        if cur.current_state != "Notice Issued":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Notice Served",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, LandObjectionRecordedData):
        cur = _require_head(head, "land")
        if cur.current_state not in {"Notice Issued", "Notice Served"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Objection Open",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=True,
        )

    if isinstance(data, LandMutationCertifiedData):
        cur = _require_head(head, "land")
        if cur.current_state not in {"Notice Served", "Objection Open"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Mutation Certified",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, LandRorUpdatedData):
        cur = _require_head(head, "land")
        if cur.current_state != "Mutation Certified":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        _ensure_tag_available(data.uniqueness_tag, subject, lineage_repo)
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="RoR Updated",
            version=data.record_version,
            active_uniqueness_tag=data.uniqueness_tag,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, LandMutationCorrectedData):
        cur = _require_head(head, "land")
        if cur.current_state not in {"Mutation Certified", "RoR Updated"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        if data.record_version != cur.version + 1:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="land",
            latest_event_id=envelope.id,
            current_state="Corrected",
            version=data.record_version,
            active_uniqueness_tag=cur.active_uniqueness_tag,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    raise InvalidTransitionError()


def _compute_rti_transition(
    envelope: CloudEventEnvelope,
    head: LineageHeadRecord | None,
    *,
    log_repo: LogRepo,
    now_utc: datetime | None,
    is_replay: bool,
) -> LineageHeadRecord:
    data = envelope.data
    subject = envelope.subject

    if isinstance(data, RtiApplicationReceivedData):
        if head is not None:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Application Received",
            version=1,
        )

    if isinstance(data, RtiApplicationAssignedData):
        cur = _require_head(head, "rti")
        if cur.current_state not in {"Application Received", "Transferred"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Assigned to CPIO",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RtiApplicationTransferredData):
        cur = _require_head(head, "rti")
        if cur.current_state not in {"Application Received", "Assigned to CPIO"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Transferred",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RtiResponseIssuedData):
        cur = _require_head(head, "rti")
        if cur.current_state not in {"Assigned to CPIO", "Application Received"}:
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        if data.response_version != 1:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Responded",
            version=1,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RtiResponseSupplementedData):
        cur = _require_head(head, "rti")
        if cur.current_state != "Responded":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        if data.response_version != cur.version + 1:
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Responded",
            version=data.response_version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RtiAppealReceivedData):
        cur = _require_head(head, "rti")
        _require_prev(cur, data.previous_event_id)
        if data.appeal_basis_code == "OVERDUE_30D":
            if cur.current_state != "Application Received":
                raise InvalidTransitionError()
            if not is_replay:
                check_dt = now_utc or parse_utc_timestamp(data.decision_time)
                history = log_repo.list_by_subject(subject)
                if not is_rti_overdue_30d(history, check_dt):
                    raise ValidationError(
                        code="RTI_APPEAL_NOT_OVERDUE",
                        message="OVERDUE_30D appeal requires >30 days elapsed since receipt.",
                    )
        elif cur.current_state != "Responded":
            raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Appeal Open",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    if isinstance(data, RtiAppealDecidedData):
        cur = _require_head(head, "rti")
        if cur.current_state != "Appeal Open":
            raise InvalidTransitionError()
        _require_prev(cur, data.previous_event_id)
        return LineageHeadRecord(
            record_ref=subject,
            domain="rti",
            latest_event_id=envelope.id,
            current_state="Appeal Decided",
            version=cur.version,
            dispute_state=cur.dispute_state,
            open_dispute_id=cur.open_dispute_id,
            objection_flag=cur.objection_flag,
        )

    raise InvalidTransitionError()


def _compute_dispute_transition(
    envelope: CloudEventEnvelope,
    head: LineageHeadRecord | None,
    *,
    log_repo: LogRepo,
) -> LineageHeadRecord:
    data = envelope.data

    if isinstance(data, RecordDisputeRaisedData):
        target_leaf = log_repo.get_by_event_id(data.target_event_id)
        if target_leaf is None:
            raise NotFoundError(
                code="TARGET_EVENT_NOT_FOUND",
                message="Referenced target event does not exist in log.",
            )
        if head is None:
            raise InvalidTransitionError()
        if target_leaf.subject != envelope.subject:
            raise InvalidTransitionError()
        if head.dispute_state == "Dispute Open":
            raise InvalidTransitionError()
        # Non-mutating parallel lane: preserve current_state, version, and tag untouched!
        return LineageHeadRecord(
            record_ref=head.record_ref,
            domain=head.domain,
            latest_event_id=head.latest_event_id,
            current_state=head.current_state,
            version=head.version,
            active_uniqueness_tag=head.active_uniqueness_tag,
            dispute_state="Dispute Open",
            open_dispute_id=envelope.id,
            objection_flag=head.objection_flag,
        )

    if isinstance(data, RecordDisputeResolvedData):
        if head is None or head.dispute_state != "Dispute Open":
            raise InvalidTransitionError()
        if head.open_dispute_id != data.previous_event_id:
            raise InvalidTransitionError()
        if data.linked_corrective_event_id is not None:
            corrective = log_repo.get_by_event_id(data.linked_corrective_event_id)
            if corrective is None:
                raise NotFoundError(
                    code="LINKED_EVENT_NOT_FOUND",
                    message="Linked corrective event does not exist in log.",
                )
            if corrective.subject != envelope.subject:
                raise InvalidTransitionError()
        return LineageHeadRecord(
            record_ref=head.record_ref,
            domain=head.domain,
            latest_event_id=head.latest_event_id,
            current_state=head.current_state,
            version=head.version,
            active_uniqueness_tag=head.active_uniqueness_tag,
            dispute_state="Dispute Resolved",
            open_dispute_id=None,
            objection_flag=head.objection_flag,
        )

    raise InvalidTransitionError()


def validate_and_compute_transition(
    envelope: CloudEventEnvelope,
    *,
    org: OrganizationRecord | None,
    lineage_repo: LineageRepo,
    log_repo: LogRepo,
    now_utc: datetime | None = None,
    is_replay: bool = False,
) -> LineageHeadRecord:
    """Validate D2 v2 transition rules and return next ``LineageHeadRecord``."""
    head = lineage_repo.get(envelope.subject)
    event_type = envelope.type

    if event_type.startswith("gov.record.dispute."):
        return _compute_dispute_transition(envelope, head, log_repo=log_repo)
    if event_type.startswith("gov.record."):
        return _compute_certificate_transition(
            envelope, head, org=org, lineage_repo=lineage_repo, log_repo=log_repo
        )
    if event_type.startswith("gov.land."):
        return _compute_land_transition(
            envelope, head, lineage_repo=lineage_repo, log_repo=log_repo
        )
    if event_type.startswith("gov.rti."):
        return _compute_rti_transition(
            envelope, head, log_repo=log_repo, now_utc=now_utc, is_replay=is_replay
        )
    raise InvalidTransitionError()


def apply_domain_event(
    envelope: CloudEventEnvelope,
    *,
    org: OrganizationRecord | None,
    lineage_repo: LineageRepo,
    log_repo: LogRepo,
    now_utc: datetime | None = None,
    is_replay: bool = False,
) -> LineageHeadRecord:
    """Validate and persist next ``LineageHeadRecord`` inside caller's write transaction."""
    next_head = validate_and_compute_transition(
        envelope,
        org=org,
        lineage_repo=lineage_repo,
        log_repo=log_repo,
        now_utc=now_utc,
        is_replay=is_replay,
    )
    lineage_repo.upsert(next_head)
    return next_head


def replay_leaf(
    leaf: MerkleLeafRecord,
    *,
    org_repo: OrgRepo,
    key_repo: KeyRepo,
    lineage_repo: LineageRepo,
    log_repo: LogRepo,
    registry: TrustRegistry,
) -> None:
    """Deterministically replay a single ``merkle_leaves`` row into DM-05 / DM-08."""
    del key_repo  # key mutations go through registry.apply_key_event()
    envelope = parse_cloud_event_bytes(leaf.envelope_bytes)
    org = org_repo.get_by_source_uri(envelope.source)

    if envelope.type in KEY_LIFECYCLE_TYPES:
        data = envelope.data
        if isinstance(data, IssuerKeyRegisteredData):
            registry.apply_key_event(
                event_type=envelope.type,
                org_id=data.target_org_id,
                key_id=data.key_id,
                log_index=leaf.leaf_index,
                public_key_b64=data.public_key_b64,
                role=data.role_enum,
            )
            return
        if isinstance(data, IssuerKeyRotatedData):
            registry.apply_key_event(
                event_type=envelope.type,
                org_id=data.target_org_id,
                key_id=data.old_key_id,
                log_index=leaf.leaf_index,
                new_key_id=data.new_key_id,
                new_public_key_b64=data.new_public_key_b64,
                cutover_mode=data.cutover_mode,
            )
            return
        if isinstance(data, IssuerKeyRevokedData):
            registry.apply_key_event(
                event_type=envelope.type,
                org_id=data.target_org_id,
                key_id=data.target_key_id,
                log_index=leaf.leaf_index,
                compromise_start_index=data.compromise_start_index,
            )
            return

    apply_domain_event(
        envelope,
        org=org,
        lineage_repo=lineage_repo,
        log_repo=log_repo,
        now_utc=parse_utc_timestamp(leaf.accepted_at),
        is_replay=True,
    )
