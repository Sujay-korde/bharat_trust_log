"""Postgres-portable repository Protocol interfaces (ADR-01 / ADR-16).

Keep all SQLite-specific types strictly out of this module so PostgreSQL +
Go Tessera implementations can satisfy these exact interfaces behind /v1.
"""

from __future__ import annotations

from typing import Protocol

from btl_core.models import (
    AuditLogRecord,
    CheckpointRecord,
    IdempotencyRecord,
    IssuerKeyRecord,
    KeyState,
    LineageHeadRecord,
    MerkleLeafRecord,
    OrganizationRecord,
    OrgStatus,
    ServiceTokenRecord,
)


class OrgRepo(Protocol):
    """Organization registry persistence interface (DM-04)."""

    def create(self, record: OrganizationRecord) -> None: ...

    def get_by_id(self, org_id: str) -> OrganizationRecord | None: ...

    def get_by_source_uri(self, source_uri: str) -> OrganizationRecord | None: ...

    def update_status(self, org_id: str, status: OrgStatus) -> None: ...

    def list_all(self) -> list[OrganizationRecord]: ...


class TokenRepo(Protocol):
    """Hash-only service token metadata interface (NF05)."""

    def create(self, record: ServiceTokenRecord) -> None: ...

    def get_by_id(self, token_id: str) -> ServiceTokenRecord | None: ...

    def get_by_sha256(self, token_sha256: str) -> ServiceTokenRecord | None: ...

    def revoke(self, token_id: str, revoked_at_utc: str) -> None: ...

    def list_by_org(self, org_id: str) -> list[ServiceTokenRecord]: ...


class KeyRepo(Protocol):
    """Issuer key registry persistence interface (DM-05)."""

    def upsert(self, record: IssuerKeyRecord) -> None: ...

    def get(self, org_id: str, key_id: str) -> IssuerKeyRecord | None: ...

    def list_by_org(self, org_id: str) -> list[IssuerKeyRecord]: ...

    def list_all(self) -> list[IssuerKeyRecord]: ...

    def update_state(
        self,
        org_id: str,
        key_id: str,
        state: KeyState,
        *,
        retired_log_index: int | None = None,
        revoked_log_index: int | None = None,
        compromise_start_index: int | None = None,
    ) -> None: ...

    def clear_all(self) -> None: ...


class LogRepo(Protocol):
    """Append-only Merkle leaf storage interface (DM-06)."""

    def append(self, record: MerkleLeafRecord) -> None: ...

    def get_by_index(self, leaf_index: int) -> MerkleLeafRecord | None: ...

    def get_by_source_event_id(self, source: str, event_id: str) -> MerkleLeafRecord | None: ...

    def get_by_event_id(self, event_id: str) -> MerkleLeafRecord | None: ...

    def get_range(self, start: int, end: int) -> list[MerkleLeafRecord]: ...

    def list_by_subject(self, subject: str) -> list[MerkleLeafRecord]: ...

    def iter_all_ordered(self) -> list[MerkleLeafRecord]: ...

    def count(self) -> int: ...

    def max_index(self) -> int | None: ...


class IdempotencyRepo(Protocol):
    """Idempotency index persistence interface (DM-07)."""

    def insert(self, record: IdempotencyRecord) -> None: ...

    def get(self, source: str, event_id: str) -> IdempotencyRecord | None: ...

    def mark_included(self, source: str, event_id: str, leaf_index: int) -> None: ...

    def count_by_source_status(self, source: str) -> dict[str, int]: ...


class LineageRepo(Protocol):
    """Rebuildable lineage heads projection interface (DM-08)."""

    def upsert(self, record: LineageHeadRecord) -> None: ...

    def get(self, record_ref: str) -> LineageHeadRecord | None: ...

    def get_by_active_uniqueness_tag(self, tag: str) -> LineageHeadRecord | None: ...

    def list_all(self) -> list[LineageHeadRecord]: ...

    def clear_all(self) -> None: ...


class CheckpointRepo(Protocol):
    """Append-only checkpoint storage interface (DM-09)."""

    def insert(self, record: CheckpointRecord) -> None: ...

    def get_by_tree_size(self, tree_size: int) -> CheckpointRecord | None: ...

    def get_latest(self) -> CheckpointRecord | None: ...

    def get_latest_witnessed(self) -> CheckpointRecord | None: ...

    def update_witnessing(
        self,
        tree_size: int,
        cosignatures_json: str,
        is_witnessed: bool,
    ) -> None: ...

    def list_all(self) -> list[CheckpointRecord]: ...


class AuditRepo(Protocol):
    """Redacted security audit log interface (NFR-OBS-02)."""

    def append(self, record: AuditLogRecord) -> int: ...

    def list_recent(self, limit: int = 100) -> list[AuditLogRecord]: ...

    def count_rejected_by_org(self, org_id: str) -> int: ...
