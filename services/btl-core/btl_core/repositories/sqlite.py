"""SQLite WAL repository implementations using parameterized SQL exclusively."""

from __future__ import annotations

import sqlite3
from typing import cast

from btl_core.models import (
    AuditLogRecord,
    CheckpointRecord,
    IdempotencyRecord,
    InclusionStatus,
    IssuerKeyRecord,
    KeyState,
    LineageHeadRecord,
    MerkleLeafRecord,
    OrganizationRecord,
    OrgStatus,
    ServiceTokenRecord,
)


def _row_to_org(row: sqlite3.Row) -> OrganizationRecord:
    return OrganizationRecord(
        org_id=str(row["org_id"]),
        source_uri=str(row["source_uri"]),
        status=cast(OrgStatus, str(row["status"])),
        allowed_event_types_json=str(row["allowed_event_types_json"]),
        coverage_start_date=str(row["coverage_start_date"]),
        reinstatement_allowed=bool(row["reinstatement_allowed"]),
        created_at_utc=str(row["created_at_utc"]),
    )


def _row_to_token(row: sqlite3.Row) -> ServiceTokenRecord:
    revoked = row["revoked_at_utc"]
    return ServiceTokenRecord(
        token_id=str(row["token_id"]),
        org_id=str(row["org_id"]),
        principal_role=str(row["principal_role"]),
        token_sha256=str(row["token_sha256"]),
        revoked_at_utc=None if revoked is None else str(revoked),
    )


def _row_to_key(row: sqlite3.Row) -> IssuerKeyRecord:
    retired = row["retired_log_index"]
    revoked = row["revoked_log_index"]
    compromise = row["compromise_start_index"]
    return IssuerKeyRecord(
        org_id=str(row["org_id"]),
        key_id=str(row["key_id"]),
        public_key_b64=str(row["public_key_b64"]),
        role=str(row["role"]),
        state=cast(KeyState, str(row["state"])),
        reg_log_index=int(row["reg_log_index"]),
        retired_log_index=None if retired is None else int(retired),
        revoked_log_index=None if revoked is None else int(revoked),
        compromise_start_index=None if compromise is None else int(compromise),
    )


def _row_to_leaf(row: sqlite3.Row) -> MerkleLeafRecord:
    decision_time = row["decision_time"]
    submission_time = row["submission_time"]
    return MerkleLeafRecord(
        leaf_index=int(row["leaf_index"]),
        event_id=str(row["event_id"]),
        source=str(row["source"]),
        event_type=str(row["event_type"]),
        subject=str(row["subject"]),
        canonical_hash=str(row["canonical_hash"]),
        envelope_bytes=bytes(row["envelope_bytes"]),
        leaf_hash=bytes(row["leaf_hash"]),
        submission_class=str(row["submission_class"]),
        decision_time=None if decision_time is None else str(decision_time),
        submission_time=None if submission_time is None else str(submission_time),
        accepted_at=str(row["accepted_at"]),
    )


def _row_to_idempotency(row: sqlite3.Row) -> IdempotencyRecord:
    leaf_idx = row["leaf_index"]
    return IdempotencyRecord(
        source=str(row["source"]),
        event_id=str(row["event_id"]),
        canonical_hash=str(row["canonical_hash"]),
        receipt_json=str(row["receipt_json"]),
        leaf_index=None if leaf_idx is None else int(leaf_idx),
        inclusion_status=cast(InclusionStatus, str(row["inclusion_status"])),
    )


def _row_to_lineage(row: sqlite3.Row) -> LineageHeadRecord:
    tag = row["active_uniqueness_tag"]
    open_dispute = row["open_dispute_id"]
    return LineageHeadRecord(
        record_ref=str(row["record_ref"]),
        domain=str(row["domain"]),
        latest_event_id=str(row["latest_event_id"]),
        current_state=str(row["current_state"]),
        version=int(row["version"]),
        active_uniqueness_tag=None if tag is None else str(tag),
        dispute_state=str(row["dispute_state"]),
        open_dispute_id=None if open_dispute is None else str(open_dispute),
        objection_flag=bool(row["objection_flag"]),
    )


def _row_to_checkpoint(row: sqlite3.Row) -> CheckpointRecord:
    return CheckpointRecord(
        tree_size=int(row["tree_size"]),
        log_id=str(row["log_id"]),
        root_hash_b64=str(row["root_hash_b64"]),
        timestamp_unix=int(row["timestamp_unix"]),
        checkpoint_text=str(row["checkpoint_text"]),
        operator_sig_line=str(row["operator_sig_line"]),
        cosignatures_json=str(row["cosignatures_json"]),
        is_witnessed=bool(row["is_witnessed"]),
    )


def _row_to_audit(row: sqlite3.Row) -> AuditLogRecord:
    org_id = row["org_id"]
    event_type = row["event_type"]
    return AuditLogRecord(
        audit_id=int(row["audit_id"]),
        timestamp_utc=str(row["timestamp_utc"]),
        request_id=str(row["request_id"]),
        http_status=int(row["http_status"]),
        error_code=str(row["error_code"]),
        route=str(row["route"]),
        org_id=None if org_id is None else str(org_id),
        event_type=None if event_type is None else str(event_type),
        reason=str(row["reason"]),
    )


class SqliteOrgRepo:
    """SQLite implementation of ``OrgRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def create(self, record: OrganizationRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO organizations (
                org_id, source_uri, status, allowed_event_types_json,
                coverage_start_date, reinstatement_allowed, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.org_id,
                record.source_uri,
                record.status,
                record.allowed_event_types_json,
                record.coverage_start_date,
                int(record.reinstatement_allowed),
                record.created_at_utc,
            ),
        )

    def get_by_id(self, org_id: str) -> OrganizationRecord | None:
        row = self._conn.execute(
            "SELECT * FROM organizations WHERE org_id = ?;",
            (org_id,),
        ).fetchone()
        return None if row is None else _row_to_org(row)

    def get_by_source_uri(self, source_uri: str) -> OrganizationRecord | None:
        row = self._conn.execute(
            "SELECT * FROM organizations WHERE source_uri = ?;",
            (source_uri,),
        ).fetchone()
        return None if row is None else _row_to_org(row)

    def update_status(self, org_id: str, status: OrgStatus) -> None:
        self._conn.execute(
            "UPDATE organizations SET status = ? WHERE org_id = ?;",
            (status, org_id),
        )

    def list_all(self) -> list[OrganizationRecord]:
        rows = self._conn.execute("SELECT * FROM organizations ORDER BY org_id ASC;").fetchall()
        return [_row_to_org(row) for row in rows]


class SqliteTokenRepo:
    """SQLite implementation of ``TokenRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def create(self, record: ServiceTokenRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO service_tokens (
                token_id, org_id, principal_role, token_sha256, revoked_at_utc
            ) VALUES (?, ?, ?, ?, ?);
            """,
            (
                record.token_id,
                record.org_id,
                record.principal_role,
                record.token_sha256,
                record.revoked_at_utc,
            ),
        )

    def get_by_id(self, token_id: str) -> ServiceTokenRecord | None:
        row = self._conn.execute(
            "SELECT * FROM service_tokens WHERE token_id = ?;",
            (token_id,),
        ).fetchone()
        return None if row is None else _row_to_token(row)

    def get_by_sha256(self, token_sha256: str) -> ServiceTokenRecord | None:
        row = self._conn.execute(
            "SELECT * FROM service_tokens WHERE token_sha256 = ?;",
            (token_sha256,),
        ).fetchone()
        return None if row is None else _row_to_token(row)

    def revoke(self, token_id: str, revoked_at_utc: str) -> None:
        self._conn.execute(
            "UPDATE service_tokens SET revoked_at_utc = ? WHERE token_id = ?;",
            (revoked_at_utc, token_id),
        )

    def list_by_org(self, org_id: str) -> list[ServiceTokenRecord]:
        rows = self._conn.execute(
            "SELECT * FROM service_tokens WHERE org_id = ? ORDER BY token_id ASC;",
            (org_id,),
        ).fetchall()
        return [_row_to_token(row) for row in rows]


class SqliteKeyRepo:
    """SQLite implementation of ``KeyRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def upsert(self, record: IssuerKeyRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO issuer_keys (
                org_id, key_id, public_key_b64, role, state,
                reg_log_index, retired_log_index, revoked_log_index, compromise_start_index
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(org_id, key_id) DO UPDATE SET
                public_key_b64 = excluded.public_key_b64,
                role = excluded.role,
                state = excluded.state,
                reg_log_index = excluded.reg_log_index,
                retired_log_index = excluded.retired_log_index,
                revoked_log_index = excluded.revoked_log_index,
                compromise_start_index = excluded.compromise_start_index;
            """,
            (
                record.org_id,
                record.key_id,
                record.public_key_b64,
                record.role,
                record.state,
                record.reg_log_index,
                record.retired_log_index,
                record.revoked_log_index,
                record.compromise_start_index,
            ),
        )

    def get(self, org_id: str, key_id: str) -> IssuerKeyRecord | None:
        row = self._conn.execute(
            "SELECT * FROM issuer_keys WHERE org_id = ? AND key_id = ?;",
            (org_id, key_id),
        ).fetchone()
        return None if row is None else _row_to_key(row)

    def list_by_org(self, org_id: str) -> list[IssuerKeyRecord]:
        rows = self._conn.execute(
            "SELECT * FROM issuer_keys WHERE org_id = ? ORDER BY key_id ASC;",
            (org_id,),
        ).fetchall()
        return [_row_to_key(row) for row in rows]

    def list_all(self) -> list[IssuerKeyRecord]:
        rows = self._conn.execute(
            "SELECT * FROM issuer_keys ORDER BY org_id ASC, key_id ASC;"
        ).fetchall()
        return [_row_to_key(row) for row in rows]

    def update_state(
        self,
        org_id: str,
        key_id: str,
        state: KeyState,
        *,
        retired_log_index: int | None = None,
        revoked_log_index: int | None = None,
        compromise_start_index: int | None = None,
    ) -> None:
        self._conn.execute(
            """
            UPDATE issuer_keys
            SET state = ?,
                retired_log_index = ?,
                revoked_log_index = ?,
                compromise_start_index = ?
            WHERE org_id = ? AND key_id = ?;
            """,
            (
                state,
                retired_log_index,
                revoked_log_index,
                compromise_start_index,
                org_id,
                key_id,
            ),
        )

    def clear_all(self) -> None:
        self._conn.execute("DELETE FROM issuer_keys;")


class SqliteLogRepo:
    """SQLite implementation of ``LogRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def append(self, record: MerkleLeafRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO merkle_leaves (
                leaf_index, event_id, source, event_type, subject,
                canonical_hash, envelope_bytes, leaf_hash,
                submission_class, decision_time, submission_time, accepted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.leaf_index,
                record.event_id,
                record.source,
                record.event_type,
                record.subject,
                record.canonical_hash,
                sqlite3.Binary(record.envelope_bytes),
                sqlite3.Binary(record.leaf_hash),
                record.submission_class,
                record.decision_time,
                record.submission_time,
                record.accepted_at,
            ),
        )

    def get_by_index(self, leaf_index: int) -> MerkleLeafRecord | None:
        row = self._conn.execute(
            "SELECT * FROM merkle_leaves WHERE leaf_index = ?;",
            (leaf_index,),
        ).fetchone()
        return None if row is None else _row_to_leaf(row)

    def get_by_source_event_id(self, source: str, event_id: str) -> MerkleLeafRecord | None:
        row = self._conn.execute(
            "SELECT * FROM merkle_leaves WHERE source = ? AND event_id = ?;",
            (source, event_id),
        ).fetchone()
        return None if row is None else _row_to_leaf(row)

    def get_by_event_id(self, event_id: str) -> MerkleLeafRecord | None:
        row = self._conn.execute(
            "SELECT * FROM merkle_leaves WHERE event_id = ? ORDER BY leaf_index ASC LIMIT 1;",
            (event_id,),
        ).fetchone()
        return None if row is None else _row_to_leaf(row)

    def get_range(self, start: int, end: int) -> list[MerkleLeafRecord]:
        rows = self._conn.execute(
            """
            SELECT * FROM merkle_leaves
            WHERE leaf_index >= ? AND leaf_index <= ?
            ORDER BY leaf_index ASC;
            """,
            (start, end),
        ).fetchall()
        return [_row_to_leaf(row) for row in rows]

    def list_by_subject(self, subject: str) -> list[MerkleLeafRecord]:
        rows = self._conn.execute(
            "SELECT * FROM merkle_leaves WHERE subject = ? ORDER BY leaf_index ASC;",
            (subject,),
        ).fetchall()
        return [_row_to_leaf(row) for row in rows]

    def iter_all_ordered(self) -> list[MerkleLeafRecord]:
        rows = self._conn.execute(
            "SELECT * FROM merkle_leaves ORDER BY leaf_index ASC;"
        ).fetchall()
        return [_row_to_leaf(row) for row in rows]

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()
        return int(row[0]) if row is not None else 0

    def max_index(self) -> int | None:
        row = self._conn.execute("SELECT MAX(leaf_index) FROM merkle_leaves;").fetchone()
        if row is None or row[0] is None:
            return None
        return int(row[0])


class SqliteIdempotencyRepo:
    """SQLite implementation of ``IdempotencyRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(self, record: IdempotencyRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO idempotency_index (
                source, event_id, canonical_hash, receipt_json, leaf_index, inclusion_status
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                record.source,
                record.event_id,
                record.canonical_hash,
                record.receipt_json,
                record.leaf_index,
                record.inclusion_status,
            ),
        )

    def get(self, source: str, event_id: str) -> IdempotencyRecord | None:
        row = self._conn.execute(
            "SELECT * FROM idempotency_index WHERE source = ? AND event_id = ?;",
            (source, event_id),
        ).fetchone()
        return None if row is None else _row_to_idempotency(row)

    def mark_included(self, source: str, event_id: str, leaf_index: int) -> None:
        self._conn.execute(
            """
            UPDATE idempotency_index
            SET leaf_index = ?, inclusion_status = 'included'
            WHERE source = ? AND event_id = ?;
            """,
            (leaf_index, source, event_id),
        )

    def count_by_source_status(self, source: str) -> dict[str, int]:
        rows = self._conn.execute(
            """
            SELECT inclusion_status, COUNT(*) AS cnt
            FROM idempotency_index
            WHERE source = ?
            GROUP BY inclusion_status;
            """,
            (source,),
        ).fetchall()
        counts: dict[str, int] = {"pending": 0, "included": 0}
        for row in rows:
            counts[str(row["inclusion_status"])] = int(row["cnt"])
        return counts


class SqliteLineageRepo:
    """SQLite implementation of ``LineageRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def upsert(self, record: LineageHeadRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO lineage_heads (
                record_ref, domain, latest_event_id, current_state, version,
                active_uniqueness_tag, dispute_state, open_dispute_id, objection_flag
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(record_ref) DO UPDATE SET
                domain = excluded.domain,
                latest_event_id = excluded.latest_event_id,
                current_state = excluded.current_state,
                version = excluded.version,
                active_uniqueness_tag = excluded.active_uniqueness_tag,
                dispute_state = excluded.dispute_state,
                open_dispute_id = excluded.open_dispute_id,
                objection_flag = excluded.objection_flag;
            """,
            (
                record.record_ref,
                record.domain,
                record.latest_event_id,
                record.current_state,
                record.version,
                record.active_uniqueness_tag,
                record.dispute_state,
                record.open_dispute_id,
                int(record.objection_flag),
            ),
        )

    def get(self, record_ref: str) -> LineageHeadRecord | None:
        row = self._conn.execute(
            "SELECT * FROM lineage_heads WHERE record_ref = ?;",
            (record_ref,),
        ).fetchone()
        return None if row is None else _row_to_lineage(row)

    def get_by_active_uniqueness_tag(self, tag: str) -> LineageHeadRecord | None:
        row = self._conn.execute(
            "SELECT * FROM lineage_heads WHERE active_uniqueness_tag = ?;",
            (tag,),
        ).fetchone()
        return None if row is None else _row_to_lineage(row)

    def list_all(self) -> list[LineageHeadRecord]:
        rows = self._conn.execute(
            "SELECT * FROM lineage_heads ORDER BY record_ref ASC;"
        ).fetchall()
        return [_row_to_lineage(row) for row in rows]

    def clear_all(self) -> None:
        self._conn.execute("DELETE FROM lineage_heads;")


class SqliteCheckpointRepo:
    """SQLite implementation of ``CheckpointRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(self, record: CheckpointRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO checkpoints (
                tree_size, log_id, root_hash_b64, timestamp_unix,
                checkpoint_text, operator_sig_line, cosignatures_json, is_witnessed
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.tree_size,
                record.log_id,
                record.root_hash_b64,
                record.timestamp_unix,
                record.checkpoint_text,
                record.operator_sig_line,
                record.cosignatures_json,
                int(record.is_witnessed),
            ),
        )

    def get_by_tree_size(self, tree_size: int) -> CheckpointRecord | None:
        row = self._conn.execute(
            "SELECT * FROM checkpoints WHERE tree_size = ?;",
            (tree_size,),
        ).fetchone()
        return None if row is None else _row_to_checkpoint(row)

    def get_latest(self) -> CheckpointRecord | None:
        row = self._conn.execute(
            "SELECT * FROM checkpoints ORDER BY tree_size DESC LIMIT 1;"
        ).fetchone()
        return None if row is None else _row_to_checkpoint(row)

    def get_latest_witnessed(self) -> CheckpointRecord | None:
        row = self._conn.execute(
            "SELECT * FROM checkpoints WHERE is_witnessed = 1 ORDER BY tree_size DESC LIMIT 1;"
        ).fetchone()
        return None if row is None else _row_to_checkpoint(row)

    def update_witnessing(
        self,
        tree_size: int,
        cosignatures_json: str,
        is_witnessed: bool,
    ) -> None:
        self._conn.execute(
            """
            UPDATE checkpoints
            SET cosignatures_json = ?, is_witnessed = ?
            WHERE tree_size = ?;
            """,
            (cosignatures_json, int(is_witnessed), tree_size),
        )

    def list_all(self) -> list[CheckpointRecord]:
        rows = self._conn.execute(
            "SELECT * FROM checkpoints ORDER BY tree_size ASC;"
        ).fetchall()
        return [_row_to_checkpoint(row) for row in rows]


class SqliteAuditRepo:
    """SQLite implementation of ``AuditRepo``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def append(self, record: AuditLogRecord) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO security_audit_logs (
                timestamp_utc, request_id, http_status, error_code,
                route, org_id, event_type, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.timestamp_utc,
                record.request_id,
                record.http_status,
                record.error_code,
                record.route,
                record.org_id,
                record.event_type,
                record.reason,
            ),
        )
        return int(cur.lastrowid or 0)

    def list_recent(self, limit: int = 100) -> list[AuditLogRecord]:
        safe_limit = max(1, min(limit, 1000))
        rows = self._conn.execute(
            "SELECT * FROM security_audit_logs ORDER BY audit_id DESC LIMIT ?;",
            (safe_limit,),
        ).fetchall()
        return [_row_to_audit(row) for row in rows]

    def count_rejected_by_org(self, org_id: str) -> int:
        row = self._conn.execute(
            """
            SELECT COUNT(*) FROM security_audit_logs
            WHERE org_id = ? AND http_status >= 400 AND http_status < 500;
            """,
            (org_id,),
        ).fetchone()
        return int(row[0]) if row is not None else 0
