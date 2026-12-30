"""Hardened SQLite WAL store for TB-1 departments (DM-01..03, DM-12, COMP-12).

Applies WAL, synchronous=FULL, foreign_keys=ON, and busy_timeout=5000 on every
connection with explicit BEGIN IMMEDIATE write transactions.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

SCHEMA_SQL: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS dept_records (
        org_id TEXT NOT NULL,
        record_ref TEXT NOT NULL,
        version INTEGER NOT NULL,
        domain TEXT NOT NULL CHECK(domain IN ('certificate','rti','land')),
        record_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        workflow_status TEXT NOT NULL,
        nonce_b64 TEXT NOT NULL,
        parcel_raw TEXT,
        holder_pubkey_b64 TEXT,
        holder_privkey_path TEXT,
        created_at_utc TEXT NOT NULL,
        decision_time_utc TEXT NOT NULL,
        linked_event_id TEXT,
        PRIMARY KEY (org_id, record_ref, version)
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dept_records_created
    ON dept_records(created_at_utc);
    """,
    """
    CREATE TABLE IF NOT EXISTS dept_outbox (
        source TEXT NOT NULL,
        event_id TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        canonical_hash TEXT NOT NULL,
        state TEXT NOT NULL CHECK(
            state IN ('Pending','Retrying','Submitted','Included','Dead-Letter')
        ),
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at_utc TEXT NOT NULL,
        last_error_code TEXT,
        receipt_json TEXT,
        bundle_json TEXT,
        first_queued_at_utc TEXT NOT NULL,
        record_ref TEXT,
        PRIMARY KEY (source, event_id)
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dept_outbox_state_next
    ON dept_outbox(state, next_attempt_at_utc);
    """,
    """
    CREATE TABLE IF NOT EXISTS dept_contact_map (
        record_ref TEXT PRIMARY KEY,
        mock_inbox_handle TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS mock_inbox_messages (
        msg_id TEXT PRIMARY KEY,
        mock_inbox_handle TEXT NOT NULL,
        record_ref TEXT NOT NULL,
        event_type TEXT NOT NULL,
        summary TEXT NOT NULL,
        event_id TEXT NOT NULL,
        created_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mock_inbox_handle
    ON mock_inbox_messages(mock_inbox_handle, created_at_utc);
    """,
    """
    CREATE TABLE IF NOT EXISTS outbox_alerts (
        alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL,
        alert_code TEXT NOT NULL CHECK(
            alert_code IN ('QUEUE_AGE_EXCEEDED','DEAD_LETTER_ISOLATED','RECEIPT_TIMEOUT_60S')
        ),
        created_at_utc TEXT NOT NULL,
        UNIQUE(event_id, alert_code)
    );
    """,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp as RFC 3339 string ending in ``Z``."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def format_utc(dt: datetime) -> str:
    """Format an aware/naive datetime as UTC RFC 3339 ``Z`` string."""
    aware = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return aware.isoformat().replace("+00:00", "Z")


def parse_utc(value: str) -> datetime:
    """Parse an RFC 3339 UTC string into an aware UTC datetime."""
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def apply_pragmas(conn: sqlite3.Connection) -> None:
    """Apply mandatory SQLite durability and concurrency PRAGMAs."""
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = FULL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")


def connect_dept_db(db_path: Path | str) -> sqlite3.Connection:
    """Open an isolated department SQLite WAL connection in explicit-tx mode."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, isolation_level=None)
    conn.row_factory = sqlite3.Row
    apply_pragmas(conn)
    return conn


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Execute a serialized ``BEGIN IMMEDIATE`` write transaction with rollback."""
    if conn.in_transaction:
        raise RuntimeError("Nested write_tx() is not permitted.")
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    else:
        if conn.in_transaction:
            conn.execute("COMMIT;")


def init_dept_db(db_path: Path | str) -> None:
    """Initialize DM-01..03, COMP-12 inbox, and outbox alert tables."""
    conn = connect_dept_db(db_path)
    try:
        with write_tx(conn):
            for stmt in SCHEMA_SQL:
                conn.execute(stmt)
    finally:
        conn.close()


@dataclass(frozen=True, slots=True)
class DeptRecordRow:
    """Local department record row (DM-01)."""

    org_id: str
    record_ref: str
    version: int
    domain: str
    record_type: str
    payload_json: str
    workflow_status: str
    nonce_b64: str
    parcel_raw: str | None
    holder_pubkey_b64: str | None
    holder_privkey_path: str | None
    created_at_utc: str
    decision_time_utc: str
    linked_event_id: str | None


@dataclass(frozen=True, slots=True)
class OutboxRow:
    """Durable adapter outbox row (DM-02)."""

    source: str
    event_id: str
    envelope_json: str
    canonical_hash: str
    state: str
    attempts: int
    next_attempt_at_utc: str
    last_error_code: str | None
    receipt_json: str | None
    bundle_json: str | None
    first_queued_at_utc: str
    record_ref: str | None


@dataclass(frozen=True, slots=True)
class InboxMessageRow:
    """Local off-log mock citizen alert message (COMP-12)."""

    msg_id: str
    mock_inbox_handle: str
    record_ref: str
    event_type: str
    summary: str
    event_id: str
    created_at_utc: str


@dataclass(frozen=True, slots=True)
class OutboxAlertRow:
    """Operational outbox alert record."""

    alert_id: int
    event_id: str
    alert_code: str
    created_at_utc: str


def _row_to_dept_record(row: sqlite3.Row) -> DeptRecordRow:
    return DeptRecordRow(
        org_id=str(row["org_id"]),
        record_ref=str(row["record_ref"]),
        version=int(row["version"]),
        domain=str(row["domain"]),
        record_type=str(row["record_type"]),
        payload_json=str(row["payload_json"]),
        workflow_status=str(row["workflow_status"]),
        nonce_b64=str(row["nonce_b64"]),
        parcel_raw=str(row["parcel_raw"]) if row["parcel_raw"] is not None else None,
        holder_pubkey_b64=(
            str(row["holder_pubkey_b64"]) if row["holder_pubkey_b64"] is not None else None
        ),
        holder_privkey_path=(
            str(row["holder_privkey_path"]) if row["holder_privkey_path"] is not None else None
        ),
        created_at_utc=str(row["created_at_utc"]),
        decision_time_utc=str(row["decision_time_utc"]),
        linked_event_id=(
            str(row["linked_event_id"]) if row["linked_event_id"] is not None else None
        ),
    )


def _row_to_outbox(row: sqlite3.Row) -> OutboxRow:
    return OutboxRow(
        source=str(row["source"]),
        event_id=str(row["event_id"]),
        envelope_json=str(row["envelope_json"]),
        canonical_hash=str(row["canonical_hash"]),
        state=str(row["state"]),
        attempts=int(row["attempts"]),
        next_attempt_at_utc=str(row["next_attempt_at_utc"]),
        last_error_code=str(row["last_error_code"]) if row["last_error_code"] is not None else None,
        receipt_json=str(row["receipt_json"]) if row["receipt_json"] is not None else None,
        bundle_json=str(row["bundle_json"]) if row["bundle_json"] is not None else None,
        first_queued_at_utc=str(row["first_queued_at_utc"]),
        record_ref=str(row["record_ref"]) if row["record_ref"] is not None else None,
    )


class DeptStore:
    """Repository facade over a single TB-1 department SQLite WAL database."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    @property
    def db_path(self) -> Path:
        """Return path to this department's isolated SQLite WAL database."""
        return self._db_path

    def insert_record_in_tx(self, conn: sqlite3.Connection, rec: DeptRecordRow) -> None:
        """Insert a DM-01 record version row inside an active write transaction."""
        conn.execute(
            """
            INSERT INTO dept_records (
                org_id, record_ref, version, domain, record_type, payload_json,
                workflow_status, nonce_b64, parcel_raw, holder_pubkey_b64,
                holder_privkey_path, created_at_utc, decision_time_utc, linked_event_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                rec.org_id,
                rec.record_ref,
                rec.version,
                rec.domain,
                rec.record_type,
                rec.payload_json,
                rec.workflow_status,
                rec.nonce_b64,
                rec.parcel_raw,
                rec.holder_pubkey_b64,
                rec.holder_privkey_path,
                rec.created_at_utc,
                rec.decision_time_utc,
                rec.linked_event_id,
            ),
        )

    def insert_outbox_in_tx(self, conn: sqlite3.Connection, item: OutboxRow) -> None:
        """Insert a DM-02 outbox row inside an active write transaction."""
        conn.execute(
            """
            INSERT INTO dept_outbox (
                source, event_id, envelope_json, canonical_hash, state, attempts,
                next_attempt_at_utc, last_error_code, receipt_json, bundle_json,
                first_queued_at_utc, record_ref
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                item.source,
                item.event_id,
                item.envelope_json,
                item.canonical_hash,
                item.state,
                item.attempts,
                item.next_attempt_at_utc,
                item.last_error_code,
                item.receipt_json,
                item.bundle_json,
                item.first_queued_at_utc,
                item.record_ref,
            ),
        )

    def upsert_contact_in_tx(
        self,
        conn: sqlite3.Connection,
        record_ref: str,
        mock_inbox_handle: str,
    ) -> None:
        """Persist synthetic off-log contact mapping (DM-03; never sent to TB-2)."""
        conn.execute(
            """
            INSERT INTO dept_contact_map (record_ref, mock_inbox_handle)
            VALUES (?, ?)
            ON CONFLICT(record_ref) DO UPDATE SET mock_inbox_handle = excluded.mock_inbox_handle;
            """,
            (record_ref, mock_inbox_handle),
        )

    def get_contact_handle(
        self,
        conn: sqlite3.Connection,
        record_ref: str,
    ) -> str | None:
        row = conn.execute(
            "SELECT mock_inbox_handle FROM dept_contact_map WHERE record_ref = ?;",
            (record_ref,),
        ).fetchone()
        return str(row["mock_inbox_handle"]) if row is not None else None

    def append_inbox_message_in_tx(
        self,
        conn: sqlite3.Connection,
        msg: InboxMessageRow,
    ) -> None:
        """Insert a local COMP-12 off-log citizen alert message."""
        conn.execute(
            """
            INSERT OR IGNORE INTO mock_inbox_messages (
                msg_id, mock_inbox_handle, record_ref, event_type, summary,
                event_id, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                msg.msg_id,
                msg.mock_inbox_handle,
                msg.record_ref,
                msg.event_type,
                msg.summary,
                msg.event_id,
                msg.created_at_utc,
            ),
        )

    def list_inbox_messages(self, mock_inbox_handle: str) -> list[InboxMessageRow]:
        """Return ordered off-log notifications for a synthetic inbox handle."""
        conn = connect_dept_db(self._db_path)
        try:
            rows = conn.execute(
                """
                SELECT msg_id, mock_inbox_handle, record_ref, event_type, summary,
                       event_id, created_at_utc
                FROM mock_inbox_messages
                WHERE mock_inbox_handle = ?
                ORDER BY created_at_utc ASC, msg_id ASC;
                """,
                (mock_inbox_handle,),
            ).fetchall()
            return [
                InboxMessageRow(
                    msg_id=str(r["msg_id"]),
                    mock_inbox_handle=str(r["mock_inbox_handle"]),
                    record_ref=str(r["record_ref"]),
                    event_type=str(r["event_type"]),
                    summary=str(r["summary"]),
                    event_id=str(r["event_id"]),
                    created_at_utc=str(r["created_at_utc"]),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def get_latest_record(self, org_id: str, record_ref: str) -> DeptRecordRow | None:
        """Return highest-version DM-01 record row for ``(org_id, record_ref)``."""
        conn = connect_dept_db(self._db_path)
        try:
            row = conn.execute(
                """
                SELECT * FROM dept_records
                WHERE org_id = ? AND record_ref = ?
                ORDER BY version DESC
                LIMIT 1;
                """,
                (org_id, record_ref),
            ).fetchone()
            return _row_to_dept_record(row) if row is not None else None
        finally:
            conn.close()

    def get_record_by_version(
        self,
        org_id: str,
        record_ref: str,
        version: int,
    ) -> DeptRecordRow | None:
        conn = connect_dept_db(self._db_path)
        try:
            row = conn.execute(
                """
                SELECT * FROM dept_records
                WHERE org_id = ? AND record_ref = ? AND version = ?;
                """,
                (org_id, record_ref, version),
            ).fetchone()
            return _row_to_dept_record(row) if row is not None else None
        finally:
            conn.close()

    def get_outbox_item(self, event_id: str) -> OutboxRow | None:
        """Fetch an outbox row by ``event_id``."""
        conn = connect_dept_db(self._db_path)
        try:
            row = conn.execute(
                "SELECT * FROM dept_outbox WHERE event_id = ? LIMIT 1;",
                (event_id,),
            ).fetchone()
            return _row_to_outbox(row) if row is not None else None
        finally:
            conn.close()

    def list_outbox_by_states(self, states: tuple[str, ...]) -> list[OutboxRow]:
        """List outbox rows matching any of the given states in FIFO enqueue order."""
        valid_states = frozenset({"Pending", "Retrying", "Submitted", "Included", "Dead-Letter"})
        unique_states = tuple(dict.fromkeys(states))
        if not unique_states or any(s not in valid_states for s in unique_states):
            raise ValueError("Unsupported outbox state filter.")
        conn = connect_dept_db(self._db_path)
        try:
            if len(unique_states) == 1:
                rows = conn.execute(
                    "SELECT * FROM dept_outbox WHERE state = ? "
                    "ORDER BY first_queued_at_utc ASC, rowid ASC;",
                    unique_states,
                ).fetchall()
            elif len(unique_states) == 2:
                rows = conn.execute(
                    "SELECT * FROM dept_outbox WHERE state IN (?, ?) "
                    "ORDER BY first_queued_at_utc ASC, rowid ASC;",
                    unique_states,
                ).fetchall()
            elif len(unique_states) == 3:
                rows = conn.execute(
                    "SELECT * FROM dept_outbox WHERE state IN (?, ?, ?) "
                    "ORDER BY first_queued_at_utc ASC, rowid ASC;",
                    unique_states,
                ).fetchall()
            else:
                padded = (
                    *unique_states,
                    *(unique_states[-1] for _ in range(5 - len(unique_states))),
                )
                rows = conn.execute(
                    "SELECT * FROM dept_outbox WHERE state IN (?, ?, ?, ?, ?) "
                    "ORDER BY first_queued_at_utc ASC, rowid ASC;",
                    padded,
                ).fetchall()
            return [_row_to_outbox(r) for r in rows]
        finally:
            conn.close()

    def count_outbox_by_state(self) -> dict[str, int]:
        """Return counts per outbox state (for merged IF-EXT-08 reconciliation)."""
        conn = connect_dept_db(self._db_path)
        try:
            rows = conn.execute(
                "SELECT state, COUNT(*) AS cnt FROM dept_outbox GROUP BY state;"
            ).fetchall()
            counts = {
                "Pending": 0,
                "Retrying": 0,
                "Submitted": 0,
                "Included": 0,
                "Dead-Letter": 0,
            }
            for r in rows:
                counts[str(r["state"])] = int(r["cnt"])
            return counts
        finally:
            conn.close()

    def emit_alert_dedup(self, event_id: str, alert_code: str) -> bool:
        """Insert a deduplicated alert; returns True if newly created."""
        conn = connect_dept_db(self._db_path)
        try:
            with write_tx(conn):
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO outbox_alerts (event_id, alert_code, created_at_utc)
                    VALUES (?, ?, ?);
                    """,
                    (event_id, alert_code, utc_now_iso()),
                )
                return cur.rowcount > 0
        finally:
            conn.close()

    def list_alerts(self) -> list[OutboxAlertRow]:
        """Return all recorded outbox alerts ordered chronologically."""
        conn = connect_dept_db(self._db_path)
        try:
            rows = conn.execute(
                "SELECT alert_id, event_id, alert_code, created_at_utc "
                "FROM outbox_alerts ORDER BY alert_id ASC;"
            ).fetchall()
            return [
                OutboxAlertRow(
                    alert_id=int(r["alert_id"]),
                    event_id=str(r["event_id"]),
                    alert_code=str(r["alert_code"]),
                    created_at_utc=str(r["created_at_utc"]),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def list_snapshot_since(
        self,
        org_id: str,
        since_utc: str | None = None,
    ) -> list[DeptRecordRow]:
        """Return confidential read-only DM-01 rows for IF-INT-01 Record Monitor export."""
        conn = connect_dept_db(self._db_path)
        try:
            if since_utc:
                rows = conn.execute(
                    """
                    SELECT * FROM dept_records
                    WHERE org_id = ? AND created_at_utc >= ?
                    ORDER BY created_at_utc ASC, record_ref ASC, version ASC;
                    """,
                    (org_id, since_utc),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM dept_records
                    WHERE org_id = ?
                    ORDER BY created_at_utc ASC, record_ref ASC, version ASC;
                    """,
                    (org_id,),
                ).fetchall()
            return [_row_to_dept_record(r) for r in rows]
        finally:
            conn.close()

    def update_outbox_state(
        self,
        *,
        source: str,
        event_id: str,
        state: str,
        attempts: int,
        next_attempt_at_utc: str,
        last_error_code: str | None = None,
        receipt_json: str | None = None,
        bundle_json: str | None = None,
    ) -> None:
        """Atomically update a DM-02 outbox row inside ``BEGIN IMMEDIATE``."""
        conn = connect_dept_db(self._db_path)
        try:
            with write_tx(conn):
                conn.execute(
                    """
                    UPDATE dept_outbox
                    SET state = ?,
                        attempts = ?,
                        next_attempt_at_utc = ?,
                        last_error_code = ?,
                        receipt_json = COALESCE(?, receipt_json),
                        bundle_json = COALESCE(?, bundle_json)
                    WHERE source = ? AND event_id = ?;
                    """,
                    (
                        state,
                        attempts,
                        next_attempt_at_utc,
                        last_error_code,
                        receipt_json,
                        bundle_json,
                        source,
                        event_id,
                    ),
                )
        finally:
            conn.close()
