"""Hardened SQLite WAL persistence for DM-10 ``witness_state`` and redacted audit log.

Trust boundary: TB-3 (separate SQLite WAL file per witness; ADR-01 / ADR-16).
Triggers enforce strict monotonic non-regression and prevent state deletion.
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
    CREATE TABLE IF NOT EXISTS witness_state (
        log_id TEXT PRIMARY KEY,
        origin TEXT NOT NULL,
        last_tree_size INTEGER NOT NULL CHECK(last_tree_size >= 0),
        last_root_hash_b64 TEXT NOT NULL,
        last_timestamp_unix INTEGER NOT NULL CHECK(last_timestamp_unix >= 0),
        last_checkpoint_text TEXT NOT NULL,
        last_operator_sig_line TEXT NOT NULL,
        last_cosig_line TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_witness_state_no_regression
    BEFORE UPDATE ON witness_state
    WHEN NEW.origin IS NOT OLD.origin
      OR NEW.last_tree_size < OLD.last_tree_size
      OR (NEW.last_tree_size = OLD.last_tree_size
          AND NEW.last_root_hash_b64 IS NOT OLD.last_root_hash_b64)
    BEGIN
        SELECT RAISE(ABORT, 'WITNESS_STATE_REGRESSION');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_witness_state_no_delete
    BEFORE DELETE ON witness_state
    BEGIN
        SELECT RAISE(ABORT, 'WITNESS_STATE_IMMUTABLE');
    END;
    """,
    """
    CREATE TABLE IF NOT EXISTS witness_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc TEXT NOT NULL,
        request_id TEXT NOT NULL,
        event_code TEXT NOT NULL,
        http_status INTEGER NOT NULL,
        log_id TEXT,
        tree_size INTEGER,
        reason TEXT NOT NULL
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_witness_audit_no_update
    BEFORE UPDATE ON witness_audit_log
    BEGIN
        SELECT RAISE(ABORT, 'WITNESS_AUDIT_IMMUTABLE');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_witness_audit_no_delete
    BEFORE DELETE ON witness_audit_log
    BEGIN
        SELECT RAISE(ABORT, 'WITNESS_AUDIT_IMMUTABLE');
    END;
    """,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in RFC 3339 ``Z`` format."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def apply_pragmas(conn: sqlite3.Connection) -> None:
    """Apply mandatory SQLite durability and concurrency PRAGMAs on every connection."""
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = FULL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")


def connect_witness_db(db_path: Path | str) -> sqlite3.Connection:
    """Open an isolated SQLite WAL connection in explicit-transaction mode."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, isolation_level=None)
    conn.row_factory = sqlite3.Row
    apply_pragmas(conn)
    return conn


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a serialized ``BEGIN IMMEDIATE`` write transaction with guaranteed rollback."""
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


def init_witness_db(db_path: Path | str) -> None:
    """Create DM-10 schema, monotonicity triggers, and append-only audit log."""
    conn = connect_witness_db(db_path)
    try:
        with write_tx(conn):
            for stmt in SCHEMA_SQL:
                conn.execute(stmt)
    finally:
        conn.close()


@dataclass(frozen=True, slots=True)
class WitnessStateRecord:
    """Persisted DM-10 head state for a single log ID."""

    log_id: str
    origin: str
    last_tree_size: int
    last_root_hash_b64: str
    last_timestamp_unix: int
    last_checkpoint_text: str
    last_operator_sig_line: str
    last_cosig_line: str
    updated_at_utc: str


class WitnessStore:
    """Repository wrapper over a witness's isolated SQLite WAL database."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    @property
    def db_path(self) -> Path:
        """Return path to this witness's isolated SQLite WAL database."""
        return self._db_path

    def get_state(self, conn: sqlite3.Connection, log_id: str) -> WitnessStateRecord | None:
        """Read current persisted DM-10 state for ``log_id``."""
        row = conn.execute(
            """
            SELECT log_id, origin, last_tree_size, last_root_hash_b64,
                   last_timestamp_unix, last_checkpoint_text, last_operator_sig_line,
                   last_cosig_line, updated_at_utc
            FROM witness_state
            WHERE log_id = ?;
            """,
            (log_id,),
        ).fetchone()
        if row is None:
            return None
        return WitnessStateRecord(
            log_id=str(row["log_id"]),
            origin=str(row["origin"]),
            last_tree_size=int(row["last_tree_size"]),
            last_root_hash_b64=str(row["last_root_hash_b64"]),
            last_timestamp_unix=int(row["last_timestamp_unix"]),
            last_checkpoint_text=str(row["last_checkpoint_text"]),
            last_operator_sig_line=str(row["last_operator_sig_line"]),
            last_cosig_line=str(row["last_cosig_line"]),
            updated_at_utc=str(row["updated_at_utc"]),
        )

    def get_latest(self, log_id: str) -> WitnessStateRecord | None:
        """Open a fresh read connection and fetch latest witnessed state."""
        conn = connect_witness_db(self._db_path)
        try:
            return self.get_state(conn, log_id)
        finally:
            conn.close()

    def upsert_state(self, conn: sqlite3.Connection, record: WitnessStateRecord) -> None:
        """Insert initial DM-10 row or advance strictly monotonically inside write_tx."""
        existing = self.get_state(conn, record.log_id)
        if existing is None:
            conn.execute(
                """
                INSERT INTO witness_state (
                    log_id, origin, last_tree_size, last_root_hash_b64,
                    last_timestamp_unix, last_checkpoint_text, last_operator_sig_line,
                    last_cosig_line, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.log_id,
                    record.origin,
                    record.last_tree_size,
                    record.last_root_hash_b64,
                    record.last_timestamp_unix,
                    record.last_checkpoint_text,
                    record.last_operator_sig_line,
                    record.last_cosig_line,
                    record.updated_at_utc,
                ),
            )
            return
        conn.execute(
            """
            UPDATE witness_state
            SET origin = ?,
                last_tree_size = ?,
                last_root_hash_b64 = ?,
                last_timestamp_unix = ?,
                last_checkpoint_text = ?,
                last_operator_sig_line = ?,
                last_cosig_line = ?,
                updated_at_utc = ?
            WHERE log_id = ?;
            """,
            (
                record.origin,
                record.last_tree_size,
                record.last_root_hash_b64,
                record.last_timestamp_unix,
                record.last_checkpoint_text,
                record.last_operator_sig_line,
                record.last_cosig_line,
                record.updated_at_utc,
                record.log_id,
            ),
        )

    def append_audit(
        self,
        *,
        request_id: str,
        event_code: str,
        http_status: int,
        reason: str,
        log_id: str | None = None,
        tree_size: int | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Append a redacted audit entry (never store tokens, keys, or raw payloads)."""

        def _insert(active_conn: sqlite3.Connection) -> None:
            active_conn.execute(
                """
                INSERT INTO witness_audit_log (
                    timestamp_utc, request_id, event_code, http_status,
                    log_id, tree_size, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    utc_now_iso(),
                    request_id[:64],
                    event_code[:64],
                    int(http_status),
                    log_id,
                    tree_size,
                    reason[:256],
                ),
            )

        if conn is not None:
            _insert(conn)
            return
        own_conn = connect_witness_db(self._db_path)
        try:
            with write_tx(own_conn):
                _insert(own_conn)
        except (sqlite3.Error, OSError):
            return
        finally:
            own_conn.close()
