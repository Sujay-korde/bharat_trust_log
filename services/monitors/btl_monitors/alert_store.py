"""Hardened SQLite WAL alert & state store for TB-3 monitors (DM-11).

Guarantees:
- WAL, synchronous=FULL, foreign_keys=ON, busy_timeout=5000 on every connection.
- Explicit BEGIN IMMEDIATE write transactions.
- Recursive redaction filter stripping forbidden secret/PII keys BEFORE DB write
  (nonce, private_key, token, secret, parcel_raw, aadhaar, pan, mobile, email,
  reply_text, payload_json).
- Monotonic non-regression & no-delete triggers on COMP-10 ``last_seen_checkpoint``.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

FORBIDDEN_EVIDENCE_SUBSTRINGS: Final[tuple[str, ...]] = (
    "nonce",
    "private_key",
    "token",
    "secret",
    "parcel_raw",
    "aadhaar",
    "pan",
    "mobile",
    "email",
    "reply_text",
    "payload_json",
)

SCHEMA_SQL: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS monitor_alerts (
        alert_id TEXT PRIMARY KEY,
        dedup_key TEXT NOT NULL UNIQUE,
        monitor_type TEXT NOT NULL CHECK(monitor_type IN ('record','log')),
        alert_code TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','INFO')),
        org_id TEXT,
        record_ref TEXT,
        event_id TEXT,
        leaf_index INTEGER,
        checkpoint_size INTEGER,
        mismatch_summary TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        created_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_monitor_alerts_created
    ON monitor_alerts(created_at_utc DESC, alert_code);
    """,
    """
    CREATE TABLE IF NOT EXISTS last_seen_checkpoint (
        log_id TEXT PRIMARY KEY,
        origin TEXT NOT NULL,
        tree_size INTEGER NOT NULL CHECK(tree_size >= 0),
        root_hash_b64 TEXT NOT NULL,
        timestamp_unix INTEGER NOT NULL CHECK(timestamp_unix >= 0),
        checkpoint_text TEXT NOT NULL,
        cosigs_json TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_monitor_cp_no_regression
    BEFORE UPDATE ON last_seen_checkpoint
    WHEN NEW.origin IS NOT OLD.origin
      OR NEW.tree_size < OLD.tree_size
      OR (NEW.tree_size = OLD.tree_size
          AND NEW.root_hash_b64 IS NOT OLD.root_hash_b64)
    BEGIN
        SELECT RAISE(ABORT, 'MONITOR_STATE_REGRESSION');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_monitor_cp_no_delete
    BEFORE DELETE ON last_seen_checkpoint
    BEGIN
        SELECT RAISE(ABORT, 'MONITOR_STATE_IMMUTABLE');
    END;
    """,
)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def format_utc(dt: datetime) -> str:
    aware = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return aware.isoformat().replace("+00:00", "Z")


def apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = FULL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")


def connect_monitor_db(db_path: Path | str) -> sqlite3.Connection:
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, isolation_level=None)
    conn.row_factory = sqlite3.Row
    apply_pragmas(conn)
    return conn


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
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


def init_monitor_db(db_path: Path | str) -> None:
    conn = connect_monitor_db(db_path)
    try:
        with write_tx(conn):
            for stmt in SCHEMA_SQL:
                conn.execute(stmt)
    finally:
        conn.close()


def _is_forbidden_key(key: str) -> bool:
    lowered = key.strip().casefold()
    # Allow explicit non-secret field-name labels/diffs only; strip exact/matching secret keys
    for sub in FORBIDDEN_EVIDENCE_SUBSTRINGS:
        if sub == "pan":
            # Avoid false-positive stripping on words like "expand"/"participant"
            if lowered == "pan" or lowered.startswith("pan_") or lowered.endswith("_pan"):
                return True
        elif sub in lowered:
            return True
    return False


def sanitize_evidence(obj: Any) -> Any:
    """Recursively strip any secret/PII keys before persisting DM-11 evidence JSON."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_forbidden_key(key_str):
                continue
            cleaned[key_str] = sanitize_evidence(v)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_evidence(item) for item in obj]
    if isinstance(obj, str) and "BEGIN PRIVATE KEY" in obj:
        return "[REDACTED_KEY_MATERIAL]"
    return obj


@dataclass(frozen=True, slots=True)
class LastSeenCheckpoint:
    log_id: str
    origin: str
    tree_size: int
    root_hash_b64: str
    timestamp_unix: int
    checkpoint_text: str
    cosigs: list[str]
    updated_at_utc: str


class AlertStore:
    """Repository facade for DM-11 ``monitor_alerts`` and COMP-10 state."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    @property
    def db_path(self) -> Path:
        return self._db_path

    def record_alert(
        self,
        *,
        dedup_key: str,
        monitor_type: str,
        alert_code: str,
        severity: str,
        mismatch_summary: str,
        evidence: dict[str, Any],
        org_id: str | None = None,
        record_ref: str | None = None,
        event_id: str | None = None,
        leaf_index: int | None = None,
        checkpoint_size: int | None = None,
        created_at_utc: str | None = None,
    ) -> bool:
        """Persist a redacted, deduplicated DM-11 alert. Returns True if newly inserted."""
        safe_evidence = sanitize_evidence(evidence)
        evidence_json = json.dumps(safe_evidence, sort_keys=True, separators=(",", ":"))
        safe_summary = mismatch_summary.replace("BEGIN PRIVATE KEY", "[REDACTED]")
        ts = created_at_utc or utc_now_iso()
        alert_id = f"alt-{uuid.uuid4().hex[:16]}"
        conn = connect_monitor_db(self._db_path)
        try:
            with write_tx(conn):
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO monitor_alerts (
                        alert_id, dedup_key, monitor_type, alert_code, severity,
                        org_id, record_ref, event_id, leaf_index, checkpoint_size,
                        mismatch_summary, evidence_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        alert_id,
                        dedup_key,
                        monitor_type,
                        alert_code,
                        severity,
                        org_id,
                        record_ref,
                        event_id,
                        leaf_index,
                        checkpoint_size,
                        safe_summary,
                        evidence_json,
                        ts,
                    ),
                )
                return cur.rowcount > 0
        finally:
            conn.close()

    def list_alerts(self, *, alert_code: str | None = None) -> list[dict[str, Any]]:
        """Return persisted DM-11 alerts with decoded ``evidence`` object."""
        conn = connect_monitor_db(self._db_path)
        try:
            if alert_code:
                rows = conn.execute(
                    "SELECT * FROM monitor_alerts WHERE alert_code = ? "
                    "ORDER BY created_at_utc DESC, alert_id ASC;",
                    (alert_code,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM monitor_alerts ORDER BY created_at_utc DESC, alert_id ASC;"
                ).fetchall()
            return [
                {
                    "alert_id": str(r["alert_id"]),
                    "dedup_key": str(r["dedup_key"]),
                    "monitor_type": str(r["monitor_type"]),
                    "alert_code": str(r["alert_code"]),
                    "severity": str(r["severity"]),
                    "org_id": str(r["org_id"]) if r["org_id"] is not None else None,
                    "record_ref": str(r["record_ref"]) if r["record_ref"] is not None else None,
                    "event_id": str(r["event_id"]) if r["event_id"] is not None else None,
                    "leaf_index": int(r["leaf_index"]) if r["leaf_index"] is not None else None,
                    "checkpoint_size": (
                        int(r["checkpoint_size"]) if r["checkpoint_size"] is not None else None
                    ),
                    "mismatch_summary": str(r["mismatch_summary"]),
                    "evidence": json.loads(str(r["evidence_json"])),
                    "created_at_utc": str(r["created_at_utc"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def count_alerts(self) -> int:
        conn = connect_monitor_db(self._db_path)
        try:
            row = conn.execute("SELECT COUNT(*) FROM monitor_alerts;").fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    def get_last_seen(self, log_id: str) -> LastSeenCheckpoint | None:
        conn = connect_monitor_db(self._db_path)
        try:
            row = conn.execute(
                "SELECT * FROM last_seen_checkpoint WHERE log_id = ?;",
                (log_id,),
            ).fetchone()
            if row is None:
                return None
            return LastSeenCheckpoint(
                log_id=str(row["log_id"]),
                origin=str(row["origin"]),
                tree_size=int(row["tree_size"]),
                root_hash_b64=str(row["root_hash_b64"]),
                timestamp_unix=int(row["timestamp_unix"]),
                checkpoint_text=str(row["checkpoint_text"]),
                cosigs=json.loads(str(row["cosigs_json"])),
                updated_at_utc=str(row["updated_at_utc"]),
            )
        finally:
            conn.close()

    def upsert_last_seen(
        self,
        *,
        log_id: str,
        origin: str,
        tree_size: int,
        root_hash_b64: str,
        timestamp_unix: int,
        checkpoint_text: str,
        cosigs: list[str],
        updated_at_utc: str | None = None,
    ) -> None:
        ts = updated_at_utc or utc_now_iso()
        cosigs_json = json.dumps(cosigs, separators=(",", ":"))
        conn = connect_monitor_db(self._db_path)
        try:
            with write_tx(conn):
                existing = conn.execute(
                    "SELECT log_id FROM last_seen_checkpoint WHERE log_id = ?;",
                    (log_id,),
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO last_seen_checkpoint (
                            log_id, origin, tree_size, root_hash_b64, timestamp_unix,
                            checkpoint_text, cosigs_json, updated_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            log_id,
                            origin,
                            tree_size,
                            root_hash_b64,
                            timestamp_unix,
                            checkpoint_text,
                            cosigs_json,
                            ts,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE last_seen_checkpoint
                        SET origin = ?,
                            tree_size = ?,
                            root_hash_b64 = ?,
                            timestamp_unix = ?,
                            checkpoint_text = ?,
                            cosigs_json = ?,
                            updated_at_utc = ?
                        WHERE log_id = ?;
                        """,
                        (
                            origin,
                            tree_size,
                            root_hash_b64,
                            timestamp_unix,
                            checkpoint_text,
                            cosigs_json,
                            ts,
                            log_id,
                        ),
                    )
        finally:
            conn.close()
