"""SQLite WAL connection factory, BEGIN IMMEDIATE transactions, and migration runner.

Trust boundary: TB-2 (separate SQLite WAL file per trust zone; ADR-01 / ADR-16).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

DEFAULT_MIGRATIONS_DIR: Final[Path] = Path(__file__).resolve().parent / "migrations"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def apply_pragmas(conn: sqlite3.Connection) -> None:
    """Apply all four mandatory SQLite durability and concurrency PRAGMAs."""
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = FULL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")


def connect_sqlite(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection in explicit-transaction mode with mandatory PRAGMAs."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    # isolation_level=None disables Python's implicit transaction magic so
    # write_tx() issues deterministic BEGIN IMMEDIATE / COMMIT / ROLLBACK.
    conn = sqlite3.connect(path_str, isolation_level=None)
    conn.row_factory = sqlite3.Row
    apply_pragmas(conn)
    return conn


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Execute a write transaction using ``BEGIN IMMEDIATE`` with guaranteed rollback."""
    if conn.in_transaction:
        raise RuntimeError("Nested write_tx() is not permitted on an active transaction.")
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


def _iter_sql_statements(sql_script: str) -> Iterator[str]:
    """Yield complete SQLite statements cleanly, preserving BEGIN ... END trigger blocks."""
    buffer: list[str] = []
    for line in sql_script.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer.append(line)
        candidate = "".join(buffer)
        if sqlite3.complete_statement(candidate):
            statement = candidate.strip()
            if statement:
                yield statement
            buffer.clear()
    remainder = "".join(buffer).strip()
    if remainder and not all(
        not ln.strip() or ln.strip().startswith("--") for ln in remainder.splitlines()
    ):
        raise ValueError("Incomplete SQL statement found in migration script.")


def run_migrations(
    conn: sqlite3.Connection,
    migrations_dir: Path | None = None,
) -> list[str]:
    """Idempotently apply pending ``*.sql`` migrations in lexical order."""
    directory = migrations_dir or DEFAULT_MIGRATIONS_DIR
    with write_tx(conn):
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at_utc TEXT NOT NULL
            );
            """
        )
        rows = conn.execute("SELECT version FROM schema_migrations;").fetchall()
        applied_versions = {str(row[0]) for row in rows}

    migration_files = sorted(directory.glob("*.sql"))
    newly_applied: list[str] = []
    for sql_file in migration_files:
        version = sql_file.name
        if version in applied_versions:
            continue
        sql_text = sql_file.read_text(encoding="utf-8")
        with write_tx(conn):
            for statement in _iter_sql_statements(sql_text):
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?, ?);",
                (version, _utc_now_iso()),
            )
        newly_applied.append(version)
    return newly_applied


def init_database(
    db_path: Path | str,
    migrations_dir: Path | None = None,
) -> sqlite3.Connection:
    """Open SQLite WAL connection and apply all pending schema migrations."""
    conn = connect_sqlite(db_path)
    try:
        run_migrations(conn, migrations_dir=migrations_dir)
    except BaseException:
        conn.close()
        raise
    return conn
