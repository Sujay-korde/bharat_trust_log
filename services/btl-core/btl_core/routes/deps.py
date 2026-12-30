"""Shared FastAPI route dependencies (per-request SQLite WAL connections & auth)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite
from btl_core.errors import UnauthorizedError
from btl_core.ingestion import IngestionService
from btl_core.log_engine import LogEngine
from btl_core.models import CheckpointRecord, ServiceTokenRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)


def get_settings(request: Request) -> BtlCoreSettings:
    """Return immutable ``BtlCoreSettings`` stored on ``app.state``."""
    settings: BtlCoreSettings = request.app.state.settings
    return settings


def get_log_engine(request: Request) -> LogEngine:
    """Return shared thread-safe ``LogEngine`` stored on ``app.state``."""
    engine: LogEngine = request.app.state.log_engine
    return engine


def get_ingestion_service(request: Request) -> IngestionService:
    """Return shared ``IngestionService`` stored on ``app.state``."""
    service: IngestionService = request.app.state.ingestion_service
    return service


async def get_db_conn(request: Request) -> AsyncIterator[sqlite3.Connection]:
    """Yield a dedicated SQLite WAL connection on the request's owning thread."""
    settings = get_settings(request)
    conn = connect_sqlite(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


def make_registry(conn: sqlite3.Connection) -> TrustRegistry:
    """Build a ``TrustRegistry`` bound to the request's SQLite connection."""
    return TrustRegistry(
        org_repo=SqliteOrgRepo(conn),
        token_repo=SqliteTokenRepo(conn),
        key_repo=SqliteKeyRepo(conn),
        audit_repo=SqliteAuditRepo(conn),
    )


def extract_bearer_token(request: Request) -> str:
    """Extract raw bearer token from ``Authorization`` header or raise 401."""
    auth_header = request.headers.get("authorization")
    if not auth_header:
        raise UnauthorizedError("UNAUTHENTICATED", "Missing Authorization bearer token.")
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise UnauthorizedError("UNAUTHENTICATED", "Malformed Authorization bearer header.")
    return parts[1].strip()


def authenticate_bearer(
    request: Request,
    conn: sqlite3.Connection,
) -> ServiceTokenRecord:
    """Authenticate bearer token via SHA-256 + hmac.compare_digest and record audit org."""
    token = extract_bearer_token(request)
    registry = make_registry(conn)
    record = registry.authenticate_token(token)
    request.state.audit_org_id = record.org_id
    return record


def serialize_checkpoint(cp: CheckpointRecord) -> dict[str, Any]:
    """Serialize a ``CheckpointRecord`` for public API responses."""
    try:
        cosigs = json.loads(cp.cosignatures_json)
    except json.JSONDecodeError:
        cosigs = []
    return {
        "tree_size": cp.tree_size,
        "log_id": cp.log_id,
        "root_hash_b64": cp.root_hash_b64,
        "timestamp_unix": cp.timestamp_unix,
        "checkpoint_text": cp.checkpoint_text,
        "operator_sig_line": cp.operator_sig_line,
        "cosignatures": cosigs,
        "is_witnessed": cp.is_witnessed,
    }
