"""FastAPI OpenAPI 3.1 application factory for BTL Core Service (TB-2).

Wires:
- Startup database init, optional genesis bootstrap seeding, and fail-closed
  Merkle log integrity verification.
- Background asyncio checkpoint publisher loop every CHECKPOINT_INTERVAL_SEC (5s).
- Hardened raw-ASGI middleware (X-Request-ID, security headers, streaming body
  size cap, slowapi bucket rate limits) and redacted error handlers.
- All 17 canonical IF-EXT-01..17 routes, UC-01 /approve helper, and /healthz, /readyz.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from packages.btl_common.constants import CHECKPOINT_INTERVAL_SEC

from btl_core.config import (
    BootstrapConfig,
    BtlCoreSettings,
    load_bootstrap_config,
    load_settings_from_env,
)
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.ingestion import HolderKeyBindingResolver, IngestionService
from btl_core.log_engine import CheckpointPublishResult, LogEngine, WitnessClient
from btl_core.middleware import (
    BucketRateLimitMiddleware,
    RequestIdAndSecurityHeadersMiddleware,
    StreamingBodySizeLimitMiddleware,
    create_limiter,
    install_error_handlers,
)
from btl_core.models import IssuerKeyRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteCheckpointRepo,
    SqliteKeyRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)
from btl_core.routes import (
    events_disputes_router,
    health_router,
    orgs_keys_router,
    public_read_router,
)
from btl_core.witness_client import HttpWitnessClient

ClockFn = Callable[[], datetime]


class _NoOpWitnessClient:
    """Default witness client returning no cosignatures (fail-closed unwitnessed)."""

    def request_cosign(
        self,
        checkpoint_text: str,
        operator_sig_line: str,
        tree_size: int,
        root_hash_b64: str,
        consistency_proof: list[str],
    ) -> list[str]:
        del checkpoint_text, operator_sig_line, tree_size, root_hash_b64, consistency_proof
        return []


def _load_operator_private_key(path: Path | None) -> Ed25519PrivateKey:
    if path is None or not path.exists():
        raise FileNotFoundError(
            "BTL operator Ed25519 private key file is missing or not configured."
        )
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Configured operator private key must be an Ed25519 key.")
    return loaded


def _seed_bootstrap_config(conn: sqlite3.Connection, cfg: BootstrapConfig) -> None:
    """Idempotently seed synthetic genesis onboarding_auth org, key, and token hash."""
    with write_tx(conn):
        org_repo = SqliteOrgRepo(conn)
        token_repo = SqliteTokenRepo(conn)
        key_repo = SqliteKeyRepo(conn)
        registry = TrustRegistry(
            org_repo=org_repo,
            token_repo=token_repo,
            key_repo=key_repo,
            audit_repo=SqliteAuditRepo(conn),
        )
        if org_repo.get_by_id(cfg.onboarding_org_id) is None:
            registry.register_org_pending(
                org_id=cfg.onboarding_org_id,
                source_uri=cfg.onboarding_source_uri,
                allowed_event_types=["gov.issuer.key.registered"],
                coverage_start_date=cfg.coverage_start_date,
                reinstatement_allowed=False,
            )
            registry.approve_org(cfg.onboarding_org_id)

        if (
            cfg.onboarding_public_key_b64 is not None
            and key_repo.get(cfg.onboarding_org_id, cfg.onboarding_key_id) is None
        ):
            key_repo.upsert(
                IssuerKeyRecord(
                    org_id=cfg.onboarding_org_id,
                    key_id=cfg.onboarding_key_id,
                    public_key_b64=cfg.onboarding_public_key_b64,
                    role="onboarding_auth",
                    state="Active",
                    reg_log_index=0,
                )
            )

        if (
            cfg.onboarding_token_id is not None
            and cfg.onboarding_token_sha256 is not None
            and token_repo.get_by_id(cfg.onboarding_token_id) is None
        ):
            registry.register_token(
                token_id=cfg.onboarding_token_id,
                org_id=cfg.onboarding_org_id,
                principal_role="onboarding_auth",
                token_sha256=cfg.onboarding_token_sha256,
            )


def _default_clock() -> datetime:
    return datetime.now(UTC)


def create_app(
    settings: BtlCoreSettings | None = None,
    *,
    witness_client: WitnessClient | None = None,
    enable_checkpoint_loop: bool = True,
    operator_private_key: Ed25519PrivateKey | None = None,
    clock: ClockFn | None = None,
    holder_key_resolver: HolderKeyBindingResolver | None = None,
    write_rate_limit: str = "60/minute",
    history_rate_limit: str = "30/minute",
    read_rate_limit: str = "120/minute",
) -> FastAPI:
    """Create and configure the hardened BTL Core FastAPI application (OpenAPI 3.1.0)."""
    resolved_settings = settings or load_settings_from_env()
    if witness_client is not None:
        resolved_witness: WitnessClient = witness_client
    elif resolved_settings.witness_urls:
        resolved_witness = HttpWitnessClient(
            witness_urls=resolved_settings.witness_urls,
            pinned_witness_pubkeys=resolved_settings.pinned_witness_pubkeys,
            operator_tokens=resolved_settings.witness_operator_tokens,
            timeout_sec=resolved_settings.witness_timeout_sec,
            clock_skew_sec=resolved_settings.witness_clock_skew_sec,
        )
    else:
        resolved_witness = _NoOpWitnessClient()
    resolved_clock: ClockFn = clock or _default_clock
    onboarding_org_id = "btl-onboarding-auth"
    if resolved_settings.bootstrap_config_path is not None:
        bootstrap_cfg = load_bootstrap_config(resolved_settings.bootstrap_config_path)
        onboarding_org_id = bootstrap_cfg.onboarding_org_id
    else:
        bootstrap_cfg = None

    limiter = create_limiter()

    def _publish_once(app: FastAPI) -> CheckpointPublishResult | None:
        conn = connect_sqlite(resolved_settings.db_path)
        try:
            cp_repo = SqliteCheckpointRepo(conn)
            engine: LogEngine = app.state.log_engine
            op_key: Ed25519PrivateKey = app.state.operator_private_key
            return engine.publish_checkpoint_once(
                resolved_witness,
                operator_private_key=op_key,
                operator_key_id=resolved_settings.operator_key_id,
                log_id=resolved_settings.log_id,
                log_origin=resolved_settings.log_origin,
                pinned_witness_pubkeys=resolved_settings.pinned_witness_pubkeys,
                now_unix=int(time.time()),
                checkpoint_repo=cp_repo,
            )
        finally:
            conn.close()

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        init_conn = init_database(resolved_settings.db_path)
        try:
            if bootstrap_cfg is not None:
                _seed_bootstrap_config(init_conn, bootstrap_cfg)
            log_engine = LogEngine(
                log_repo=SqliteLogRepo(init_conn),
                checkpoint_repo=SqliteCheckpointRepo(init_conn),
                key_repo=SqliteKeyRepo(init_conn),
                lineage_repo=SqliteLineageRepo(init_conn),
            )
        finally:
            init_conn.close()

        op_key = operator_private_key or _load_operator_private_key(
            resolved_settings.operator_key_path
        )
        ingestion_service = IngestionService(
            settings=resolved_settings,
            log_engine=log_engine,
            operator_private_key=op_key,
            clock=resolved_clock,
            holder_key_resolver=holder_key_resolver,
            onboarding_org_id=onboarding_org_id,
        )

        app.state.operator_private_key = op_key
        app.state.log_engine = log_engine
        app.state.ingestion_service = ingestion_service
        app.state.publish_checkpoint_once = lambda: _publish_once(app)

        loop_task: asyncio.Task[None] | None = None
        if enable_checkpoint_loop:
            interval = max(1, resolved_settings.checkpoint_interval_sec or CHECKPOINT_INTERVAL_SEC)

            async def _checkpoint_worker() -> None:
                while True:
                    await asyncio.sleep(interval)
                    with contextlib.suppress(sqlite3.Error, OSError, RuntimeError, ValueError):
                        await asyncio.to_thread(_publish_once, app)

            loop_task = asyncio.create_task(_checkpoint_worker())

        try:
            yield
        finally:
            if loop_task is not None:
                loop_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await loop_task

    app = FastAPI(
        title="Bharat Trust Log (BTL) Core Service",
        version="0.1.0",
        description=(
            "Privacy-preserving append-only tamper-evidence overlay (TB-2). "
            "SYNTHETIC DEMO ONLY — not legal validity or proof of factual truth. "
            "Single-host simulated independence (A02)."
        ),
        lifespan=_lifespan,
    )

    app.state.settings = resolved_settings
    app.state.onboarding_org_id = onboarding_org_id
    app.state.clock = resolved_clock
    app.state.limiter = limiter
    app.state.operator_private_key = operator_private_key
    app.state.log_engine = None
    app.state.ingestion_service = None
    app.state.publish_checkpoint_once = lambda: _publish_once(app)

    # Note: Starlette executes add_middleware in LIFO order (last added runs FIRST).
    app.add_middleware(
        StreamingBodySizeLimitMiddleware,
        max_bytes=resolved_settings.max_payload_bytes,
        db_path=resolved_settings.db_path,
    )
    app.add_middleware(
        BucketRateLimitMiddleware,
        limiter=limiter,
        db_path=resolved_settings.db_path,
        write_limit=write_rate_limit,
        history_limit=history_rate_limit,
        read_limit=read_rate_limit,
    )
    app.add_middleware(RequestIdAndSecurityHeadersMiddleware)

    install_error_handlers(app, db_path=resolved_settings.db_path)

    app.include_router(health_router)
    app.include_router(orgs_keys_router)
    app.include_router(events_disputes_router)
    app.include_router(public_read_router)

    return app


def export_openapi_schema(output_path: Path, app: FastAPI | None = None) -> dict[str, Any]:
    """Export the OpenAPI 3.1.0 specification JSON to disk."""
    target = app or create_app(enable_checkpoint_loop=False)
    schema = target.openapi()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(schema, indent=2, sort_keys=True), encoding="utf-8")
    return schema
