"""Stage E2.1 integration tests: SQLite WAL hardening, Trust Registry, and LogEngine.

Uses real temporary SQLite WAL database files and real Ed25519 keys.
Zero mocks of SQLite, triggers, or cryptographic primitives.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_common.constants import (
    BACKDATING_WINDOW_HOURS,
    CHECKPOINT_INTERVAL_SEC,
    INCLUSION_DEADLINE_SEC,
    MAX_JSON_DEPTH,
    MAX_PAYLOAD_BYTES,
    MAX_STRING_LEN,
    QUEUE_AGE_ALERT_SEC,
    STALE_CHECKPOINT_HOURS,
    WITNESS_CLOCK_SKEW_SEC,
)
from packages.btl_crypto import (
    compute_uniqueness_tag,
    leaf_hash,
    public_key_raw_bytes,
    verify_consistency_proof,
    verify_inclusion_proof,
)

from btl_core.config import BtlCoreSettings, load_bootstrap_config, load_settings_from_env
from btl_core.db import connect_sqlite, init_database, run_migrations, write_tx
from btl_core.errors import (
    ConflictError,
    InvalidRangeError,
    LogIntegrityError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from btl_core.log_engine import MAX_ENTRIES_PER_PAGE, LogEngine
from btl_core.models import (
    CheckpointRecord,
    IssuerKeyRecord,
    LineageHeadRecord,
    MerkleLeafRecord,
    OrganizationRecord,
)
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteCheckpointRepo,
    SqliteIdempotencyRepo,
    SqliteKeyRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)


def _gen_pubkey_b64() -> str:
    priv = Ed25519PrivateKey.generate()
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _make_stack(
    db_path: Path,
) -> tuple[sqlite3.Connection, TrustRegistry, LogEngine, dict[str, Any]]:
    conn = init_database(db_path)
    repos: dict[str, Any] = {
        "org": SqliteOrgRepo(conn),
        "token": SqliteTokenRepo(conn),
        "key": SqliteKeyRepo(conn),
        "log": SqliteLogRepo(conn),
        "idempotency": SqliteIdempotencyRepo(conn),
        "lineage": SqliteLineageRepo(conn),
        "checkpoint": SqliteCheckpointRepo(conn),
        "audit": SqliteAuditRepo(conn),
    }
    registry = TrustRegistry(
        org_repo=repos["org"],
        token_repo=repos["token"],
        key_repo=repos["key"],
        audit_repo=repos["audit"],
    )
    engine = LogEngine(
        log_repo=repos["log"],
        checkpoint_repo=repos["checkpoint"],
        key_repo=repos["key"],
        lineage_repo=repos["lineage"],
    )
    return conn, registry, engine, repos


def _make_leaf_bytes(event_id: str, payload: dict[str, Any] | None = None) -> bytes:
    body = payload or {
        "specversion": "1.0",
        "id": event_id,
        "source": "urn:btl:mh-revenue-demo",
        "type": "gov.record.issued",
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --- 1. Config & Constants ---
def test_config_references_shared_constants_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "btl.db"
    bootstrap_path = tmp_path / "bootstrap.json"
    raw_token = "btl_synthetic_onboarding_token_value_123456"
    token_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    bootstrap_path.write_text(
        json.dumps(
            {
                "onboarding_org_id": "btl-onboarding-auth",
                "onboarding_source_uri": "urn:btl:onboarding-auth",
                "onboarding_key_id": "btl-operator:onboarding_auth:v1",
                "onboarding_public_key_b64": _gen_pubkey_b64(),
                "onboarding_token_id": "tok-onboard-1",
                "onboarding_token_sha256": token_sha,
                "coverage_start_date": "2026-12-30",
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("BTL_DB_PATH", str(db_path))
    monkeypatch.setenv("BTL_LOG_ID", "btl-demo-log")
    monkeypatch.setenv("BTL_LOG_ORIGIN", "btl.demo.local/log/v1")
    monkeypatch.setenv("BTL_BOOTSTRAP_CONFIG", str(bootstrap_path))
    monkeypatch.delenv("BTL_TEST_FAULTS", raising=False)

    settings = load_settings_from_env()
    assert isinstance(settings, BtlCoreSettings)
    assert settings.checkpoint_interval_sec == CHECKPOINT_INTERVAL_SEC
    assert settings.inclusion_deadline_sec == INCLUSION_DEADLINE_SEC
    assert settings.backdating_window_hours == BACKDATING_WINDOW_HOURS
    assert settings.witness_clock_skew_sec == WITNESS_CLOCK_SKEW_SEC
    assert settings.stale_checkpoint_hours == STALE_CHECKPOINT_HOURS
    assert settings.queue_age_alert_sec == QUEUE_AGE_ALERT_SEC
    assert settings.max_payload_bytes == MAX_PAYLOAD_BYTES
    assert settings.max_json_depth == MAX_JSON_DEPTH
    assert settings.max_string_len == MAX_STRING_LEN
    assert settings.test_faults_enabled is False

    boot = load_bootstrap_config(bootstrap_path)
    assert boot.onboarding_token_sha256 == token_sha

    monkeypatch.setenv("BTL_TEST_FAULTS", "1")
    assert load_settings_from_env().test_faults_enabled is True


# --- 2. SQLite WAL PRAGMAs, migrations, write_tx ---
def test_pragmas_active_on_every_connection_and_migrations_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn1 = init_database(db_path)
    try:
        assert str(conn1.execute("PRAGMA journal_mode;").fetchone()[0]).lower() == "wal"
        assert int(conn1.execute("PRAGMA synchronous;").fetchone()[0]) == 2
        assert int(conn1.execute("PRAGMA foreign_keys;").fetchone()[0]) == 1
        assert int(conn1.execute("PRAGMA busy_timeout;").fetchone()[0]) == 5000

        # Re-running migrations is a safe no-op
        assert run_migrations(conn1) == []
        applied = conn1.execute("SELECT version FROM schema_migrations;").fetchall()
        assert [row[0] for row in applied] == ["001_init.sql"]
    finally:
        conn1.close()

    # Opening a fresh connection must apply all 4 PRAGMAs again
    conn2 = connect_sqlite(db_path)
    try:
        assert str(conn2.execute("PRAGMA journal_mode;").fetchone()[0]).lower() == "wal"
        assert int(conn2.execute("PRAGMA synchronous;").fetchone()[0]) == 2
        assert int(conn2.execute("PRAGMA foreign_keys;").fetchone()[0]) == 1
        assert int(conn2.execute("PRAGMA busy_timeout;").fetchone()[0]) == 5000
    finally:
        conn2.close()


def test_write_tx_uses_begin_immediate_and_rolls_back_on_error(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, _registry, _engine, repos = _make_stack(db_path)
    try:
        with pytest.raises(RuntimeError, match="boom"), write_tx(conn):
            repos["org"].create(
                OrganizationRecord(
                    org_id="rollback-org",
                    source_uri="urn:btl:rollback",
                    status="Pending",
                    allowed_event_types_json='["gov.record.issued"]',
                    coverage_start_date="2026-12-30",
                    reinstatement_allowed=False,
                    created_at_utc="2026-12-30T00:00:00Z",
                )
            )
            raise RuntimeError("boom")

        assert repos["org"].get_by_id("rollback-org") is None
        assert not conn.in_transaction
    finally:
        conn.close()


# --- 3. Append-only triggers on merkle_leaves & checkpoints ---
def test_merkle_leaves_append_only_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, _registry, engine, _repos = _make_stack(db_path)
    try:
        raw = _make_leaf_bytes("evt-1")
        with write_tx(conn):
            engine.append_leaf_in_tx(
                conn,
                event_id="evt-1",
                source="urn:btl:mh-revenue-demo",
                event_type="gov.record.issued",
                subject="rec-1",
                canonical_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
                envelope_bytes=raw,
                submission_class="NORMAL",
                decision_time="2026-12-30T00:00:00Z",
                submission_time="2026-12-30T00:00:01Z",
                accepted_at="2026-12-30T00:00:02Z",
            )

        with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY_VIOLATION"):
            conn.execute("UPDATE merkle_leaves SET event_type = 'tampered' WHERE leaf_index = 0;")

        with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY_VIOLATION"):
            conn.execute("DELETE FROM merkle_leaves WHERE leaf_index = 0;")
    finally:
        conn.close()


def test_checkpoints_triggers_allow_only_cosignatures_and_is_witnessed(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, _registry, engine, repos = _make_stack(db_path)
    try:
        raw = _make_leaf_bytes("evt-1")
        with write_tx(conn):
            engine.append_leaf_in_tx(
                conn,
                event_id="evt-1",
                source="urn:btl:mh-revenue-demo",
                event_type="gov.record.issued",
                subject="rec-1",
                canonical_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
                envelope_bytes=raw,
                submission_class="NORMAL",
                decision_time="2026-12-30T00:00:00Z",
                submission_time="2026-12-30T00:00:01Z",
                accepted_at="2026-12-30T00:00:02Z",
            )
            repos["checkpoint"].insert(
                CheckpointRecord(
                    tree_size=1,
                    log_id="btl-demo-log",
                    root_hash_b64=engine.root_b64(1),
                    timestamp_unix=1798588802,
                    checkpoint_text="btl.demo.local/log/v1\n1\n" + engine.root_b64(1) + "\n",
                    operator_sig_line="— btl-operator AAAA",
                    cosignatures_json="[]",
                    is_witnessed=False,
                )
            )

        # Immutable fields MUST raise APPEND_ONLY_VIOLATION
        immutable_updates = [
            "UPDATE checkpoints SET tree_size = 2 WHERE tree_size = 1;",
            "UPDATE checkpoints SET log_id = 'other' WHERE tree_size = 1;",
            "UPDATE checkpoints SET root_hash_b64 = 'AAAA' WHERE tree_size = 1;",
            "UPDATE checkpoints SET timestamp_unix = 123 WHERE tree_size = 1;",
            "UPDATE checkpoints SET checkpoint_text = 'bad' WHERE tree_size = 1;",
            "UPDATE checkpoints SET operator_sig_line = 'bad' WHERE tree_size = 1;",
        ]
        for sql in immutable_updates:
            with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY_VIOLATION"):
                conn.execute(sql)

        with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY_VIOLATION"):
            conn.execute("DELETE FROM checkpoints WHERE tree_size = 1;")

        # Updating ONLY cosignatures_json and is_witnessed MUST succeed
        cosigs = json.dumps(["— w1 sig1", "— w2 sig2"])
        with write_tx(conn):
            repos["checkpoint"].update_witnessing(1, cosigs, True)

        updated = repos["checkpoint"].get_by_tree_size(1)
        assert updated is not None
        assert updated.is_witnessed is True
        assert updated.cosignatures_json == cosigs
    finally:
        conn.close()


# --- 4. Partial unique index on lineage_heads.active_uniqueness_tag ---
def test_active_uniqueness_tag_partial_unique_index(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, _registry, _engine, repos = _make_stack(db_path)
    try:
        secret = secrets.token_bytes(32)
        tag = compute_uniqueness_tag(secret, "mh-revenue-demo:income_certificate:REC-001")

        with write_tx(conn):
            # Multiple NULL rows allowed
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-null-1",
                    domain="certificates",
                    latest_event_id="evt-n1",
                    current_state="Active",
                    version=1,
                    active_uniqueness_tag=None,
                )
            )
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-null-2",
                    domain="certificates",
                    latest_event_id="evt-n2",
                    current_state="Active",
                    version=1,
                    active_uniqueness_tag=None,
                )
            )
            # First active tagged row allowed
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-tag-1",
                    domain="certificates",
                    latest_event_id="evt-t1",
                    current_state="Active",
                    version=1,
                    active_uniqueness_tag=tag,
                )
            )

        # Second active row with same tag MUST fail
        with pytest.raises(sqlite3.IntegrityError), write_tx(conn):
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-tag-2",
                    domain="certificates",
                    latest_event_id="evt-t2",
                    current_state="Active",
                    version=1,
                    active_uniqueness_tag=tag,
                )
            )

        # Clearing tag on prior row allows reuse on a new row
        with write_tx(conn):
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-tag-1",
                    domain="certificates",
                    latest_event_id="evt-t1-revoked",
                    current_state="Revoked",
                    version=2,
                    active_uniqueness_tag=None,
                )
            )
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="ref-tag-2",
                    domain="certificates",
                    latest_event_id="evt-t2",
                    current_state="Active",
                    version=1,
                    active_uniqueness_tag=tag,
                )
            )

        reused = repos["lineage"].get("ref-tag-2")
        assert reused is not None
        assert reused.active_uniqueness_tag == tag
    finally:
        conn.close()


# --- 5. Token hashing & authentication (NF05) ---
def test_service_tokens_hash_only_and_auth_checks(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, registry, _engine, _repos = _make_stack(db_path)
    try:
        raw_token = "btl_secret_raw_bearer_token_never_store_this_987654"
        token_sha = TrustRegistry.hash_token(raw_token)

        with write_tx(conn):
            registry.register_org_pending(
                org_id="mh-revenue-demo",
                source_uri="urn:btl:mh-revenue-demo",
                allowed_event_types=["gov.record.issued"],
                coverage_start_date="2026-12-30",
            )
            registry.register_token(
                token_id="tok-rev-1",
                org_id="mh-revenue-demo",
                principal_role="service",
                token_sha256=token_sha,
            )

        # Valid token succeeds
        tok = registry.authenticate_token(raw_token)
        assert tok.token_id == "tok-rev-1"
        assert tok.token_sha256 == token_sha

        # Plaintext token must reject on register_token
        with pytest.raises(ValidationError), write_tx(conn):
            registry.register_token(
                token_id="tok-plain-bad",
                org_id="mh-revenue-demo",
                principal_role="service",
                token_sha256=raw_token,
            )

        # Wrong token rejected with redacted error
        with pytest.raises(UnauthorizedError) as exc_wrong:
            registry.authenticate_token("wrong_token_value")
        assert "wrong_token_value" not in exc_wrong.value.message

        # Revoke token -> rejected
        with write_tx(conn):
            registry.revoke_token("tok-rev-1", "2026-12-30T01:00:00Z")
        with pytest.raises(UnauthorizedError) as exc_revoked:
            registry.authenticate_token(raw_token)
        assert raw_token not in exc_revoked.value.message

        # Close connection & scan raw SQLite DB file (+ WAL) bytes for raw token
        conn.close()
        raw_bytes = db_path.read_bytes()
        wal_path = Path(str(db_path) + "-wal")
        if wal_path.exists():
            raw_bytes += wal_path.read_bytes()
        assert raw_token.encode("utf-8") not in raw_bytes
        assert token_sha.encode("utf-8") in raw_bytes
    finally:
        conn.close()


# --- 6. Org onboarding & approval separation ---
def test_org_onboarding_pending_approval_and_duplicates(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, registry, _engine, repos = _make_stack(db_path)
    try:
        with write_tx(conn):
            org = registry.register_org_pending(
                org_id="mh-rti-demo",
                source_uri="urn:btl:mh-rti-demo",
                allowed_event_types=["gov.rti.application.received", "gov.rti.response.issued"],
                coverage_start_date="2026-12-30",
            )
        assert org.status == "Pending"
        assert repos["key"].list_by_org("mh-rti-demo") == []

        # Duplicate org_id rejected
        with pytest.raises(ConflictError), write_tx(conn):
            registry.register_org_pending(
                org_id="mh-rti-demo",
                source_uri="urn:btl:mh-rti-demo-2",
                allowed_event_types=["gov.rti.application.received"],
                coverage_start_date="2026-12-30",
            )

        # Duplicate source_uri rejected
        with pytest.raises(ConflictError), write_tx(conn):
            registry.register_org_pending(
                org_id="mh-rti-demo-2",
                source_uri="urn:btl:mh-rti-demo",
                allowed_event_types=["gov.rti.application.received"],
                coverage_start_date="2026-12-30",
            )

        # Approval activates org strictly without creating keys
        with write_tx(conn):
            approved = registry.approve_org("mh-rti-demo")
        assert approved.status == "Active"
        assert repos["key"].list_by_org("mh-rti-demo") == []

        # Re-approving active org rejected
        with pytest.raises(ConflictError), write_tx(conn):
            registry.approve_org("mh-rti-demo")

        # Unknown org approval rejected
        with pytest.raises(NotFoundError), write_tx(conn):
            registry.approve_org("missing-org")
    finally:
        conn.close()


# --- 7. Log-position key lifecycle & compromise_start_index ---
def test_log_position_key_validity_rotation_revocation_and_suspect_window(tmp_path: Path) -> None:
    db_path = tmp_path / "btl.db"
    conn, registry, _engine, _repos = _make_stack(db_path)
    try:
        with write_tx(conn):
            registry.register_org_pending(
                org_id="mh-revenue-demo",
                source_uri="urn:btl:mh-revenue-demo",
                allowed_event_types=["gov.record.issued", "gov.issuer.key.registered"],
                coverage_start_date="2026-12-30",
            )
            registry.approve_org("mh-revenue-demo")
            registry.apply_key_event(
                event_type="gov.issuer.key.registered",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v1",
                log_index=5,
                public_key_b64=_gen_pubkey_b64(),
                role="approver",
            )

        # Before reg_log_index -> invalid (NotYetActive)
        res_before = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v1", "approver", 4
        )
        assert res_before.valid is False
        assert res_before.status == "NotYetActive"

        # At/after reg_log_index -> Active
        res_active = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v1", "approver", 5
        )
        assert res_active.valid is True
        assert res_active.status == "Active"

        # Wrong role -> invalid
        res_role = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v1", "preparer", 5
        )
        assert res_role.valid is False
        assert res_role.status == "RoleMismatch"

        # Unknown key -> invalid
        res_unknown = registry.is_key_valid_at_index(
            "mh-revenue-demo", "missing-key", "approver", 5
        )
        assert res_unknown.valid is False
        assert res_unknown.status == "Unknown"

        # Rotate with GRACE_PERIOD -> old key is Retiring (still valid!)
        with write_tx(conn):
            registry.apply_key_event(
                event_type="gov.issuer.key.rotated",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v1",
                log_index=10,
                new_key_id="rev-approver-v2",
                new_public_key_b64=_gen_pubkey_b64(),
                cutover_mode="GRACE_PERIOD",
            )
        res_retiring = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v1", "approver", 12
        )
        assert res_retiring.valid is True
        assert res_retiring.status == "Retiring"

        # Rotate v2 with IMMEDIATE -> v2 is Retired at index 15
        with write_tx(conn):
            registry.apply_key_event(
                event_type="gov.issuer.key.rotated",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v2",
                log_index=15,
                new_key_id="rev-approver-v3",
                new_public_key_b64=_gen_pubkey_b64(),
                cutover_mode="IMMEDIATE",
            )
        assert registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v2", "approver", 14
        ).valid
        res_retired = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v2", "approver", 15
        )
        assert res_retired.valid is False
        assert res_retired.status == "Retired"

        # Out-of-range compromise_start_index rejected (< 0 and > revoked_log_index)
        with pytest.raises(ValidationError), write_tx(conn):
            registry.apply_key_event(
                event_type="gov.issuer.key.revoked",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v3",
                log_index=25,
                compromise_start_index=-1,
            )
        with pytest.raises(ValidationError), write_tx(conn):
            registry.apply_key_event(
                event_type="gov.issuer.key.revoked",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v3",
                log_index=25,
                compromise_start_index=26,
            )

        # Valid revocation with compromise_start_index=18, revoked_log_index=25
        with write_tx(conn):
            registry.apply_key_event(
                event_type="gov.issuer.key.revoked",
                org_id="mh-revenue-demo",
                key_id="rev-approver-v3",
                log_index=25,
                compromise_start_index=18,
            )

        # Historical check before revocation still returns valid=True, at/after returns Revoked
        assert registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v3", "approver", 24
        ).valid
        res_rev = registry.is_key_valid_at_index(
            "mh-revenue-demo", "rev-approver-v3", "approver", 25
        )
        assert res_rev.valid is False
        assert res_rev.status == "Revoked"

        # Suspect window is strictly [compromise_start_index, revoked_log_index)
        assert registry.is_leaf_suspect("mh-revenue-demo", "rev-approver-v3", 17) is False
        assert registry.is_leaf_suspect("mh-revenue-demo", "rev-approver-v3", 18) is True
        assert registry.is_leaf_suspect("mh-revenue-demo", "rev-approver-v3", 24) is True
        assert registry.is_leaf_suspect("mh-revenue-demo", "rev-approver-v3", 25) is False
    finally:
        conn.close()


# --- 8. Startup corruption detection (fail-closed) ---
def test_startup_fails_closed_on_tampered_leaf_hash(tmp_path: Path) -> None:
    db_path = tmp_path / "btl_corrupt_leaf.db"
    conn, _registry, engine, _repos = _make_stack(db_path)
    raw = _make_leaf_bytes("evt-1")
    with write_tx(conn):
        engine.append_leaf_in_tx(
            conn,
            event_id="evt-1",
            source="urn:btl:mh-revenue-demo",
            event_type="gov.record.issued",
            subject="rec-1",
            canonical_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
            envelope_bytes=raw,
            submission_class="NORMAL",
            decision_time="2026-12-30T00:00:00Z",
            submission_time="2026-12-30T00:00:01Z",
            accepted_at="2026-12-30T00:00:02Z",
        )
    # Simulate out-of-band disk corruption by dropping trigger in temp test DB
    conn.execute("DROP TRIGGER trg_merkle_leaves_no_update;")
    bad_hash = bytes([b ^ 0xFF for b in leaf_hash(raw)])
    conn.execute("UPDATE merkle_leaves SET leaf_hash = ? WHERE leaf_index = 0;", (bad_hash,))
    conn.close()

    reopened = connect_sqlite(db_path)
    try:
        with pytest.raises(LogIntegrityError):
            LogEngine(
                log_repo=SqliteLogRepo(reopened),
                checkpoint_repo=SqliteCheckpointRepo(reopened),
                key_repo=SqliteKeyRepo(reopened),
                lineage_repo=SqliteLineageRepo(reopened),
            )
    finally:
        reopened.close()


def test_startup_fails_closed_on_tampered_checkpoint_root(tmp_path: Path) -> None:
    db_path = tmp_path / "btl_corrupt_cp.db"
    conn, _registry, engine, repos = _make_stack(db_path)
    raw = _make_leaf_bytes("evt-1")
    with write_tx(conn):
        engine.append_leaf_in_tx(
            conn,
            event_id="evt-1",
            source="urn:btl:mh-revenue-demo",
            event_type="gov.record.issued",
            subject="rec-1",
            canonical_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
            envelope_bytes=raw,
            submission_class="NORMAL",
            decision_time="2026-12-30T00:00:00Z",
            submission_time="2026-12-30T00:00:01Z",
            accepted_at="2026-12-30T00:00:02Z",
        )
        repos["checkpoint"].insert(
            CheckpointRecord(
                tree_size=1,
                log_id="btl-demo-log",
                root_hash_b64=engine.root_b64(1),
                timestamp_unix=1798588802,
                checkpoint_text="origin\n1\nroot\n",
                operator_sig_line="— op sig",
            )
        )
    # Simulate out-of-band disk corruption of checkpoint root
    conn.execute("DROP TRIGGER trg_checkpoints_immutable_fields;")
    tampered_root = base64.b64encode(b"\x00" * 32).decode("ascii")
    conn.execute("UPDATE checkpoints SET root_hash_b64 = ? WHERE tree_size = 1;", (tampered_root,))
    conn.close()

    reopened = connect_sqlite(db_path)
    try:
        with pytest.raises(LogIntegrityError):
            LogEngine(
                log_repo=SqliteLogRepo(reopened),
                checkpoint_repo=SqliteCheckpointRepo(reopened),
                key_repo=SqliteKeyRepo(reopened),
                lineage_repo=SqliteLineageRepo(reopened),
            )
    finally:
        reopened.close()


# --- 9. Proofs, pagination cap, and rebuild_projections() ---
def test_log_engine_proofs_and_pagination_cap(tmp_path: Path) -> None:
    db_path = tmp_path / "btl_proofs.db"
    conn, _registry, engine, _repos = _make_stack(db_path)
    try:
        leaves: list[bytes] = []
        with write_tx(conn):
            for i in range(5):
                raw = _make_leaf_bytes(f"evt-{i}")
                leaves.append(raw)
                engine.append_leaf_in_tx(
                    conn,
                    event_id=f"evt-{i}",
                    source="urn:btl:mh-revenue-demo",
                    event_type="gov.record.issued",
                    subject=f"rec-{i}",
                    canonical_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
                    envelope_bytes=raw,
                    submission_class="NORMAL",
                    decision_time="2026-12-30T00:00:00Z",
                    submission_time="2026-12-30T00:00:01Z",
                    accepted_at="2026-12-30T00:00:02Z",
                )

        inc = engine.get_inclusion_proof(2, 5)
        assert verify_inclusion_proof(leaves[2], 2, 5, inc, engine.root(5)) is True

        con = engine.get_consistency_proof(2, 5)
        assert verify_consistency_proof(2, 5, engine.root(2), engine.root(5), con) is True

        entries = engine.get_entries(1, 3)
        assert [e.leaf_index for e in entries] == [1, 2, 3]

        with pytest.raises(InvalidRangeError):
            engine.get_entries(0, MAX_ENTRIES_PER_PAGE)
        with pytest.raises(InvalidRangeError):
            engine.get_entries(3, 1)
    finally:
        conn.close()


def test_rebuild_projections_reproduces_identical_state(tmp_path: Path) -> None:
    db_path = tmp_path / "btl_rebuild.db"
    conn, registry, engine, repos = _make_stack(db_path)
    try:
        pub_b64 = _gen_pubkey_b64()
        with write_tx(conn):
            registry.register_org_pending(
                org_id="mh-revenue-demo",
                source_uri="urn:btl:mh-revenue-demo",
                allowed_event_types=["gov.issuer.key.registered", "gov.record.issued"],
                coverage_start_date="2026-12-30",
            )
            registry.approve_org("mh-revenue-demo")

            raw0 = _make_leaf_bytes(
                "evt-key-0",
                {
                    "type": "gov.issuer.key.registered",
                    "org_id": "mh-revenue-demo",
                    "key_id": "rev-prep-v1",
                    "public_key_b64": pub_b64,
                    "role": "preparer",
                },
            )
            engine.append_leaf_in_tx(
                conn,
                event_id="evt-key-0",
                source="urn:btl:mh-revenue-demo",
                event_type="gov.issuer.key.registered",
                subject="rev-prep-v1",
                canonical_hash="sha256:" + hashlib.sha256(raw0).hexdigest(),
                envelope_bytes=raw0,
                submission_class="NORMAL",
                decision_time="2026-12-30T00:00:00Z",
                submission_time="2026-12-30T00:00:01Z",
                accepted_at="2026-12-30T00:00:02Z",
            )

            raw1 = _make_leaf_bytes(
                "evt-rec-1",
                {
                    "type": "gov.record.issued",
                    "record_ref": "cert-001",
                    "domain": "certificates",
                },
            )
            engine.append_leaf_in_tx(
                conn,
                event_id="evt-rec-1",
                source="urn:btl:mh-revenue-demo",
                event_type="gov.record.issued",
                subject="cert-001",
                canonical_hash="sha256:" + hashlib.sha256(raw1).hexdigest(),
                envelope_bytes=raw1,
                submission_class="NORMAL",
                decision_time="2026-12-30T00:00:00Z",
                submission_time="2026-12-30T00:00:01Z",
                accepted_at="2026-12-30T00:00:02Z",
            )

        def replay_fn(_tx_conn: sqlite3.Connection, leaf: MerkleLeafRecord) -> None:
            payload = json.loads(leaf.envelope_bytes.decode("utf-8"))
            if leaf.event_type == "gov.issuer.key.registered":
                registry.apply_key_event(
                    event_type=leaf.event_type,
                    org_id=payload["org_id"],
                    key_id=payload["key_id"],
                    log_index=leaf.leaf_index,
                    public_key_b64=payload["public_key_b64"],
                    role=payload["role"],
                )
            elif leaf.event_type == "gov.record.issued":
                repos["lineage"].upsert(
                    LineageHeadRecord(
                        record_ref=payload["record_ref"],
                        domain=payload["domain"],
                        latest_event_id=leaf.event_id,
                        current_state="Active",
                        version=1,
                    )
                )

        # First rebuild builds clean projections
        replayed = engine.rebuild_projections(conn, replay_fn)
        assert replayed == 2
        keys_before = repos["key"].list_all()
        heads_before = repos["lineage"].list_all()
        assert len(keys_before) == 1
        assert len(heads_before) == 1

        # Inject bogus drift into projection tables
        with write_tx(conn):
            repos["key"].upsert(
                IssuerKeyRecord(
                    org_id="mh-revenue-demo",
                    key_id="bogus-drift-key",
                    public_key_b64=_gen_pubkey_b64(),
                    role="service",
                    state="Active",
                    reg_log_index=999,
                )
            )
            repos["lineage"].upsert(
                LineageHeadRecord(
                    record_ref="bogus-drift-ref",
                    domain="certificates",
                    latest_event_id="evt-drift",
                    current_state="Drifted",
                    version=99,
                )
            )

        # Second rebuild truncates drift and reproduces identical state
        replayed_again = engine.rebuild_projections(conn, replay_fn)
        assert replayed_again == 2
        assert repos["key"].list_all() == keys_before
        assert repos["lineage"].list_all() == heads_before
    finally:
        conn.close()


# --- 10. Audit log redaction (NFR-OBS-02 / NF05) ---
def test_audit_log_redacts_sensitive_values(tmp_path: Path) -> None:
    db_path = tmp_path / "btl_audit.db"
    conn, registry, _engine, repos = _make_stack(db_path)
    try:
        secret_tok = "eyJhbGciOiJFZERTQSJ9.supersecretpayload.signature"
        with write_tx(conn):
            audit_id = registry.record_audit_event(
                request_id="req-123",
                http_status=401,
                error_code="UNAUTHORIZED",
                route="/v1/events",
                reason=f"Rejected Bearer {secret_tok} with nonce=abcdef1234567890",
                org_id="mh-revenue-demo",
                event_type="gov.record.issued",
            )
        assert audit_id > 0
        rows = repos["audit"].list_recent(limit=10)
        assert len(rows) == 1
        assert secret_tok not in rows[0].reason
        assert "abcdef1234567890" not in rows[0].reason
        assert "[REDACTED]" in rows[0].reason
    finally:
        conn.close()
