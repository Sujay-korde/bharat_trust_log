"""Step E2.2 integration tests: lifecycle, 10-step ingestion, keys, disputes & checkpoints.

Uses real SQLite WAL files, real Ed25519 keys, real RFC 9162 Merkle trees, real
C2SP v1.1.0 witness cosignatures, and real Pydantic v2 strict validation.
Zero mocks of SQLite triggers, Ed25519, RFC 9162, C2SP, or schema checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_crypto.c2sp_witness import verify_inclusion_receipt
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
    generate_nonce,
)
from tests.helpers.mock_witness import MockWitnessPool

from btl_core.config import BtlCoreSettings
from btl_core.db import init_database, write_tx
from btl_core.errors import (
    BtlCoreError,
    ConflictError,
    ForbiddenError,
    InvalidTransitionError,
    UnauthorizedError,
)
from btl_core.ingestion import IngestionService
from btl_core.lifecycle import is_rti_overdue_30d, replay_leaf
from btl_core.log_engine import LogEngine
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

BASE_TIME = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
CERT_EVENT_TYPES = [
    "gov.record.issued",
    "gov.record.corrected",
    "gov.record.revoked",
    "gov.record.reinstated",
    "gov.issuer.key.registered",
    "gov.issuer.key.rotated",
    "gov.issuer.key.revoked",
    "gov.record.dispute.raised",
    "gov.record.dispute.resolved",
]
LAND_EVENT_TYPES = [
    "gov.land.registration.recorded",
    "gov.land.mutation.initiated",
    "gov.land.notice.issued",
    "gov.land.notice.served",
    "gov.land.objection.recorded",
    "gov.land.mutation.certified",
    "gov.land.ror.updated",
    "gov.land.mutation.corrected",
    "gov.issuer.key.registered",
    "gov.issuer.key.rotated",
    "gov.issuer.key.revoked",
]
RTI_EVENT_TYPES = [
    "gov.rti.application.received",
    "gov.rti.application.assigned",
    "gov.rti.application.transferred",
    "gov.rti.response.issued",
    "gov.rti.response.supplemented",
    "gov.rti.appeal.received",
    "gov.rti.appeal.decided",
    "gov.issuer.key.registered",
    "gov.issuer.key.rotated",
    "gov.issuer.key.revoked",
]


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _commitment_hex(label: str) -> tuple[str, bytes, bytes]:
    doc = json.dumps({"doc": label}, sort_keys=True).encode("utf-8")
    nonce = generate_nonce()
    return compute_commitment(doc, nonce), doc, nonce


def _make_signed_envelope(
    *,
    event_id: str,
    source: str,
    event_type: str,
    subject: str,
    data: dict[str, Any],
    signers: list[tuple[str, str, Ed25519PrivateKey]],
    event_time: datetime = BASE_TIME,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "specversion": "1.0",
        "id": event_id,
        "source": source,
        "type": event_type,
        "subject": subject,
        "time": _iso(event_time),
        "datacontenttype": "application/json",
        "data": data,
    }
    sigs = [
        sign_envelope_role(base, role=role, key_id=key_id, private_key=priv)
        for role, key_id, priv in signers
    ]
    return {**base, "signatures": sigs}


def _to_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


class _Clock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def now(self) -> datetime:
        return self.current


class _Harness:
    def __init__(self, db_path: Path, *, test_faults_enabled: bool = False) -> None:
        self.db_path = db_path
        self.conn = init_database(db_path)
        self.clock = _Clock(BASE_TIME)
        self.operator_priv = Ed25519PrivateKey.generate()
        self.onboarding_priv = Ed25519PrivateKey.generate()
        self.witness_pool = MockWitnessPool.create_default()
        self.witness_pool.clock_provider = int(BASE_TIME.timestamp())
        self.holder_bindings: dict[str, str] = {}

        self.settings = BtlCoreSettings(
            db_path=db_path,
            log_id="btl-demo-log-v1",
            log_origin="btl.demo.local/log/v1",
            operator_key_id="btl-operator:operator:v1",
            test_faults_enabled=test_faults_enabled,
            pinned_witness_pubkeys=self.witness_pool.pinned_pubkeys_b64,
        )
        self.registry = TrustRegistry(
            org_repo=SqliteOrgRepo(self.conn),
            token_repo=SqliteTokenRepo(self.conn),
            key_repo=SqliteKeyRepo(self.conn),
            audit_repo=SqliteAuditRepo(self.conn),
        )
        self.log_engine = LogEngine(
            log_repo=SqliteLogRepo(self.conn),
            checkpoint_repo=SqliteCheckpointRepo(self.conn),
            key_repo=SqliteKeyRepo(self.conn),
            lineage_repo=SqliteLineageRepo(self.conn),
        )
        self.svc = IngestionService(
            settings=self.settings,
            log_engine=self.log_engine,
            operator_private_key=self.operator_priv,
            default_conn=self.conn,
            clock=self.clock.now,
            holder_key_resolver=lambda target_id: self.holder_bindings.get(target_id),
        )

        # Bootstrap genesis onboarding_auth org & key (separate from dept orgs)
        with write_tx(self.conn):
            self.registry.register_org_pending(
                org_id="btl-onboarding-auth",
                source_uri="urn:btl:onboarding-auth",
                allowed_event_types=["gov.issuer.key.registered"],
                coverage_start_date="2026-12-30",
            )
            self.registry.approve_org("btl-onboarding-auth")
            self.registry.apply_key_event(
                event_type="gov.issuer.key.registered",
                org_id="btl-onboarding-auth",
                key_id="btl-onboarding:auth:v1",
                log_index=0,
                public_key_b64=_pub_b64(self.onboarding_priv),
                role="onboarding_auth",
            )

        self.org_tokens: dict[str, str] = {}
        self.org_admin_keys: dict[str, tuple[str, Ed25519PrivateKey]] = {}
        self.org_keys: dict[str, tuple[str, Ed25519PrivateKey]] = {}

    def close(self) -> None:
        self.conn.close()

    def setup_org(
        self,
        *,
        org_id: str,
        source_uri: str,
        allowed_event_types: list[str],
        reinstatement_allowed: bool = False,
    ) -> tuple[str, Ed25519PrivateKey]:
        raw_token = f"tok-{org_id}-synthetic-demo"
        admin_priv = Ed25519PrivateKey.generate()
        admin_kid = f"{org_id}:key_admin:v1"
        with write_tx(self.conn):
            self.registry.register_org_pending(
                org_id=org_id,
                source_uri=source_uri,
                allowed_event_types=allowed_event_types,
                coverage_start_date="2026-12-30",
                reinstatement_allowed=reinstatement_allowed,
            )
            self.registry.approve_org(org_id)
            self.registry.register_token(
                token_id=f"tid-{org_id}",
                org_id=org_id,
                principal_role="service",
                token_sha256=TrustRegistry.hash_token(raw_token),
            )
            # Genesis key_admin seeded directly for test setup (subsequent keys go via register_key)
            self.registry.apply_key_event(
                event_type="gov.issuer.key.registered",
                org_id=org_id,
                key_id=admin_kid,
                log_index=0,
                public_key_b64=_pub_b64(admin_priv),
                role="key_admin",
            )
        self.org_tokens[org_id] = raw_token
        self.org_admin_keys[org_id] = (admin_kid, admin_priv)
        return raw_token, admin_priv

    def register_issuer_key(
        self,
        *,
        event_id: str,
        org_id: str,
        source_uri: str,
        key_id: str,
        role: str,
        allowed_event_types: list[str],
        priv_key: Ed25519PrivateKey | None = None,
        single_sig_only: bool = False,
    ) -> tuple[Ed25519PrivateKey, Any]:
        priv = priv_key or Ed25519PrivateKey.generate()
        admin_kid, admin_priv = self.org_admin_keys[org_id]
        signers = [(("key_admin"), admin_kid, admin_priv)]
        if not single_sig_only:
            signers.append(("onboarding_auth", "btl-onboarding:auth:v1", self.onboarding_priv))
        env = _make_signed_envelope(
            event_id=event_id,
            source=source_uri,
            event_type="gov.issuer.key.registered",
            subject=key_id,
            data={
                "schema_version": "1.0",
                "issuer_id": org_id,
                "decision_time": _iso(self.clock.now()),
                "submission_time": _iso(self.clock.now()),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_org_id": org_id,
                "key_id": key_id,
                "public_key_b64": _pub_b64(priv),
                "role_enum": role,
                "allowed_event_types": allowed_event_types,
            },
            signers=signers,
            event_time=self.clock.now(),
        )
        res = self.svc.register_key(
            org_id=org_id,
            raw_bytes=_to_bytes(env),
            bearer_token=self.org_tokens[org_id],
            request_id=f"req-{event_id}",
        )
        self.org_keys[key_id] = (role, priv)
        return priv, res


def test_test_02_register_preparer_and_approver_dual_sig(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t02.db")
    try:
        h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
            reinstatement_allowed=True,
        )
        # 1-key registration must fail with 422 and append 0 leaves
        with pytest.raises(BtlCoreError) as exc_info:
            h.register_issuer_key(
                event_id="evt-key-1sig",
                org_id="mh-revenue-demo",
                source_uri="urn:gov:mh:revenue",
                key_id="mh-rev:prep:v1",
                role="preparer",
                allowed_event_types=["gov.record.issued"],
                single_sig_only=True,
            )
        assert exc_info.value.http_status == 422
        assert h.log_engine.tree_size == 0

        # 2-sig registrations succeed with reg_log_index assigned sequentially
        _, prep_res = h.register_issuer_key(
            event_id="evt-key-prep",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        _, appr_res = h.register_issuer_key(
            event_id="evt-key-appr",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:appr:v1",
            role="approver",
            allowed_event_types=["gov.record.issued"],
        )
        assert prep_res.http_status == 202
        assert prep_res.leaf is not None and prep_res.leaf.leaf_index == 0
        assert appr_res.http_status == 202
        assert appr_res.leaf is not None and appr_res.leaf.leaf_index == 1
        key_repo = SqliteKeyRepo(h.conn)
        prep_row = key_repo.get("mh-revenue-demo", "mh-rev:prep:v1")
        appr_row = key_repo.get("mh-revenue-demo", "mh-rev:appr:v1")
        assert prep_row is not None and prep_row.reg_log_index == 0
        assert appr_row is not None and appr_row.reg_log_index == 1
    finally:
        h.close()


def test_test_09_single_key_and_duplicate_key_dual_role_rejected(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t09.db")
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
            reinstatement_allowed=True,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="evt-prep",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        base_size = h.log_engine.tree_size
        comm, _, _ = _commitment_hex("cert-t09")
        data = {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": _iso(BASE_TIME),
            "submission_time": _iso(BASE_TIME),
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "record_type": "income_certificate",
            "record_commitment": comm,
            "record_version": 1,
            "previous_event_id": None,
        }
        # 1-key gov.record.issued
        env_1 = _make_signed_envelope(
            event_id="evt-cert-1sig",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-001",
            data=data,
            signers=[("preparer", "mh-rev:prep:v1", prep_priv)],
        )
        with pytest.raises(BtlCoreError) as exc1:
            h.svc.submit_event(_to_bytes(env_1), tok, "req-1sig")
        assert exc1.value.http_status == 422

        # Duplicate preparer key under both roles
        env_dup = _make_signed_envelope(
            event_id="evt-cert-dup",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-001",
            data=data,
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_priv),
                ("approver", "mh-rev:prep:v1", prep_priv),
            ],
        )
        with pytest.raises(BtlCoreError) as exc2:
            h.svc.submit_event(_to_bytes(env_dup), tok, "req-dup")
        assert exc2.value.http_status == 422
        assert h.log_engine.tree_size == base_size
    finally:
        h.close()


def test_test_13_idempotency_sequential_concurrent_and_conflict(tmp_path: Path) -> None:
    db_path = tmp_path / "t13.db"
    h = _Harness(db_path)
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="evt-k1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        appr_priv, _ = h.register_issuer_key(
            event_id="evt-k2",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:appr:v1",
            role="approver",
            allowed_event_types=["gov.record.issued"],
        )
        comm, _, _ = _commitment_hex("cert-t13")
        env = _make_signed_envelope(
            event_id="evt-t13-001",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-t13",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate",
                "record_commitment": comm,
                "record_version": 1,
                "previous_event_id": None,
            },
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_priv),
                ("approver", "mh-rev:appr:v1", appr_priv),
            ],
        )
        raw = _to_bytes(env)
        before_count = h.log_engine.tree_size

        # Concurrent 8-thread submission using separate SQLite connections
        barrier = threading.Barrier(8)

        def _worker(idx: int) -> tuple[int, dict[str, str]]:
            c = init_database(db_path)
            try:
                barrier.wait()
                res = h.svc.submit_event(raw, tok, f"req-conc-{idx}", conn=c)
                assert res.receipt is not None
                return res.http_status, res.receipt
            finally:
                c.close()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(8)))

        statuses = sorted(s for s, _ in results)
        assert statuses == [200] * 7 + [202]
        receipts = [r for _, r in results]
        assert all(r == receipts[0] for r in receipts)
        assert verify_inclusion_receipt(receipts[0], h.operator_priv.public_key())
        assert h.log_engine.tree_size == before_count + 1

        # Sequential replay returns 200 and identical receipt
        replay = h.svc.submit_event(raw, tok, "req-seq-replay")
        assert replay.http_status == 200
        assert replay.receipt == receipts[0]
        assert h.log_engine.tree_size == before_count + 1

        # Altered payload with same (source, event_id) -> 409 + audit log entry
        comm2, _, _ = _commitment_hex("cert-t13-altered")
        env_alt = _make_signed_envelope(
            event_id="evt-t13-001",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-t13",
            data={**env["data"], "record_commitment": comm2},
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_priv),
                ("approver", "mh-rev:appr:v1", appr_priv),
            ],
        )
        with pytest.raises(ConflictError) as exc_alt:
            h.svc.submit_event(_to_bytes(env_alt), tok, "req-alt")
        assert exc_alt.value.http_status == 409
        assert exc_alt.value.code == "IDEMPOTENCY_CONFLICT"
        audits = SqliteAuditRepo(h.conn).list_recent(limit=20)
        assert any(a.error_code == "IDEMPOTENCY_CONFLICT" for a in audits)
    finally:
        h.close()


def test_test_14_timestamps_backdating_and_late_backfill(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t14.db")
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="evt-k1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        appr_priv, _ = h.register_issuer_key(
            event_id="evt-k2",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:appr:v1",
            role="approver",
            allowed_event_types=["gov.record.issued"],
        )

        def _build(eid: str, subj: str, decision_dt: datetime, cls: str) -> bytes:
            comm, _, _ = _commitment_hex(eid)
            env = _make_signed_envelope(
                event_id=eid,
                source="urn:gov:mh:revenue",
                event_type="gov.record.issued",
                subject=subj,
                data={
                    "schema_version": "1.0",
                    "issuer_id": "mh-revenue-demo",
                    "decision_time": _iso(decision_dt),
                    "submission_time": _iso(BASE_TIME),
                    "submission_class": cls,
                    "coverage_start_date": "2026-12-30",
                    "record_type": "income_certificate",
                    "record_commitment": comm,
                    "record_version": 1,
                    "previous_event_id": None,
                },
                signers=[
                    ("preparer", "mh-rev:prep:v1", prep_priv),
                    ("approver", "mh-rev:appr:v1", appr_priv),
                ],
            )
            return _to_bytes(env)

        # 25h-old NORMAL -> 422 BACKDATED_NORMAL_EVENT
        with pytest.raises(BtlCoreError) as exc_back:
            h.svc.submit_event(
                _build("evt-back", "s-back", BASE_TIME - timedelta(hours=25), "NORMAL"),
                tok,
                "req-back",
            )
        assert exc_back.value.http_status == 422
        assert exc_back.value.code == "BACKDATED_NORMAL_EVENT"

        # Future +600s -> 422 INVALID_FUTURE_TIMESTAMP
        with pytest.raises(BtlCoreError) as exc_fut:
            h.svc.submit_event(
                _build("evt-fut", "s-fut", BASE_TIME + timedelta(seconds=600), "NORMAL"),
                tok,
                "req-fut",
            )
        assert exc_fut.value.http_status == 422
        assert exc_fut.value.code == "INVALID_FUTURE_TIMESTAMP"

        # 25h-old LATE_SUBMISSION and BACKFILL accepted and marked
        res_late = h.svc.submit_event(
            _build("evt-late", "s-late", BASE_TIME - timedelta(hours=25), "LATE_SUBMISSION"),
            tok,
            "req-late",
        )
        res_bf = h.svc.submit_event(
            _build("evt-bf", "s-bf", BASE_TIME - timedelta(hours=25), "BACKFILL"),
            tok,
            "req-bf",
        )
        assert res_late.http_status == 202 and res_late.leaf is not None
        assert res_late.leaf.submission_class == "LATE_SUBMISSION"
        assert res_bf.http_status == 202 and res_bf.leaf is not None
        assert res_bf.leaf.submission_class == "BACKFILL"
    finally:
        h.close()


def test_test_15_cross_domain_event_type_rejected(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t15.db")
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="evt-k1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        appr_priv, _ = h.register_issuer_key(
            event_id="evt-k2",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:appr:v1",
            role="approver",
            allowed_event_types=["gov.record.issued"],
        )
        before = h.log_engine.tree_size
        comm, _, _ = _commitment_hex("ror-15")
        tag = compute_uniqueness_tag(b"demo-dept-secret", "parcel-001")
        env = _make_signed_envelope(
            event_id="evt-cross-domain",
            source="urn:gov:mh:revenue",
            event_type="gov.land.ror.updated",
            subject="parcel-001",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "case_ref": "case-001",
                "previous_event_id": "evt-prev",
                "ror_commitment": comm,
                "uniqueness_tag": tag,
                "record_version": 1,
            },
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_priv),
                ("approver", "mh-rev:appr:v1", appr_priv),
            ],
        )
        with pytest.raises(ForbiddenError) as exc:
            h.svc.submit_event(_to_bytes(env), tok, "req-cross")
        assert exc.value.http_status == 403
        assert h.log_engine.tree_size == before
    finally:
        h.close()


def test_test_21_and_31_rotate_revoke_compromise_window(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t21.db")
    try:
        tok, admin_priv = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        admin_kid, _ = h.org_admin_keys["mh-revenue-demo"]
        prep_v1, _ = h.register_issuer_key(
            event_id="evt-k-p1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:prep:v1",
            role="preparer",
            allowed_event_types=["gov.record.issued"],
        )
        appr_v1, _ = h.register_issuer_key(
            event_id="evt-k-a1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="mh-rev:appr:v1",
            role="approver",
            allowed_event_types=["gov.record.issued"],
        )
        # Pre-compromise record (leaf index 2)
        c1, _, _ = _commitment_hex("pre-comp")
        e1 = _make_signed_envelope(
            event_id="evt-pre",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-pre",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate",
                "record_commitment": c1,
                "record_version": 1,
                "previous_event_id": None,
            },
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_v1),
                ("approver", "mh-rev:appr:v1", appr_v1),
            ],
        )
        r1 = h.svc.submit_event(_to_bytes(e1), tok, "req-pre")
        assert r1.leaf is not None and r1.leaf.leaf_index == 2

        # Rotate prep v1 -> v2 (GRACE_PERIOD), dual PoP
        prep_v2 = Ed25519PrivateKey.generate()
        rot_env = _make_signed_envelope(
            event_id="evt-rot-p2",
            source="urn:gov:mh:revenue",
            event_type="gov.issuer.key.rotated",
            subject="mh-rev:prep:v1",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_org_id": "mh-revenue-demo",
                "old_key_id": "mh-rev:prep:v1",
                "new_key_id": "mh-rev:prep:v2",
                "new_public_key_b64": _pub_b64(prep_v2),
                "cutover_mode": "GRACE_PERIOD",
            },
            signers=[
                ("old_admin", admin_kid, admin_priv),
                ("new_key_pop", "mh-rev:prep:v2", prep_v2),
            ],
        )
        rot_res = h.svc.rotate_key("mh-revenue-demo", _to_bytes(rot_env), tok, "req-rot")
        assert rot_res.http_status == 202
        old_key_row = SqliteKeyRepo(h.conn).get("mh-revenue-demo", "mh-rev:prep:v1")
        assert old_key_row is not None and old_key_row.state == "Retiring"
        assert h.registry.is_key_valid_at_index(
            "mh-revenue-demo", "mh-rev:prep:v1", "preparer", r1.leaf.leaf_index
        ).valid

        # Intervening record signed with prep_v1 during grace period (leaf index 4)
        c2, _, _ = _commitment_hex("in-comp")
        e2 = _make_signed_envelope(
            event_id="evt-in-comp",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-in-comp",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate",
                "record_commitment": c2,
                "record_version": 1,
                "previous_event_id": None,
            },
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_v1),
                ("approver", "mh-rev:appr:v1", appr_v1),
            ],
        )
        r2 = h.svc.submit_event(_to_bytes(e2), tok, "req-in-comp")
        assert r2.leaf is not None and r2.leaf.leaf_index == 4

        # Out-of-range compromise_start_index rejected with 422
        bad_rev = _make_signed_envelope(
            event_id="evt-rev-bad",
            source="urn:gov:mh:revenue",
            event_type="gov.issuer.key.revoked",
            subject="mh-rev:prep:v1",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_org_id": "mh-revenue-demo",
                "target_key_id": "mh-rev:prep:v1",
                "reason_code": "KEY_COMPROMISE",
                "compromise_start_index": 99,
            },
            signers=[("key_admin", admin_kid, admin_priv)],
        )
        with pytest.raises(BtlCoreError) as exc_bad:
            h.svc.revoke_key(
                "mh-revenue-demo",
                "mh-rev:prep:v1",
                _to_bytes(bad_rev),
                tok,
                "req-bad",
            )
        assert exc_bad.value.http_status == 422

        # Revoke prep_v1 with compromise_start_index = 4 (revoked at index 5)
        rev_env = _make_signed_envelope(
            event_id="evt-rev-ok",
            source="urn:gov:mh:revenue",
            event_type="gov.issuer.key.revoked",
            subject="mh-rev:prep:v1",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_org_id": "mh-revenue-demo",
                "target_key_id": "mh-rev:prep:v1",
                "reason_code": "KEY_COMPROMISE",
                "compromise_start_index": 4,
            },
            signers=[("key_admin", admin_kid, admin_priv)],
        )
        rev_res = h.svc.revoke_key(
            "mh-revenue-demo", "mh-rev:prep:v1", _to_bytes(rev_env), tok, "req-rev"
        )
        assert rev_res.http_status == 202 and rev_res.leaf is not None
        assert rev_res.leaf.leaf_index == 5

        # Already-revoked -> 409
        with pytest.raises(ConflictError) as exc_twice:
            h.svc.revoke_key(
                "mh-revenue-demo", "mh-rev:prep:v1", _to_bytes(rev_env), tok, "req-rev2"
            )
        assert exc_twice.value.http_status == 409

        # Pre-revocation verifies, suspect is false for index 2, true for index 4
        assert h.registry.is_key_valid_at_index(
            "mh-revenue-demo", "mh-rev:prep:v1", "preparer", 2
        ).valid
        assert not h.registry.is_leaf_suspect("mh-revenue-demo", "mh-rev:prep:v1", 2)
        assert h.registry.is_leaf_suspect("mh-revenue-demo", "mh-rev:prep:v1", 4)

        # Post-revocation forgery rejected with 403
        c3, _, _ = _commitment_hex("post-rev")
        e3 = _make_signed_envelope(
            event_id="evt-post-rev",
            source="urn:gov:mh:revenue",
            event_type="gov.record.issued",
            subject="cert-post",
            data={
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME),
                "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate",
                "record_commitment": c3,
                "record_version": 1,
                "previous_event_id": None,
            },
            signers=[
                ("preparer", "mh-rev:prep:v1", prep_v1),
                ("approver", "mh-rev:appr:v1", appr_v1),
            ],
        )
        with pytest.raises(ForbiddenError) as exc_post:
            h.svc.submit_event(_to_bytes(e3), tok, "req-post")
        assert exc_post.value.http_status == 403
        assert exc_post.value.code == "KEY_REVOKED"
    finally:
        h.close()


def test_test_24_and_27_land_and_certificate_reinstatement(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t24_27.db")
    try:
        # Certificate MH Revenue with reinstatement_allowed=True
        rev_tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
            reinstatement_allowed=True,
        )
        rp, _ = h.register_issuer_key(
            event_id="rk1",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="rev:prep:v1",
            role="preparer",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        ra, _ = h.register_issuer_key(
            event_id="rk2",
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            key_id="rev:appr:v1",
            role="approver",
            allowed_event_types=CERT_EVENT_TYPES,
        )

        def _cert_ev(eid: str, etype: str, extra: dict[str, Any]) -> Any:
            env = _make_signed_envelope(
                event_id=eid,
                source="urn:gov:mh:revenue",
                event_type=etype,
                subject="cert-27",
                data={
                    "schema_version": "1.0",
                    "issuer_id": "mh-revenue-demo",
                    "decision_time": _iso(BASE_TIME),
                    "submission_time": _iso(BASE_TIME),
                    "submission_class": "NORMAL",
                    "coverage_start_date": "2026-12-30",
                    "record_type": "income_certificate",
                    **extra,
                },
                signers=[("preparer", "rev:prep:v1", rp), ("approver", "rev:appr:v1", ra)],
            )
            return h.svc.submit_event(_to_bytes(env), rev_tok, f"req-{eid}")

        cc1, _, _ = _commitment_hex("c27-1")
        _cert_ev(
            "c-iss",
            "gov.record.issued",
            {"record_commitment": cc1, "record_version": 1, "previous_event_id": None},
        )
        # Active -> Reinstated must fail 409
        ord_h, _, _ = _commitment_hex("ord-bad")
        with pytest.raises(InvalidTransitionError):
            _cert_ev(
                "c-reinst-bad",
                "gov.record.reinstated",
                {
                    "previous_event_id": "c-iss",
                    "reinstatement_reason_code": "APPEAL_ALLOWED",
                    "order_ref_hash": ord_h,
                },
            )
        _cert_ev(
            "c-rev",
            "gov.record.revoked",
            {
                "previous_event_id": "c-iss",
                "revocation_reason_code": "ISSUED_IN_ERROR",
                "effective_date": "2026-12-30",
            },
        )
        # Revoked -> Corrected must fail 409
        cc_bad, _, _ = _commitment_hex("c27-corr-bad")
        with pytest.raises(InvalidTransitionError):
            _cert_ev(
                "c-corr-bad",
                "gov.record.corrected",
                {
                    "record_commitment": cc_bad,
                    "record_version": 2,
                    "previous_event_id": "c-rev",
                    "correction_reason_code": "CLERICAL_ERROR",
                },
            )
        # Revoked -> Reinstated allowed for MH Revenue (ADR-09)
        _cert_ev(
            "c-reinst-ok",
            "gov.record.reinstated",
            {
                "previous_event_id": "c-rev",
                "reinstatement_reason_code": "APPEAL_ALLOWED",
                "order_ref_hash": ord_h,
            },
        )
        head = SqliteLineageRepo(h.conn).get("cert-27")
        assert head is not None and head.current_state == "Reinstated"

        # Land Mutation full D2 v2 chain: Objection -> Certified -> RoR -> dup tag -> Corrected
        land_tok, _ = h.setup_org(
            org_id="mh-land-demo",
            source_uri="urn:gov:mh:land",
            allowed_event_types=LAND_EVENT_TYPES,
        )
        ls, _ = h.register_issuer_key(
            event_id="lk0",
            org_id="mh-land-demo",
            source_uri="urn:gov:mh:land",
            key_id="land:svc:v1",
            role="service",
            allowed_event_types=LAND_EVENT_TYPES,
        )
        lp, _ = h.register_issuer_key(
            event_id="lk1",
            org_id="mh-land-demo",
            source_uri="urn:gov:mh:land",
            key_id="land:prep:v1",
            role="preparer",
            allowed_event_types=LAND_EVENT_TYPES,
        )
        la, _ = h.register_issuer_key(
            event_id="lk2",
            org_id="mh-land-demo",
            source_uri="urn:gov:mh:land",
            key_id="land:appr:v1",
            role="approver",
            allowed_event_types=LAND_EVENT_TYPES,
        )

        def _land_ev(
            eid: str,
            subj: str,
            etype: str,
            extra: dict[str, Any],
            signers: list[tuple[str, str, Ed25519PrivateKey]],
        ) -> Any:
            env = _make_signed_envelope(
                event_id=eid,
                source="urn:gov:mh:land",
                event_type=etype,
                subject=subj,
                data={
                    "schema_version": "1.0",
                    "issuer_id": "mh-land-demo",
                    "decision_time": _iso(BASE_TIME),
                    "submission_time": _iso(BASE_TIME),
                    "submission_class": "NORMAL",
                    "coverage_start_date": "2026-12-30",
                    **extra,
                },
                signers=signers,
            )
            return h.svc.submit_event(_to_bytes(env), land_tok, f"req-{eid}")

        d_comm, _, _ = _commitment_hex("deed")
        n_comm, _, _ = _commitment_hex("notice")
        o_comm, _, _ = _commitment_hex("order")
        r_comm, _, _ = _commitment_hex("ror")
        ror_tag = compute_uniqueness_tag(b"land-secret", "parcel-mh-77")

        _land_ev(
            "l-reg",
            "case-land-1",
            "gov.land.registration.recorded",
            {"registration_ref": "REG-1", "deed_commitment": d_comm, "sro_code": "SRO01"},
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l-init",
            "case-land-1",
            "gov.land.mutation.initiated",
            {"case_ref": "case-land-1", "registration_event_id": "l-reg", "tehsil_code": "TEH01"},
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l-not",
            "case-land-1",
            "gov.land.notice.issued",
            {"case_ref": "case-land-1", "previous_event_id": "l-init", "notice_commitment": n_comm},
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l-obj",
            "case-land-1",
            "gov.land.objection.recorded",
            {
                "case_ref": "case-land-1",
                "previous_event_id": "l-not",
                "objection_class": "BOUNDARY_DISPUTE",
            },
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l-cert",
            "case-land-1",
            "gov.land.mutation.certified",
            {"case_ref": "case-land-1", "previous_event_id": "l-obj", "order_commitment": o_comm},
            [("preparer", "land:prep:v1", lp), ("approver", "land:appr:v1", la)],
        )
        _land_ev(
            "l-ror",
            "case-land-1",
            "gov.land.ror.updated",
            {
                "case_ref": "case-land-1",
                "previous_event_id": "l-cert",
                "ror_commitment": r_comm,
                "uniqueness_tag": ror_tag,
                "record_version": 1,
            },
            [("preparer", "land:prep:v1", lp), ("approver", "land:appr:v1", la)],
        )
        l_head = SqliteLineageRepo(h.conn).get("case-land-1")
        assert l_head is not None
        assert l_head.current_state == "RoR Updated" and l_head.objection_flag

        # Second parcel case trying to reuse active uniqueness_tag -> 409
        _land_ev(
            "l2-reg", "case-land-2", "gov.land.registration.recorded",
            {"registration_ref": "REG-2", "deed_commitment": d_comm, "sro_code": "SRO01"},
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l2-init", "case-land-2", "gov.land.mutation.initiated",
            {"case_ref": "case-land-2", "registration_event_id": "l2-reg", "tehsil_code": "TEH01"},
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l2-not",
            "case-land-2",
            "gov.land.notice.issued",
            {
                "case_ref": "case-land-2",
                "previous_event_id": "l2-init",
                "notice_commitment": n_comm,
            },
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l2-srv", "case-land-2", "gov.land.notice.served",
            {
                "case_ref": "case-land-2",
                "previous_event_id": "l2-not",
                "service_proof_commitment": n_comm,
            },
            [("service", "land:svc:v1", ls)],
        )
        _land_ev(
            "l2-cert", "case-land-2", "gov.land.mutation.certified",
            {"case_ref": "case-land-2", "previous_event_id": "l2-srv", "order_commitment": o_comm},
            [("preparer", "land:prep:v1", lp), ("approver", "land:appr:v1", la)],
        )
        with pytest.raises(ConflictError) as exc_tag:
            _land_ev(
                "l2-ror", "case-land-2", "gov.land.ror.updated",
                {
                    "case_ref": "case-land-2",
                    "previous_event_id": "l2-cert",
                    "ror_commitment": r_comm,
                    "uniqueness_tag": ror_tag,
                    "record_version": 1,
                },
                [("preparer", "land:prep:v1", lp), ("approver", "land:appr:v1", la)],
            )
        assert exc_tag.value.http_status == 409
        assert exc_tag.value.code == "DUPLICATE_UNIQUENESS_TAG"

        # Certified -> Corrected on case-land-2
        _land_ev(
            "l2-corr", "case-land-2", "gov.land.mutation.corrected",
            {
                "case_ref": "case-land-2",
                "previous_event_id": "l2-cert",
                "order_commitment": o_comm,
                "record_version": 2,
            },
            [("preparer", "land:prep:v1", lp), ("approver", "land:appr:v1", la)],
        )
        l2_head = SqliteLineageRepo(h.conn).get("case-land-2")
        assert l2_head is not None and l2_head.current_state == "Corrected"
    finally:
        h.close()


def test_rti_full_d2_v2_and_overdue_30d_appeal(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "rti.db")
    try:
        tok, _ = h.setup_org(
            org_id="rti-central-demo",
            source_uri="urn:gov:in:rti",
            allowed_event_types=RTI_EVENT_TYPES,
        )
        rs, _ = h.register_issuer_key(
            event_id="rtk0", org_id="rti-central-demo", source_uri="urn:gov:in:rti",
            key_id="rti:svc:v1", role="service", allowed_event_types=RTI_EVENT_TYPES,
        )
        rp, _ = h.register_issuer_key(
            event_id="rtk1", org_id="rti-central-demo", source_uri="urn:gov:in:rti",
            key_id="rti:prep:v1", role="preparer", allowed_event_types=RTI_EVENT_TYPES,
        )
        ra, _ = h.register_issuer_key(
            event_id="rtk2", org_id="rti-central-demo", source_uri="urn:gov:in:rti",
            key_id="rti:appr:v1", role="approver", allowed_event_types=RTI_EVENT_TYPES,
        )
        c_case, _, _ = _commitment_hex("rti-case")
        c_resp, _, _ = _commitment_hex("rti-resp")

        def _rti(
            eid: str,
            subj: str,
            etype: str,
            extra: dict[str, Any],
            signers: list[tuple[str, str, Ed25519PrivateKey]],
            decision_dt: datetime | None = None,
            sub_class: str = "NORMAL",
        ) -> Any:
            dt = decision_dt or h.clock.now()
            env = _make_signed_envelope(
                event_id=eid, source="urn:gov:in:rti", event_type=etype, subject=subj,
                data={
                    "schema_version": "1.0", "issuer_id": "rti-central-demo",
                    "decision_time": _iso(dt), "submission_time": _iso(h.clock.now()),
                    "submission_class": sub_class, "coverage_start_date": "2026-12-30",
                    **extra,
                },
                signers=signers, event_time=h.clock.now(),
            )
            return h.svc.submit_event(_to_bytes(env), tok, f"req-{eid}")

        # Happy path: Received -> Assigned -> Transferred -> Assigned -> Responded -> Supplementary
        _rti("r1", "rti-1", "gov.rti.application.received",
             {"case_ref": "rti-1", "case_commitment": c_case, "office_code": "OFF01"},
             [("service", "rti:svc:v1", rs)])
        _rti("r2", "rti-1", "gov.rti.application.assigned",
             {"case_ref": "rti-1", "previous_event_id": "r1", "cpio_office_code": "CPIO1"},
             [("service", "rti:svc:v1", rs)])
        _rti("r3", "rti-1", "gov.rti.application.transferred",
             {"case_ref": "rti-1", "previous_event_id": "r2",
              "target_authority_code": "AUTH2", "transfer_ref": "TR-1"},
             [("service", "rti:svc:v1", rs)])
        _rti("r4", "rti-1", "gov.rti.application.assigned",
             {"case_ref": "rti-1", "previous_event_id": "r3", "cpio_office_code": "CPIO2"},
             [("service", "rti:svc:v1", rs)])
        _rti("r5", "rti-1", "gov.rti.response.issued",
             {"case_ref": "rti-1", "previous_event_id": "r4",
              "response_commitment": c_resp, "response_version": 1},
             [("preparer", "rti:prep:v1", rp), ("approver", "rti:appr:v1", ra)])
        _rti("r6", "rti-1", "gov.rti.response.supplemented",
             {"case_ref": "rti-1", "previous_event_id": "r5",
              "response_commitment": c_resp, "response_version": 2},
             [("preparer", "rti:prep:v1", rp), ("approver", "rti:appr:v1", ra)])
        h1 = SqliteLineageRepo(h.conn).get("rti-1")
        assert h1 is not None and h1.current_state == "Responded" and h1.version == 2

        # Overdue 30d path: early OVERDUE_30D appeal rejected; >30d accepted & decided
        _rti("o1", "rti-2", "gov.rti.application.received",
             {"case_ref": "rti-2", "case_commitment": c_case, "office_code": "OFF01"},
             [("service", "rti:svc:v1", rs)])
        with pytest.raises(BtlCoreError) as exc_early:
            _rti("o2-early", "rti-2", "gov.rti.appeal.received",
                 {"case_ref": "rti-2", "previous_event_id": "o1",
                  "appeal_ref": "APP-1", "appeal_basis_code": "OVERDUE_30D"},
                 [("service", "rti:svc:v1", rs)])
        assert exc_early.value.http_status in {409, 422}

        history_o = SqliteLogRepo(h.conn).list_by_subject("rti-2")
        assert not is_rti_overdue_30d(history_o, BASE_TIME + timedelta(days=29))
        assert is_rti_overdue_30d(history_o, BASE_TIME + timedelta(days=31))

        h.clock.current = BASE_TIME + timedelta(days=31)
        _rti("o2-ok", "rti-2", "gov.rti.appeal.received",
             {"case_ref": "rti-2", "previous_event_id": "o1",
              "appeal_ref": "APP-1", "appeal_basis_code": "OVERDUE_30D"},
             [("service", "rti:svc:v1", rs)])
        _rti("o3-dec", "rti-2", "gov.rti.appeal.decided",
             {"case_ref": "rti-2", "previous_event_id": "o2-ok",
              "decision_commitment": c_resp, "outcome_code": "ALLOWED"},
             [("preparer", "rti:prep:v1", rp), ("approver", "rti:appr:v1", ra)])
        h2 = SqliteLineageRepo(h.conn).get("rti-2")
        assert h2 is not None and h2.current_state == "Appeal Decided"
    finally:
        h.close()


def test_test_25_and_40_dispute_ephemeral_holder_and_dual_resolve(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t25_40.db")
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="dk1", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="d:prep:v1", role="preparer", allowed_event_types=CERT_EVENT_TYPES,
        )
        appr_priv, _ = h.register_issuer_key(
            event_id="dk2", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="d:appr:v1", role="approver", allowed_event_types=CERT_EVENT_TYPES,
        )
        rev_priv, _ = h.register_issuer_key(
            event_id="dk3", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="d:rev:v1", role="reviewer", allowed_event_types=CERT_EVENT_TYPES,
        )
        comm, _, _ = _commitment_hex("cert-disp")
        iss = _make_signed_envelope(
            event_id="evt-cert-disp", source="urn:gov:mh:revenue",
            event_type="gov.record.issued", subject="cert-disp",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate", "record_commitment": comm,
                "record_version": 1, "previous_event_id": None,
            },
            signers=[("preparer", "d:prep:v1", prep_priv), ("approver", "d:appr:v1", appr_priv)],
        )
        h.svc.submit_event(_to_bytes(iss), tok, "req-iss")

        bound_holder = Ed25519PrivateKey.generate()
        wrong_holder = Ed25519PrivateKey.generate()
        h.holder_bindings["evt-cert-disp"] = _pub_b64(bound_holder)
        d_comm, _, _ = _commitment_hex("disp-payload")

        # Wrong holder key -> 401 (TEST-40)
        bad_disp = _make_signed_envelope(
            event_id="evt-disp-bad", source="urn:btl:dispute-portal",
            event_type="gov.record.dispute.raised", subject="cert-disp",
            data={
                "schema_version": "1.0", "issuer_id": "citizen-ephemeral",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "target_event_id": "evt-cert-disp", "dispute_id": "disp-1",
                "dispute_commitment": d_comm, "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(wrong_holder),
            },
            signers=[("holder", "holder:eph:1", wrong_holder)],
        )
        with pytest.raises(UnauthorizedError) as exc_h:
            h.svc.raise_dispute(_to_bytes(bad_disp), "req-bad-holder")
        assert exc_h.value.http_status == 401

        # Valid ephemeral holder key -> 202 Dispute Open, current_state unchanged!
        ok_disp = _make_signed_envelope(
            event_id="evt-disp-ok", source="urn:btl:dispute-portal",
            event_type="gov.record.dispute.raised", subject="cert-disp",
            data={
                "schema_version": "1.0", "issuer_id": "citizen-ephemeral",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "target_event_id": "evt-cert-disp", "dispute_id": "disp-1",
                "dispute_commitment": d_comm, "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(bound_holder),
            },
            signers=[("holder", "holder:eph:1", bound_holder)],
        )
        r_disp = h.svc.raise_dispute(_to_bytes(ok_disp), "req-ok-holder")
        assert r_disp.http_status == 202
        head_open = SqliteLineageRepo(h.conn).get("cert-disp")
        assert head_open is not None
        assert head_open.current_state == "Active"
        assert head_open.dispute_state == "Dispute Open"
        assert head_open.open_dispute_id == "evt-disp-ok"

        # 1-key resolve -> 422
        res_1k = _make_signed_envelope(
            event_id="evt-res-1k", source="urn:gov:mh:revenue",
            event_type="gov.record.dispute.resolved", subject="cert-disp",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "dispute_id": "disp-1", "previous_event_id": "evt-disp-ok",
                "outcome_code": "REJECTED_VALID", "linked_corrective_event_id": None,
            },
            signers=[("reviewer", "d:rev:v1", rev_priv)],
        )
        with pytest.raises(BtlCoreError) as exc_1k:
            h.svc.resolve_dispute("disp-1", _to_bytes(res_1k), tok, "req-res-1k")
        assert exc_1k.value.http_status == 422

        # 2-key resolve -> 202
        res_2k = _make_signed_envelope(
            event_id="evt-res-2k", source="urn:gov:mh:revenue",
            event_type="gov.record.dispute.resolved", subject="cert-disp",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "dispute_id": "disp-1", "previous_event_id": "evt-disp-ok",
                "outcome_code": "REJECTED_VALID", "linked_corrective_event_id": None,
            },
            signers=[("reviewer", "d:rev:v1", rev_priv), ("approver", "d:appr:v1", appr_priv)],
        )
        r_res = h.svc.resolve_dispute("disp-1", _to_bytes(res_2k), tok, "req-res-2k")
        assert r_res.http_status == 202
        head_closed = SqliteLineageRepo(h.conn).get("cert-disp")
        assert head_closed is not None and head_closed.dispute_state == "Dispute Resolved"
    finally:
        h.close()


def test_test_29_b_c_auth_before_idempotency_and_missing_officer_sig(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "t29.db")
    try:
        tok, _ = h.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        prep_priv, _ = h.register_issuer_key(
            event_id="k1", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="k:prep:v1", role="preparer", allowed_event_types=CERT_EVENT_TYPES,
        )
        appr_priv, _ = h.register_issuer_key(
            event_id="k2", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="k:appr:v1", role="approver", allowed_event_types=CERT_EVENT_TYPES,
        )
        comm, _, _ = _commitment_hex("cert-29")
        valid_env = _make_signed_envelope(
            event_id="evt-29-1", source="urn:gov:mh:revenue",
            event_type="gov.record.issued", subject="cert-29",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate", "record_commitment": comm,
                "record_version": 1, "previous_event_id": None,
            },
            signers=[("preparer", "k:prep:v1", prep_priv), ("approver", "k:appr:v1", appr_priv)],
        )
        assert h.svc.submit_event(_to_bytes(valid_env), tok, "req-29-ok").http_status == 202

        # Unauthenticated probe with existing (source, event_id) must get 401 (never 200/409!)
        with pytest.raises(UnauthorizedError) as exc_probe:
            h.svc.submit_event(_to_bytes(valid_env), "wrong-token", "req-29-probe")
        assert exc_probe.value.http_status == 401

        # Valid service token without officer Ed25519 sigs -> 422
        no_sig = {k: v for k, v in valid_env.items() if k != "signatures"}
        no_sig["id"] = "evt-29-nosig"
        no_sig["signatures"] = []
        with pytest.raises(BtlCoreError) as exc_nosig:
            h.svc.submit_event(_to_bytes(no_sig), tok, "req-29-nosig")
        assert exc_nosig.value.http_status == 422

        # Revoked service token -> 401
        h.registry.revoke_token("tid-mh-revenue-demo")
        with pytest.raises(UnauthorizedError) as exc_rev:
            h.svc.submit_event(_to_bytes(valid_env), tok, "req-29-rev")
        assert exc_rev.value.http_status == 401
    finally:
        h.close()


def test_checkpoint_quorum_and_drop_append_fault_hook(tmp_path: Path) -> None:
    # 1. Fault hook blocked when test_faults_enabled=False
    h_safe = _Harness(tmp_path / "safe.db", test_faults_enabled=False)
    try:
        tok, _ = h_safe.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        rp, _ = h_safe.register_issuer_key(
            event_id="sk1", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="s:prep:v1", role="preparer", allowed_event_types=CERT_EVENT_TYPES,
        )
        ra, _ = h_safe.register_issuer_key(
            event_id="sk2", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="s:appr:v1", role="approver", allowed_event_types=CERT_EVENT_TYPES,
        )
        comm, real_doc, real_nonce = _commitment_hex("safe-drop")
        env = _make_signed_envelope(
            event_id="evt-safe-drop", source="urn:gov:mh:revenue",
            event_type="gov.record.issued", subject="cert-safe",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate", "record_commitment": comm,
                "record_version": 1, "previous_event_id": None,
            },
            signers=[("preparer", "s:prep:v1", rp), ("approver", "s:appr:v1", ra)],
        )
        with pytest.raises(RuntimeError):
            h_safe.svc.submit_event(_to_bytes(env), tok, "req-drop", drop_append_for_test=True)

        # Checkpoint quorum: 1 witness + 1 duplicate same witness => is_witnessed == False
        h_safe.witness_pool.respond_count = 1
        h_safe.witness_pool.duplicate_first = True
        cp_res_1 = h_safe.log_engine.publish_checkpoint_once(
            h_safe.witness_pool,
            operator_private_key=h_safe.operator_priv,
            operator_key_id=h_safe.settings.operator_key_id,
            log_id=h_safe.settings.log_id,
            log_origin=h_safe.settings.log_origin,
            pinned_witness_pubkeys=h_safe.witness_pool.pinned_pubkeys_b64,
            now_unix=int(BASE_TIME.timestamp()),
        )
        assert cp_res_1 is not None and not cp_res_1.checkpoint.is_witnessed

        # Add one more event and get 2 distinct valid witnesses => is_witnessed == True
        assert h_safe.svc.submit_event(_to_bytes(env), tok, "req-ok").http_status == 202
        h_safe.witness_pool.respond_count = 2
        h_safe.witness_pool.duplicate_first = False
        cp_res_2 = h_safe.log_engine.publish_checkpoint_once(
            h_safe.witness_pool,
            operator_private_key=h_safe.operator_priv,
            operator_key_id=h_safe.settings.operator_key_id,
            log_id=h_safe.settings.log_id,
            log_origin=h_safe.settings.log_origin,
            pinned_witness_pubkeys=h_safe.witness_pool.pinned_pubkeys_b64,
            now_unix=int(BASE_TIME.timestamp()) + 5,
        )
        assert cp_res_2 is not None and cp_res_2.checkpoint.is_witnessed
        assert len(cp_res_2.verified_witnesses) == 2

        # Verify bundle online: positive pass with real doc + nonce, negative fail with wrong nonce
        verify_ok = h_safe.log_engine.verify_bundle_online(
            event_id="evt-safe-drop",
            record_doc=real_doc,
            nonce_b64=base64.b64encode(real_nonce).decode("ascii"),
            pinned_witness_pubkeys=h_safe.witness_pool.pinned_pubkeys_b64,
            operator_public_key=h_safe.operator_priv.public_key(),
            org_repo=SqliteOrgRepo(h_safe.conn),
            registry=h_safe.registry,
        )
        assert verify_ok["verified"] is True
        assert verify_ok["reasons"] == []
        assert verify_ok["suspect"] is False
        assert verify_ok["submission_class"] == "NORMAL"
        assert verify_ok["coverage_start_date"] == "2026-12-30"
        assert verify_ok["disputes"] == []
        assert verify_ok["rti_overdue_30d"] is False
        assert "not legal validity" in verify_ok["disclaimer"].lower()

        verify_res = h_safe.log_engine.verify_bundle_online(
            event_id="evt-safe-drop",
            record_doc=real_doc,
            nonce_b64=base64.b64encode(generate_nonce()).decode("ascii"),
            pinned_witness_pubkeys=h_safe.witness_pool.pinned_pubkeys_b64,
            operator_public_key=h_safe.operator_priv.public_key(),
            org_repo=SqliteOrgRepo(h_safe.conn),
            registry=h_safe.registry,
        )
        assert verify_res["verified"] is False
        assert "not legal validity" in verify_res["disclaimer"].lower()
    finally:
        h_safe.close()

    # 2. Fault hook enabled => saves DM-07 receipt without DM-06 leaf (FS-03 foundation)
    h_fault = _Harness(tmp_path / "fault.db", test_faults_enabled=True)
    try:
        tok, _ = h_fault.setup_org(
            org_id="mh-revenue-demo",
            source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES,
        )
        rp, _ = h_fault.register_issuer_key(
            event_id="fk1", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="f:prep:v1", role="preparer", allowed_event_types=CERT_EVENT_TYPES,
        )
        ra, _ = h_fault.register_issuer_key(
            event_id="fk2", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="f:appr:v1", role="approver", allowed_event_types=CERT_EVENT_TYPES,
        )
        before = h_fault.log_engine.tree_size
        comm, _, _ = _commitment_hex("fs03-drop")
        env = _make_signed_envelope(
            event_id="evt-fs03-drop", source="urn:gov:mh:revenue",
            event_type="gov.record.issued", subject="cert-fs03",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate", "record_commitment": comm,
                "record_version": 1, "previous_event_id": None,
            },
            signers=[("preparer", "f:prep:v1", rp), ("approver", "f:appr:v1", ra)],
        )
        res = h_fault.svc.submit_event(_to_bytes(env), tok, "req-fs03", drop_append_for_test=True)
        assert res.http_status == 202 and res.receipt is not None
        assert h_fault.log_engine.tree_size == before
        idem = SqliteIdempotencyRepo(h_fault.conn).get("urn:gov:mh:revenue", "evt-fs03-drop")
        assert idem is not None and idem.leaf_index is None and idem.inclusion_status == "pending"
    finally:
        h_fault.close()


def test_full_rebuild_projections_equivalence(tmp_path: Path) -> None:
    h = _Harness(tmp_path / "rebuild.db")
    try:
        # Org 1: Cert + Dispute
        rev_tok, _ = h.setup_org(
            org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            allowed_event_types=CERT_EVENT_TYPES, reinstatement_allowed=True,
        )
        rp, _ = h.register_issuer_key(
            event_id="rk1", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="rev:prep:v1", role="preparer", allowed_event_types=CERT_EVENT_TYPES,
        )
        ra, _ = h.register_issuer_key(
            event_id="rk2", org_id="mh-revenue-demo", source_uri="urn:gov:mh:revenue",
            key_id="rev:appr:v1", role="approver", allowed_event_types=CERT_EVENT_TYPES,
        )
        # Org 2: Land
        land_tok, _ = h.setup_org(
            org_id="mh-land-demo", source_uri="urn:gov:mh:land",
            allowed_event_types=LAND_EVENT_TYPES,
        )
        ls, _ = h.register_issuer_key(
            event_id="lk0", org_id="mh-land-demo", source_uri="urn:gov:mh:land",
            key_id="land:svc:v1", role="service", allowed_event_types=LAND_EVENT_TYPES,
        )
        # Org 3: RTI
        rti_tok, _ = h.setup_org(
            org_id="rti-central-demo", source_uri="urn:gov:in:rti",
            allowed_event_types=RTI_EVENT_TYPES,
        )
        rts, _ = h.register_issuer_key(
            event_id="tk0", org_id="rti-central-demo", source_uri="urn:gov:in:rti",
            key_id="rti:svc:v1", role="service", allowed_event_types=RTI_EVENT_TYPES,
        )

        # Emit events across all domains + dispute
        c1, _, _ = _commitment_hex("rb-cert")
        iss = _make_signed_envelope(
            event_id="rb-c1", source="urn:gov:mh:revenue",
            event_type="gov.record.issued", subject="cert-rb",
            data={
                "schema_version": "1.0", "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate", "record_commitment": c1,
                "record_version": 1, "previous_event_id": None,
            },
            signers=[("preparer", "rev:prep:v1", rp), ("approver", "rev:appr:v1", ra)],
        )
        h.svc.submit_event(_to_bytes(iss), rev_tok, "req-rb-c1")

        holder = Ed25519PrivateKey.generate()
        h.holder_bindings["rb-c1"] = _pub_b64(holder)
        d1, _, _ = _commitment_hex("rb-disp")
        disp = _make_signed_envelope(
            event_id="rb-d1", source="urn:btl:dispute-portal",
            event_type="gov.record.dispute.raised", subject="cert-rb",
            data={
                "schema_version": "1.0", "issuer_id": "citizen-ephemeral",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "target_event_id": "rb-c1", "dispute_id": "disp-rb",
                "dispute_commitment": d1, "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(holder),
            },
            signers=[("holder", "holder:eph:rb", holder)],
        )
        h.svc.raise_dispute(_to_bytes(disp), "req-rb-d1")

        ld1, _, _ = _commitment_hex("rb-land")
        land_ev = _make_signed_envelope(
            event_id="rb-l1", source="urn:gov:mh:land",
            event_type="gov.land.registration.recorded", subject="land-rb",
            data={
                "schema_version": "1.0", "issuer_id": "mh-land-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "registration_ref": "REG-RB", "deed_commitment": ld1, "sro_code": "SRO01",
            },
            signers=[("service", "land:svc:v1", ls)],
        )
        h.svc.submit_event(_to_bytes(land_ev), land_tok, "req-rb-l1")

        rt1, _, _ = _commitment_hex("rb-rti")
        rti_ev = _make_signed_envelope(
            event_id="rb-r1", source="urn:gov:in:rti",
            event_type="gov.rti.application.received", subject="rti-rb",
            data={
                "schema_version": "1.0", "issuer_id": "rti-central-demo",
                "decision_time": _iso(BASE_TIME), "submission_time": _iso(BASE_TIME),
                "submission_class": "NORMAL", "coverage_start_date": "2026-12-30",
                "case_ref": "rti-rb", "case_commitment": rt1, "office_code": "OFF01",
            },
            signers=[("service", "rti:svc:v1", rts)],
        )
        h.svc.submit_event(_to_bytes(rti_ev), rti_tok, "req-rb-r1")

        # Snapshot pre-wipe projections (excluding genesis-seeded keys outside merkle_leaves)
        pre_keys = [
            k
            for k in SqliteKeyRepo(h.conn).list_all()
            if k.key_id in {"rev:prep:v1", "rev:appr:v1", "land:svc:v1", "rti:svc:v1"}
        ]
        pre_lineages = SqliteLineageRepo(h.conn).list_all()
        assert len(pre_keys) == 4
        assert len(pre_lineages) == 3

        def _replay(c: Any, leaf: Any) -> None:
            replay_leaf(
                leaf,
                org_repo=SqliteOrgRepo(c),
                key_repo=SqliteKeyRepo(c),
                lineage_repo=SqliteLineageRepo(c),
                log_repo=SqliteLogRepo(c),
                registry=TrustRegistry(
                    org_repo=SqliteOrgRepo(c),
                    token_repo=SqliteTokenRepo(c),
                    key_repo=SqliteKeyRepo(c),
                    audit_repo=SqliteAuditRepo(c),
                ),
            )

        count = h.log_engine.rebuild_projections(h.conn, _replay)
        assert count == h.log_engine.tree_size
        post_keys = SqliteKeyRepo(h.conn).list_all()
        post_lineages = SqliteLineageRepo(h.conn).list_all()
        assert post_keys == pre_keys
        assert post_lineages == pre_lineages

        # Also assert sha256 stability of serialized projections
        def _digest(obj: Any) -> str:
            return hashlib.sha256(repr(obj).encode("utf-8")).hexdigest()

        assert _digest(post_lineages) == _digest(pre_lineages)
    finally:
        h.close()
