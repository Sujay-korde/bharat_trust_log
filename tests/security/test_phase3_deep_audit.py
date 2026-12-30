"""Phase E0-E3.3 deep adversarial security & regression audit suite.

Covers AUDIT-01..AUDIT-09 plus cross-lineage splicing, >500-leaf monitor pagination,
unwitnessed-head proof anchoring, witness catch-up forgery, cosig replay,
COMP-10 restart persistence, chunked 413 across all write routes, non-Z offsets,
and TB-1 hung-socket / lost-receipt recovery. Zero mocked crypto or skipped tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import threading
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_crypto.c2sp_witness import (
    format_checkpoint_body,
    sign_cosignature,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import canonicalize, public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
    generate_nonce,
)
from packages.btl_crypto.merkle import MerkleTree

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.errors import (
    DuplicateUniquenessTagError,
    ForbiddenError,
    InvalidTransitionError,
    UnauthorizedError,
)
from btl_core.log_engine import LogEngine
from btl_core.main import create_app
from btl_core.models import IssuerKeyRecord, MerkleLeafRecord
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
from btl_core.witness_client import HttpWitnessClient
from btl_dept.adapter import OutboxAdapter
from btl_dept.config import DeptSettings
from btl_dept.store import DeptStore, init_dept_db
from btl_dept.workflows import DeptWorkflowService
from btl_monitors.alert_store import init_monitor_db
from btl_monitors.config import DeptExportTarget, LogMonitorSettings, RecordMonitorSettings
from btl_monitors.log_monitor import LogMonitor
from btl_monitors.record_monitor import RecordMonitor
from btl_witness.config import WitnessSettings
from btl_witness.main import create_witness_app

LOG_ID = "btl-audit-log-v1"
LOG_ORIGIN = "btl.audit.local/log/v1"
OP_KEY_ID = "btl-operator:operator:v1"
ONBOARD_ORG = "btl-onboarding-auth"
ONBOARD_URI = "urn:btl:onboarding-auth"
ONBOARD_KEY_ID = "btl-operator:onboarding_auth:v1"


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _pub_sha256(priv: Ed25519PrivateKey) -> str:
    return "sha256:" + hashlib.sha256(public_key_raw_bytes(priv.public_key())).hexdigest()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _write_pem(path: Path, priv: Ed25519PrivateKey) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def _sign(base: dict[str, Any], role_keys: list[tuple[str, str, Ed25519PrivateKey]]) -> bytes:
    sigs = [
        sign_envelope_role(base, role=r, key_id=kid, private_key=pk) for r, kid, pk in role_keys
    ]
    return canonicalize({**base, "signatures": sigs})


def _make_base_env(
    *,
    event_id: str,
    source: str,
    event_type: str,
    subject: str,
    issuer_id: str,
    dec_dt: datetime,
    sub_dt: datetime | None = None,
    sub_class: str = "NORMAL",
    extra: dict[str, Any],
) -> dict[str, Any]:
    s_dt = sub_dt or dec_dt
    return {
        "specversion": "1.0",
        "id": event_id,
        "source": source,
        "type": event_type,
        "subject": subject,
        "time": _iso(s_dt),
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": issuer_id,
            "decision_time": _iso(dec_dt),
            "submission_time": _iso(s_dt),
            "submission_class": sub_class,
            "coverage_start_date": "2026-12-30",
            **extra,
        },
    }


def _seed_two_orgs(tmp_path: Path) -> dict[str, Any]:
    """Seed orgA (cert + disputes), orgB (rti + land), onboarding_auth, and operator."""
    db_path = tmp_path / "audit-core.db"
    init_conn = init_database(db_path)
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)

    keys: dict[str, Ed25519PrivateKey] = {
        "op": Ed25519PrivateKey.generate(),
        "onboard": Ed25519PrivateKey.generate(),
        "a_prep": Ed25519PrivateKey.generate(),
        "a_appr": Ed25519PrivateKey.generate(),
        "a_revw": Ed25519PrivateKey.generate(),
        "a_svc": Ed25519PrivateKey.generate(),
        "b_prep": Ed25519PrivateKey.generate(),
        "b_appr": Ed25519PrivateKey.generate(),
        "b_revw": Ed25519PrivateKey.generate(),
        "b_svc": Ed25519PrivateKey.generate(),
        "w1": Ed25519PrivateKey.generate(),
        "w2": Ed25519PrivateKey.generate(),
        "w3": Ed25519PrivateKey.generate(),
    }
    tok_a = "tok-org-a-" + secrets.token_hex(8)
    tok_b = "tok-org-b-" + secrets.token_hex(8)
    tok_onboard = "tok-onb-" + secrets.token_hex(8)
    tok_fake_onb = "tok-fake-onb-" + secrets.token_hex(8)

    try:
        with write_tx(init_conn):
            org_repo = SqliteOrgRepo(init_conn)
            tok_repo = SqliteTokenRepo(init_conn)
            key_repo = SqliteKeyRepo(init_conn)
            reg = TrustRegistry(
                org_repo=org_repo,
                token_repo=tok_repo,
                key_repo=key_repo,
                audit_repo=SqliteAuditRepo(init_conn),
            )
            reg.register_org_pending(
                org_id=ONBOARD_ORG,
                source_uri=ONBOARD_URI,
                allowed_event_types=["gov.issuer.key.registered"],
                coverage_start_date="2026-12-30",
                reinstatement_allowed=False,
            )
            reg.approve_org(ONBOARD_ORG)
            reg.register_token(
                token_id="t-onb",
                org_id=ONBOARD_ORG,
                principal_role="onboarding_auth",
                token_sha256=_sha256_hex(tok_onboard),
            )
            key_repo.upsert(
                IssuerKeyRecord(
                    org_id=ONBOARD_ORG,
                    key_id=ONBOARD_KEY_ID,
                    public_key_b64=_pub_b64(keys["onboard"]),
                    role="onboarding_auth",
                    state="Active",
                    reg_log_index=0,
                )
            )

            reg.register_org_pending(
                org_id="org-a",
                source_uri="urn:btl:dept:org-a",
                allowed_event_types=[
                    "gov.record.issued",
                    "gov.record.corrected",
                    "gov.record.revoked",
                    "gov.record.reinstated",
                    "gov.record.dispute.resolved",
                ],
                coverage_start_date="2026-12-30",
                reinstatement_allowed=True,
            )
            reg.approve_org("org-a")
            reg.register_token(
                token_id="t-a",
                org_id="org-a",
                principal_role="service",
                token_sha256=_sha256_hex(tok_a),
            )
            # Hypothetical mis-scoped token on org-a claiming onboarding_auth role (AUDIT-08)
            reg.register_token(
                token_id="t-fake-onb",
                org_id="org-a",
                principal_role="onboarding_auth",
                token_sha256=_sha256_hex(tok_fake_onb),
            )
            for role, kname in (
                ("preparer", "a_prep"),
                ("approver", "a_appr"),
                ("reviewer", "a_revw"),
                ("service", "a_svc"),
            ):
                key_repo.upsert(
                    IssuerKeyRecord(
                        org_id="org-a",
                        key_id=f"org-a:{role}:v1",
                        public_key_b64=_pub_b64(keys[kname]),
                        role=role,
                        state="Active",
                        reg_log_index=0,
                    )
                )

            reg.register_org_pending(
                org_id="org-b",
                source_uri="urn:btl:dept:org-b",
                allowed_event_types=[
                    "gov.record.issued",
                    "gov.rti.application.received",
                    "gov.rti.response.issued",
                    "gov.rti.appeal.received",
                    "gov.land.registration.recorded",
                    "gov.land.mutation.initiated",
                ],
                coverage_start_date="2026-12-30",
                reinstatement_allowed=True,
            )
            reg.approve_org("org-b")
            reg.register_token(
                token_id="t-b",
                org_id="org-b",
                principal_role="service",
                token_sha256=_sha256_hex(tok_b),
            )
            for role, kname in (
                ("preparer", "b_prep"),
                ("approver", "b_appr"),
                ("reviewer", "b_revw"),
                ("service", "b_svc"),
            ):
                key_repo.upsert(
                    IssuerKeyRecord(
                        org_id="org-b",
                        key_id=f"org-b:{role}:v1",
                        public_key_b64=_pub_b64(keys[kname]),
                        role=role,
                        state="Active",
                        reg_log_index=0,
                    )
                )
    finally:
        init_conn.close()

    settings = BtlCoreSettings(
        db_path=db_path,
        log_id=LOG_ID,
        log_origin=LOG_ORIGIN,
        operator_key_path=_write_pem(tmp_path / "op.pem", keys["op"]),
        operator_key_id=OP_KEY_ID,
        pinned_witness_pubkeys={
            "w1": _pub_b64(keys["w1"]),
            "w2": _pub_b64(keys["w2"]),
            "w3": _pub_b64(keys["w3"]),
        },
    )
    return {
        "db_path": db_path,
        "settings": settings,
        "keys": keys,
        "now": now,
        "tok_a": tok_a,
        "tok_b": tok_b,
        "tok_onboard": tok_onboard,
        "tok_fake_onb": tok_fake_onb,
    }


def test_audit_01_02_03_04_05_07_core_invariants(tmp_path: Path) -> None:
    """AUDIT-01 (no TOFU), AUDIT-02 (issuer_id), AUDIT-03 (dispute scope),
    AUDIT-04 (uniqueness tag on reinstate + correct), AUDIT-05 (RTI accepted_at),
    AUDIT-07 (timestamp before mutate), and cross-lineage splicing."""
    env = _seed_two_orgs(tmp_path)
    conn = connect_sqlite(env["db_path"])
    keys = env["keys"]
    now = env["now"]
    try:
        engine = LogEngine(
            log_repo=SqliteLogRepo(conn),
            checkpoint_repo=SqliteCheckpointRepo(conn),
            key_repo=SqliteKeyRepo(conn),
            lineage_repo=SqliteLineageRepo(conn),
        )
        # holder_key_resolver=None explicitly simulates production/Docker!
        svc = __import__("btl_core.ingestion", fromlist=["IngestionService"]).IngestionService(
            settings=env["settings"],
            log_engine=engine,
            operator_private_key=keys["op"],
            clock=lambda: now,
            holder_key_resolver=None,
        )

        # AUDIT-02: Org A spoofing data.issuer_id = "org-b" on POST /v1/events -> 403
        spoof_base = _make_base_env(
            event_id="evt-spoof-issuer",
            source="urn:btl:dept:org-a",
            event_type="gov.record.issued",
            subject="urn:btl:cert:spoof-1",
            issuer_id="org-b",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "a" * 64,
                "record_version": 1,
                "previous_event_id": None,
            },
        )
        with pytest.raises(ForbiddenError, match="issuer_id"):
            svc.submit_event(
                _sign(
                    spoof_base,
                    [
                        ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
                env["tok_a"],
                "req-spoof",
                conn=conn,
            )

        # AUDIT-01a: Issue cert WITHOUT holder_pubkey_sha256 -> dispute MUST FAIL CLOSED (403)
        unbound_base = _make_base_env(
            event_id="evt-a-unbound",
            source="urn:btl:dept:org-a",
            event_type="gov.record.issued",
            subject="urn:btl:cert:unbound-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "1" * 64,
                "record_version": 1,
                "previous_event_id": None,
            },
        )
        svc.submit_event(
            _sign(
                unbound_base,
                [
                    ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                    ("approver", "org-a:approver:v1", keys["a_appr"]),
                ],
            ),
            env["tok_a"],
            "req-u1",
            conn=conn,
        )
        attacker_holder = Ed25519PrivateKey.generate()
        tofu_dispute = _make_base_env(
            event_id="evt-disp-tofu",
            source="urn:btl:holder:ephemeral",
            event_type="gov.record.dispute.raised",
            subject="urn:btl:cert:unbound-1",
            issuer_id="holder",
            dec_dt=now,
            extra={
                "target_event_id": "evt-a-unbound",
                "dispute_id": "disp-tofu-1",
                "dispute_commitment": "sha256:" + "2" * 64,
                "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(attacker_holder),
            },
        )
        with pytest.raises(ForbiddenError) as exc_info:
            svc.raise_dispute(
                _sign(tofu_dispute, [("holder", "holder:tofu:v1", attacker_holder)]),
                "req-tofu",
                conn=conn,
            )
        assert exc_info.value.code == "HOLDER_KEY_UNVERIFIED"

        # AUDIT-01b: Issue Cert A WITH committed holder_pubkey_sha256 & uniqueness_tag T
        real_holder = Ed25519PrivateKey.generate()
        tag_t = compute_uniqueness_tag(b"k" * 32, "CERT-UNIQUE-KEY-1")
        cert_a_base = _make_base_env(
            event_id="evt-a-v1",
            source="urn:btl:dept:org-a",
            event_type="gov.record.issued",
            subject="urn:btl:cert:a-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "3" * 64,
                "uniqueness_tag": tag_t,
                "holder_pubkey_sha256": _pub_sha256(real_holder),
                "record_version": 1,
                "previous_event_id": None,
            },
        )
        svc.submit_event(
            _sign(
                cert_a_base,
                [
                    ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                    ("approver", "org-a:approver:v1", keys["a_appr"]),
                ],
            ),
            env["tok_a"],
            "req-a1",
            conn=conn,
        )

        # Wrong holder key against committed hash -> 401 HOLDER_KEY_MISMATCH
        bad_disp = _make_base_env(
            event_id="evt-disp-bad",
            source="urn:btl:holder:ephemeral",
            event_type="gov.record.dispute.raised",
            subject="urn:btl:cert:a-1",
            issuer_id="holder",
            dec_dt=now,
            extra={
                "target_event_id": "evt-a-v1",
                "dispute_id": "disp-bad-1",
                "dispute_commitment": "sha256:" + "4" * 64,
                "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(attacker_holder),
            },
        )
        with pytest.raises(UnauthorizedError) as exc_bad:
            svc.raise_dispute(
                _sign(bad_disp, [("holder", "holder:bad:v1", attacker_holder)]),
                "req-dbad",
                conn=conn,
            )
        assert exc_bad.value.code == "HOLDER_KEY_MISMATCH"

        # Real holder key succeeds WITH holder_key_resolver=None (self-contained binding!)
        good_disp = _make_base_env(
            event_id="evt-disp-good",
            source="urn:btl:holder:ephemeral",
            event_type="gov.record.dispute.raised",
            subject="urn:btl:cert:a-1",
            issuer_id="holder",
            dec_dt=now,
            extra={
                "target_event_id": "evt-a-v1",
                "dispute_id": "disp-good-1",
                "dispute_commitment": "sha256:" + "5" * 64,
                "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(real_holder),
            },
        )
        disp_res = svc.raise_dispute(
            _sign(good_disp, [("holder", "holder:good:v1", real_holder)]),
            "req-dgood",
            conn=conn,
        )
        assert disp_res.http_status == 202

        # AUDIT-03a: Org B lacks gov.record.dispute.resolved allowlist & ownership -> 403
        res_by_b = _make_base_env(
            event_id="evt-disp-res-b",
            source="urn:btl:dept:org-b",
            event_type="gov.record.dispute.resolved",
            subject="urn:btl:cert:a-1",
            issuer_id="org-b",
            dec_dt=now,
            extra={
                "dispute_id": "disp-good-1",
                "previous_event_id": "evt-disp-good",
                "outcome_code": "UPHELD_CORRECTED",
                "linked_corrective_event_id": None,
            },
        )
        with pytest.raises(ForbiddenError):
            svc.resolve_dispute(
                "disp-good-1",
                _sign(
                    res_by_b,
                    [
                        ("reviewer", "org-b:reviewer:v1", keys["b_revw"]),
                        ("approver", "org-b:approver:v1", keys["b_appr"]),
                    ],
                ),
                env["tok_b"],
                "req-resb",
                conn=conn,
            )

        # AUDIT-03b: Cross-lineage linked_corrective_event_id (pointing at unbound-1) -> 409
        res_cross = _make_base_env(
            event_id="evt-disp-res-cross",
            source="urn:btl:dept:org-a",
            event_type="gov.record.dispute.resolved",
            subject="urn:btl:cert:a-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "dispute_id": "disp-good-1",
                "previous_event_id": "evt-disp-good",
                "outcome_code": "UPHELD_CORRECTED",
                "linked_corrective_event_id": "evt-a-unbound",
            },
        )
        with pytest.raises(InvalidTransitionError):
            svc.resolve_dispute(
                "disp-good-1",
                _sign(
                    res_cross,
                    [
                        ("reviewer", "org-a:reviewer:v1", keys["a_revw"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
                env["tok_a"],
                "req-rescross",
                conn=conn,
            )

        # AUDIT-04: Correct v1 -> v2 preserves tag; Revoke releases tag; Cert B claims tag;
        # Reinstating Cert A MUST fail with 409 DUPLICATE_UNIQUENESS_TAG (never 500/dual-active!)
        corr_a = _make_base_env(
            event_id="evt-a-v2",
            source="urn:btl:dept:org-a",
            event_type="gov.record.corrected",
            subject="urn:btl:cert:a-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "6" * 64,
                "record_version": 2,
                "previous_event_id": "evt-a-v1",
                "correction_reason_code": "CLERICAL_ERROR",
            },
        )
        svc.submit_event(
            _sign(
                corr_a,
                [
                    ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                    ("approver", "org-a:approver:v1", keys["a_appr"]),
                ],
            ),
            env["tok_a"],
            "req-acorr",
            conn=conn,
        )
        head_v2 = SqliteLineageRepo(conn).get("urn:btl:cert:a-1")
        assert head_v2 is not None and head_v2.active_uniqueness_tag == tag_t

        # Cross-lineage splicing on corrected event -> 409
        splice = _make_base_env(
            event_id="evt-splice-1",
            source="urn:btl:dept:org-a",
            event_type="gov.record.corrected",
            subject="urn:btl:cert:unbound-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "7" * 64,
                "record_version": 2,
                "previous_event_id": "evt-a-v2",
                "correction_reason_code": "CLERICAL_ERROR",
            },
        )
        with pytest.raises(InvalidTransitionError):
            svc.submit_event(
                _sign(
                    splice,
                    [
                        ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
                env["tok_a"],
                "req-splice",
                conn=conn,
            )

        rev_a = _make_base_env(
            event_id="evt-a-rev",
            source="urn:btl:dept:org-a",
            event_type="gov.record.revoked",
            subject="urn:btl:cert:a-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "previous_event_id": "evt-a-v2",
                "revocation_reason_code": "ISSUED_IN_ERROR",
                "effective_date": "2026-12-30",
            },
        )
        svc.submit_event(
            _sign(
                rev_a,
                [
                    ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                    ("approver", "org-a:approver:v1", keys["a_appr"]),
                ],
            ),
            env["tok_a"],
            "req-arev",
            conn=conn,
        )
        # Cert B claims tag_t cleanly while A is Revoked
        cert_b = _make_base_env(
            event_id="evt-b-v1",
            source="urn:btl:dept:org-a",
            event_type="gov.record.issued",
            subject="urn:btl:cert:b-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "8" * 64,
                "uniqueness_tag": tag_t,
                "record_version": 1,
                "previous_event_id": None,
            },
        )
        svc.submit_event(
            _sign(
                cert_b,
                [
                    ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                    ("approver", "org-a:approver:v1", keys["a_appr"]),
                ],
            ),
            env["tok_a"],
            "req-b1",
            conn=conn,
        )
        # Reinstate Cert A -> MUST return clean 409 DUPLICATE_UNIQUENESS_TAG!
        rst_a = _make_base_env(
            event_id="evt-a-rst",
            source="urn:btl:dept:org-a",
            event_type="gov.record.reinstated",
            subject="urn:btl:cert:a-1",
            issuer_id="org-a",
            dec_dt=now,
            extra={
                "record_type": "income_certificate",
                "previous_event_id": "evt-a-rev",
                "reinstatement_reason_code": "ERROR_REVERSED",
                "order_ref_hash": "sha256:" + "9" * 64,
            },
        )
        with pytest.raises(DuplicateUniquenessTagError):
            svc.submit_event(
                _sign(
                    rst_a,
                    [
                        ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
                env["tok_a"],
                "req-arst",
                conn=conn,
            )

        # AUDIT-05: is_rti_overdue_30d uses accepted_at for NORMAL (prevents decision_time gaming)
        from btl_core.lifecycle import is_rti_overdue_30d

        normal_rti = MerkleLeafRecord(
            leaf_index=99,
            event_id="evt-rti-n1",
            source="urn:btl:dept:org-b",
            event_type="gov.rti.application.received",
            subject="urn:btl:rti:n1",
            canonical_hash="0" * 64,
            envelope_bytes=b"{}",
            leaf_hash=b"\x00" * 32,
            submission_class="NORMAL",
            decision_time=_iso(now - timedelta(hours=23)),
            submission_time=_iso(now),
            accepted_at=_iso(now),
        )
        # At +29d 12h after accepted_at (even though >30d after decision_time!) -> False
        assert is_rti_overdue_30d([normal_rti], now + timedelta(days=29, hours=12)) is False
        # At +30d 1h after accepted_at -> True
        assert is_rti_overdue_30d([normal_rti], now + timedelta(days=30, hours=1)) is True
    finally:
        conn.close()


@pytest.mark.anyio
async def test_audit_08_onboarding_role_and_chunked_413_all_routes(tmp_path: Path) -> None:
    """AUDIT-08 (org+role AND check) + non-Z offset rejected + chunked 413 on all write routes."""
    env = _seed_two_orgs(tmp_path)
    app = create_app(env["settings"], enable_checkpoint_loop=False)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # AUDIT-08: token on org-a claiming principal_role=onboarding_auth MUST get 403
            r = await client.post(
                "/v1/organizations/registration-requests",
                headers={"Authorization": f"Bearer {env['tok_fake_onb']}"},
                json={
                    "org_id": "org-evil",
                    "source_uri": "urn:btl:dept:org-evil",
                    "allowed_event_types": ["gov.record.issued"],
                    "coverage_start_date": "2026-12-30",
                    "reinstatement_allowed": False,
                },
            )
            assert r.status_code == 403

            # Non-Z timezone offset (+05:30) rejected (400/422)
            non_z = _make_base_env(
                event_id="evt-nonz",
                source="urn:btl:dept:org-a",
                event_type="gov.record.issued",
                subject="urn:btl:cert:nonz",
                issuer_id="org-a",
                dec_dt=env["now"],
                extra={
                    "record_type": "income_certificate",
                    "record_commitment": "sha256:" + "a" * 64,
                    "record_version": 1,
                    "previous_event_id": None,
                },
            )
            non_z["data"]["decision_time"] = "2026-12-30T17:30:00+05:30"
            r_tz = await client.post(
                "/v1/events",
                headers={"Authorization": f"Bearer {env['tok_a']}"},
                json=non_z,
            )
            assert r_tz.status_code in {400, 422}

            # Chunked 16,385 B streaming cap on ALL mutating routes -> 413
            async def _gen_16385() -> AsyncIterator[bytes]:
                yield b"{" + (b" " * 16383) + b"}"

            for route in (
                "/v1/events",
                "/v1/disputes",
                "/v1/organizations/org-a/keys",
            ):
                resp = await client.post(
                    route,
                    headers={
                        "Authorization": f"Bearer {env['tok_a']}",
                        "Content-Type": "application/json",
                    },
                    content=_gen_16385(),
                )
                assert resp.status_code == 413, f"Expected 413 on {route}, got {resp.status_code}"

    # Witness chunked 16,385 B
    w_priv = Ed25519PrivateKey.generate()
    op_priv = env["keys"]["op"]
    ws = WitnessSettings(
        witness_name="w-audit",
        witness_key_path=_write_pem(tmp_path / "wa.pem", w_priv),
        db_path=tmp_path / "wa.db",
        pinned_log_id=LOG_ID,
        pinned_log_origin=LOG_ORIGIN,
        pinned_operator_key_id=OP_KEY_ID,
        pinned_log_pubkey_b64=_pub_b64(op_priv),
        operator_token_sha256=_sha256_hex("tok-w"),
        port=8199,
    )
    w_app = create_witness_app(ws)
    async with w_app.router.lifespan_context(w_app):
        wt = httpx.ASGITransport(app=w_app)
        async with httpx.AsyncClient(transport=wt, base_url="http://wtest") as wc:

            async def _wgen() -> AsyncIterator[bytes]:
                yield b"x" * 16385

            wr = await wc.post(
                "/witness/v1/cosign",
                headers={"Authorization": "Bearer tok-w"},
                content=_wgen(),
            )
            assert wr.status_code == 413


def test_audit_06_rogue_witness_catchup_and_cosig_replay() -> None:
    """AUDIT-06: unsigned/forged GET /witness/v1/latest does NOT trigger proof recompute,
    and witness cosig replay under wrong witness_name fails closed."""
    w1_priv = Ed25519PrivateKey.generate()
    w2_priv = Ed25519PrivateKey.generate()
    op_priv = Ed25519PrivateKey.generate()
    ts = int(time.time())
    root = b"\x11" * 32
    root_b64 = base64.b64encode(root).decode("ascii")
    ext = (f"time {ts}",)
    cp_text = format_checkpoint_body(LOG_ORIGIN, 5, root, ext).decode("utf-8")
    op_sig = sign_cosignature(OP_KEY_ID, op_priv, ts, LOG_ORIGIN, 5, root, ext)

    # Forged replay: w1's signature relabeled as w2 must NOT satisfy quorum
    w1_sig = sign_cosignature("w1", w1_priv, ts, LOG_ORIGIN, 5, root)
    spoofed_w2 = w1_sig.replace("\u2014 w1 ", "\u2014 w2 ")
    from packages.btl_crypto.errors import CosignatureError

    with pytest.raises(CosignatureError) as q_exc:
        verify_witness_quorum(
            [w1_sig, spoofed_w2],
            {"w1": _pub_b64(w1_priv), "w2": _pub_b64(w2_priv)},
            LOG_ORIGIN,
            5,
            root,
            expected_body_time=ts,
            min_quorum=2,
        )
    assert q_exc.value.code == "WITNESS_QUORUM_NOT_MET"

    # Rogue witness returning 409 INCONSISTENT_TREE + forged /witness/v1/latest
    proof_calls = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/witness/v1/cosign":
            return httpx.Response(409, json={"error_code": "INCONSISTENT_TREE"})
        return httpx.Response(
            200,
            json={
                "witness_name": "w1",
                "origin": LOG_ORIGIN,
                "tree_size": 2,
                "root_hash_b64": base64.b64encode(b"\x22" * 32).decode("ascii"),
                "timestamp_unix": ts,
                "cosignature_line": "\u2014 w1 " + base64.b64encode(b"\x00" * 76).decode("ascii"),
            },
        )

    def _proof_fn(old: int, new: int) -> list[str]:
        proof_calls["count"] += 1
        return []

    client = HttpWitnessClient(
        witness_urls=["http://rogue-w1"],
        pinned_witness_pubkeys={"w1": _pub_b64(w1_priv)},
        operator_tokens={"http://rogue-w1": "tok"},
        transport=httpx.MockTransport(_handler),
    )
    res = client.request_cosign_with_proof_fn(
        checkpoint_text=cp_text,
        operator_sig_line=op_sig,
        tree_size=5,
        root_hash_b64=root_b64,
        consistency_proof=[],
        consistency_proof_fn=_proof_fn,
    )
    assert res == []
    assert proof_calls["count"] == 0, "Rogue unsigned latest head must not trigger proof compute!"


def test_monitor_505_pagination_late_rti_and_restart_persistence(tmp_path: Path) -> None:
    """Verify >500-leaf pagination (505 leaves) for COMP-09/COMP-10, RTI_responded_late vs
    RTI_overdue_30d, BACKFILL not falsely flagged backdated, COMP-10 restart persistence,
    and forged receipt ignored."""
    base_dt = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
    entries: list[dict[str, Any]] = []
    tree = MerkleTree()
    tampered_nonce = generate_nonce()
    tampered_doc = {"amount": 100}
    tampered_c = compute_commitment(tampered_doc, tampered_nonce)
    good_doc = {"amount": 50}

    for i in range(505):
        eid = f"evt-pg-{i}"
        subj = f"urn:btl:cert:pg-{i}"
        sub_cls = "NORMAL"
        etype = "gov.record.issued"
        dec_ts = _iso(base_dt)
        acc_ts = _iso(base_dt)
        extra: dict[str, Any] = {
            "record_type": "income_certificate",
            "record_commitment": tampered_c
            if i == 504
            else compute_commitment(good_doc, b"\x01" * 32),
            "record_version": 1,
            "previous_event_id": None,
        }
        if i == 0:
            # BACKFILL RTI received 40 days before accepted_at (no false backdated!)
            etype = "gov.rti.application.received"
            subj = "urn:btl:rti:bf-unanswered"
            sub_cls = "BACKFILL"
            dec_ts = _iso(base_dt - timedelta(days=40))
            extra = {
                "case_ref": subj,
                "case_commitment": "sha256:" + "a" * 64,
                "office_code": "RTI_01",
            }
        elif i == 1:
            etype = "gov.rti.application.received"
            subj = "urn:btl:rti:late-replied"
            extra = {
                "case_ref": subj,
                "case_commitment": "sha256:" + "b" * 64,
                "office_code": "RTI_01",
            }
        elif i == 2:
            etype = "gov.rti.response.issued"
            subj = "urn:btl:rti:late-replied"
            acc_ts = _iso(base_dt + timedelta(days=35))
            dec_ts = acc_ts
            extra = {
                "case_ref": subj,
                "previous_event_id": "evt-pg-1",
                "response_commitment": "sha256:" + "c" * 64,
                "response_version": 1,
            }
        env = {
            "specversion": "1.0",
            "id": eid,
            "source": "urn:btl:dept:d1",
            "type": etype,
            "subject": subj,
            "time": acc_ts,
            "datacontenttype": "application/json",
            "data": {
                "schema_version": "1.0",
                "issuer_id": "d1",
                "decision_time": dec_ts,
                "submission_time": acc_ts,
                "submission_class": sub_cls,
                "coverage_start_date": "2026-10-01",
                **extra,
            },
        }
        eb = canonicalize(env)
        tree.append(eb)
        entries.append(
            {
                "leaf_index": i,
                "event_id": eid,
                "source": "urn:btl:dept:d1",
                "event_type": etype,
                "submission_class": sub_cls,
                "accepted_at": acc_ts,
                "envelope_bytes_b64": base64.b64encode(eb).decode("ascii"),
            }
        )

    # Snapshot mirrors all 505 rows, with row 504 TAMPERED (on page 2!)
    snapshot_rows = [
        {
            "org_id": "d1",
            "record_ref": f"urn:btl:cert:pg-{i}",
            "version": 1,
            "domain": "certificate",
            "record_type": "income_certificate",
            "payload_json": json.dumps({"amount": 999999} if i == 504 else good_doc),
            "workflow_status": "Active",
            "nonce_b64": base64.b64encode(tampered_nonce if i == 504 else b"\x01" * 32).decode(
                "ascii"
            ),
            "parcel_raw": None,
            "created_at_utc": _iso(base_dt),
            "decision_time_utc": (
                _iso(base_dt - timedelta(days=40))
                if i == 0
                else (_iso(base_dt + timedelta(days=35)) if i == 2 else _iso(base_dt))
            ),
            "linked_event_id": f"evt-pg-{i}",
        }
        for i in range(505)
    ]

    op_priv = Ed25519PrivateKey.generate()
    w1_priv = Ed25519PrivateKey.generate()
    w2_priv = Ed25519PrivateKey.generate()
    cp_root_b64 = tree.root_b64()
    ts = int(base_dt.timestamp())
    c1 = sign_cosignature("w1", w1_priv, ts, LOG_ORIGIN, 505, tree.root())
    c2 = sign_cosignature("w2", w2_priv, ts, LOG_ORIGIN, 505, tree.root())
    state = {"size": 505, "root": cp_root_b64}

    def _mock_http(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/checkpoints/latest":
            return httpx.Response(
                200,
                json={
                    "tree_size": state["size"],
                    "root_hash_b64": state["root"],
                    "timestamp_unix": ts,
                    "checkpoint_text": "cp",
                    "cosignatures": [c1, c2],
                    "is_witnessed": True,
                },
            )
        if req.url.path == "/v1/entries":
            s = int(req.url.params["start"])
            e = int(req.url.params["end"])
            return httpx.Response(200, json={"entries": entries[s : e + 1]})
        if req.url.path == "/dept-export/v1/snapshot":
            return httpx.Response(200, json={"records": snapshot_rows})
        return httpx.Response(404)

    rm_db = tmp_path / "rm505.db"
    init_monitor_db(rm_db)
    rm = RecordMonitor(
        settings=RecordMonitorSettings(
            db_path=rm_db,
            btl_core_url="http://mock-core",
            dept_targets=[
                DeptExportTarget(
                    service_name="d1",
                    org_id="d1",
                    source_uri="urn:btl:dept:d1",
                    domain="certificate",
                    export_url="http://mock-dept/dept-export/v1/snapshot",
                    export_token="tok-rm",
                )
            ],
        ),
        clock_fn=lambda: base_dt + timedelta(days=40),
        transport=httpx.MockTransport(_mock_http),
    )
    rm.poll_once()
    codes = {a["alert_code"] for a in rm.store.list_alerts()}
    assert "tampered" in codes, "Leaf #504 on page 2 MUST be caught by COMP-09!"
    assert "RTI_overdue_30d" in codes
    assert "RTI_responded_late" in codes
    assert "backdated" not in codes, "BACKFILL RTI must not trigger false backdated alert!"

    # COMP-10 restart persistence + forged receipt ignored
    lm_db = tmp_path / "lm505.db"
    init_monitor_db(lm_db)
    fake_receipt_file = tmp_path / "forged.json"
    fake_receipt_file.write_text(
        json.dumps(
            [
                {
                    "log_id": LOG_ID,
                    "event_id": "evt-never-signed",
                    "event_hash_sha256": "0" * 64,
                    "accepted_at_utc": _iso(base_dt),
                    "inclusion_deadline_utc": _iso(base_dt + timedelta(seconds=60)),
                    "operator_key_id": OP_KEY_ID,
                    "signature_b64": base64.b64encode(b"\x99" * 64).decode("ascii"),
                }
            ]
        ),
        encoding="utf-8",
    )
    lm_cfg = LogMonitorSettings(
        db_path=lm_db,
        btl_core_url="http://mock-core",
        log_id=LOG_ID,
        log_origin=LOG_ORIGIN,
        pinned_operator_pubkey_b64=_pub_b64(op_priv),
        pinned_witness_pubkeys={"w1": _pub_b64(w1_priv), "w2": _pub_b64(w2_priv)},
        receipt_feed_path=fake_receipt_file,
    )
    lm1 = LogMonitor(
        settings=lm_cfg,
        clock_fn=lambda: base_dt + timedelta(seconds=120),
        transport=httpx.MockTransport(_mock_http),
    )
    lm1.poll_once()
    assert lm1.store.get_last_seen(LOG_ID) is not None
    assert "receipt_timeout_60s" not in {a["alert_code"] for a in lm1.store.list_alerts()}

    # Simulate rollback while COMP-10 was offline, then instantiate fresh LogMonitor
    state["size"] = 500
    lm2 = LogMonitor(
        settings=lm_cfg,
        clock_fn=lambda: base_dt + timedelta(seconds=180),
        transport=httpx.MockTransport(_mock_http),
    )
    lm2.poll_once()
    assert "inconsistent_tree" in {a["alert_code"] for a in lm2.store.list_alerts()}


def test_tb1_non_blocking_on_hung_tb2_and_lost_receipt_recovery(tmp_path: Path) -> None:
    """TB-1 issuance returns instantly even with a hung/unreachable TB-2 socket,
    and recovers cleanly without duplicate leaves after a lost-receipt retry."""
    # Bind a listening TCP socket that never responds (accepts and hangs)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    hung_port = srv.getsockname()[1]

    def _accept_and_hold() -> None:
        try:
            conn, _ = srv.accept()
            time.sleep(2.0)
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=_accept_and_hold, daemon=True)
    t.start()
    try:
        db_path = tmp_path / "rev.db"
        init_dept_db(db_path)
        role_paths: dict[str, Path] = {}
        for role in (
            "preparer",
            "approver",
            "service",
            "officer",
            "key_admin",
            "security_auth",
            "reviewer",
        ):
            role_paths[role] = _write_pem(tmp_path / f"{role}.pem", Ed25519PrivateKey.generate())
        hmac_path = tmp_path / "hmac.key"
        hmac_path.write_bytes(secrets.token_bytes(32))
        op_priv = Ed25519PrivateKey.generate()
        settings = DeptSettings(
            service_name="tb1-rev",
            org_id="mh-revenue-demo",
            source_uri="urn:btl:dept:mh-revenue-demo",
            domain="certificate",
            db_path=db_path,
            btl_core_url=f"http://127.0.0.1:{hung_port}",
            btl_bearer_token="tok-d",
            btl_timeout_sec=0.3,
            role_key_paths=role_paths,
            hmac_secret_path=hmac_path,
            holder_keys_dir=tmp_path / "holders",
            monitor_token_sha256=_sha256_hex("tok-rm"),
            pinned_operator_pubkey_b64=_pub_b64(op_priv),
            pinned_witness_pubkeys={},
        )
        store = DeptStore(db_path)
        adapter = OutboxAdapter(settings=settings, store=store)
        wf = DeptWorkflowService(settings=settings, store=store, adapter=adapter)

        t0 = time.monotonic()
        res = wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="inbox-hung-1",
            synthetic_claims={"amount_inr": 1000},
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"Issuance blocked on hung TB-2! elapsed={elapsed:.3f}s"
        assert res["state"] == "Pending"

        # Simulate lost-receipt retry recovery via idempotent 200 replay
        posted = {"n": 0}

        def _replay_transport(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/v1/events":
                posted["n"] += 1
                if posted["n"] == 1:
                    raise httpx.ReadTimeout("simulated lost receipt")
                return httpx.Response(
                    200,
                    json={
                        "status": "replayed",
                        "receipt": {
                            "log_id": LOG_ID,
                            "event_id": res["event_id"],
                            "event_hash_sha256": "0" * 64,
                            "accepted_at_utc": _iso(datetime.now(UTC)),
                            "inclusion_deadline_utc": _iso(
                                datetime.now(UTC) + timedelta(seconds=60)
                            ),
                            "operator_key_id": OP_KEY_ID,
                            "signature_b64": base64.b64encode(b"\x01" * 64).decode("ascii"),
                        },
                    },
                )
            return httpx.Response(202)

        adapter_retry = OutboxAdapter(
            settings=settings,
            store=store,
            transport=httpx.MockTransport(_replay_transport),
        )
        adapter_retry.poll_once(now_utc=datetime.now(UTC))
        item_after_timeout = store.get_outbox_item(res["event_id"])
        assert item_after_timeout is not None and item_after_timeout.state == "Retrying"

        adapter_retry.poll_once(now_utc=datetime.now(UTC) + timedelta(seconds=10))
        item_after_replay = store.get_outbox_item(res["event_id"])
        assert item_after_replay is not None and item_after_replay.state == "Submitted"
        assert item_after_replay.receipt_json is not None
    finally:
        srv.close()
        t.join(timeout=3.0)


@pytest.mark.anyio
async def test_unwitnessed_newer_checkpoint_does_not_mask_witnessed_proof(tmp_path: Path) -> None:
    """Leaf in witnessed checkpoint (size=1) stays 200 even after unwitnessed size=2 checkpoint."""
    env = _seed_two_orgs(tmp_path)
    keys = env["keys"]
    now = env["now"]

    class _ToggleWitness:
        def __init__(self) -> None:
            self.sign = True

        def request_cosign(
            self,
            checkpoint_text: str,
            operator_sig_line: str,
            tree_size: int,
            root_hash_b64: str,
            consistency_proof: list[str],
        ) -> list[str]:
            del checkpoint_text, operator_sig_line, consistency_proof
            if not self.sign:
                return []
            root = base64.b64decode(root_hash_b64)
            ts = int(time.time())
            return [
                sign_cosignature("w1", keys["w1"], ts, LOG_ORIGIN, tree_size, root),
                sign_cosignature("w2", keys["w2"], ts, LOG_ORIGIN, tree_size, root),
            ]

    w_toggle = _ToggleWitness()
    app = create_app(
        env["settings"],
        witness_client=w_toggle,
        enable_checkpoint_loop=False,
        clock=lambda: now,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            e1 = _make_base_env(
                event_id="evt-w-1",
                source="urn:btl:dept:org-a",
                event_type="gov.record.issued",
                subject="urn:btl:cert:w-1",
                issuer_id="org-a",
                dec_dt=now,
                extra={
                    "record_type": "income_certificate",
                    "record_commitment": "sha256:" + "1" * 64,
                    "record_version": 1,
                    "previous_event_id": None,
                },
            )
            r1 = await client.post(
                "/v1/events",
                headers={"Authorization": f"Bearer {env['tok_a']}"},
                content=_sign(
                    e1,
                    [
                        ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
            )
            assert r1.status_code == 202
            cp1 = app.state.publish_checkpoint_once()
            assert cp1 is not None and cp1.checkpoint.is_witnessed is True

            # Append leaf 2 while witnesses are down -> unwitnessed checkpoint size=2
            w_toggle.sign = False
            e2 = _make_base_env(
                event_id="evt-w-2",
                source="urn:btl:dept:org-a",
                event_type="gov.record.issued",
                subject="urn:btl:cert:w-2",
                issuer_id="org-a",
                dec_dt=now,
                extra={
                    "record_type": "income_certificate",
                    "record_commitment": "sha256:" + "2" * 64,
                    "record_version": 1,
                    "previous_event_id": None,
                },
            )
            r2 = await client.post(
                "/v1/events",
                headers={"Authorization": f"Bearer {env['tok_a']}"},
                content=_sign(
                    e2,
                    [
                        ("preparer", "org-a:preparer:v1", keys["a_prep"]),
                        ("approver", "org-a:approver:v1", keys["a_appr"]),
                    ],
                ),
            )
            assert r2.status_code == 202
            cp2 = app.state.publish_checkpoint_once()
            assert cp2 is not None and cp2.checkpoint.is_witnessed is False

            # Proof for leaf 1 MUST still return 200 anchored to witnessed size=1
            p1 = await client.get("/v1/proofs/evt-w-1")
            assert p1.status_code == 200
            assert p1.json()["checkpoint"]["tree_size"] == 1
            # Proof for leaf 2 MUST stay fail-closed 202 Retry-After: 5
            p2 = await client.get("/v1/proofs/evt-w-2")
            assert p2.status_code == 202
            assert p2.headers.get("retry-after") == "5"
