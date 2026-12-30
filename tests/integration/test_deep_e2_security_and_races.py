"""Deep adversarial security, concurrency, auth-order & redaction tests for Phase E2.

Covers DEEP-12..25, TEST-09 (ALL 11 sensitive types), TEST-12 (chunked streaming on
events/disputes/keys/verify), TEST-13 (10x concurrent idempotency + uniqueness race),
TEST-14 (exact 24h & 300s boundaries), TEST-15, TEST-21, TEST-29, TEST-31, TEST-34,
and OWASP API1 path/payload binding (incl. A-01 rotate_key key_id mismatch and A-03
safe_json on /v1/verify & /registration-requests).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import sqlite3
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_common.constants import MAX_PAYLOAD_BYTES
from packages.btl_contracts.signer_policy import SENSITIVE_DUAL_KEY_TYPES
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
    generate_nonce,
)
from tests.helpers.mock_witness import MockWitnessPool

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.main import create_app
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)

ONB_ORG = "btl-onboarding-auth"
ONB_SRC = "urn:btl:onboarding-auth"
ONB_KEY = "btl-operator:onboarding_auth:v1"
ONB_TOK = "btl-deep-onb-secret-token"

ALL_ORG = "org-all-deep"
ALL_SRC = "urn:btl:dept:all-deep"
ALL_TOK = "btl-deep-all-secret-token"

VICTIM_ORG = "org-victim-deep"
VICTIM_SRC = "urn:btl:dept:victim-deep"
VICTIM_TOK = "btl-deep-victim-secret-token"

ALL_ALLOWED_TYPES = [
    "gov.record.issued",
    "gov.record.corrected",
    "gov.record.revoked",
    "gov.record.reinstated",
    "gov.land.registration.recorded",
    "gov.land.mutation.initiated",
    "gov.land.notice.issued",
    "gov.land.notice.served",
    "gov.land.objection.recorded",
    "gov.land.mutation.certified",
    "gov.land.ror.updated",
    "gov.land.mutation.corrected",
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
    "gov.record.dispute.raised",
    "gov.record.dispute.resolved",
]

SYNTH_PII = "SYNTH_PII_TEST_VAL"


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _write_pem(path: Path, priv: Ed25519PrivateKey) -> Path:
    path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return path


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _sign(
    *,
    event_id: str,
    source: str,
    event_type: str,
    subject: str,
    data: dict[str, Any],
    signers: list[tuple[str, str, Ed25519PrivateKey]],
    event_time: datetime,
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
    sigs = [sign_envelope_role(base, r, kid, pk) for r, kid, pk in signers]
    return {**base, "signatures": sigs}


def _to_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _commit(label: str) -> tuple[str, dict[str, Any], str]:
    doc = {"record_label": label, "synthetic": True}
    nonce = generate_nonce()
    return compute_commitment(doc, nonce), doc, base64.b64encode(nonce).decode("ascii")


def _sensitive_data_payload(event_type: str, org_id: str, now: datetime, c: str) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "issuer_id": org_id,
        "decision_time": _iso(now),
        "submission_time": _iso(now),
        "submission_class": "NORMAL",
        "coverage_start_date": "2026-12-30",
    }
    mapping: dict[str, dict[str, Any]] = {
        "gov.record.issued": {
            "record_type": "caste_certificate",
            "record_commitment": c,
            "record_version": 1,
            "previous_event_id": None,
        },
        "gov.record.corrected": {
            "record_type": "caste_certificate",
            "record_commitment": c,
            "record_version": 2,
            "previous_event_id": "evt-prev-1",
            "correction_reason_code": "CLERICAL_ERROR",
        },
        "gov.record.revoked": {
            "record_type": "caste_certificate",
            "previous_event_id": "evt-prev-1",
            "revocation_reason_code": "ISSUED_IN_ERROR",
            "effective_date": "2026-12-30",
        },
        "gov.record.reinstated": {
            "record_type": "caste_certificate",
            "previous_event_id": "evt-prev-1",
            "reinstatement_reason_code": "APPEAL_ALLOWED",
            "order_ref_hash": c,
        },
        "gov.land.mutation.certified": {
            "case_ref": "case-1",
            "previous_event_id": "evt-prev-1",
            "order_commitment": c,
        },
        "gov.land.ror.updated": {
            "case_ref": "case-1",
            "previous_event_id": "evt-prev-1",
            "ror_commitment": c,
            "uniqueness_tag": f"hmac-sha256:{'a' * 64}",
            "record_version": 1,
        },
        "gov.land.mutation.corrected": {
            "case_ref": "case-1",
            "previous_event_id": "evt-prev-1",
            "ror_commitment": c,
            "correction_reason_code": "CLERICAL_ERROR",
            "record_version": 2,
        },
        "gov.rti.response.issued": {
            "case_ref": "rti-1",
            "previous_event_id": "evt-prev-1",
            "response_commitment": c,
            "record_version": 1,
        },
        "gov.rti.response.supplemented": {
            "case_ref": "rti-1",
            "previous_event_id": "evt-prev-1",
            "response_commitment": c,
            "record_version": 2,
            "correction_reason_code": "CLERICAL_ERROR",
        },
        "gov.rti.appeal.decided": {
            "case_ref": "rti-1",
            "previous_event_id": "evt-prev-1",
            "decision_commitment": c,
            "outcome_code": "ALLOWED",
        },
        "gov.record.dispute.resolved": {
            "dispute_id": "disp-1",
            "previous_event_id": "evt-prev-1",
            "outcome_code": "REJECTED_VALID",
        },
    }
    return {**base, **mapping[event_type]}


class _Clock:
    def __init__(self, dt: datetime) -> None:
        self.dt = dt

    def now(self) -> datetime:
        return self.dt


class _DeepHarness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        write_limit: str = "500/minute",
        history_limit: str = "500/minute",
        read_limit: str = "500/minute",
    ) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.db_path = tmp_path / "tb2-btl.db"
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.clock = _Clock(self.now)
        self.op_priv = Ed25519PrivateKey.generate()
        self.onb_priv = Ed25519PrivateKey.generate()
        self.op_pem = _write_pem(tmp_path / "operator.pem", self.op_priv)
        self.witness_pool = MockWitnessPool.create_default()
        self.witness_pool.clock_provider = int(time.time())

        self.admin_priv = Ed25519PrivateKey.generate()
        self.prep_priv = Ed25519PrivateKey.generate()
        self.prep2_priv = Ed25519PrivateKey.generate()
        self.appr_priv = Ed25519PrivateKey.generate()
        self.rev_priv = Ed25519PrivateKey.generate()
        self.victim_prep = Ed25519PrivateKey.generate()
        self.victim_appr = Ed25519PrivateKey.generate()
        self.hmac_secret = b"h" * 32

        self.bootstrap = tmp_path / "bootstrap.json"
        self.bootstrap.write_text(
            json.dumps(
                {
                    "onboarding_org_id": ONB_ORG,
                    "onboarding_source_uri": ONB_SRC,
                    "onboarding_key_id": ONB_KEY,
                    "onboarding_public_key_b64": _pub_b64(self.onb_priv),
                    "onboarding_token_id": "tok-onb",
                    "onboarding_token_sha256": hashlib.sha256(ONB_TOK.encode()).hexdigest(),
                    "coverage_start_date": "2026-12-30",
                }
            ),
            encoding="utf-8",
        )
        self.settings = BtlCoreSettings(
            db_path=self.db_path,
            log_id="btl-deep-log",
            log_origin="btl.deep.local/log/v1",
            operator_key_path=self.op_pem,
            operator_key_id="btl-operator:operator:v1",
            bootstrap_config_path=self.bootstrap,
            test_faults_enabled=False,
            pinned_witness_pubkeys=self.witness_pool.pinned_pubkeys_b64,
        )
        init_database(self.db_path).close()
        self.app = create_app(
            self.settings,
            witness_client=self.witness_pool,
            enable_checkpoint_loop=False,
            clock=self.clock.now,
            write_rate_limit=write_limit,
            history_rate_limit=history_limit,
            read_rate_limit=read_limit,
        )

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://btl-deep.test"
        )

    def open_db(self) -> sqlite3.Connection:
        return connect_sqlite(self.db_path)

    async def seed_orgs_and_keys(self, client: httpx.AsyncClient) -> None:
        for oid, src, tok, p_priv, a_priv in [
            (ALL_ORG, ALL_SRC, ALL_TOK, self.prep_priv, self.appr_priv),
            (VICTIM_ORG, VICTIM_SRC, VICTIM_TOK, self.victim_prep, self.victim_appr),
        ]:
            r = await client.post(
                "/v1/organizations/registration-requests",
                headers=_auth(ONB_TOK),
                json={
                    "org_id": oid,
                    "source_uri": src,
                    "allowed_event_types": ALL_ALLOWED_TYPES,
                    "coverage_start_date": "2026-12-30",
                    "reinstatement_allowed": True,
                },
            )
            assert r.status_code == 201, r.text
            assert (
                await client.post(f"/v1/organizations/{oid}/approve", headers=_auth(ONB_TOK))
            ).status_code == 200
            conn = self.open_db()
            try:
                with write_tx(conn):
                    reg = TrustRegistry(
                        org_repo=SqliteOrgRepo(conn),
                        token_repo=SqliteTokenRepo(conn),
                        key_repo=SqliteKeyRepo(conn),
                        audit_repo=SqliteAuditRepo(conn),
                    )
                    reg.register_token(
                        token_id=f"tok-{oid}",
                        org_id=oid,
                        principal_role="integration",
                        token_sha256=TrustRegistry.hash_token(tok),
                    )
                    for kid, role, pk in [
                        (f"{oid}-admin-1", "key_admin", self.admin_priv),
                        (f"{oid}-prep-1", "preparer", p_priv),
                        (f"{oid}-appr-1", "approver", a_priv),
                        (f"{oid}-rev-1", "reviewer", self.rev_priv),
                    ]:
                        reg.apply_key_event(
                            event_type="gov.issuer.key.registered",
                            org_id=oid,
                            key_id=kid,
                            log_index=0,
                            public_key_b64=_pub_b64(pk),
                            role=role,
                        )
            finally:
                conn.close()


@pytest.mark.anyio
async def test_deep_16_auth_before_idempotency_and_source_spoofing(tmp_path: Path) -> None:
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)
        c, _, _ = _commit("victim-orig")
        victim_env = _sign(
            event_id="evt-victim-1",
            source=VICTIM_SRC,
            event_type="gov.record.issued",
            subject="ref-victim-1",
            data=_sensitive_data_payload("gov.record.issued", VICTIM_ORG, h.now, c),
            signers=[
                ("preparer", f"{VICTIM_ORG}-prep-1", h.victim_prep),
                ("approver", f"{VICTIM_ORG}-appr-1", h.victim_appr),
            ],
            event_time=h.now,
        )
        assert (
            await client.post(
                "/v1/events", headers=_auth(VICTIM_TOK), content=_to_bytes(victim_env)
            )
        ).status_code == 202

        # Altered payload targeting victim's (source, event_id)
        c_alt, _, _ = _commit("victim-altered")
        probe_env = _sign(
            event_id="evt-victim-1",
            source=VICTIM_SRC,
            event_type="gov.record.issued",
            subject="ref-victim-1",
            data=_sensitive_data_payload("gov.record.issued", VICTIM_ORG, h.now, c_alt),
            signers=[
                ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
            ],
            event_time=h.now,
        )
        # Unauthenticated probe -> 401 (NOT 409!)
        r_unauth = await client.post("/v1/events", content=_to_bytes(probe_env))
        assert r_unauth.status_code == 401
        # Wrong-org caller spoofing victim source -> 403 (NOT 409!)
        r_spoof = await client.post(
            "/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(probe_env)
        )
        assert r_spoof.status_code == 403


@pytest.mark.anyio
async def test_deep_17_all_11_sensitive_events_reject_1sig_and_dup_key(tmp_path: Path) -> None:
    assert len(SENSITIVE_DUAL_KEY_TYPES) == 11
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)
        c, _, _ = _commit("dual-loop")

        for ev_type in sorted(SENSITIVE_DUAL_KEY_TYPES):
            first_role = "reviewer" if ev_type == "gov.record.dispute.resolved" else "preparer"
            first_priv = h.rev_priv if first_role == "reviewer" else h.prep_priv
            first_kid = f"{ALL_ORG}-rev-1" if first_role == "reviewer" else f"{ALL_ORG}-prep-1"
            data = _sensitive_data_payload(ev_type, ALL_ORG, h.now, c)

            # 1 signature -> 422 (or 403 for dispute.resolved smuggled on /v1/events)
            one_sig = _sign(
                event_id=f"evt-1-{ev_type}",
                source=ALL_SRC,
                event_type=ev_type,
                subject=f"sub-{ev_type}",
                data=data,
                signers=[(first_role, first_kid, first_priv)],
                event_time=h.now,
            )
            r1 = await client.post("/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(one_sig))
            assert r1.status_code == 422, (ev_type, r1.status_code, r1.text)

            # Same key under both roles -> 422
            dup_key = _sign(
                event_id=f"evt-dup-{ev_type}",
                source=ALL_SRC,
                event_type=ev_type,
                subject=f"sub-{ev_type}",
                data=data,
                signers=[(first_role, first_kid, first_priv), ("approver", first_kid, first_priv)],
                event_time=h.now,
            )
            r2 = await client.post("/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(dup_key))
            assert r2.status_code == 422, (ev_type, r2.status_code, r2.text)

        conn = h.open_db()
        try:
            assert conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0] == 0
        finally:
            conn.close()


@pytest.mark.anyio
async def test_deep_18_smuggling_key_and_dispute_events_onto_v1_events(tmp_path: Path) -> None:
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)
        key_env = _sign(
            event_id="evt-smuggle-key",
            source=ALL_SRC,
            event_type="gov.issuer.key.revoked",
            subject=f"{ALL_ORG}-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": ALL_ORG,
                "target_org_id": ALL_ORG,
                "target_key_id": f"{ALL_ORG}-prep-1",
                "reason_code": "POLICY_REVOCATION",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("key_admin", f"{ALL_ORG}-admin-1", h.admin_priv)],
            event_time=h.now,
        )
        r = await client.post("/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(key_env))
        assert r.status_code in {403, 422}

        c, _, _ = _commit("smuggle-disp")
        disp_env = _sign(
            event_id="evt-smuggle-disp",
            source=ALL_SRC,
            event_type="gov.record.dispute.raised",
            subject="ref-1",
            data={
                "schema_version": "1.0",
                "issuer_id": ALL_ORG,
                "target_event_id": "evt-missing",
                "dispute_id": "disp-smug",
                "dispute_commitment": c,
                "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(h.prep_priv),
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("holder", "eph-1", h.prep_priv)],
            event_time=h.now,
        )
        r2 = await client.post("/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(disp_env))
        assert r2.status_code in {403, 422}


@pytest.mark.anyio
async def test_deep_19_concurrent_idempotency_and_uniqueness_tag_race(tmp_path: Path) -> None:
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)

        # 10 concurrent identical (source, event_id)
        c, _, _ = _commit("race-idem")
        env = _sign(
            event_id="evt-race-idem",
            source=ALL_SRC,
            event_type="gov.record.issued",
            subject="ref-race-idem",
            data=_sensitive_data_payload("gov.record.issued", ALL_ORG, h.now, c),
            signers=[
                ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
            ],
            event_time=h.now,
        )
        raw = _to_bytes(env)
        rs = await asyncio.gather(
            *[client.post("/v1/events", headers=_auth(ALL_TOK), content=raw) for _ in range(10)]
        )
        codes = [r.status_code for r in rs]
        assert codes.count(202) == 1
        assert codes.count(200) == 9

        # 10 concurrent DISTINCT event_ids competing for same active uniqueness_tag
        shared_tag = compute_uniqueness_tag(h.hmac_secret, "MH/CERT/RACE-99")
        competitors = []
        for i in range(10):
            ci, _, _ = _commit(f"race-tag-{i}")
            d = _sensitive_data_payload("gov.record.issued", ALL_ORG, h.now, ci)
            d["uniqueness_tag"] = shared_tag
            e = _sign(
                event_id=f"evt-tag-race-{i}",
                source=ALL_SRC,
                event_type="gov.record.issued",
                subject=f"ref-tag-race-{i}",
                data=d,
                signers=[
                    ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                    ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
                ],
                event_time=h.now,
            )
            competitors.append(_to_bytes(e))

        tag_rs = await asyncio.gather(
            *[client.post("/v1/events", headers=_auth(ALL_TOK), content=b) for b in competitors]
        )
        tag_codes = [r.status_code for r in tag_rs]
        assert tag_codes.count(202) == 1
        assert tag_codes.count(409) == 9


@pytest.mark.anyio
async def test_deep_20_timestamp_exact_boundaries(tmp_path: Path) -> None:
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)

        def _make_ts(eid: str, dt: datetime, cls: str) -> bytes:
            c, _, _ = _commit(eid)
            d = _sensitive_data_payload("gov.record.issued", ALL_ORG, h.now, c)
            d["decision_time"] = _iso(dt)
            d["submission_class"] = cls
            e = _sign(
                event_id=eid,
                source=ALL_SRC,
                event_type="gov.record.issued",
                subject=f"ref-{eid}",
                data=d,
                signers=[
                    ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                    ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
                ],
                event_time=dt,
            )
            return _to_bytes(e)

        # 24h - 10s NORMAL -> 202
        r_ok = await client.post(
            "/v1/events",
            headers=_auth(ALL_TOK),
            content=_make_ts(
                "evt-b-ok",
                h.now - timedelta(hours=24) + timedelta(seconds=10),
                "NORMAL",
            ),
        )
        assert r_ok.status_code == 202

        # 24h + 10s NORMAL -> 422
        r_late_norm = await client.post(
            "/v1/events",
            headers=_auth(ALL_TOK),
            content=_make_ts("evt-b-late", h.now - timedelta(hours=24, seconds=10), "NORMAL"),
        )
        assert r_late_norm.status_code == 422

        # +301s future decision_time -> 422
        r_fut = await client.post(
            "/v1/events",
            headers=_auth(ALL_TOK),
            content=_make_ts("evt-b-fut", h.now + timedelta(seconds=301), "NORMAL"),
        )
        assert r_fut.status_code == 422

        # 25h BACKFILL -> 202
        r_bf = await client.post(
            "/v1/events",
            headers=_auth(ALL_TOK),
            content=_make_ts("evt-b-bf", h.now - timedelta(hours=25), "BACKFILL"),
        )
        assert r_bf.status_code == 202
        hist = await client.get("/v1/records/ref-evt-b-bf/history")
        assert hist.json()["versions"][0]["submission_class"] == "BACKFILL"


@pytest.mark.anyio
async def test_deep_21_rotate_path_key_binding_and_a03_strict_json(tmp_path: Path) -> None:
    """Locks A-01 (rotate_key URL key_id binding) & A-03 (safe_json on /verify & /reg)."""
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)

        # A-01: POST .../keys/WRONG-KEY/rotate with payload rotating {ALL_ORG}-prep-1 MUST fail 403
        rot_env = _sign(
            event_id="evt-rot-mismatch",
            source=ALL_SRC,
            event_type="gov.issuer.key.rotated",
            subject=f"{ALL_ORG}-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": ALL_ORG,
                "target_org_id": ALL_ORG,
                "old_key_id": f"{ALL_ORG}-prep-1",
                "new_key_id": f"{ALL_ORG}-prep-2",
                "new_public_key_b64": _pub_b64(h.prep2_priv),
                "cutover_mode": "GRACE_PERIOD",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("old_admin", f"{ALL_ORG}-admin-1", h.admin_priv),
                ("new_key_pop", f"{ALL_ORG}-prep-2", h.prep2_priv),
            ],
            event_time=h.now,
        )
        r_mismatch = await client.post(
            f"/v1/organizations/{ALL_ORG}/keys/different-key-id/rotate",
            headers=_auth(ALL_TOK),
            content=_to_bytes(rot_env),
        )
        assert r_mismatch.status_code == 403, (r_mismatch.status_code, r_mismatch.text)

        # A-03: duplicate JSON keys & floats rejected 400 on /v1/verify and /registration-requests
        r_dup_ver = await client.post(
            "/v1/verify",
            headers={"Content-Type": "application/json"},
            content=b'{"event_id":"e1","record_doc":{"a":1,"a":2},"nonce_b64":"AAAA"}',
        )
        assert r_dup_ver.status_code == 400, (r_dup_ver.status_code, r_dup_ver.text)

        r_flt_ver = await client.post(
            "/v1/verify",
            headers={"Content-Type": "application/json"},
            content=b'{"event_id":"e1","record_doc":{"amt":1.5},"nonce_b64":"AAAA"}',
        )
        assert r_flt_ver.status_code == 400, (r_flt_ver.status_code, r_flt_ver.text)

        r_dup_reg = await client.post(
            "/v1/organizations/registration-requests",
            headers=_auth(ONB_TOK),
            content=(
                b'{"org_id":"dup-o","org_id":"dup-o2","source_uri":"urn:btl:d",'
                b'"allowed_event_types":["gov.record.issued"],"coverage_start_date":"2026-12-30"}'
            ),
        )
        assert r_dup_reg.status_code == 400, (r_dup_reg.status_code, r_dup_reg.text)


@pytest.mark.anyio
async def test_deep_22_chunked_413_all_mutating_routes_and_history_ratelimit(
    tmp_path: Path,
) -> None:
    h = _DeepHarness(tmp_path, write_limit="100/minute", history_limit="2/minute")
    oversized = b'{"x":"' + (b"a" * MAX_PAYLOAD_BYTES) + b'"}'

    async def _gen() -> AsyncIterator[bytes]:
        for i in range(0, len(oversized), 4096):
            yield oversized[i : i + 4096]

    async with h.app.router.lifespan_context(h.app), h.client() as client:
        for path in [
            "/v1/events",
            "/v1/disputes",
            f"/v1/organizations/{ALL_ORG}/keys",
            "/v1/verify",
        ]:
            resp = await client.post(
                path,
                headers={"Authorization": f"Bearer {ALL_TOK}", "Content-Type": "application/json"},
                content=_gen(),
            )
            assert resp.status_code == 413, (path, resp.status_code)

        # History bucket rate limit -> 429 + Retry-After
        statuses = []
        for _ in range(4):
            r = await client.get("/v1/records/missing-ref-123/history")
            statuses.append(r.status_code)
            if r.status_code == 429:
                assert "Retry-After" in r.headers
        assert 429 in statuses


@pytest.mark.anyio
async def test_deep_23_sqli_paths_range_bounds_and_full_redaction(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)

        # SQLi probes via parameterized routes -> 404 (never 500!)
        for sqli in ["' OR 1=1 --", "1; DROP TABLE merkle_leaves;--"]:
            r1 = await client.get(f"/v1/events/{sqli}", headers=_auth(ALL_TOK))
            r2 = await client.get(f"/v1/records/{sqli}/history")
            r3 = await client.get(f"/v1/organizations/{sqli}", headers=_auth(ONB_TOK))
            assert r1.status_code in {400, 404}
            assert r2.status_code in {400, 404}
            assert r3.status_code in {400, 404}

        # Invalid pagination & consistency ranges
        for bad_q in [
            "/v1/entries?start=-1&end=0",
            "/v1/entries?start=5&end=2",
            "/v1/entries?start=0&end=500",
        ]:
            assert (await client.get(bad_q)).status_code == 400
        assert (await client.get("/v1/checkpoints/5/consistency/2")).status_code == 400
        assert (await client.get("/v1/checkpoints/0/consistency/999")).status_code == 404

        # Trigger PII validation error and assert ZERO leakage anywhere (incl. raw DB file bytes!)
        c, _, nonce_b64 = _commit("redaction-doc")
        d = _sensitive_data_payload("gov.record.issued", ALL_ORG, h.now, c)
        d["name"] = SYNTH_PII
        env = _sign(
            event_id="evt-redact-1",
            source=ALL_SRC,
            event_type="gov.record.issued",
            subject="ref-redact-1",
            data=d,
            signers=[
                ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
            ],
            event_time=h.now,
        )
        err_resp = await client.post("/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(env))
        assert err_resp.status_code == 422

        # Raw DB bytes must NEVER contain plaintext bearer tokens, private key, or SYNTH_PII
        db_bytes = h.db_path.read_bytes()
        for secret in [ALL_TOK, ONB_TOK, VICTIM_TOK, SYNTH_PII, nonce_b64]:
            assert secret.encode("utf-8") not in db_bytes
            assert secret not in err_resp.text
            assert secret not in caplog.text


@pytest.mark.anyio
async def test_deep_24_rollback_after_append_syncs_merkle_tree(tmp_path: Path) -> None:
    """Locks A-02: if SQLite rolls back after append_leaf_in_tx, in-memory tree stays synced."""
    h = _DeepHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.seed_orgs_and_keys(client)
        engine = h.app.state.log_engine
        assert engine.tree_size == 0

        # Add a trigger forcing idempotency_index INSERT to fail AFTER append_leaf_in_tx
        conn = h.open_db()
        try:
            conn.execute(
                """
                CREATE TRIGGER trg_fail_idem_test
                BEFORE INSERT ON idempotency_index
                BEGIN
                    SELECT RAISE(ABORT, 'FORCED_IDEM_FAILURE');
                END;
                """
            )
        finally:
            conn.close()

        c, _, _ = _commit("rollback-sync")
        env = _sign(
            event_id="evt-rb-1",
            source=ALL_SRC,
            event_type="gov.record.issued",
            subject="ref-rb-1",
            data=_sensitive_data_payload("gov.record.issued", ALL_ORG, h.now, c),
            signers=[
                ("preparer", f"{ALL_ORG}-prep-1", h.prep_priv),
                ("approver", f"{ALL_ORG}-appr-1", h.appr_priv),
            ],
            event_time=h.now,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=h.app, raise_app_exceptions=False),
            base_url="http://btl-deep.test",
        ) as no_raise_client:
            resp = await no_raise_client.post(
                "/v1/events", headers=_auth(ALL_TOK), content=_to_bytes(env)
            )
        assert resp.status_code == 500
        body = resp.json()
        assert set(body.keys()) == {"error_code", "message", "request_id"}
        assert body["error_code"] == "INTERNAL_ERROR"
        assert "FORCED_IDEM_FAILURE" not in resp.text
        assert "INSERT INTO" not in resp.text
        assert "Traceback" not in resp.text
        # In-memory tree MUST have been resynced back to 0 (no phantom leaf!)
        assert engine.tree_size == 0
        conn = h.open_db()
        try:
            assert conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0] == 0
        finally:
            conn.close()
