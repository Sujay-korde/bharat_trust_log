"""Phase E2.3 HTTP/OpenAPI 3.1 integration, security, and redaction exit-gate tests.

Exercises the full FastAPI ASGI stack (streaming body-size cap, slowapi rate
limiting, redacted error handlers, 5s checkpoint loop, and all 17 /v1/* routes
plus /approve, /healthz, /readyz) over real SQLite WAL files, real Ed25519 keys,
real RFC 9162 Merkle trees, and real C2SP v1.1.0 witness cosignatures.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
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
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import compute_commitment, generate_nonce
from packages.btl_crypto.merkle import MerkleTree
from tests.helpers.mock_witness import MockWitnessPool

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.log_engine import NON_LEGAL_DISCLAIMER
from btl_core.main import create_app
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)

ONBOARDING_ORG_ID = "btl-onboarding-auth"
ONBOARDING_SOURCE = "urn:btl:onboarding-auth"
ONBOARDING_KEY_ID = "btl-operator:onboarding_auth:v1"
ONBOARDING_TOKEN = "btl-synthetic-onboarding-token-e23"

MH_ORG_ID = "org-mh-rev"
MH_SOURCE = "urn:btl:dept:mh-revenue"
MH_TOKEN = "btl-synthetic-mh-rev-token-e23"
MH_REVOKED_TOKEN = "btl-synthetic-mh-rev-revoked-token-e23"

OTHER_ORG_ID = "org-other-land"
OTHER_SOURCE = "urn:btl:dept:other-land"
OTHER_TOKEN = "btl-synthetic-other-land-token-e23"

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
    "gov.land.ror.updated",
    "gov.issuer.key.registered",
]


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _write_priv_pem(path: Path, priv: Ed25519PrivateKey) -> Path:
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return path


def _make_signed_envelope(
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
    sigs = [
        sign_envelope_role(base, role=role, key_id=key_id, private_key=priv)
        for role, key_id, priv in signers
    ]
    return {**base, "signatures": sigs}


def _to_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _commitment_for(label: str) -> tuple[str, dict[str, Any], bytes, str]:
    doc = {"certificate_id": label, "synthetic": True}
    nonce = generate_nonce()
    commitment = compute_commitment(doc, nonce)
    return commitment, doc, nonce, base64.b64encode(nonce).decode("ascii")


class _Clock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def now(self) -> datetime:
        return self.current


class _HttpHarness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        write_rate_limit: str = "200/minute",
        history_rate_limit: str = "200/minute",
        read_rate_limit: str = "400/minute",
        enable_checkpoint_loop: bool = False,
        checkpoint_interval_sec: int = 5,
    ) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.tmp_path = tmp_path
        self.db_path = tmp_path / "btl_core.db"
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.clock = _Clock(self.now)

        self.operator_priv = Ed25519PrivateKey.generate()
        self.onboarding_priv = Ed25519PrivateKey.generate()
        self.operator_key_path = _write_priv_pem(tmp_path / "operator.pem", self.operator_priv)

        self.witness_pool = MockWitnessPool.create_default()
        self.witness_pool.clock_provider = int(time.time())

        self.mh_admin_priv = Ed25519PrivateKey.generate()
        self.mh_prep_priv = Ed25519PrivateKey.generate()
        self.mh_prep2_priv = Ed25519PrivateKey.generate()
        self.mh_appr_priv = Ed25519PrivateKey.generate()
        self.mh_rev_priv = Ed25519PrivateKey.generate()
        self.mh_rev_appr_priv = Ed25519PrivateKey.generate()
        self.other_prep_priv = Ed25519PrivateKey.generate()
        self.holder_priv = Ed25519PrivateKey.generate()
        self.holder_bindings: dict[str, str] = {}

        self.bootstrap_path = tmp_path / "bootstrap.json"
        self.bootstrap_path.write_text(
            json.dumps(
                {
                    "onboarding_org_id": ONBOARDING_ORG_ID,
                    "onboarding_source_uri": ONBOARDING_SOURCE,
                    "onboarding_key_id": ONBOARDING_KEY_ID,
                    "onboarding_public_key_b64": _pub_b64(self.onboarding_priv),
                    "onboarding_token_id": "tok-onboarding-genesis",
                    "onboarding_token_sha256": hashlib.sha256(
                        ONBOARDING_TOKEN.encode("utf-8")
                    ).hexdigest(),
                    "coverage_start_date": "2026-12-30",
                }
            ),
            encoding="utf-8",
        )

        self.settings = BtlCoreSettings(
            db_path=self.db_path,
            log_id="btl-demo-log-v1",
            log_origin="btl.demo.local/log/v1",
            operator_key_path=self.operator_key_path,
            operator_key_id="btl-operator:operator:v1",
            bootstrap_config_path=self.bootstrap_path,
            test_faults_enabled=False,
            pinned_witness_pubkeys=self.witness_pool.pinned_pubkeys_b64,
            checkpoint_interval_sec=checkpoint_interval_sec,
        )

        self.captured_error_bodies: list[str] = []
        self.known_secrets: list[str] = [
            ONBOARDING_TOKEN,
            MH_TOKEN,
            MH_REVOKED_TOKEN,
            OTHER_TOKEN,
            self.operator_key_path.read_text(encoding="utf-8"),
        ]

        # Ensure DB schema initialized for test helper seeding
        conn = init_database(self.db_path)
        conn.close()

        self.app = create_app(
            self.settings,
            witness_client=self.witness_pool,
            enable_checkpoint_loop=enable_checkpoint_loop,
            clock=self.clock.now,
            holder_key_resolver=lambda eid: self.holder_bindings.get(eid),
            write_rate_limit=write_rate_limit,
            history_rate_limit=history_rate_limit,
            read_rate_limit=read_rate_limit,
        )

    def client(self) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.app)
        return httpx.AsyncClient(transport=transport, base_url="http://btl-core.test")

    def open_db(self) -> sqlite3.Connection:
        return connect_sqlite(self.db_path)

    def seed_token(
        self,
        *,
        token_id: str,
        org_id: str,
        role: str,
        raw_token: str,
        revoked: bool = False,
    ) -> None:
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
                    token_id=token_id,
                    org_id=org_id,
                    principal_role=role,
                    token_sha256=TrustRegistry.hash_token(raw_token),
                )
                if revoked:
                    reg.revoke_token(token_id)
        finally:
            conn.close()

    def seed_org_key_direct(
        self,
        *,
        org_id: str,
        key_id: str,
        priv: Ed25519PrivateKey,
        role: str,
        log_index: int = 0,
    ) -> None:
        conn = self.open_db()
        try:
            with write_tx(conn):
                reg = TrustRegistry(
                    org_repo=SqliteOrgRepo(conn),
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=SqliteKeyRepo(conn),
                    audit_repo=SqliteAuditRepo(conn),
                )
                reg.apply_key_event(
                    event_type="gov.issuer.key.registered",
                    org_id=org_id,
                    key_id=key_id,
                    log_index=log_index,
                    public_key_b64=_pub_b64(priv),
                    role=role,
                )
        finally:
            conn.close()

    def publish_checkpoint_sync(self) -> Any:
        self.witness_pool.clock_provider = int(time.time())
        return self.app.state.publish_checkpoint_once()

    async def onboard_and_activate_mh(self, client: httpx.AsyncClient) -> None:
        r = await client.post(
            "/v1/organizations/registration-requests",
            headers=_auth(ONBOARDING_TOKEN),
            json={
                "org_id": MH_ORG_ID,
                "source_uri": MH_SOURCE,
                "allowed_event_types": CERT_EVENT_TYPES,
                "coverage_start_date": "2026-12-30",
                "reinstatement_allowed": True,
            },
        )
        assert r.status_code == 201, r.text
        r = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/approve",
            headers=_auth(ONBOARDING_TOKEN),
        )
        assert r.status_code == 200, r.text
        self.seed_token(token_id="tok-mh", org_id=MH_ORG_ID, role="integration", raw_token=MH_TOKEN)
        self.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-admin-1", priv=self.mh_admin_priv, role="key_admin"
        )
        self.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-prep-1", priv=self.mh_prep_priv, role="preparer"
        )
        self.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-appr-1", priv=self.mh_appr_priv, role="approver"
        )

    def assert_redacted_error(
        self,
        resp: httpx.Response,
        *,
        forbidden: list[str] | None = None,
    ) -> dict[str, Any]:
        body = resp.json()
        self.captured_error_bodies.append(resp.text)
        assert set(body.keys()) == {"error_code", "message", "request_id"}
        assert isinstance(body["error_code"], str) and body["error_code"]
        assert isinstance(body["message"], str) and body["message"]
        assert isinstance(body["request_id"], str) and len(body["request_id"]) >= 8
        assert "Traceback" not in resp.text
        for secret in self.known_secrets:
            assert secret not in resp.text
        for item in forbidden or []:
            assert item not in resp.text
        return body

    def assert_db_privacy_clean(self, forbidden_literals: list[str]) -> None:
        conn = self.open_db()
        try:
            audit_rows = conn.execute("SELECT * FROM security_audit_logs;").fetchall()
            leaf_rows = conn.execute("SELECT envelope_bytes FROM merkle_leaves;").fetchall()
            audit_blob = " ".join(str(tuple(r)) for r in audit_rows)
            leaf_blob = " ".join(bytes(r[0]).decode("utf-8", errors="ignore") for r in leaf_rows)
            for secret in [*self.known_secrets, *forbidden_literals]:
                assert secret not in audit_blob, f"Leaked secret in audit_logs: {secret[:8]}..."
                assert secret not in leaf_blob, f"Leaked secret in merkle_leaves: {secret[:8]}..."
        finally:
            conn.close()


def _issue_cert_env(
    h: _HttpHarness,
    *,
    event_id: str,
    record_ref: str,
    commitment: str,
    decision_time: datetime | None = None,
    submission_class: str = "NORMAL",
    signers: list[tuple[str, str, Ed25519PrivateKey]] | None = None,
    uniqueness_tag: str | None = None,
) -> dict[str, Any]:
    dt = decision_time or h.now
    data: dict[str, Any] = {
        "schema_version": "1.0",
        "issuer_id": MH_ORG_ID,
        "decision_time": _iso(dt),
        "submission_time": _iso(h.now),
        "submission_class": submission_class,
        "coverage_start_date": "2026-12-30",
        "record_type": "caste_certificate",
        "record_commitment": commitment,
        "record_version": 1,
        "previous_event_id": None,
    }
    if uniqueness_tag is not None:
        data["uniqueness_tag"] = uniqueness_tag
    return _make_signed_envelope(
        event_id=event_id,
        source=MH_SOURCE,
        event_type="gov.record.issued",
        subject=record_ref,
        data=data,
        signers=signers
        or [
            ("preparer", "mh-prep-1", h.mh_prep_priv),
            ("approver", "mh-appr-1", h.mh_appr_priv),
        ],
        event_time=dt,
    )


@pytest.mark.anyio
async def test_test_01_and_02_http_onboarding_approve_and_key_registration(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        # Step 1: onboarding_auth creates Pending org with 0 active keys
        reg_resp = await client.post(
            "/v1/organizations/registration-requests",
            headers=_auth(ONBOARDING_TOKEN),
            json={
                "org_id": MH_ORG_ID,
                "source_uri": MH_SOURCE,
                "allowed_event_types": CERT_EVENT_TYPES,
                "coverage_start_date": "2026-12-30",
                "reinstatement_allowed": True,
            },
        )
        assert reg_resp.status_code == 201
        assert reg_resp.json()["status"] == "Pending"
        assert reg_resp.json()["active_key_count"] == 0

        # Non-onboarding token cannot approve or self-onboard
        h.seed_token(token_id="tok-mh", org_id=MH_ORG_ID, role="integration", raw_token=MH_TOKEN)
        self_reg = await client.post(
            "/v1/organizations/registration-requests",
            headers=_auth(MH_TOKEN),
            json={
                "org_id": "org-rogue",
                "source_uri": "urn:btl:dept:rogue",
                "allowed_event_types": CERT_EVENT_TYPES,
                "coverage_start_date": "2026-12-30",
            },
        )
        assert self_reg.status_code == 403
        h.assert_redacted_error(self_reg)

        self_approve = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/approve",
            headers=_auth(MH_TOKEN),
        )
        assert self_approve.status_code == 403
        h.assert_redacted_error(self_approve)

        # Pending org cannot submit events
        commitment, _, _, nonce_b64 = _commitment_for("pre-approve")
        env = _issue_cert_env(
            h, event_id="evt-pre-1", record_ref="ref-0001-aaaa", commitment=commitment
        )
        pre_ev = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(env))
        assert pre_ev.status_code in {401, 403}
        h.assert_redacted_error(pre_ev, forbidden=[nonce_b64])

        # Approve transitions Pending -> Active, still 0 active keys
        app_resp = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/approve",
            headers=_auth(ONBOARDING_TOKEN),
        )
        assert app_resp.status_code == 200
        assert app_resp.json()["status"] == "Active"
        assert app_resp.json()["active_key_count"] == 0

        # Active org with 0 keys still cannot submit signed event
        no_key_ev = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(env))
        assert no_key_ev.status_code == 403
        h.assert_redacted_error(no_key_ev)

        # Seed org key_admin bootstrap key for registering operational keys
        h.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-admin-1", priv=h.mh_admin_priv, role="key_admin"
        )

        # GET /v1/organizations/{org_id}: onboarding + own org OK; other org 403
        get_own = await client.get(f"/v1/organizations/{MH_ORG_ID}", headers=_auth(MH_TOKEN))
        assert get_own.status_code == 200
        assert get_own.json()["org_id"] == MH_ORG_ID
        get_onb = await client.get(
            f"/v1/organizations/{MH_ORG_ID}", headers=_auth(ONBOARDING_TOKEN)
        )
        assert get_onb.status_code == 200

        # 1-key registration rejected with 422
        bad_reg = _make_signed_envelope(
            event_id="evt-key-bad",
            source=MH_SOURCE,
            event_type="gov.issuer.key.registered",
            subject="mh-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "target_org_id": MH_ORG_ID,
                "key_id": "mh-prep-1",
                "public_key_b64": _pub_b64(h.mh_prep_priv),
                "role_enum": "preparer",
                "allowed_event_types": ["gov.record.issued"],
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("key_admin", "mh-admin-1", h.mh_admin_priv)],
            event_time=h.now,
        )
        r_bad = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/keys",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(bad_reg),
        )
        assert r_bad.status_code == 422
        h.assert_redacted_error(r_bad)

        # 2-sig registration succeeds with 202 and reg_log_index
        good_reg = _make_signed_envelope(
            event_id="evt-key-good",
            source=MH_SOURCE,
            event_type="gov.issuer.key.registered",
            subject="mh-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "target_org_id": MH_ORG_ID,
                "key_id": "mh-prep-1",
                "public_key_b64": _pub_b64(h.mh_prep_priv),
                "role_enum": "preparer",
                "allowed_event_types": ["gov.record.issued"],
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("key_admin", "mh-admin-1", h.mh_admin_priv),
                ("onboarding_auth", ONBOARDING_KEY_ID, h.onboarding_priv),
            ],
            event_time=h.now,
        )
        r_good = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/keys",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(good_reg),
        )
        assert r_good.status_code == 202, r_good.text
        assert r_good.json()["leaf_index"] == 0
        assert r_good.json()["reg_log_index"] == 0
        assert "X-Request-ID" in r_good.headers


@pytest.mark.anyio
async def test_test_09_dual_key_enforced_over_http(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        commitment, _, _, _ = _commitment_for("dual-key")

        one_sig = _issue_cert_env(
            h,
            event_id="evt-1sig",
            record_ref="ref-0009-1111",
            commitment=commitment,
            signers=[("preparer", "mh-prep-1", h.mh_prep_priv)],
        )
        dup_sig = _issue_cert_env(
            h,
            event_id="evt-dupsig",
            record_ref="ref-0009-2222",
            commitment=commitment,
            signers=[
                ("preparer", "mh-prep-1", h.mh_prep_priv),
                ("approver", "mh-prep-1", h.mh_prep_priv),
            ],
        )
        r1 = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(one_sig))
        r2 = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(dup_sig))
        assert r1.status_code == 422
        assert r2.status_code == 422
        h.assert_redacted_error(r1)
        h.assert_redacted_error(r2)
        conn = h.open_db()
        try:
            assert conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0] == 0
        finally:
            conn.close()


@pytest.mark.anyio
async def test_test_11_pii_and_extra_fields_rejected_and_redacted(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    pii_values = {
        "name": "Aarav Synthetic Citizen",
        "aadhaar": "9999-8888-7777",
        "pan": "ABCDE1234F",
        "mobile": "9876543210",
        "email": "citizen@synthetic.example",
        "reply_text": "SECRET_FREE_TEXT_MARKER_XYZ",
    }
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        commitment, _, _, _ = _commitment_for("pii-check")
        for field_name, field_val in pii_values.items():
            env = _issue_cert_env(
                h,
                event_id=f"evt-pii-{field_name}",
                record_ref=f"ref-pii-{field_name}",
                commitment=commitment,
            )
            env["data"][field_name] = field_val
            resp = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(env))
            assert resp.status_code in {400, 422}, (field_name, resp.status_code, resp.text)
            h.assert_redacted_error(resp, forbidden=[field_val])

        # Also verify Pydantic RequestValidationError on registration-requests does NOT echo input
        bad_org = await client.post(
            "/v1/organizations/registration-requests",
            headers=_auth(ONBOARDING_TOKEN),
            json={
                "org_id": "org-pii-test",
                "name": "LEAK_TEST_NAME_999",
                "aadhaar": "8888-7777-6666",
            },
        )
        assert bad_org.status_code in {400, 422}
        h.assert_redacted_error(bad_org, forbidden=["LEAK_TEST_NAME_999", "8888-7777-6666"])
        h.assert_db_privacy_clean(
            [*pii_values.values(), "LEAK_TEST_NAME_999", "8888-7777-6666"]
        )


@pytest.mark.anyio
async def test_test_12_streaming_body_cap_and_rate_limit(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path, write_rate_limit="3/minute", read_rate_limit="4/minute")
    oversized = b'{"x":"' + (b"a" * MAX_PAYLOAD_BYTES) + b'"}'
    assert len(oversized) > MAX_PAYLOAD_BYTES

    async with h.app.router.lifespan_context(h.app), h.client() as client:
        # Standard Content-Length > 16,384
        r_cl = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=oversized)
        assert r_cl.status_code == 413
        h.assert_redacted_error(r_cl)

        # Chunked streaming request WITHOUT Content-Length header
        async def _chunk_gen() -> AsyncIterator[bytes]:
            for i in range(0, len(oversized), 4096):
                yield oversized[i : i + 4096]

        r_stream = await client.post(
            "/v1/events",
            headers={"Authorization": f"Bearer {MH_TOKEN}", "Content-Type": "application/json"},
            content=_chunk_gen(),
        )
        assert r_stream.status_code == 413
        h.assert_redacted_error(r_stream)

        # Rate-limit burst on write route returns 429 + Retry-After
        statuses = []
        for _ in range(5):
            resp = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=b"{}")
            statuses.append(resp.status_code)
            if resp.status_code == 429:
                assert "Retry-After" in resp.headers
                h.assert_redacted_error(resp)
        assert 429 in statuses


@pytest.mark.anyio
async def test_test_13_concurrent_async_http_idempotency(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        commitment, _, _, _ = _commitment_for("idem-doc")
        env = _issue_cert_env(
            h, event_id="evt-idem-1", record_ref="ref-idem-0001", commitment=commitment
        )
        raw = _to_bytes(env)

        responses = await asyncio.gather(
            *[client.post("/v1/events", headers=_auth(MH_TOKEN), content=raw) for _ in range(8)]
        )
        codes = sorted(r.status_code for r in responses)
        assert codes.count(202) == 1
        assert codes.count(200) == 7
        receipts = {json.dumps(r.json()["receipt"], sort_keys=True) for r in responses}
        assert len(receipts) == 1

        # Altered payload with same event_id -> 409
        alt_commit, _, _, _ = _commitment_for("idem-doc-altered")
        alt_env = _issue_cert_env(
            h, event_id="evt-idem-1", record_ref="ref-idem-0001", commitment=alt_commit
        )
        r_conflict = await client.post(
            "/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(alt_env)
        )
        assert r_conflict.status_code == 409
        assert h.assert_redacted_error(r_conflict)["error_code"] == "IDEMPOTENCY_CONFLICT"

        conn = h.open_db()
        try:
            assert conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0] == 1
        finally:
            conn.close()


@pytest.mark.anyio
async def test_test_14_timestamps_and_backfill_markers(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        c1, d1, _, n1 = _commitment_for("ts-normal-old")
        old_dt = h.now - timedelta(hours=25)
        future_dt = h.now + timedelta(seconds=600)

        r_old_normal = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(
                    h,
                    event_id="evt-ts-old-normal",
                    record_ref="ref-ts-old-normal",
                    commitment=c1,
                    decision_time=old_dt,
                    submission_class="NORMAL",
                )
            ),
        )
        assert r_old_normal.status_code == 422
        assert h.assert_redacted_error(r_old_normal)["error_code"] == "BACKDATED_NORMAL_EVENT"

        r_future = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(
                    h,
                    event_id="evt-ts-future",
                    record_ref="ref-ts-future",
                    commitment=c1,
                    decision_time=future_dt,
                    submission_class="NORMAL",
                )
            ),
        )
        assert r_future.status_code == 422
        assert h.assert_redacted_error(r_future)["error_code"] == "INVALID_FUTURE_TIMESTAMP"

        r_late = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(
                    h,
                    event_id="evt-ts-late",
                    record_ref="ref-ts-late",
                    commitment=c1,
                    decision_time=old_dt,
                    submission_class="LATE_SUBMISSION",
                )
            ),
        )
        assert r_late.status_code == 202, r_late.text

        h.publish_checkpoint_sync()
        hist = await client.get("/v1/records/ref-ts-late/history")
        assert hist.status_code == 200
        assert hist.json()["versions"][0]["submission_class"] == "LATE_SUBMISSION"

        ver = await client.post(
            "/v1/verify",
            json={"event_id": "evt-ts-late", "record_doc": d1, "nonce_b64": n1},
        )
        assert ver.status_code == 200
        assert ver.json()["result"] == "Match"
        assert ver.json()["submission_class"] == "LATE_SUBMISSION"
        assert ver.json()["disclaimer"] == NON_LEGAL_DISCLAIMER


@pytest.mark.anyio
async def test_test_15_cross_dept_event_scope_rejected(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        c, _, _, _ = _commitment_for("cross-dept")
        env = _make_signed_envelope(
            event_id="evt-cross-1",
            source=MH_SOURCE,
            event_type="gov.land.ror.updated",
            subject="parcel-001",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "case_ref": "case-001",
                "previous_event_id": "evt-prev-0",
                "ror_commitment": c,
                "uniqueness_tag": f"hmac-sha256:{'a' * 64}",
                "record_version": 1,
            },
            signers=[
                ("preparer", "mh-prep-1", h.mh_prep_priv),
                ("approver", "mh-appr-1", h.mh_appr_priv),
            ],
            event_time=h.now,
        )
        resp = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(env))
        assert resp.status_code == 403
        h.assert_redacted_error(resp)


@pytest.mark.anyio
async def test_test_21_27_31_rotate_revoke_suspect_and_reinstatement(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)

        # Leaf 0: issued with mh-prep-1 (before compromise_start_index=1)
        c0, d0, _, n0 = _commitment_for("cert-clean")
        r0 = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(h, event_id="evt-c0", record_ref="ref-rein-1", commitment=c0)
            ),
        )
        assert r0.status_code == 202

        # Leaf 1: issued with mh-prep-1 (inside compromise window [1, 3))
        c1, d1, _, n1 = _commitment_for("cert-suspect")
        r1 = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(h, event_id="evt-c1", record_ref="ref-susp-1", commitment=c1)
            ),
        )
        assert r1.status_code == 202

        # Rotate mh-prep-1 -> mh-prep-2 (Leaf 2)
        rot_env = _make_signed_envelope(
            event_id="evt-rot-1",
            source=MH_SOURCE,
            event_type="gov.issuer.key.rotated",
            subject="mh-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "target_org_id": MH_ORG_ID,
                "old_key_id": "mh-prep-1",
                "new_key_id": "mh-prep-2",
                "new_public_key_b64": _pub_b64(h.mh_prep2_priv),
                "cutover_mode": "GRACE_PERIOD",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("old_admin", "mh-admin-1", h.mh_admin_priv),
                ("new_key_pop", "mh-prep-2", h.mh_prep2_priv),
            ],
            event_time=h.now,
        )
        r_rot = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/keys/mh-prep-1/rotate",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(rot_env),
        )
        assert r_rot.status_code == 202, r_rot.text

        # Out-of-range compromise_start_index -> 422
        bad_rev = _make_signed_envelope(
            event_id="evt-rev-bad",
            source=MH_SOURCE,
            event_type="gov.issuer.key.revoked",
            subject="mh-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "target_org_id": MH_ORG_ID,
                "target_key_id": "mh-prep-1",
                "reason_code": "KEY_COMPROMISE",
                "compromise_start_index": 999,
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("key_admin", "mh-admin-1", h.mh_admin_priv)],
            event_time=h.now,
        )
        r_bad_rev = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/keys/mh-prep-1/revoke",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(bad_rev),
        )
        assert r_bad_rev.status_code == 422
        h.assert_redacted_error(r_bad_rev)

        # Revoke mh-prep-1 with 1 key (ADR-04) and compromise_start_index=1 (Leaf 3)
        rev_env = _make_signed_envelope(
            event_id="evt-rev-1",
            source=MH_SOURCE,
            event_type="gov.issuer.key.revoked",
            subject="mh-prep-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "target_org_id": MH_ORG_ID,
                "target_key_id": "mh-prep-1",
                "reason_code": "KEY_COMPROMISE",
                "compromise_start_index": 1,
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("key_admin", "mh-admin-1", h.mh_admin_priv)],
            event_time=h.now,
        )
        r_rev = await client.post(
            f"/v1/organizations/{MH_ORG_ID}/keys/mh-prep-1/revoke",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(rev_env),
        )
        assert r_rev.status_code == 202, r_rev.text

        # Revoke certificate ref-rein-1 using new key mh-prep-2 (Leaf 4)
        revoke_rec_env = _make_signed_envelope(
            event_id="evt-rec-rev",
            source=MH_SOURCE,
            event_type="gov.record.revoked",
            subject="ref-rein-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "record_type": "caste_certificate",
                "previous_event_id": "evt-c0",
                "revocation_reason_code": "ISSUED_IN_ERROR",
                "effective_date": "2026-12-30",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("preparer", "mh-prep-2", h.mh_prep2_priv),
                ("approver", "mh-appr-1", h.mh_appr_priv),
            ],
            event_time=h.now,
        )
        r_rec_rev = await client.post(
            "/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(revoke_rec_env)
        )
        assert r_rec_rev.status_code == 202, r_rec_rev.text

        # Revoked -> Corrected rejected with 409
        corr_env = _make_signed_envelope(
            event_id="evt-rec-corr-bad",
            source=MH_SOURCE,
            event_type="gov.record.corrected",
            subject="ref-rein-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "record_type": "caste_certificate",
                "record_version": 2,
                "previous_event_id": "evt-rec-rev",
                "record_commitment": c0,
                "correction_reason_code": "CLERICAL_ERROR",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("preparer", "mh-prep-2", h.mh_prep2_priv),
                ("approver", "mh-appr-1", h.mh_appr_priv),
            ],
            event_time=h.now,
        )
        r_corr = await client.post(
            "/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(corr_env)
        )
        assert r_corr.status_code == 409

        # Revoked -> Reinstated allowed for MH Revenue (ADR-09, Leaf 5)
        rein_env = _make_signed_envelope(
            event_id="evt-rec-rein",
            source=MH_SOURCE,
            event_type="gov.record.reinstated",
            subject="ref-rein-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "record_type": "caste_certificate",
                "previous_event_id": "evt-rec-rev",
                "order_ref_hash": c0,
                "reinstatement_reason_code": "APPEAL_ALLOWED",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("preparer", "mh-prep-2", h.mh_prep2_priv),
                ("approver", "mh-appr-1", h.mh_appr_priv),
            ],
            event_time=h.now,
        )
        r_rein = await client.post(
            "/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(rein_env)
        )
        assert r_rein.status_code == 202, r_rein.text

        h.publish_checkpoint_sync()

        # Check suspect flag on /history and /verify
        hist_clean = await client.get("/v1/records/ref-rein-1/history")
        assert hist_clean.status_code == 200
        assert hist_clean.json()["suspect"] is False
        assert hist_clean.json()["current_state"] == "Reinstated"

        hist_susp = await client.get("/v1/records/ref-susp-1/history")
        assert hist_susp.status_code == 200
        assert hist_susp.json()["suspect"] is True

        v_clean = await client.post(
            "/v1/verify",
            json={"event_id": "evt-c0", "record_doc": d0, "nonce_b64": n0},
        )
        assert v_clean.status_code == 200
        assert v_clean.json()["result"] == "Match"
        assert v_clean.json()["suspect"] is False

        v_susp = await client.post(
            "/v1/verify",
            json={"event_id": "evt-c1", "record_doc": d1, "nonce_b64": n1},
        )
        assert v_susp.status_code == 200
        assert v_susp.json()["result"] == "Match"
        assert v_susp.json()["suspect"] is True


@pytest.mark.anyio
async def test_test_29_bc_auth_without_officer_sigs_and_revoked_token(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        h.seed_token(
            token_id="tok-mh-rev",
            org_id=MH_ORG_ID,
            role="integration",
            raw_token=MH_REVOKED_TOKEN,
            revoked=True,
        )
        c, _, _, _ = _commitment_for("t29")
        env = _issue_cert_env(h, event_id="evt-t29", record_ref="ref-t29", commitment=c)
        env["signatures"] = []
        r_no_sigs = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=_to_bytes(env))
        assert r_no_sigs.status_code == 422
        h.assert_redacted_error(r_no_sigs)

        r_revoked = await client.post(
            "/v1/events", headers=_auth(MH_REVOKED_TOKEN), content=_to_bytes(env)
        )
        assert r_revoked.status_code in {401, 403}
        h.assert_redacted_error(r_revoked)


@pytest.mark.anyio
async def test_test_32_hostile_raw_json_rejected_400_no_500(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        hostile_bodies = [
            b'{"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}}',  # depth 7
            b'{"id":"1","id":"2"}',  # duplicate key
            b'{"amount":1.5}',  # float
            b'{"amount":NaN}',  # NaN
            b'{"amount":Infinity}',  # Infinity
            b"\xff\xfe\x00\x01",  # invalid UTF-8
        ]
        for body in hostile_bodies:
            resp = await client.post("/v1/events", headers=_auth(MH_TOKEN), content=body)
            assert resp.status_code == 400, (body, resp.status_code, resp.text)
            h.assert_redacted_error(resp)


@pytest.mark.anyio
async def test_test_34_paginated_entries_reproduce_checkpoint_root(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        for idx in range(7):
            c, _, _, _ = _commitment_for(f"page-{idx}")
            r = await client.post(
                "/v1/events",
                headers=_auth(MH_TOKEN),
                content=_to_bytes(
                    _issue_cert_env(
                        h,
                        event_id=f"evt-pg-{idx}",
                        record_ref=f"ref-pg-{idx}",
                        commitment=c,
                    )
                ),
            )
            assert r.status_code == 202

        # >500 page size rejected 400
        too_big = await client.get("/v1/entries?start=0&end=500")
        assert too_big.status_code == 400
        h.assert_redacted_error(too_big)

        cp = h.publish_checkpoint_sync()
        assert cp is not None and cp.checkpoint.is_witnessed is True

        # Fetch in small pages (size 3) and rebuild RFC 9162 Merkle tree independently
        tree = MerkleTree()
        start = 0
        while start < 7:
            end = min(start + 2, 6)
            resp = await client.get(f"/v1/entries?start={start}&end={end}")
            assert resp.status_code == 200
            entries = resp.json()["entries"]
            for entry in entries:
                leaf_bytes = base64.b64decode(entry["envelope_bytes_b64"].encode("ascii"))
                tree.append(leaf_bytes)
            start = end + 1

        cp_resp = await client.get("/v1/checkpoints/latest")
        assert cp_resp.status_code == 200
        assert tree.root_b64() == cp_resp.json()["root_hash_b64"]

        # Consistency proof + historical checkpoint endpoints
        hist_cp = await client.get(f"/v1/checkpoints/{cp.checkpoint.tree_size}")
        assert hist_cp.status_code == 200
        bad_cons = await client.get("/v1/checkpoints/5/consistency/2")
        assert bad_cons.status_code == 400
        oob_cons = await client.get("/v1/checkpoints/1/consistency/999")
        assert oob_cons.status_code == 404
        ok_cons = await client.get(f"/v1/checkpoints/0/consistency/{cp.checkpoint.tree_size}")
        assert ok_cons.status_code == 200


@pytest.mark.anyio
async def test_witness_gated_proofs_verify_and_disputes_and_status(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        h.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-rev-1", priv=h.mh_rev_priv, role="reviewer"
        )
        h.seed_org_key_direct(
            org_id=MH_ORG_ID, key_id="mh-rev-appr-1", priv=h.mh_rev_appr_priv, role="approver"
        )

        # No checkpoints yet -> 404
        assert (await client.get("/v1/checkpoints/latest")).status_code == 404

        c, doc, _, nonce_b64 = _commitment_for("witness-gate")
        h.holder_bindings["evt-wg-1"] = _pub_b64(h.holder_priv)
        r_ev = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(h, event_id="evt-wg-1", record_ref="ref-wg-1", commitment=c)
            ),
        )
        assert r_ev.status_code == 202

        # Before witnessed checkpoint -> 202 + Retry-After: 5
        pending_proof = await client.get("/v1/proofs/evt-wg-1")
        assert pending_proof.status_code == 202
        assert pending_proof.headers.get("Retry-After") == "5"

        # Publish unwitnessed checkpoint (only 1 witness responds)
        h.witness_pool.respond_count = 1
        cp_unw = h.publish_checkpoint_sync()
        assert cp_unw is not None and cp_unw.checkpoint.is_witnessed is False
        assert (await client.get("/v1/checkpoints/latest")).status_code == 404
        unw_resp = await client.get("/v1/checkpoints/latest?include_unwitnessed=true")
        assert unw_resp.status_code == 200
        assert unw_resp.json()["is_witnessed"] is False
        assert (await client.get("/v1/proofs/evt-wg-1")).status_code == 202

        # /verify fails against unwitnessed checkpoint
        v_unw = await client.post(
            "/v1/verify",
            json={"event_id": "evt-wg-1", "record_doc": doc, "nonce_b64": nonce_b64},
        )
        assert v_unw.status_code == 200
        assert v_unw.json()["result"] == "Fail"

        # Raise + resolve dispute over HTTP
        dispute_env = _make_signed_envelope(
            event_id="evt-disp-1",
            source="urn:btl:holder:ephemeral",
            event_type="gov.record.dispute.raised",
            subject="ref-wg-1",
            data={
                "schema_version": "1.0",
                "issuer_id": "holder-ephemeral",
                "target_event_id": "evt-wg-1",
                "dispute_id": "disp-wg-1",
                "holder_pubkey_b64": _pub_b64(h.holder_priv),
                "reason_code": "FACTUAL_ERROR",
                "dispute_commitment": c,
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[("holder", "eph-1", h.holder_priv)],
            event_time=h.now,
        )
        r_disp = await client.post("/v1/disputes", content=_to_bytes(dispute_env))
        assert r_disp.status_code == 202, r_disp.text

        resolve_env = _make_signed_envelope(
            event_id="evt-disp-res-1",
            source=MH_SOURCE,
            event_type="gov.record.dispute.resolved",
            subject="ref-wg-1",
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "dispute_id": "disp-wg-1",
                "previous_event_id": "evt-disp-1",
                "outcome_code": "REJECTED_VALID",
                "decision_time": _iso(h.now),
                "submission_time": _iso(h.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
            },
            signers=[
                ("reviewer", "mh-rev-1", h.mh_rev_priv),
                ("approver", "mh-rev-appr-1", h.mh_rev_appr_priv),
            ],
            event_time=h.now,
        )
        r_res = await client.post(
            "/v1/disputes/disp-wg-1/resolve",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(resolve_env),
        )
        assert r_res.status_code == 202, r_res.text

        # Now enable all 3 witnesses -> checkpoint covers leaves 0..2 with >=2/3 cosigs
        h.witness_pool.respond_count = 3
        cp_wit = h.publish_checkpoint_sync()
        assert cp_wit is not None and cp_wit.checkpoint.is_witnessed is True

        proof_ok = await client.get("/v1/proofs/evt-wg-1")
        assert proof_ok.status_code == 200
        assert proof_ok.json()["checkpoint"]["is_witnessed"] is True
        assert len(proof_ok.json()["inclusion_proof"]) >= 1

        # /verify Match on genuine doc, Fail on tampered doc
        v_ok = await client.post(
            "/v1/verify",
            json={"event_id": "evt-wg-1", "record_doc": doc, "nonce_b64": nonce_b64},
        )
        assert v_ok.status_code == 200
        assert v_ok.json()["result"] == "Match"
        assert v_ok.json()["disclaimer"] == NON_LEGAL_DISCLAIMER

        v_bad = await client.post(
            "/v1/verify",
            json={
                "event_id": "evt-wg-1",
                "record_doc": {"certificate_id": "TAMPERED"},
                "nonce_b64": nonce_b64,
            },
        )
        assert v_bad.status_code == 200
        assert v_bad.json()["result"] == "Fail"

        # IF-EXT-07 & IF-EXT-08
        ev_get = await client.get("/v1/events/evt-wg-1", headers=_auth(MH_TOKEN))
        assert ev_get.status_code == 200
        assert ev_get.json()["leaf_index"] == 0
        sub_status = await client.get(
            f"/v1/organizations/{MH_ORG_ID}/submission-status", headers=_auth(MH_TOKEN)
        )
        assert sub_status.status_code == 200
        assert sub_status.json()["included"] >= 1


@pytest.mark.anyio
async def test_openapi_31_health_and_privacy_audit(tmp_path: Path) -> None:
    h = _HttpHarness(tmp_path)
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        hz = await client.get("/healthz")
        rz = await client.get("/readyz")
        assert hz.status_code == 200
        assert rz.status_code == 200
        assert "X-Content-Type-Options" in hz.headers
        assert hz.headers["X-Content-Type-Options"] == "nosniff"

        oa_resp = await client.get("/openapi.json")
        assert oa_resp.status_code == 200
        spec = oa_resp.json()
        assert spec["openapi"].startswith("3.1")
        paths = spec["paths"]

        required_routes = {
            "/v1/organizations/registration-requests": "post",
            "/v1/organizations/{org_id}/approve": "post",
            "/v1/organizations/{org_id}": "get",
            "/v1/organizations/{org_id}/keys": "post",
            "/v1/organizations/{org_id}/keys/{key_id}/rotate": "post",
            "/v1/organizations/{org_id}/keys/{key_id}/revoke": "post",
            "/v1/events": "post",
            "/v1/events/{event_id}": "get",
            "/v1/organizations/{org_id}/submission-status": "get",
            "/v1/disputes": "post",
            "/v1/disputes/{dispute_id}/resolve": "post",
            "/v1/records/{record_ref}/history": "get",
            "/v1/proofs/{event_id}": "get",
            "/v1/entries": "get",
            "/v1/checkpoints/latest": "get",
            "/v1/checkpoints/{tree_size}": "get",
            "/v1/checkpoints/{old_size}/consistency/{new_size}": "get",
            "/v1/verify": "post",
            "/healthz": "get",
            "/readyz": "get",
        }
        for route, method in required_routes.items():
            assert route in paths, f"Missing OpenAPI route: {route}"
            assert method in paths[route], f"Missing method {method} on {route}"

        # Zero fault-injection backdoor routes exposed via HTTP
        for route in paths:
            assert "fault" not in route.lower()
            assert "drop" not in route.lower()
            assert "debug" not in route.lower()

        h.assert_db_privacy_clean([])


@pytest.mark.anyio
async def test_checkpoint_background_loop_and_readyz_503(tmp_path: Path) -> None:
    # Unready app without initialized lifespan returns 503 on /readyz
    h_unready = _HttpHarness(tmp_path / "unready")
    async with h_unready.client() as client:
        rz = await client.get("/readyz")
        assert rz.status_code == 503
        assert rz.json()["status"] == "not_ready"

    # Background loop publishes witnessed checkpoint automatically
    h = _HttpHarness(
        tmp_path / "loop",
        enable_checkpoint_loop=True,
        checkpoint_interval_sec=1,
    )
    async with h.app.router.lifespan_context(h.app), h.client() as client:
        await h.onboard_and_activate_mh(client)
        c, _, _, _ = _commitment_for("bg-loop")
        r = await client.post(
            "/v1/events",
            headers=_auth(MH_TOKEN),
            content=_to_bytes(
                _issue_cert_env(h, event_id="evt-bg-1", record_ref="ref-bg-1", commitment=c)
            ),
        )
        assert r.status_code == 202
        h.witness_pool.clock_provider = int(time.time())
        deadline = time.monotonic() + 3.5
        cp_status = 404
        while time.monotonic() < deadline:
            resp = await client.get("/v1/checkpoints/latest")
            cp_status = resp.status_code
            if cp_status == 200:
                assert resp.json()["is_witnessed"] is True
                break
            await asyncio.sleep(0.2)
        assert cp_status == 200
