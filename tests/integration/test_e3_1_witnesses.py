"""Phase E3.1 integration & security tests for standalone C2SP v1.1.0 witnesses (TB-3)
and TB-2 ``HttpWitnessClient``.

Runs REAL separate Uvicorn TCP HTTP witness servers backed by separate SQLite WAL
databases (``tb3-witness-{1,2,3}.db``) and distinct Ed25519 keys — zero mocked crypto,
zero shared DBs, zero shared private keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import sqlite3
import threading
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from packages.btl_common.constants import MAX_PAYLOAD_BYTES, WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.c2sp_witness import (
    format_checkpoint_body,
    sign_cosignature,
    verify_cosignature_line,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import compute_commitment, generate_nonce
from packages.btl_crypto.merkle import MerkleTree

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.main import create_app
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteCheckpointRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)
from btl_core.witness_client import HttpWitnessClient
from btl_witness.config import WitnessSettings
from btl_witness.main import create_witness_app

LOG_ID = "btl-demo-log-v1"
LOG_ORIGIN = "btl.demo.local/log/v1"
OPERATOR_KEY_ID = "btl-operator:operator:v1"

ONBOARDING_ORG_ID = "btl-onboarding-auth"
ONBOARDING_SOURCE = "urn:btl:onboarding-auth"
ONBOARDING_KEY_ID = "btl-operator:onboarding_auth:v1"
ONBOARDING_TOKEN = "btl-synthetic-onboarding-token-e31"

MH_ORG_ID = "org-mh-rev"
MH_SOURCE = "urn:btl:dept:mh-revenue"
MH_TOKEN = "btl-synthetic-mh-rev-token-e31"

CERT_TYPES = [
    "gov.record.issued",
    "gov.record.corrected",
    "gov.record.revoked",
    "gov.issuer.key.registered",
]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _pub_b64(priv: Any) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    assert isinstance(priv, Ed25519PrivateKey)
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _write_priv_pem(path: Path, priv: Any) -> Path:
    from cryptography.hazmat.primitives import serialization

    path.parent.mkdir(parents=True, exist_ok=True)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return path


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _make_signed_envelope(
    *,
    event_id: str,
    source: str,
    event_type: str,
    subject: str,
    data: dict[str, Any],
    signers: list[tuple[str, str, Any]],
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


def _sign_checkpoint_payload(
    *,
    operator_priv: Any,
    origin: str = LOG_ORIGIN,
    tree_size: int,
    root_bytes: bytes,
    ts_unix: int,
    consistency_proof: list[bytes] | None = None,
    operator_key_id: str = OPERATOR_KEY_ID,
) -> dict[str, Any]:
    proof_items = consistency_proof or []
    ext_lines = (f"time {ts_unix}",)
    checkpoint_text = format_checkpoint_body(
        origin=origin,
        tree_size=tree_size,
        root_hash=root_bytes,
        extension_lines=ext_lines,
    ).decode("utf-8")
    operator_sig_line = sign_cosignature(
        witness_name=operator_key_id,
        private_key=operator_priv,
        posix_sec=ts_unix,
        origin=origin,
        tree_size=tree_size,
        root_hash=root_bytes,
        extension_lines=ext_lines,
    )
    return {
        "checkpoint_text": checkpoint_text,
        "operator_sig_line": operator_sig_line,
        "timestamp_unix": ts_unix,
        "consistency_proof": [base64.b64encode(h).decode("ascii") for h in proof_items],
    }


class _LiveWitnessNode:
    """Runs a real standalone FastAPI/Uvicorn witness server on 127.0.0.1."""

    def __init__(
        self,
        *,
        name: str,
        tmp_path: Path,
        pinned_log_pubkey_b64: str,
        clock_fn: Callable[[], int] | None = None,
    ) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.name = name
        self.priv = Ed25519PrivateKey.generate()
        self.pub_b64 = _pub_b64(self.priv)
        self.key_path = _write_priv_pem(tmp_path / f"{name}.pem", self.priv)
        self.db_path = tmp_path / f"tb3-{name}.db"
        self.operator_token = f"wtok-{name}-{secrets.token_urlsafe(16)}"
        self.operator_token_sha256 = _sha256_hex(self.operator_token)
        self.port = _free_port()
        self.clock_fn = clock_fn
        self.settings = WitnessSettings(
            witness_name=name,
            witness_key_path=self.key_path,
            db_path=self.db_path,
            pinned_log_id=LOG_ID,
            pinned_log_origin=LOG_ORIGIN,
            pinned_log_pubkey_b64=pinned_log_pubkey_b64,
            pinned_operator_key_id=OPERATOR_KEY_ID,
            operator_token_sha256=self.operator_token_sha256,
            clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
            port=self.port,
        )
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def cosign_url(self) -> str:
        return f"{self.base_url}/witness/v1/cosign"

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        app = create_witness_app(self.settings, clock_fn=self.clock_fn, rate_limit="500/minute")
        cfg = uvicorn.Config(
            app=app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
        )
        server = uvicorn.Server(cfg)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        thread = threading.Thread(target=server.run, name=f"uvicorn-{self.name}", daemon=True)
        self._server = server
        self._thread = thread
        thread.start()

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/readyz", timeout=0.5)
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError(f"Witness {self.name} did not become ready on {self.base_url}")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None


class _MutableClock:
    def __init__(self, initial_unix: int) -> None:
        self.value = initial_unix

    def __call__(self) -> int:
        return self.value


class _E31Cluster:
    """Isolated TB-2 + 3 live TB-3 HTTP witness processes with separate SQLite DBs."""

    def __init__(self, tmp_path: Path, *, witness_clock: _MutableClock | None = None) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.tmp_path = tmp_path
        self.operator_priv = Ed25519PrivateKey.generate()
        self.operator_pub_b64 = _pub_b64(self.operator_priv)
        self.operator_key_path = _write_priv_pem(tmp_path / "tb2-operator.pem", self.operator_priv)

        self.onboarding_priv = Ed25519PrivateKey.generate()
        self.mh_admin_priv = Ed25519PrivateKey.generate()
        self.mh_prep_priv = Ed25519PrivateKey.generate()
        self.mh_appr_priv = Ed25519PrivateKey.generate()

        self.witnesses = [
            _LiveWitnessNode(
                name=f"btl-witness-{i}",
                tmp_path=tmp_path,
                pinned_log_pubkey_b64=self.operator_pub_b64,
                clock_fn=witness_clock,
            )
            for i in (1, 2, 3)
        ]

        self.btl_db_path = tmp_path / "tb2-btl.db"
        self.bootstrap_path = tmp_path / "bootstrap.json"
        self.bootstrap_path.write_text(
            json.dumps(
                {
                    "onboarding_org_id": ONBOARDING_ORG_ID,
                    "onboarding_source_uri": ONBOARDING_SOURCE,
                    "onboarding_key_id": ONBOARDING_KEY_ID,
                    "onboarding_public_key_b64": _pub_b64(self.onboarding_priv),
                    "onboarding_token_id": "tok-onboard-e31",
                    "onboarding_token_sha256": _sha256_hex(ONBOARDING_TOKEN),
                    "coverage_start_date": "2026-12-30",
                }
            ),
            encoding="utf-8",
        )

        self.pinned_witness_pubkeys = {w.name: w.pub_b64 for w in self.witnesses}
        self.witness_tokens = {w.base_url: w.operator_token for w in self.witnesses}
        self.witness_urls = [w.base_url for w in self.witnesses]

        self.settings = BtlCoreSettings(
            db_path=self.btl_db_path,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.operator_key_path,
            operator_key_id=OPERATOR_KEY_ID,
            bootstrap_config_path=self.bootstrap_path,
            pinned_witness_pubkeys=self.pinned_witness_pubkeys,
            witness_urls=self.witness_urls,
            witness_timeout_sec=2.0,
            witness_operator_tokens=self.witness_tokens,
        )

        conn = init_database(self.btl_db_path)
        conn.close()

        self.now = datetime.now(UTC).replace(microsecond=0)
        self.app = create_app(
            self.settings,
            enable_checkpoint_loop=False,
            clock=lambda: self.now,
            write_rate_limit="300/minute",
            read_rate_limit="600/minute",
        )

    def start_all_witnesses(self) -> None:
        for w in self.witnesses:
            w.start()

    def stop_all_witnesses(self) -> None:
        for w in self.witnesses:
            w.stop()

    def seed_mh_org_and_keys(self) -> None:
        conn = connect_sqlite(self.btl_db_path)
        try:
            with write_tx(conn):
                reg = TrustRegistry(
                    org_repo=SqliteOrgRepo(conn),
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=SqliteKeyRepo(conn),
                    audit_repo=SqliteAuditRepo(conn),
                )
                reg.register_org_pending(
                    org_id=MH_ORG_ID,
                    source_uri=MH_SOURCE,
                    allowed_event_types=CERT_TYPES,
                    coverage_start_date="2026-12-30",
                    reinstatement_allowed=False,
                )
                reg.approve_org(MH_ORG_ID)
                reg.register_token(
                    token_id="tok-mh-e31",
                    org_id=MH_ORG_ID,
                    principal_role="service",
                    token_sha256=_sha256_hex(MH_TOKEN),
                )
                from btl_core.models import IssuerKeyRecord

                krepo = SqliteKeyRepo(conn)
                for key_id, role, priv in (
                    (f"{MH_ORG_ID}:key_admin:v1", "key_admin", self.mh_admin_priv),
                    (f"{MH_ORG_ID}:preparer:v1", "preparer", self.mh_prep_priv),
                    (f"{MH_ORG_ID}:approver:v1", "approver", self.mh_appr_priv),
                ):
                    krepo.upsert(
                        IssuerKeyRecord(
                            org_id=MH_ORG_ID,
                            key_id=key_id,
                            public_key_b64=_pub_b64(priv),
                            role=role,
                            state="Active",
                            reg_log_index=0,
                        )
                    )
        finally:
            conn.close()

    def make_issue_event(self, event_id: str, subject: str) -> dict[str, Any]:
        nonce = generate_nonce()
        commitment = compute_commitment({"cert": event_id, "synthetic": True}, nonce)
        decision_iso = _iso(self.now - timedelta(minutes=2))
        submission_iso = _iso(self.now)
        return _make_signed_envelope(
            event_id=event_id,
            source=MH_SOURCE,
            event_type="gov.record.issued",
            subject=subject,
            data={
                "schema_version": "1.0",
                "issuer_id": MH_ORG_ID,
                "record_type": "caste_certificate",
                "record_commitment": commitment,
                "previous_event_id": None,
                "record_version": 1,
                "submission_class": "NORMAL",
                "decision_time": decision_iso,
                "submission_time": submission_iso,
                "coverage_start_date": "2026-12-30",
                "uniqueness_tag": None,
            },
            signers=[
                ("preparer", f"{MH_ORG_ID}:preparer:v1", self.mh_prep_priv),
                ("approver", f"{MH_ORG_ID}:approver:v1", self.mh_appr_priv),
            ],
            event_time=self.now,
        )

    def btl_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://btl-core.test",
        )


def _run_async(coro: Any) -> Any:
    import asyncio

    return asyncio.run(coro)


def test_04_real_http_witness_quorum_and_latest_endpoint(tmp_path: Path) -> None:
    """TEST-04 + IF-EXT-19: 3 live witnesses persist DM-10, proof flips 202->200."""
    cluster = _E31Cluster(tmp_path)
    cluster.start_all_witnesses()
    try:
        # IF-EXT-19 before any checkpoint -> 404; healthz/readyz -> 200
        for w in cluster.witnesses:
            assert httpx.get(f"{w.base_url}/healthz", timeout=2.0).status_code == 200
            r_ready = httpx.get(f"{w.base_url}/readyz", timeout=2.0)
            assert r_ready.status_code == 200
            assert w.operator_token not in r_ready.text
            assert httpx.get(f"{w.base_url}/witness/v1/latest", timeout=2.0).status_code == 404

            # Verify no clock-override / fork backdoor endpoints exist in OpenAPI
            paths = set(httpx.get(f"{w.base_url}/openapi.json", timeout=2.0).json()["paths"])
            assert paths == {"/witness/v1/cosign", "/witness/v1/latest", "/healthz", "/readyz"}

        async def _scenario() -> None:
            async with cluster.app.router.lifespan_context(cluster.app):
                cluster.seed_mh_org_and_keys()
                async with cluster.btl_client() as client:
                    ev = cluster.make_issue_event("evt-e31-01", "urn:rec:e31:01")
                    r_sub = await client.post(
                        "/v1/events",
                        json=ev,
                        headers={"Authorization": f"Bearer {MH_TOKEN}"},
                    )
                    assert r_sub.status_code == 202, r_sub.text

                    # Before checkpoint -> 202 Retry-After
                    r_p1 = await client.get("/v1/proofs/evt-e31-01")
                    assert r_p1.status_code == 202
                    assert r_p1.headers.get("retry-after") == "5"

                    # Trigger checkpoint publication -> concurrent HTTP calls to all 3 witnesses
                    res = cluster.app.state.publish_checkpoint_once()
                    assert res is not None
                    assert res.checkpoint.is_witnessed is True
                    assert len(res.verified_witnesses) == 3

                    # Proof now flips 202 -> 200 with >=2 distinct valid C2SP v1.1.0 cosigs
                    r_p2 = await client.get("/v1/proofs/evt-e31-01")
                    assert r_p2.status_code == 200, r_p2.text
                    bundle = r_p2.json()
                    cp = bundle["checkpoint"]
                    assert cp["is_witnessed"] is True
                    assert len(cp["cosignatures"]) == 3

                    # Independent verification against pinned witness public keys
                    pinned = {
                        w.name: base64.b64decode(w.pub_b64.encode("ascii"))
                        for w in cluster.witnesses
                    }
                    quorum = verify_witness_quorum(
                        cp["cosignatures"],
                        pinned,
                        LOG_ORIGIN,
                        cp["tree_size"],
                        base64.b64decode(cp["root_hash_b64"].encode("ascii")),
                        expected_body_time=cp["timestamp_unix"],
                        min_quorum=2,
                    )
                    assert len(quorum) == 3

        _run_async(_scenario())

        # All 3 witnesses persisted DM-10 independently & serve GET /witness/v1/latest -> 200
        for w in cluster.witnesses:
            assert w.db_path.exists()
            r_latest = httpx.get(f"{w.base_url}/witness/v1/latest", timeout=2.0)
            assert r_latest.status_code == 200
            latest = r_latest.json()
            assert latest["tree_size"] == 1
            assert latest["origin"] == LOG_ORIGIN
            assert latest["cosignature_line"].startswith(f"\u2014 {w.name} ")
            # Verify served cosignature cryptographically
            verify_cosignature_line(
                latest["cosignature_line"],
                w.name,
                base64.b64decode(w.pub_b64.encode("ascii")),
                latest["timestamp_unix"],
                LOG_ORIGIN,
                latest["tree_size"],
                base64.b64decode(latest["root_hash_b64"].encode("ascii")),
            )
            # Raw operator token must NEVER appear in witness SQLite DB bytes
            raw_db_bytes = w.db_path.read_bytes()
            assert w.operator_token.encode("utf-8") not in raw_db_bytes
    finally:
        cluster.stop_all_witnesses()


def test_18_fork_split_view_adversarial_path_and_clock_skew(tmp_path: Path) -> None:
    """TEST-18 + FS-07: consistency proofs, split view, rollback, 4->8 fake path, ±300/301s."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    op_priv = Ed25519PrivateKey.generate()
    base_ts = int(time.time())
    clock = _MutableClock(base_ts)
    w = _LiveWitnessNode(
        name="btl-witness-1",
        tmp_path=tmp_path,
        pinned_log_pubkey_b64=_pub_b64(op_priv),
        clock_fn=clock,
    )
    w.start()
    headers = {"Authorization": f"Bearer {w.operator_token}"}
    try:
        tree = MerkleTree([f"leaf-{i}".encode() for i in range(4)])
        root4 = tree.root(4)

        # First checkpoint at size 4 with empty proof -> 200
        bad_first = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=4,
            root_bytes=root4,
            ts_unix=base_ts,
            consistency_proof=[b"\xaa" * 32],
        )
        r_bad_first = httpx.post(w.cosign_url, json=bad_first, headers=headers, timeout=2.0)
        assert r_bad_first.status_code in {400, 409}

        p4 = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=4,
            root_bytes=root4,
            ts_unix=base_ts,
            consistency_proof=[],
        )
        r4 = httpx.post(w.cosign_url, json=p4, headers=headers, timeout=2.0)
        assert r4.status_code == 200, r4.text

        # Idempotent equal checkpoint -> 200
        r4_dup = httpx.post(w.cosign_url, json=p4, headers=headers, timeout=2.0)
        assert r4_dup.status_code == 200
        assert r4_dup.json()["cosignature_line"] == r4.json()["cosignature_line"]

        # Clock skew +301s and -301s -> 422 CLOCK_SKEW_EXCEEDED (state unchanged!)
        for delta in (301, -301):
            ps = _sign_checkpoint_payload(
                operator_priv=op_priv,
                tree_size=4,
                root_bytes=root4,
                ts_unix=base_ts + delta,
                consistency_proof=[],
            )
            rs = httpx.post(w.cosign_url, json=ps, headers=headers, timeout=2.0)
            assert rs.status_code == 422, rs.text
            assert rs.json()["error_code"] == "CLOCK_SKEW_EXCEEDED"

        # Boundary +300s and -300s -> 200
        for delta in (300, -300):
            pb = _sign_checkpoint_payload(
                operator_priv=op_priv,
                tree_size=4,
                root_bytes=root4,
                ts_unix=base_ts + delta,
                consistency_proof=[],
            )
            rb = httpx.post(w.cosign_url, json=pb, headers=headers, timeout=2.0)
            assert rb.status_code == 200, rb.text

        # Smaller tree (N-1 = 3) -> 409 NON_MONOTONIC_TREE
        p3 = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=3,
            root_bytes=tree.root(3),
            ts_unix=base_ts,
            consistency_proof=[],
        )
        r3 = httpx.post(w.cosign_url, json=p3, headers=headers, timeout=2.0)
        assert r3.status_code == 409
        assert r3.json()["error_code"] == "NON_MONOTONIC_TREE"

        # Split-view (same size 4, different root) -> 409 SPLIT_VIEW_DETECTED
        alt_tree4 = MerkleTree([b"evil-0", b"leaf-1", b"leaf-2", b"leaf-3"])
        p4_split = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=4,
            root_bytes=alt_tree4.root(4),
            ts_unix=base_ts,
            consistency_proof=[],
        )
        r4_split = httpx.post(w.cosign_url, json=p4_split, headers=headers, timeout=2.0)
        assert r4_split.status_code == 409
        assert r4_split.json()["error_code"] == "SPLIT_VIEW_DETECTED"

        # Rewritten non-extending tree (size 5 with fake consistency proof) -> 409
        rewritten5 = MerkleTree([b"evil-0", *[f"leaf-{i}".encode() for i in range(1, 5)]])
        p5_bad = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=5,
            root_bytes=rewritten5.root(5),
            ts_unix=base_ts,
            consistency_proof=rewritten5.consistency_proof(4, 5),
        )
        r5_bad = httpx.post(w.cosign_url, json=p5_bad, headers=headers, timeout=2.0)
        assert r5_bad.status_code == 409
        assert r5_bad.json()["error_code"] == "INCONSISTENT_TREE"

        # Adversarial (4 -> 8) fake path -> 409 INCONSISTENT_TREE
        good8 = MerkleTree([f"leaf-{i}".encode() for i in range(8)])
        real_proof_4_8 = good8.consistency_proof(4, 8)
        tampered_proof_4_8 = [
            bytes([b ^ 0xFF for b in real_proof_4_8[0]]),
            *real_proof_4_8[1:],
        ]
        p8_adv = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=8,
            root_bytes=good8.root(8),
            ts_unix=base_ts,
            consistency_proof=tampered_proof_4_8,
        )
        r8_adv = httpx.post(w.cosign_url, json=p8_adv, headers=headers, timeout=2.0)
        assert r8_adv.status_code == 409
        assert r8_adv.json()["error_code"] == "INCONSISTENT_TREE"

        # Witness DM-10 state is STILL at size 4 / root4
        r_latest = httpx.get(f"{w.base_url}/witness/v1/latest", timeout=2.0)
        assert r_latest.status_code == 200
        assert r_latest.json()["tree_size"] == 4
        assert r_latest.json()["root_hash_b64"] == base64.b64encode(root4).decode("ascii")

        # Legitimate (4 -> 8) consistency proof succeeds -> 200
        p8_ok = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=8,
            root_bytes=good8.root(8),
            ts_unix=base_ts,
            consistency_proof=real_proof_4_8,
        )
        r8_ok = httpx.post(w.cosign_url, json=p8_ok, headers=headers, timeout=2.0)
        assert r8_ok.status_code == 200, r8_ok.text
        assert r8_ok.json()["tree_size"] == 8
    finally:
        w.stop()


def test_fs04_fs05_quorum_degradation_and_recovery(tmp_path: Path) -> None:
    """FS-04 (1/3 down still passes) & FS-05 (2/3 down fails closed) + catch-up."""
    cluster = _E31Cluster(tmp_path)
    cluster.start_all_witnesses()
    try:

        async def _scenario() -> None:
            async with cluster.app.router.lifespan_context(cluster.app):
                cluster.seed_mh_org_and_keys()
                async with cluster.btl_client() as client:
                    # Event 1 with all 3 witnesses UP -> size 1 witnessed (3/3)
                    r1 = await client.post(
                        "/v1/events",
                        json=cluster.make_issue_event("evt-q-1", "urn:rec:q:1"),
                        headers={"Authorization": f"Bearer {MH_TOKEN}"},
                    )
                    assert r1.status_code == 202
                    res1 = cluster.app.state.publish_checkpoint_once()
                    assert res1 is not None and res1.checkpoint.is_witnessed is True
                    assert len(res1.verified_witnesses) == 3

                    # FS-04: Stop Witness 3 -> Event 2 still reaches 2/3 quorum!
                    cluster.witnesses[2].stop()
                    r2 = await client.post(
                        "/v1/events",
                        json=cluster.make_issue_event("evt-q-2", "urn:rec:q:2"),
                        headers={"Authorization": f"Bearer {MH_TOKEN}"},
                    )
                    assert r2.status_code == 202
                    res2 = cluster.app.state.publish_checkpoint_once()
                    assert res2 is not None and res2.checkpoint.is_witnessed is True
                    assert len(res2.verified_witnesses) == 2

                    # FS-05: Stop Witness 2 too (2 of 3 down) -> MUST fail closed!
                    cluster.witnesses[1].stop()
                    r3 = await client.post(
                        "/v1/events",
                        json=cluster.make_issue_event("evt-q-3", "urn:rec:q:3"),
                        headers={"Authorization": f"Bearer {MH_TOKEN}"},
                    )
                    assert r3.status_code == 202
                    res3 = cluster.app.state.publish_checkpoint_once()
                    assert res3 is not None and res3.checkpoint.is_witnessed is False
                    assert len(res3.verified_witnesses) == 1

                    rp3 = await client.get("/v1/proofs/evt-q-3")
                    assert rp3.status_code == 202
                    assert rp3.headers.get("retry-after") == "5"

                    # Restart Witnesses 2 & 3 -> Event 4 catches up cleanly (3/3!)
                    cluster.witnesses[1].start()
                    cluster.witnesses[2].start()
                    r4 = await client.post(
                        "/v1/events",
                        json=cluster.make_issue_event("evt-q-4", "urn:rec:q:4"),
                        headers={"Authorization": f"Bearer {MH_TOKEN}"},
                    )
                    assert r4.status_code == 202
                    res4 = cluster.app.state.publish_checkpoint_once()
                    assert res4 is not None and res4.checkpoint.is_witnessed is True
                    assert len(res4.verified_witnesses) == 3

                    rp3_after = await client.get("/v1/proofs/evt-q-3")
                    assert rp3_after.status_code == 200
                    assert rp3_after.json()["checkpoint"]["tree_size"] == 4

                    # Check Witness 3 caught up directly from size 1 -> 4 without regression
                    w3_latest = httpx.get(
                        f"{cluster.witnesses[2].base_url}/witness/v1/latest", timeout=2.0
                    )
                    assert w3_latest.status_code == 200
                    assert w3_latest.json()["tree_size"] == 4

                    # Confirm TB-2 stored all checkpoints with monotonic tree sizes
                    conn = connect_sqlite(cluster.btl_db_path)
                    try:
                        cps = SqliteCheckpointRepo(conn).list_all()
                        assert [c.tree_size for c in cps] == [1, 2, 3, 4]
                        assert [c.is_witnessed for c in cps] == [True, True, False, True]
                    finally:
                        conn.close()

        _run_async(_scenario())
    finally:
        cluster.stop_all_witnesses()


def test_auth_triggers_chunked_413_and_rogue_duplicate_cosig(tmp_path: Path) -> None:
    """Auth 401/403, DM-10 SQLite trigger aborts, chunked 413, rogue dup/forged cosig."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    op_priv = Ed25519PrivateKey.generate()
    w = _LiveWitnessNode(
        name="btl-witness-1",
        tmp_path=tmp_path,
        pinned_log_pubkey_b64=_pub_b64(op_priv),
    )
    w.start()
    try:
        tree = MerkleTree([b"entry-0", b"entry-1"])
        ts = int(time.time())
        payload = _sign_checkpoint_payload(
            operator_priv=op_priv,
            tree_size=2,
            root_bytes=tree.root(2),
            ts_unix=ts,
        )

        # Missing bearer token -> 401
        r_no_auth = httpx.post(w.cosign_url, json=payload, timeout=2.0)
        assert r_no_auth.status_code == 401
        assert "error_code" in r_no_auth.json()
        assert "request_id" in r_no_auth.json()

        # Wrong bearer token -> 403 (and token NOT echoed back!)
        wrong_tok = "definitely-wrong-secret-token"
        r_bad_auth = httpx.post(
            w.cosign_url,
            json=payload,
            headers={"Authorization": f"Bearer {wrong_tok}"},
            timeout=2.0,
        )
        assert r_bad_auth.status_code == 403
        assert wrong_tok not in r_bad_auth.text

        # Wrong operator signature -> 403
        rogue_op = Ed25519PrivateKey.generate()
        bad_sig_payload = _sign_checkpoint_payload(
            operator_priv=rogue_op,
            tree_size=2,
            root_bytes=tree.root(2),
            ts_unix=ts,
        )
        r_bad_sig = httpx.post(
            w.cosign_url,
            json=bad_sig_payload,
            headers={"Authorization": f"Bearer {w.operator_token}"},
            timeout=2.0,
        )
        assert r_bad_sig.status_code == 403

        # Wrong origin -> 403
        bad_origin_payload = _sign_checkpoint_payload(
            operator_priv=op_priv,
            origin="evil.other.log/v1",
            tree_size=2,
            root_bytes=tree.root(2),
            ts_unix=ts,
        )
        r_bad_origin = httpx.post(
            w.cosign_url,
            json=bad_origin_payload,
            headers={"Authorization": f"Bearer {w.operator_token}"},
            timeout=2.0,
        )
        assert r_bad_origin.status_code == 403

        # Chunked 16,385 B body (no Content-Length header!) -> 413 PAYLOAD_TOO_LARGE
        oversized = b"{" + (b" " * MAX_PAYLOAD_BYTES) + b"}"
        assert len(oversized) > MAX_PAYLOAD_BYTES

        async def _chunked_send() -> AsyncIterator[bytes]:
            yield oversized[:8000]
            yield oversized[8000:]

        async def _post_chunked() -> httpx.Response:
            async with httpx.AsyncClient(timeout=2.0) as client:
                return await client.post(
                    w.cosign_url,
                    content=_chunked_send(),
                    headers={
                        "Authorization": f"Bearer {w.operator_token}",
                        "Content-Type": "application/json",
                    },
                )

        r_413 = _run_async(_post_chunked())
        assert r_413.status_code == 413
        assert r_413.json()["error_code"] == "PAYLOAD_TOO_LARGE"

        # Valid commit so DM-10 row exists
        r_ok = httpx.post(
            w.cosign_url,
            json=payload,
            headers={"Authorization": f"Bearer {w.operator_token}"},
            timeout=2.0,
        )
        assert r_ok.status_code == 200
        valid_cosig = r_ok.json()["cosignature_line"]

        # Direct SQL regression & DELETE on DM-10 MUST abort with IntegrityError
        conn = connect_sqlite(w.db_path)
        try:
            with pytest.raises(sqlite3.IntegrityError, match="WITNESS_STATE_REGRESSION"):
                conn.execute(
                    "UPDATE witness_state SET last_tree_size = ? WHERE log_id = ?;",
                    (1, LOG_ID),
                )
            with pytest.raises(sqlite3.IntegrityError, match="WITNESS_STATE_REGRESSION"):
                conn.execute(
                    "UPDATE witness_state SET last_root_hash_b64 = ? WHERE log_id = ?;",
                    (base64.b64encode(b"\x01" * 32).decode("ascii"), LOG_ID),
                )
            with pytest.raises(sqlite3.IntegrityError, match="WITNESS_STATE_IMMUTABLE"):
                conn.execute("DELETE FROM witness_state WHERE log_id = ?;", (LOG_ID,))
        finally:
            conn.close()

        # Raw operator token MUST be absent from DB bytes (including audit log!)
        assert w.operator_token.encode("utf-8") not in w.db_path.read_bytes()

        # Rogue HTTP witness returning duplicate valid cosig from witness-1 + forged witness-2
        rogue_port = _free_port()
        rogue_app = FastAPI()
        forged_priv = Ed25519PrivateKey.generate()
        forged_line = sign_cosignature(
            witness_name="btl-witness-2",
            private_key=forged_priv,
            posix_sec=ts,
            origin=LOG_ORIGIN,
            tree_size=2,
            root_hash=tree.root(2),
        )

        @rogue_app.post("/witness/v1/cosign")
        async def _rogue_dup() -> JSONResponse:
            return JSONResponse({"cosignature_line": valid_cosig})

        rogue_forged_port = _free_port()
        rogue_forged_app = FastAPI()

        @rogue_forged_app.post("/witness/v1/cosign")
        async def _rogue_forged() -> JSONResponse:
            return JSONResponse({"cosignature_line": forged_line})

        servers = []
        for app_obj, port in ((rogue_app, rogue_port), (rogue_forged_app, rogue_forged_port)):
            cfg = uvicorn.Config(app_obj, host="127.0.0.1", port=port, log_level="error")
            srv = uvicorn.Server(cfg)
            srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            t = threading.Thread(target=srv.run, daemon=True)
            t.start()
            servers.append((srv, t, port))
        try:
            for _, _, port in servers:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        httpx.get(f"http://127.0.0.1:{port}/openapi.json", timeout=0.3)
                        break
                    except httpx.HTTPError:
                        time.sleep(0.05)

            w2_real_pub = _pub_b64(Ed25519PrivateKey.generate())
            client = HttpWitnessClient(
                witness_urls=[
                    w.base_url,
                    f"http://127.0.0.1:{rogue_port}",
                    f"http://127.0.0.1:{rogue_forged_port}",
                ],
                pinned_witness_pubkeys={
                    w.name: w.pub_b64,
                    "btl-witness-2": w2_real_pub,
                },
                operator_tokens={w.base_url: w.operator_token},
                timeout_sec=2.0,
            )
            cosigs = client.request_cosign(
                checkpoint_text=payload["checkpoint_text"],
                operator_sig_line=payload["operator_sig_line"],
                tree_size=2,
                root_hash_b64=base64.b64encode(tree.root(2)).decode("ascii"),
                consistency_proof=[],
            )
            # Duplicate from rogue_port counted once; forged witness-2 DROPPED!
            assert len(cosigs) == 1
            assert cosigs[0] == valid_cosig
        finally:
            for srv, t, _ in servers:
                srv.should_exit = True
                t.join(timeout=5.0)
    finally:
        w.stop()
