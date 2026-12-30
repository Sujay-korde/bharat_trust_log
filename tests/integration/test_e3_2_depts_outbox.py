"""Phase E3.2 integration & security tests for TB-1 mock departments, durable outbox
worker (COMP-02), W3C VC 2.0 proof bundles (DM-12), off-log inbox (COMP-12),
confidential read-only export (IF-INT-01), and deterministic synthetic seeding.

Runs REAL separate TCP Uvicorn servers for:
- 3 independent E3.1 witnesses (tb3-witness-{1,2,3}.db)
- 1 TB-2 BTL Core server (tb2-btl.db) wired to HttpWitnessClient
- 3 isolated TB-1 mock departments (tb1-rev.db, tb1-rti.db, tb1-land.db)
Zero mocked crypto, zero shared DBs, zero shared private keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import compute_commitment, generate_nonce
from packages.btl_crypto.vc_eddsa_jcs import verify_proof
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys
from scripts.seed_synthetic import seed_all

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.log_engine import LogEngine
from btl_core.main import create_app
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
from btl_dept.config import DeptSettings
from btl_dept.main import create_dept_app
from btl_dept.store import DeptStore, connect_dept_db
from btl_witness.config import WitnessSettings
from btl_witness.main import create_witness_app

LOG_ID = "btl-demo-log-v1"
LOG_ORIGIN = "btl.demo.local/log/v1"
OPERATOR_KEY_ID = "btl-operator:operator:v1"
ONBOARDING_ORG_ID = "btl-onboarding-auth"
ONBOARDING_SOURCE = "urn:btl:onboarding-auth"
ONBOARDING_KEY_ID = "btl-operator:onboarding_auth:v1"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _load_priv_pem(path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(loaded, Ed25519PrivateKey)
    return loaded


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


class _UvicornThread:
    """Runs a real FastAPI app on 127.0.0.1:<port> in a background thread."""

    def __init__(self, app_factory: Callable[[], Any], port: int, label: str) -> None:
        self._app_factory = app_factory
        self.port = port
        self.label = label
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self.app: Any = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self, ready_path: str = "/readyz") -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.app = self._app_factory()
        cfg = uvicorn.Config(
            app=self.app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
        )
        server = uvicorn.Server(cfg)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=server.run, name=f"srv-{self.label}", daemon=True)
        self._server = server
        self._thread = t
        t.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}{ready_path}", timeout=0.5)
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError(f"{self.label} failed to become ready on {self.base_url}")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None


class _E32Stack:
    """Full TB-1 (x3) + TB-2 + TB-3 witnesses (x3) over real loopback TCP sockets."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.keys_dir = tmp_path / "keys"
        self.priv_root = self.keys_dir / "private"
        self.manifest_path = self.keys_dir / "public-manifest.json"
        self.manifest = generate_dev_keys(self.priv_root, self.manifest_path)
        self.data_dir = tmp_path / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.now = datetime.now(UTC).replace(microsecond=0)
        self.holder_bindings: dict[str, str] = {}

        # Load operator & witness metadata from generated manifest
        op_meta = self.manifest["trust_zones"]["TB-2"]["btl_operator"]
        self.operator_pub_b64: str = op_meta["operator"]["public_key_b64"]
        self.onboarding_pub_b64: str = op_meta["onboarding_auth"]["public_key_b64"]
        self.onboarding_token = f"onboard-{secrets.token_urlsafe(16)}"

        # 3 live witness nodes
        raw_wtokens = json.loads(
            (self.priv_root / "tb2-btl" / "witness_tokens.json").read_text(encoding="utf-8")
        )
        w_manifest = self.manifest["trust_zones"]["TB-3"]["witnesses"]
        self.witness_nodes: list[_UvicornThread] = []
        self.witness_urls: list[str] = []
        self.witness_tokens: dict[str, str] = {}
        self.pinned_witness_pubkeys: dict[str, str] = {}

        for idx in (1, 2, 3):
            w_name = f"tb3-witness-{idx}"
            w_port = _free_port()
            tok_sha = (self.priv_root / w_name / "operator_token.sha256").read_text().strip()
            w_settings = WitnessSettings(
                witness_name=w_name,
                witness_key_path=self.priv_root / w_name / "witness.pem",
                db_path=self.data_dir / f"{w_name}.db",
                pinned_log_id=LOG_ID,
                pinned_log_origin=LOG_ORIGIN,
                pinned_log_pubkey_b64=self.operator_pub_b64,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                operator_token_sha256=tok_sha,
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=w_port,
            )
            node = _UvicornThread(
                lambda ws=w_settings: create_witness_app(ws, rate_limit="1000/minute"),
                port=w_port,
                label=w_name,
            )
            self.witness_nodes.append(node)
            self.witness_urls.append(node.base_url)
            self.witness_tokens[node.base_url] = raw_wtokens[w_name]
            self.pinned_witness_pubkeys[w_name] = w_manifest[w_name]["public_key_b64"]

        # TB-2 BTL Core
        self.btl_db_path = self.data_dir / "tb2-btl.db"
        self.btl_port = _free_port()
        self.bootstrap_path = tmp_path / "bootstrap.json"
        self.bootstrap_path.write_text(
            json.dumps(
                {
                    "onboarding_org_id": ONBOARDING_ORG_ID,
                    "onboarding_source_uri": ONBOARDING_SOURCE,
                    "onboarding_key_id": ONBOARDING_KEY_ID,
                    "onboarding_public_key_b64": self.onboarding_pub_b64,
                    "onboarding_token_id": "tok-onboard-e32",
                    "onboarding_token_sha256": _sha256_hex(self.onboarding_token),
                    "coverage_start_date": "2026-12-30",
                }
            ),
            encoding="utf-8",
        )
        self.btl_settings = BtlCoreSettings(
            db_path=self.btl_db_path,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.priv_root / "tb2-btl" / "operator.pem",
            operator_key_id=OPERATOR_KEY_ID,
            bootstrap_config_path=self.bootstrap_path,
            pinned_witness_pubkeys=self.pinned_witness_pubkeys,
            witness_urls=self.witness_urls,
            witness_timeout_sec=2.0,
            witness_operator_tokens=self.witness_tokens,
        )
        self.btl_node = _UvicornThread(
            lambda: create_app(
                self.btl_settings,
                enable_checkpoint_loop=False,
                clock=lambda: self.now,
                holder_key_resolver=lambda eid: self.holder_bindings.get(eid),
                write_rate_limit="1000/minute",
                history_rate_limit="1000/minute",
                read_rate_limit="1000/minute",
            ),
            port=self.btl_port,
            label="tb2-btl",
        )

        # Dept bearer tokens & Record Monitor export tokens
        self.dept_tokens = {
            svc: f"dtok-{svc}-{secrets.token_urlsafe(16)}" for svc in DEPT_SPECS
        }
        self.monitor_tokens: dict[str, str] = json.loads(
            (self.priv_root / "tb3-record-monitor" / "export_tokens.json").read_text(
                encoding="utf-8"
            )
        )

        # 3 isolated TB-1 mock departments
        self.dept_nodes: dict[str, _UvicornThread] = {}
        self.dept_settings: dict[str, DeptSettings] = {}
        domain_map = {
            "tb1-rev": ("certificate", True),
            "tb1-rti": ("rti", False),
            "tb1-land": ("land", False),
        }
        for svc, spec in DEPT_SPECS.items():
            org_id = spec["org_id"]
            domain, reinstatement = domain_map[svc]
            d_port = _free_port()
            mon_sha = (
                self.priv_root / svc / "monitor_export_token.sha256"
            ).read_text(encoding="utf-8").strip()
            role_paths = {
                role: self.priv_root / svc / f"{role}.pem" for role in spec["roles"]
            }
            ds = DeptSettings(
                service_name=svc,
                org_id=org_id,
                source_uri=f"urn:btl:dept:{org_id}",
                domain=domain,  # type: ignore[arg-type]
                db_path=self.data_dir / f"{svc}.db",
                port=d_port,
                btl_core_url=self.btl_node.base_url,
                btl_bearer_token=self.dept_tokens[svc],
                monitor_token_sha256=mon_sha,
                hmac_secret_path=self.priv_root / svc / "hmac_secret.key",
                role_key_paths=role_paths,
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_operator_pubkey_b64=self.operator_pub_b64,
                pinned_witness_pubkeys=self.pinned_witness_pubkeys,
                coverage_start_date="2026-12-30",
                reinstatement_allowed=reinstatement,
                holder_keys_dir=self.data_dir / f"{svc}-holders",
            )
            self.dept_settings[svc] = ds
            self.dept_nodes[svc] = _UvicornThread(
                lambda d=ds: create_dept_app(d, enable_worker_loop=False),
                port=d_port,
                label=svc,
            )

    def seed_btl_orgs_and_keys(self) -> None:
        conn = init_database(self.btl_db_path)
        try:
            with write_tx(conn):
                reg = TrustRegistry(
                    org_repo=SqliteOrgRepo(conn),
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=SqliteKeyRepo(conn),
                    audit_repo=SqliteAuditRepo(conn),
                )
                krepo = SqliteKeyRepo(conn)
                for svc, spec in DEPT_SPECS.items():
                    org_id = spec["org_id"]
                    reinst = svc == "tb1-rev"
                    if SqliteOrgRepo(conn).get_by_id(org_id) is None:
                        reg.register_org_pending(
                            org_id=org_id,
                            source_uri=f"urn:btl:dept:{org_id}",
                            allowed_event_types=spec["allowed_event_types"],
                            coverage_start_date="2026-12-30",
                            reinstatement_allowed=reinst,
                        )
                        reg.approve_org(org_id)
                        reg.register_token(
                            token_id=f"tok-{svc}",
                            org_id=org_id,
                            principal_role="service",
                            token_sha256=_sha256_hex(self.dept_tokens[svc]),
                        )
                    dept_manifest_keys = self.manifest["trust_zones"]["TB-1"]["departments"][svc][
                        "keys"
                    ]
                    for entry in dept_manifest_keys:
                        if krepo.get(org_id, entry["key_id"]) is None:
                            krepo.upsert(
                                IssuerKeyRecord(
                                    org_id=org_id,
                                    key_id=entry["key_id"],
                                    public_key_b64=entry["public_key_b64"],
                                    role=entry["role"],
                                    state="Active",
                                    reg_log_index=0,
                                )
                            )
        finally:
            conn.close()

    def start_all(self) -> None:
        for w in self.witness_nodes:
            w.start()
        self.btl_node.start()
        self.seed_btl_orgs_and_keys()
        for d in self.dept_nodes.values():
            d.start()

    def stop_all(self) -> None:
        for d in self.dept_nodes.values():
            d.stop()
        self.btl_node.stop()
        for w in self.witness_nodes:
            w.stop()

    def flush_and_checkpoint(self, rounds: int = 3) -> None:
        """Drive outbox submit -> TB-2 checkpoint+cosign -> proof poll to completion."""
        for _ in range(rounds):
            for node in self.dept_nodes.values():
                node.app.state.adapter.poll_once()
            if self.btl_node.app is not None:
                self.btl_node.app.state.publish_checkpoint_once()
            for node in self.dept_nodes.values():
                node.app.state.adapter.poll_once()


def _btl_db_contains(db_path: Path, needle: str) -> bool:
    return needle.encode("utf-8") in db_path.read_bytes()


def test_03_06_27_cert_lifecycle_bundle_and_inbox(tmp_path: Path) -> None:
    """TEST-03, TEST-06, TEST-27: local issue -> Included DM-12 -> v2/Revoke/Reinstate + inbox."""
    stack = _E32Stack(tmp_path)
    stack.start_all()
    try:
        rev_app = stack.dept_nodes["tb1-rev"].app
        wf = rev_app.state.workflow
        inbox_handle = "inbox-holder-e32-01"

        # TEST-03: Issue income certificate locally (instant local commit, Pending in outbox)
        issued = wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle=inbox_handle,
            synthetic_claims={"bracket": "SYNTH_BAND_A", "year": 2026},
            decision_time=stack.now - timedelta(minutes=1),
            submission_time=stack.now,
        )
        record_ref = issued["record_ref"]
        evt_v1 = issued["event_id"]

        store: DeptStore = rev_app.state.store
        out_v1 = store.get_outbox_item(evt_v1)
        assert out_v1 is not None and out_v1.state == "Pending"
        rec_v1 = store.get_latest_record(stack.dept_settings["tb1-rev"].org_id, record_ref)
        assert rec_v1 is not None

        # Drain -> Included + DM-12 bundle assembled & cryptographically valid!
        stack.flush_and_checkpoint()
        out_v1_done = store.get_outbox_item(evt_v1)
        assert out_v1_done is not None and out_v1_done.state == "Included"
        assert out_v1_done.bundle_json is not None
        bundle = json.loads(out_v1_done.bundle_json)
        assert bundle["nonce_b64"] == rec_v1.nonce_b64
        assert bundle["holder_pubkey_b64"] == rec_v1.holder_pubkey_b64
        rev_service_pub = (
            stack.manifest["trust_zones"]["TB-1"]["departments"]["tb1-rev"]["keys"][2][
                "public_key_b64"
            ]
        )
        assert verify_proof(bundle, rev_service_pub) is True

        # Zero nonce N and zero contact handle inside tb2-btl.db!
        assert not _btl_db_contains(stack.btl_db_path, rec_v1.nonce_b64)
        assert not _btl_db_contains(stack.btl_db_path, inbox_handle)

        # TEST-06 & TEST-27: Correct (v2) -> Revoke -> Reinstate (ADR-09)
        corr = wf.correct_certificate(
            record_ref=record_ref,
            synthetic_claims={"bracket": "SYNTH_BAND_B", "year": 2026},
            correction_reason_code="CLERICAL_ERROR",
            decision_time=stack.now,
            submission_time=stack.now,
        )
        stack.flush_and_checkpoint()
        assert store.get_outbox_item(corr["event_id"]).state == "Included"

        revoked = wf.revoke_certificate(
            record_ref=record_ref,
            revocation_reason_code="ISSUED_IN_ERROR",
            effective_date="2026-12-30",
            decision_time=stack.now,
            submission_time=stack.now,
        )
        stack.flush_and_checkpoint()
        assert store.get_outbox_item(revoked["event_id"]).state == "Included"

        reinst = wf.reinstate_certificate(
            record_ref=record_ref,
            reinstatement_reason_code="APPEAL_ALLOWED",
            order_ref="ORDER-SYNTH-2026-01",
            decision_time=stack.now,
            submission_time=stack.now,
        )
        stack.flush_and_checkpoint()
        assert store.get_outbox_item(reinst["event_id"]).state == "Included"

        # Verify TB-2 history preserves v1 (Superseded) -> v2 (Superseded) -> Revoked -> Reinstated
        r_hist = httpx.get(
            f"{stack.btl_node.base_url}/v1/records/{record_ref}/history",
            timeout=2.0,
        )
        assert r_hist.status_code == 200, r_hist.text
        hist = r_hist.json()
        assert hist["current_state"] == "Reinstated"
        assert [v["version_state"] for v in hist["versions"]] == [
            "Superseded",
            "Superseded",
            "Revoked",
            "Reinstated",
        ]

        # COMP-12 off-log mock inbox received alerts for all 4 lineage transitions
        rev_base = stack.dept_nodes["tb1-rev"].base_url
        rev_tok = httpx.post(
            f"{rev_base}/dept/demo-session", json={"role": "officer"}, timeout=2.0
        ).json()["token"]
        r_inbox = httpx.get(
            f"{rev_base}/dept/inbox/{inbox_handle}",
            headers={"Authorization": f"Bearer {rev_tok}"},
            timeout=2.0,
        )
        assert r_inbox.status_code == 200
        msgs = r_inbox.json()["messages"]
        assert len(msgs) >= 4
        assert {m["event_type"] for m in msgs} >= {
            "gov.record.issued",
            "gov.record.corrected",
            "gov.record.revoked",
            "gov.record.reinstated",
        }
    finally:
        stack.stop_all()


def test_08_fs01_fs02_fs11_and_queue_age_alert(tmp_path: Path) -> None:
    """TEST-08/FS-01 outage+recovery, FS-02 rollback atomicity, FS-11 DLQ, ADR-14 alert."""
    stack = _E32Stack(tmp_path)
    stack.start_all()
    try:
        rev_app = stack.dept_nodes["tb1-rev"].app
        wf = rev_app.state.workflow
        adapter = rev_app.state.adapter
        store: DeptStore = rev_app.state.store

        # Stop TB-2 to simulate outage (FS-01)
        stack.btl_node.stop()

        # Issue 5 Revenue certs while TB-2 is DOWN -> 5/5 succeed locally immediately!
        issued_ids: list[str] = []
        for i in range(5):
            res = wf.issue_certificate(
                record_type="domicile_certificate",
                mock_inbox_handle=f"inbox-outage-{i}",
                synthetic_claims={"seq": i, "synthetic": True},
                decision_time=stack.now - timedelta(minutes=1),
                submission_time=stack.now,
            )
            issued_ids.append(res["event_id"])
            assert store.get_outbox_item(res["event_id"]).state == "Pending"

        # Worker poll during outage transitions rows to Retrying (0 dropped!)
        adapter.poll_once()
        assert all(store.get_outbox_item(eid).state == "Retrying" for eid in issued_ids)

        # ADR-14: Backdate first_queued_at_utc by >30s -> QUEUE_AGE_EXCEEDED alert fires!
        conn = connect_dept_db(stack.dept_settings["tb1-rev"].db_path)
        try:
            old_ts = _iso(datetime.now(UTC) - timedelta(seconds=45))
            conn.execute(
                "UPDATE dept_outbox SET first_queued_at_utc = ? WHERE event_id = ?;",
                (old_ts, issued_ids[0]),
            )
        finally:
            conn.close()
        adapter.poll_once()
        alerts = store.list_alerts()
        assert any(
            a.event_id == issued_ids[0] and a.alert_code == "QUEUE_AGE_EXCEEDED"
            for a in alerts
        )

        # Restart TB-2 -> reset next_attempt_at so drain runs immediately -> 5/5 Included!
        stack.btl_node.start()
        conn = connect_dept_db(stack.dept_settings["tb1-rev"].db_path)
        try:
            past_ts = _iso(datetime.now(UTC) - timedelta(seconds=1))
            conn.execute("UPDATE dept_outbox SET next_attempt_at_utc = ?;", (past_ts,))
        finally:
            conn.close()
        stack.flush_and_checkpoint()
        assert all(store.get_outbox_item(eid).state == "Included" for eid in issued_ids)

        # Merged reconciliation matches 5 Merkle leaves
        rec_status = adapter.reconcile_status()
        assert rec_status["local"]["included"] == 5
        assert rec_status["local"]["dead_letter"] == 0
        assert rec_status["remote"]["included"] == 5

        # FS-11: Queue 1 permanently failing event (invalid sig/backdated) alongside 2 valid events
        bad = wf.issue_certificate(
            record_type="caste_certificate",
            mock_inbox_handle="inbox-bad-dlq",
            synthetic_claims={"bad": True},
            decision_time=stack.now - timedelta(hours=30),  # NORMAL > 24h -> HTTP 422!
            submission_time=stack.now,
        )
        ok1 = wf.issue_certificate(
            record_type="caste_certificate",
            mock_inbox_handle="inbox-ok-1",
            synthetic_claims={"ok": 1},
            decision_time=stack.now - timedelta(minutes=1),
            submission_time=stack.now,
        )
        ok2 = wf.issue_certificate(
            record_type="caste_certificate",
            mock_inbox_handle="inbox-ok-2",
            synthetic_claims={"ok": 2},
            decision_time=stack.now - timedelta(minutes=1),
            submission_time=stack.now,
        )
        stack.flush_and_checkpoint()
        bad_item = store.get_outbox_item(bad["event_id"])
        assert bad_item is not None and bad_item.state == "Dead-Letter"
        assert bad_item.last_error_code == "BACKDATED_NORMAL_EVENT"
        assert any(
            a.event_id == bad["event_id"] and a.alert_code == "DEAD_LETTER_ISOLATED"
            for a in store.list_alerts()
        )
        assert store.get_outbox_item(ok1["event_id"]).state == "Included"
        assert store.get_outbox_item(ok2["event_id"]).state == "Included"

        # FS-02: Crash rollback atomicity on TB-2 append leaves zero partial leaves
        btl_conn = connect_sqlite(stack.btl_db_path)
        try:
            engine = LogEngine(
                log_repo=SqliteLogRepo(btl_conn),
                checkpoint_repo=SqliteCheckpointRepo(btl_conn),
                key_repo=SqliteKeyRepo(btl_conn),
                lineage_repo=SqliteLineageRepo(btl_conn),
            )
            before_size = engine.tree_size
            before_root = engine.root_b64()
            with (
                pytest.raises(RuntimeError, match="SIMULATED_MID_WRITE_CRASH"),
                write_tx(btl_conn),
            ):
                    engine.append_leaf_in_tx(
                        btl_conn,
                        event_id="evt-crash-rollback",
                        source="urn:btl:dept:mh-revenue-demo",
                        event_type="gov.record.issued",
                        subject="urn:rec:crash:01",
                        canonical_hash="a" * 64,
                        envelope_bytes=b'{"crash":true}',
                        submission_class="NORMAL",
                        decision_time=_iso(stack.now),
                        submission_time=_iso(stack.now),
                        accepted_at=_iso(stack.now),
                    )
                    raise RuntimeError("SIMULATED_MID_WRITE_CRASH")
            engine.sync_from_db(btl_conn)
            assert engine.tree_size == before_size
            assert engine.root_b64() == before_root
        finally:
            btl_conn.close()
    finally:
        stack.stop_all()


def test_24_25_land_chain_dispute_and_if_int_01_auth(tmp_path: Path) -> None:
    """TEST-24 Land e-Ferfar + dup tag, TEST-25 Dispute + wrong key, IF-INT-01 auth."""
    stack = _E32Stack(tmp_path)
    stack.start_all()
    try:
        # TEST-24: Full e-Ferfar chain
        land_app = stack.dept_nodes["tb1-land"].app
        lwf = land_app.state.workflow
        lstore: DeptStore = land_app.state.store
        raw_parcel = "SURVEY-DEMO-MH-999/BLOCK-Z"

        reg = lwf.register_deed(
            mock_inbox_handle="inbox-land-01",
            parcel_raw=raw_parcel,
            sro_code="SRO_PUN_01",
            decision_time=stack.now - timedelta(minutes=5),
            submission_time=stack.now,
        )
        lref = reg["record_ref"]
        lwf.initiate_mutation(lref, tehsil_code="TEH_HAV_01", decision_time=stack.now)
        lwf.issue_notice(lref, decision_time=stack.now)
        lwf.serve_notice(lref, decision_time=stack.now)
        lwf.record_objection(lref, objection_class="BOUNDARY_DISPUTE", decision_time=stack.now)
        lwf.certify_mutation(lref, decision_time=stack.now)
        ror = lwf.update_ror(lref, parcel_raw=raw_parcel, decision_time=stack.now)
        stack.flush_and_checkpoint()
        assert lstore.get_outbox_item(ror["event_id"]).state == "Included"

        # Raw parcel MUST NEVER appear in tb2-btl.db!
        assert not _btl_db_contains(stack.btl_db_path, raw_parcel)

        # Duplicate active parcel_raw HMAC uniqueness tag -> 409 Dead-Letter!
        reg2 = lwf.register_deed(
            mock_inbox_handle="inbox-land-02",
            parcel_raw=raw_parcel,
            sro_code="SRO_PUN_01",
            decision_time=stack.now - timedelta(minutes=5),
            submission_time=stack.now,
        )
        lref2 = reg2["record_ref"]
        lwf.initiate_mutation(lref2, tehsil_code="TEH_HAV_01", decision_time=stack.now)
        lwf.issue_notice(lref2, decision_time=stack.now)
        lwf.serve_notice(lref2, decision_time=stack.now)
        lwf.certify_mutation(lref2, decision_time=stack.now)
        ror2 = lwf.update_ror(lref2, parcel_raw=raw_parcel, decision_time=stack.now)
        stack.flush_and_checkpoint()
        dup_item = lstore.get_outbox_item(ror2["event_id"])
        assert dup_item is not None and dup_item.state == "Dead-Letter"
        assert dup_item.last_error_code == "DUPLICATE_UNIQUENESS_TAG"

        # IF-INT-01 auth checks on GET /dept-export/v1/snapshot
        export_url = f"{stack.dept_nodes['tb1-land'].base_url}/dept-export/v1/snapshot"
        assert httpx.get(export_url, timeout=2.0).status_code == 401
        assert (
            httpx.get(
                export_url,
                headers={"Authorization": "Bearer wrong-token"},
                timeout=2.0,
            ).status_code
            == 403
        )
        # Dept's own TB-2 submission token MUST NOT grant Record Monitor export!
        assert (
            httpx.get(
                export_url,
                headers={"Authorization": f"Bearer {stack.dept_tokens['tb1-land']}"},
                timeout=2.0,
            ).status_code
            == 403
        )
        r_exp = httpx.get(
            export_url,
            headers={"Authorization": f"Bearer {stack.monitor_tokens['tb1-land']}"},
            timeout=2.0,
        )
        assert r_exp.status_code == 200
        snap_records = r_exp.json()["records"]
        assert any(r["parcel_raw"] == raw_parcel and r["nonce_b64"] for r in snap_records)

        # TEST-25: Dispute with bound ephemeral holder key (non-mutating) + wrong key 401 + resolve
        rev_app = stack.dept_nodes["tb1-rev"].app
        rwf = rev_app.state.workflow
        issued = rwf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="inbox-disp-01",
            synthetic_claims={"disp": True},
            decision_time=stack.now - timedelta(minutes=1),
            submission_time=stack.now,
        )
        rref = issued["record_ref"]
        evt_id = issued["event_id"]
        rec = rev_app.state.store.get_latest_record(stack.dept_settings["tb1-rev"].org_id, rref)
        stack.holder_bindings[evt_id] = rec.holder_pubkey_b64
        stack.flush_and_checkpoint()

        # Wrong holder key -> 401
        rogue_priv = Ed25519PrivateKey.generate()
        bad_disp_base = {
            "specversion": "1.0",
            "id": "evt-bad-disp-01",
            "source": "urn:btl:holder:ephemeral",
            "type": "gov.record.dispute.raised",
            "subject": rref,
            "time": _iso(stack.now),
            "datacontenttype": "application/json",
            "data": {
                "schema_version": "1.0",
                "issuer_id": "holder-ephemeral",
                "decision_time": _iso(stack.now),
                "submission_time": _iso(stack.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_event_id": evt_id,
                "dispute_id": "disp-bad-01",
                "dispute_commitment": compute_commitment({"reason": "SYNTH"}, generate_nonce()),
                "reason_code": "FACTUAL_ERROR",
                "holder_pubkey_b64": _pub_b64(rogue_priv),
            },
        }
        bad_disp_env = {
            **bad_disp_base,
            "signatures": [
                sign_envelope_role(
                    bad_disp_base,
                    role="holder",
                    key_id="holder:rogue:v1",
                    private_key=rogue_priv,
                )
            ],
        }
        r_bad_disp = httpx.post(
            f"{stack.btl_node.base_url}/v1/disputes",
            json=bad_disp_env,
            timeout=2.0,
        )
        assert r_bad_disp.status_code == 401

        # Valid dispute via dept demo helper -> 202, non-mutating!
        rev_base = stack.dept_nodes["tb1-rev"].base_url
        rev_tok = httpx.post(
            f"{rev_base}/dept/demo-session", json={"role": "officer"}, timeout=2.0
        ).json()["token"]
        r_good_disp = httpx.post(
            f"{rev_base}/dept/disputes/submit",
            headers={"Authorization": f"Bearer {rev_tok}"},
            json={
                "record_ref": rref,
                "target_event_id": evt_id,
                "reason_code": "FACTUAL_ERROR",
            },
            timeout=3.0,
        )
        assert r_good_disp.status_code == 202, r_good_disp.text
        disp_data = r_good_disp.json()
        hist1 = httpx.get(
            f"{stack.btl_node.base_url}/v1/records/{rref}/history",
            timeout=2.0,
        ).json()
        assert hist1["current_state"] == "Active"
        assert hist1["dispute_state"] == "Dispute Open"

        # 2-key resolve -> Dispute Resolved
        resolved = rwf.resolve_dispute(
            record_ref=rref,
            dispute_id=disp_data["dispute_id"],
            dispute_event_id=disp_data["event_id"],
            outcome_code="REJECTED_VALID",
            decision_time=stack.now,
        )
        stack.flush_and_checkpoint()
        assert rev_app.state.store.get_outbox_item(resolved["event_id"]).state == "Included"
        hist2 = httpx.get(
            f"{stack.btl_node.base_url}/v1/records/{rref}/history",
            timeout=2.0,
        ).json()
        assert hist2["dispute_state"] == "Dispute Resolved"
        assert hist2["current_state"] == "Active"
    finally:
        stack.stop_all()


def test_seed_synthetic_idempotent_and_zero_pii_leak(tmp_path: Path) -> None:
    """make seed idempotency: running seed_all twice creates 0 duplicate leaves & 0 PII leaks."""
    stack = _E32Stack(tmp_path)
    stack.start_all()
    try:
        summary1 = seed_all(
            dept_workflows={
                svc: node.app.state.workflow for svc, node in stack.dept_nodes.items()
            },
            now_utc=stack.now,
        )
        assert summary1["rev_records"] == 7
        assert summary1["rti_cases"] == 3
        assert summary1["land_chains"] == 2
        stack.flush_and_checkpoint(rounds=6)

        conn = connect_sqlite(stack.btl_db_path)
        try:
            count_after_1 = conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0]
        finally:
            conn.close()
        assert count_after_1 > 0

        # Run seed a SECOND time -> strictly idempotent (zero duplicate leaves!)
        seed_all(
            dept_workflows={
                svc: node.app.state.workflow for svc, node in stack.dept_nodes.items()
            },
            now_utc=stack.now,
        )
        stack.flush_and_checkpoint(rounds=4)

        conn = connect_sqlite(stack.btl_db_path)
        try:
            count_after_2 = conn.execute("SELECT COUNT(*) FROM merkle_leaves;").fetchone()[0]
        finally:
            conn.close()
        assert count_after_2 == count_after_1

        # Verify ZERO nonces or parcel_raw leaked into tb2-btl.db
        btl_bytes = stack.btl_db_path.read_bytes()
        for svc in stack.dept_nodes:
            dconn = connect_dept_db(stack.dept_settings[svc].db_path)
            try:
                rows = dconn.execute(
                    "SELECT nonce_b64, parcel_raw FROM dept_records;"
                ).fetchall()
                for row in rows:
                    assert str(row["nonce_b64"]).encode("utf-8") not in btl_bytes
                    if row["parcel_raw"]:
                        assert str(row["parcel_raw"]).encode("utf-8") not in btl_bytes
            finally:
                dconn.close()
    finally:
        stack.stop_all()


def test_outbox_fifo_order_on_identical_timestamp(tmp_path: Path) -> None:
    """Outbox preserves strict enqueue (rowid) FIFO order when timestamps tie on Windows ticks."""
    from btl_dept.store import OutboxRow, init_dept_db

    db_path = tmp_path / "fifo_outbox.db"
    init_dept_db(db_path)
    store = DeptStore(db_path)
    tied_ts = "2026-12-30T10:00:00.000000Z"

    conn = connect_dept_db(db_path)
    try:
        with write_tx(conn):
            for eid in ("evt-land-z-first", "evt-land-a-second", "evt-land-m-third"):
                store.insert_outbox_in_tx(
                    conn,
                    OutboxRow(
                        source="urn:btl:dept:mh-land-demo",
                        event_id=eid,
                        envelope_json="{}",
                        canonical_hash="0" * 64,
                        state="Pending",
                        attempts=0,
                        next_attempt_at_utc=tied_ts,
                        last_error_code=None,
                        receipt_json=None,
                        bundle_json=None,
                        first_queued_at_utc=tied_ts,
                        record_ref="urn:btl:land:fifo-01",
                    ),
                )
    finally:
        conn.close()

    ordered = [r.event_id for r in store.list_outbox_by_states(("Pending", "Retrying"))]
    assert ordered == ["evt-land-z-first", "evt-land-a-second", "evt-land-m-third"]
