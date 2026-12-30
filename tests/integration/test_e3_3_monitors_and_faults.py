"""Phase E3.3 integration & security tests for TB-3 dual independent monitors
(COMP-09 Record Monitor on 8301, COMP-10 2nd Log Monitor on 8302), DM-11 alert
redaction, FS-01..FS-11 fault-injection harness, and TEST-38 DB-wipe resilience.

Runs REAL separate loopback TCP Uvicorn servers and separate SQLite WAL files.
Zero mocked crypto, zero shared DBs, zero HTTP clock/fork/fault backdoors.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import sqlite3
import subprocess
import sys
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
from fastapi import FastAPI
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.c2sp_witness import verify_witness_quorum
from packages.btl_crypto.canonical import canonicalize, public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import verify_commitment
from packages.btl_crypto.merkle import MerkleTree, verify_inclusion_proof
from packages.btl_crypto.vc_eddsa_jcs import verify_proof
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys

from btl_core.config import BtlCoreSettings
from btl_core.db import connect_sqlite, init_database, write_tx
from btl_core.main import create_app
from btl_core.models import IssuerKeyRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)
from btl_dept.config import DeptSettings
from btl_dept.main import create_dept_app
from btl_dept.store import DeptStore, connect_dept_db
from btl_monitors.alert_store import AlertStore, init_monitor_db, sanitize_evidence
from btl_monitors.config import LogMonitorSettings, RecordMonitorSettings
from btl_monitors.log_monitor import LogMonitor
from btl_monitors.main import create_log_monitor_app, create_record_monitor_app
from btl_monitors.record_monitor import DeptExportTarget, RecordMonitor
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


class _E33Stack:
    """Full TB-1 (x3) + TB-2 + TB-3 witnesses (x3) + TB-3 monitors (x2)."""

    def __init__(self, tmp_path: Path, *, test_faults_enabled: bool = False) -> None:
        self.tmp_path = tmp_path
        self.keys_dir = tmp_path / "keys"
        self.priv_root = self.keys_dir / "private"
        self.manifest_path = self.keys_dir / "public-manifest.json"
        self.manifest = generate_dev_keys(self.priv_root, self.manifest_path)
        self.data_dir = tmp_path / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.holder_bindings: dict[str, str] = {}
        self.test_faults_enabled = test_faults_enabled

        op_meta = self.manifest["trust_zones"]["TB-2"]["btl_operator"]
        self.operator_pub_b64: str = op_meta["operator"]["public_key_b64"]
        self.onboarding_pub_b64: str = op_meta["onboarding_auth"]["public_key_b64"]

        self.witness_pubkeys: dict[str, str] = {
            name: str(entry["public_key_b64"])
            for name, entry in self.manifest["trust_zones"]["TB-3"]["witnesses"].items()
        }
        self.witness_tokens: dict[str, str] = json.loads(
            (self.priv_root / "tb2-btl" / "witness_tokens.json").read_text(encoding="utf-8")
        )
        self.monitor_export_tokens: dict[str, str] = json.loads(
            (self.priv_root / "tb3-record-monitor" / "export_tokens.json").read_text(
                encoding="utf-8"
            )
        )

        # Witnesses (x3)
        self.witness_servers: dict[str, _UvicornThread] = {}
        self.witness_urls: dict[str, str] = {}
        for idx, w_name in enumerate(("tb3-witness-1", "tb3-witness-2", "tb3-witness-3"), 1):
            port = _free_port()
            w_url = f"http://127.0.0.1:{port}"
            self.witness_urls[w_name] = w_url
            w_settings = WitnessSettings(
                witness_name=w_name,
                witness_key_path=self.priv_root / w_name / "witness.pem",
                db_path=self.data_dir / f"tb3-witness-{idx}.db",
                pinned_log_id=LOG_ID,
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_log_pubkey_b64=self.operator_pub_b64,
                operator_token_sha256=_sha256_hex(self.witness_tokens[w_name]),
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=port,
            )
            self.witness_servers[w_name] = _UvicornThread(
                lambda s=w_settings: create_witness_app(s, clock_fn=lambda: int(time.time())),
                port=port,
                label=w_name,
            )

        # TB-2 Core
        self.core_port = _free_port()
        self.core_url = f"http://127.0.0.1:{self.core_port}"
        self.core_db = self.data_dir / "tb2-btl.db"
        self.core_settings = BtlCoreSettings(
            db_path=self.core_db,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.priv_root / "tb2-btl" / "operator.pem",
            operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=self.witness_pubkeys,
            witness_urls=list(self.witness_urls.values()),
            witness_timeout_sec=2.0,
            witness_operator_tokens={
                self.witness_urls[w_name]: self.witness_tokens[w_name]
                for w_name in self.witness_urls
            },
            test_faults_enabled=self.test_faults_enabled,
        )
        self.dept_tokens: dict[str, str] = {
            svc: f"tok-{svc}-{secrets.token_urlsafe(18)}" for svc in DEPT_SPECS
        }
        self._seed_core_db()
        self.core_server = _UvicornThread(
            lambda: create_app(
                self.core_settings,
                enable_checkpoint_loop=False,
                holder_key_resolver=lambda r: self.holder_bindings.get(r),
                write_rate_limit="600/minute",
                history_rate_limit="600/minute",
                read_rate_limit="600/minute",
            ),
            port=self.core_port,
            label="tb2-btl",
        )

        # TB-1 Departments (x3)
        self.dept_servers: dict[str, _UvicornThread] = {}
        self.dept_dbs: dict[str, Path] = {}
        self.dept_urls: dict[str, str] = {}
        self.dept_hmac_secrets: dict[str, bytes] = {}
        domain_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        for svc, spec in DEPT_SPECS.items():
            port = _free_port()
            db_path = self.data_dir / f"{svc}.db"
            self.dept_dbs[svc] = db_path
            self.dept_urls[svc] = f"http://127.0.0.1:{port}"
            hmac_path = self.priv_root / svc / "hmac_secret.key"
            self.dept_hmac_secrets[svc] = hmac_path.read_bytes()
            role_paths = {
                role: self.priv_root / svc / f"{role}.pem" for role in spec["roles"]
            }
            settings = DeptSettings(
                service_name=svc,
                org_id=spec["org_id"],
                source_uri=f"urn:btl:dept:{spec['org_id']}",
                domain=domain_map[svc],
                db_path=db_path,
                port=port,
                btl_core_url=self.core_url,
                btl_bearer_token=self.dept_tokens[svc],
                btl_timeout_sec=3.0,
                role_key_paths=role_paths,
                hmac_secret_path=hmac_path,
                holder_keys_dir=self.priv_root / svc / "holder_keys",
                monitor_token_sha256=_sha256_hex(self.monitor_export_tokens[svc]),
                pinned_operator_pubkey_b64=self.operator_pub_b64,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_witness_pubkeys=self.witness_pubkeys,
                pinned_log_origin=LOG_ORIGIN,
                reinstatement_allowed=(svc == "tb1-rev"),
            )
            self.dept_servers[svc] = _UvicornThread(
                lambda s=settings: create_dept_app(s, enable_worker_loop=False),
                port=port,
                label=svc,
            )

        # TB-3 Record Monitor (8301-style)
        self.rm_port = _free_port()
        self.rm_db = self.data_dir / "tb3-record-monitor.db"
        self.rm_clock_dt = self.now
        rm_targets = [
            DeptExportTarget(
                service_name=svc,
                org_id=DEPT_SPECS[svc]["org_id"],
                source_uri=f"urn:btl:dept:{DEPT_SPECS[svc]['org_id']}",
                domain=domain_map[svc],
                export_url=f"{self.dept_urls[svc]}/dept-export/v1/snapshot",
                export_token=self.monitor_export_tokens[svc],
                hmac_secret_b64=base64.b64encode(self.dept_hmac_secrets[svc]).decode("ascii"),
            )
            for svc in DEPT_SPECS
        ]
        self.rm_settings = RecordMonitorSettings(
            db_path=self.rm_db,
            port=self.rm_port,
            btl_core_url=self.core_url,
            unlogged_grace_sec=60,
            dept_targets=rm_targets,
            http_timeout_sec=2.0,
        )
        self.rm_server = _UvicornThread(
            lambda: create_record_monitor_app(
                self.rm_settings, clock_fn=lambda: self.rm_clock_dt
            ),
            port=self.rm_port,
            label="tb3-record-monitor",
        )

        # TB-3 Log Monitor (8302-style)
        self.lm_port = _free_port()
        self.lm_db = self.data_dir / "tb3-log-monitor.db"
        self.lm_receipts_path = self.data_dir / "submitted_receipts.json"
        self.lm_clock_dt = self.now
        self.lm_settings = LogMonitorSettings(
            db_path=self.lm_db,
            port=self.lm_port,
            btl_core_url=self.core_url,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            pinned_operator_pubkey_b64=self.operator_pub_b64,
            pinned_operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=self.witness_pubkeys,
            witness_urls=self.witness_urls,
            receipt_feed_path=self.lm_receipts_path,
            http_timeout_sec=2.0,
        )
        self.lm_server = _UvicornThread(
            lambda: create_log_monitor_app(
                self.lm_settings, clock_fn=lambda: self.lm_clock_dt
            ),
            port=self.lm_port,
            label="tb3-log-monitor",
        )

    def _seed_core_db(self) -> None:
        init_database(self.core_db)
        conn = connect_sqlite(self.core_db)
        try:
            with write_tx(conn):
                org_repo = SqliteOrgRepo(conn)
                token_repo = SqliteTokenRepo(conn)
                key_repo = SqliteKeyRepo(conn)
                reg = TrustRegistry(
                    org_repo=org_repo,
                    token_repo=token_repo,
                    key_repo=key_repo,
                    audit_repo=SqliteAuditRepo(conn),
                )
                reg.register_org_pending(
                    org_id=ONBOARDING_ORG_ID,
                    source_uri=ONBOARDING_SOURCE,
                    allowed_event_types=["gov.issuer.key.registered"],
                    coverage_start_date="2026-12-30",
                    reinstatement_allowed=False,
                )
                reg.approve_org(ONBOARDING_ORG_ID)
                key_repo.upsert(
                    IssuerKeyRecord(
                        org_id=ONBOARDING_ORG_ID,
                        key_id=ONBOARDING_KEY_ID,
                        public_key_b64=self.onboarding_pub_b64,
                        role="onboarding_auth",
                        state="Active",
                        reg_log_index=0,
                    )
                )
                for svc, spec in DEPT_SPECS.items():
                    org_id = spec["org_id"]
                    reg.register_org_pending(
                        org_id=org_id,
                        source_uri=f"urn:btl:dept:{org_id}",
                        allowed_event_types=spec["allowed_event_types"],
                        coverage_start_date="2026-12-30",
                        reinstatement_allowed=(svc == "tb1-rev"),
                    )
                    reg.approve_org(org_id)
                    reg.register_token(
                        token_id=f"tid-{svc}",
                        org_id=org_id,
                        principal_role="service",
                        token_sha256=_sha256_hex(self.dept_tokens[svc]),
                    )
                    manifest_dept = self.manifest["trust_zones"]["TB-1"]["departments"][svc]
                    for k in manifest_dept["keys"]:
                        key_repo.upsert(
                            IssuerKeyRecord(
                                org_id=org_id,
                                key_id=k["key_id"],
                                public_key_b64=k["public_key_b64"],
                                role=k["role"],
                                state="Active",
                                reg_log_index=0,
                            )
                        )
        finally:
            conn.close()

    def start_all(self) -> None:
        for srv in self.witness_servers.values():
            srv.start()
        self.core_server.start()
        for srv in self.dept_servers.values():
            srv.start()
        self.rm_server.start()
        self.lm_server.start()

    def stop_all(self) -> None:
        for srv in (
            self.lm_server,
            self.rm_server,
            *self.dept_servers.values(),
            self.core_server,
            *self.witness_servers.values(),
        ):
            srv.stop()

    def drain_and_checkpoint(self, max_rounds: int = 8) -> None:
        for _ in range(max_rounds):
            for srv in self.dept_servers.values():
                srv.app.state.adapter.poll_once()
            self.core_server.app.state.publish_checkpoint_once()
            for srv in self.dept_servers.values():
                srv.app.state.adapter.poll_once()
            pending = 0
            for svc, srv in self.dept_servers.items():
                counts = srv.app.state.store.count_outbox_by_state()
                pending += counts["Pending"] + counts["Retrying"] + counts["Submitted"]
                del svc
            if pending == 0:
                return


def _read_db_all_bytes(db_path: Path) -> bytes:
    buf = b""
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            buf += p.read_bytes()
    return buf


def test_alert_store_redaction_and_monotonic_trigger(tmp_path: Path) -> None:
    """DM-11 strips/blocks forbidden keys and COMP-10 state cannot regress."""
    nested = {
        "event_id": "evt-1",
        "nonce_b64": "SECRET_NONCE_123",
        "private_key_pem": "BEGIN PRIVATE KEY",
        "bearer_token": "tok-xyz",
        "hmac_secret": "shhh",
        "parcel_raw": "Survey-42",
        "aadhaar": "999900001111",
        "pan": "ABCDE1234F",
        "mobile": "9000000000",
        "email": "x@example.invalid",
        "reply_text": "confidential",
        "payload_json": "{\"secret\":1}",
        "safe_nested": [{"leaf_index": 3, "nonce": "HIDE_ME"}],
    }
    clean = sanitize_evidence(nested)
    dumped = json.dumps(clean)
    for forbidden in (
        "SECRET_NONCE_123",
        "BEGIN PRIVATE KEY",
        "tok-xyz",
        "shhh",
        "Survey-42",
        "999900001111",
        "ABCDE1234F",
        "9000000000",
        "x@example.invalid",
        "confidential",
        "HIDE_ME",
    ):
        assert forbidden not in dumped
    assert clean["event_id"] == "evt-1"
    assert clean["safe_nested"][0]["leaf_index"] == 3

    db_path = tmp_path / "mon.db"
    init_monitor_db(db_path)
    store = AlertStore(db_path)
    store.upsert_last_seen(
        log_id=LOG_ID,
        origin=LOG_ORIGIN,
        tree_size=5,
        root_hash_b64="AAAA",
        timestamp_unix=1700000000,
        checkpoint_text="cp5",
        cosigs=["c1", "c2"],
    )
    with pytest.raises(sqlite3.IntegrityError, match="MONITOR_STATE_REGRESSION"):
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                "UPDATE last_seen_checkpoint SET tree_size = 4 WHERE log_id = ?;",
                (LOG_ID,),
            )
            conn.commit()
        finally:
            conn.close()
    with pytest.raises(sqlite3.IntegrityError, match="MONITOR_STATE_IMMUTABLE"):
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("DELETE FROM last_seen_checkpoint WHERE log_id = ?;", (LOG_ID,))
            conn.commit()
        finally:
            conn.close()


def test_07_22_23_24_33_fs09_record_monitor_and_redaction(tmp_path: Path) -> None:
    """TEST-07, TEST-22, TEST-23, TEST-24 (monitor), TEST-33, FS-09 & NF05 redaction."""
    stack = _E33Stack(tmp_path)
    stack.start_all()
    try:
        rev_wf = stack.dept_servers["tb1-rev"].app.state.workflow
        rti_wf = stack.dept_servers["tb1-rti"].app.state.workflow
        land_wf = stack.dept_servers["tb1-land"].app.state.workflow

        # 1. Income cert (will be tampered -> TEST-07)
        c1 = rev_wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="inbox-t07",
            synthetic_claims={"amount_inr": 100000, "tag": "SYNTH_ORIG"},
        )
        # 2. Income cert (will be backdated in DB -> TEST-33)
        c2 = rev_wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="inbox-t33",
            synthetic_claims={"amount_inr": 150000, "tag": "SYNTH_ORIG_2"},
        )
        # 3. RTI answered case (reply row will be deleted -> TEST-22)
        rti1 = rti_wf.receive_rti_application(
            mock_inbox_handle="inbox-rti-del",
            synthetic_body={"req": "SYNTH_REQ_1"},
        )
        rti_wf.assign_rti(rti1["record_ref"])
        rti_resp = rti_wf.issue_rti_response(
            rti1["record_ref"],
            synthetic_reply={"reply_note": "SYNTH_PII_TEST_VAL"},
        )
        # 4. RTI unanswered case (clock advances +31d -> TEST-23)
        rti2 = rti_wf.receive_rti_application(
            mock_inbox_handle="inbox-rti-overdue",
            synthetic_body={"req": "SYNTH_OVERDUE_REQ"},
        )
        # 5. Land e-Ferfar chain (parcel_raw tampered -> TEST-24 wrong_hmac_tag)
        parcel_secret = "SYNTH_PARCEL_SECRET_MH_777"
        land = land_wf.register_deed(mock_inbox_handle="inbox-land-1", parcel_raw=parcel_secret)
        lref = land["record_ref"]
        land_wf.initiate_mutation(lref)
        land_wf.issue_notice(lref)
        land_wf.serve_notice(lref)
        land_wf.certify_mutation(lref)
        land_wf.update_ror(lref, parcel_raw=parcel_secret)

        stack.drain_and_checkpoint()

        # Capture secret values to verify ZERO leak in monitor DB bytes
        rev_store = DeptStore(stack.dept_dbs["tb1-rev"])
        c1_row = rev_store.get_latest_record("mh-revenue-demo", c1["record_ref"])
        assert c1_row is not None
        c1_nonce = c1_row.nonce_b64

        # Inject FS-08 mutations directly into isolated TB-1 SQLite DBs
        # (a) TEST-07: edit Income amount in tb1-rev.db
        conn = connect_dept_db(stack.dept_dbs["tb1-rev"])
        try:
            with write_tx(conn):
                tampered_doc = json.loads(c1_row.payload_json)
                tampered_doc["credentialSubject"]["syntheticClaims"]["amount_inr"] = 999999
                tampered_doc["credentialSubject"]["syntheticClaims"]["marker"] = (
                    "SYNTH_PII_TEST_VAL"
                )
                conn.execute(
                    "UPDATE dept_records SET payload_json = ? "
                    "WHERE record_ref = ? AND version = ?;",
                    (json.dumps(tampered_doc, sort_keys=True), c1["record_ref"], c1_row.version),
                )
                # (b) TEST-33 backdated row in dept DB
                older_ts = _iso(stack.now - timedelta(hours=30))
                conn.execute(
                    "UPDATE dept_records SET decision_time_utc = ? WHERE record_ref = ?;",
                    (older_ts, c2["record_ref"]),
                )
                # (c) TEST-33 unlogged row past 60s grace window
                unlogged_ts = _iso(stack.now - timedelta(seconds=120))
                conn.execute(
                    """
                    INSERT INTO dept_records (
                        org_id, record_ref, version, domain, record_type, payload_json,
                        workflow_status, nonce_b64, parcel_raw, holder_pubkey_b64,
                        holder_privkey_path, created_at_utc, decision_time_utc, linked_event_id
                    ) VALUES (?, ?, 1, 'certificate', 'income_certificate', '{}',
                              'Active', 'unlogged-nonce-val', NULL, NULL, NULL, ?, ?, NULL);
                    """,
                    ("mh-revenue-demo", "urn:btl:cert:unlogged-synth-01", unlogged_ts, unlogged_ts),
                )
        finally:
            conn.close()

        # (d) TEST-22: delete logged gov.rti.response.issued row from tb1-rti.db
        conn = connect_dept_db(stack.dept_dbs["tb1-rti"])
        try:
            with write_tx(conn):
                conn.execute(
                    "DELETE FROM dept_records WHERE linked_event_id = ?;",
                    (rti_resp["event_id"],),
                )
        finally:
            conn.close()

        # (e) TEST-24: corrupt parcel_raw in tb1-land.db so HMAC mismatches logged uniqueness_tag
        conn = connect_dept_db(stack.dept_dbs["tb1-land"])
        try:
            with write_tx(conn):
                conn.execute(
                    """
                    UPDATE dept_records
                    SET parcel_raw = 'SYNTH_PARCEL_TAMPERED_999'
                    WHERE record_ref = ? AND record_type = 'gov.land.ror.updated';
                    """,
                    (lref,),
                )
        finally:
            conn.close()

        # Advance Record Monitor clock >30 days for TEST-23 (no HTTP clock backdoor!)
        stack.rm_clock_dt = stack.now + timedelta(days=31)
        rm: RecordMonitor = stack.rm_server.app.state.monitor
        result = rm.poll_once()
        assert result["status"] in {"ALERTS", "OK"}

        alerts_resp = httpx.get(f"{stack.rm_server.base_url}/monitor/v1/alerts", timeout=5.0)
        assert alerts_resp.status_code == 200
        alerts = alerts_resp.json()["alerts"]
        codes = {a["alert_code"] for a in alerts}
        for expected in (
            "tampered",
            "deleted",
            "unlogged",
            "backdated",
            "wrong_hmac_tag",
            "RTI_overdue_30d",
        ):
            assert expected in codes, f"Missing expected alert {expected}; got {codes}"

        # TEST-07 details check
        tamp = next(a for a in alerts if a["alert_code"] == "tampered")
        assert tamp["severity"] == "CRITICAL"
        assert tamp["event_id"] == c1["event_id"]
        assert tamp["leaf_index"] is not None
        assert tamp["checkpoint_size"] is not None
        tamp_ev = tamp["evidence"]
        assert tamp_ev["expected_commitment"] != tamp_ev["recomputed_commitment"]

        # TEST-23 wording check: strictly factual, never claims illegality/breach
        overdue = next(a for a in alerts if a["alert_code"] == "RTI_overdue_30d")
        assert overdue["record_ref"] == rti2["record_ref"]
        lowered_summary = overdue["mismatch_summary"].lower()
        assert "not a legal" in lowered_summary
        assert "illegal" not in lowered_summary
        assert "statutory breach" not in lowered_summary

        # TEST-22 public log check: zero RTI reply text in TB-2 DB
        core_bytes = _read_db_all_bytes(stack.core_db)
        assert b"SYNTH_PII_TEST_VAL" not in core_bytes
        assert c1_nonce.encode("ascii") not in core_bytes
        assert parcel_secret.encode("ascii") not in core_bytes

        # FS-09: stop IF-INT-01 export -> MUST report DEGRADED + degraded_coverage
        stack.dept_servers["tb1-rev"].stop()
        deg_res = rm.poll_once()
        assert deg_res["status"] == "DEGRADED"
        status_resp = httpx.get(f"{stack.rm_server.base_url}/monitor/v1/status", timeout=5.0)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "DEGRADED"
        alerts_after = httpx.get(
            f"{stack.rm_server.base_url}/monitor/v1/alerts", timeout=5.0
        ).json()
        assert "degraded_coverage" in {a["alert_code"] for a in alerts_after["alerts"]}

        # NF05 raw-byte scan of tb3-record-monitor.db
        rm_bytes = _read_db_all_bytes(stack.rm_db)
        for secret_needle in (
            c1_nonce,
            "unlogged-nonce-val",
            parcel_secret,
            "SYNTH_PARCEL_TAMPERED_999",
            "SYNTH_PII_TEST_VAL",
            "BEGIN PRIVATE KEY",
            *stack.monitor_export_tokens.values(),
            *stack.dept_tokens.values(),
        ):
            assert secret_needle.encode("utf-8") not in rm_bytes, (
                f"Secret/PII leaked into tb3-record-monitor.db: {secret_needle[:12]}..."
            )
    finally:
        stack.stop_all()


def test_19_fs06_log_monitor_split_view_and_degraded(tmp_path: Path) -> None:
    """TEST-19 / FS-06 split view, inconsistent_tree, unwitnessed & monitoring_degraded."""
    stack = _E33Stack(tmp_path)
    stack.start_all()
    try:
        rev_wf = stack.dept_servers["tb1-rev"].app.state.workflow
        rev_wf.issue_certificate(
            record_type="domicile_certificate",
            mock_inbox_handle="inbox-lm-1",
            synthetic_claims={"slot": 1},
        )
        stack.drain_and_checkpoint()

        lm: LogMonitor = stack.lm_server.app.state.monitor
        clean = lm.poll_once()
        assert clean["status"] == "OK"
        cp_resp = httpx.get(f"{stack.core_url}/v1/checkpoints/latest", timeout=5.0)
        assert cp_resp.status_code == 200
        good_cp = cp_resp.json()

        # Spin up a rogue TB-2 lookalike serving a forked root at the same tree_size
        fake_root_b64 = base64.b64encode(b"\xaa" * 32).decode("ascii")
        rogue_mode = {"mode": "split_view"}
        rogue_app = FastAPI()

        @rogue_app.get("/v1/checkpoints/latest")
        async def rogue_latest() -> dict[str, Any]:
            if rogue_mode["mode"] == "split_view":
                return {**good_cp, "root_hash_b64": fake_root_b64}
            if rogue_mode["mode"] == "unwitnessed":
                return {**good_cp, "cosignatures": good_cp["cosignatures"][:1]}
            if rogue_mode["mode"] == "shrink":
                return {**good_cp, "tree_size": good_cp["tree_size"] - 1}
            return {
                **good_cp,
                "tree_size": good_cp["tree_size"] + 1,
                "root_hash_b64": fake_root_b64,
            }

        @rogue_app.get("/v1/checkpoints/{old_sz}/consistency/{new_sz}")
        async def rogue_consistency(old_sz: int, new_sz: int) -> dict[str, Any]:
            return {
                "old_size": old_sz,
                "new_size": new_sz,
                "consistency_proof": [base64.b64encode(b"\xbb" * 32).decode("ascii")],
            }

        @rogue_app.get("/v1/entries")
        async def rogue_entries(start: int, end: int) -> dict[str, Any]:
            return {"start": start, "end": end, "count": 0, "entries": []}

        @rogue_app.get("/readyz")
        async def rogue_ready() -> dict[str, str]:
            return {"status": "ready"}

        rogue_port = _free_port()
        rogue_srv = _UvicornThread(lambda: rogue_app, rogue_port, "rogue-log")
        rogue_srv.start()
        try:
            rogue_lm_db = tmp_path / "data" / "rogue-lm.db"
            init_monitor_db(rogue_lm_db)
            rogue_lm = LogMonitor(
                settings=LogMonitorSettings(
                    db_path=rogue_lm_db,
                    port=_free_port(),
                    btl_core_url=rogue_srv.base_url,
                    log_id=LOG_ID,
                    log_origin=LOG_ORIGIN,
                    pinned_operator_pubkey_b64=stack.operator_pub_b64,
                    pinned_operator_key_id=OPERATOR_KEY_ID,
                    pinned_witness_pubkeys=stack.witness_pubkeys,
                    witness_urls=stack.witness_urls,
                    http_timeout_sec=2.0,
                ),
                clock_fn=lambda: stack.now,
            )
            # TEST-19: split view vs real witnesses (same tree_size, different roots)
            rogue_lm.poll_once()
            alerts_split = AlertStore(rogue_lm_db).list_alerts()
            split = next(a for a in alerts_split if a["alert_code"] == "split_view_detected")
            assert split["severity"] == "CRITICAL"
            assert fake_root_b64 in json.dumps(split["evidence"])
            assert good_cp["root_hash_b64"] in json.dumps(split["evidence"])

            # Unwitnessed checkpoint (<2 valid cosigs)
            rogue_mode["mode"] = "unwitnessed"
            rogue_lm.poll_once()
            codes_now = {a["alert_code"] for a in AlertStore(rogue_lm_db).list_alerts()}
            assert "unwitnessed_checkpoint" in codes_now

            # Inconsistent tree (fake consistency proof on growth)
            rogue_mode["mode"] = "bad_consistency"
            lm_bad_db = tmp_path / "data" / "badcons-lm.db"
            init_monitor_db(lm_bad_db)
            lm_bad = LogMonitor(
                settings=LogMonitorSettings(
                    db_path=lm_bad_db,
                    port=_free_port(),
                    btl_core_url=rogue_srv.base_url,
                    log_id=LOG_ID,
                    log_origin=LOG_ORIGIN,
                    pinned_operator_pubkey_b64=stack.operator_pub_b64,
                    pinned_operator_key_id=OPERATOR_KEY_ID,
                    pinned_witness_pubkeys=stack.witness_pubkeys,
                    witness_urls={},
                    http_timeout_sec=2.0,
                ),
                clock_fn=lambda: stack.now,
            )
            # Seed prior state at good_cp size so next poll triggers consistency check
            AlertStore(lm_bad_db).upsert_last_seen(
                log_id=LOG_ID,
                origin=LOG_ORIGIN,
                tree_size=good_cp["tree_size"],
                root_hash_b64=good_cp["root_hash_b64"],
                timestamp_unix=good_cp["timestamp_unix"],
                checkpoint_text=good_cp["checkpoint_text"],
                cosigs=good_cp["cosignatures"],
            )
            lm_bad.poll_once()
            assert "inconsistent_tree" in {
                a["alert_code"] for a in AlertStore(lm_bad_db).list_alerts()
            }
        finally:
            rogue_srv.stop()

        # Stop witness 3 -> COMP-10 MUST emit monitoring_degraded & report DEGRADED
        stack.witness_servers["tb3-witness-3"].stop()
        deg = lm.poll_once()
        assert deg["status"] == "DEGRADED"
        lm_alerts = httpx.get(f"{stack.lm_server.base_url}/monitor/v1/alerts", timeout=5.0).json()
        assert "monitoring_degraded" in {a["alert_code"] for a in lm_alerts["alerts"]}

        # Secret hygiene check on tb3-log-monitor.db
        lm_bytes = _read_db_all_bytes(stack.lm_db)
        for secret_needle in (
            "BEGIN PRIVATE KEY",
            *stack.witness_tokens.values(),
            *stack.monitor_export_tokens.values(),
        ):
            assert secret_needle.encode("utf-8") not in lm_bytes
    finally:
        stack.stop_all()


def test_20_fs03_receipt_timeout_60s(tmp_path: Path) -> None:
    """TEST-20 / FS-03: operator signs 60s receipt & suppresses append -> COMP-10 alerts."""
    stack = _E33Stack(tmp_path, test_faults_enabled=True)
    stack.start_all()
    try:
        # Build a valid signed MH Revenue event using dept keys
        rev_priv_dir = stack.priv_root / "tb1-rev"
        evt_id = "evt-fs03-dropped-01"
        rec_ref = "urn:btl:cert:fs03-01"
        now_iso = _iso(stack.now)
        base_env: dict[str, Any] = {
            "specversion": "1.0",
            "id": evt_id,
            "source": "urn:btl:dept:mh-revenue-demo",
            "type": "gov.record.issued",
            "subject": rec_ref,
            "time": now_iso,
            "datacontenttype": "application/json",
            "data": {
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": now_iso,
                "submission_time": now_iso,
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "income_certificate",
                "record_commitment": "sha256:" + "0" * 64,
                "uniqueness_tag": None,
                "record_version": 1,
                "previous_event_id": None,
            },
        }
        env = {
            **base_env,
            "signatures": [
                sign_envelope_role(
                    base_env,
                    role=role,
                    key_id=f"mh-revenue-demo:{role}:v1",
                    private_key=_load_priv_pem(rev_priv_dir / f"{role}.pem"),
                )
                for role in ("preparer", "approver")
            ],
        }
        conn = connect_sqlite(stack.core_db)
        try:
            res = stack.core_server.app.state.ingestion_service.submit_event(
                canonicalize(env),
                stack.dept_tokens["tb1-rev"],
                "req-fs03",
                conn=conn,
                drop_append_for_test=True,
            )
        finally:
            conn.close()
        assert res.http_status == 202
        assert res.leaf is None
        assert res.receipt is not None

        # Feed signed receipt to COMP-10 via safe JSON feed file
        stack.lm_receipts_path.write_text(json.dumps([res.receipt]), encoding="utf-8")
        lm: LogMonitor = stack.lm_server.app.state.monitor

        # At +55s (before deadline): NO timeout alert
        stack.lm_clock_dt = datetime.fromisoformat(
            res.receipt["accepted_at_utc"].replace("Z", "+00:00")
        ) + timedelta(seconds=55)
        lm.poll_once()
        codes_early = {a["alert_code"] for a in AlertStore(stack.lm_db).list_alerts()}
        assert "receipt_timeout_60s" not in codes_early

        # At +61s (past deadline): CRITICAL receipt_timeout_60s alert citing receipt hash!
        stack.lm_clock_dt = datetime.fromisoformat(
            res.receipt["accepted_at_utc"].replace("Z", "+00:00")
        ) + timedelta(seconds=61)
        lm.poll_once()
        alerts = AlertStore(stack.lm_db).list_alerts()
        timeout_alert = next(a for a in alerts if a["alert_code"] == "receipt_timeout_60s")
        assert timeout_alert["severity"] == "CRITICAL"
        assert timeout_alert["event_id"] == evt_id
        assert "receipt_sha256" in timeout_alert["evidence"]
    finally:
        stack.stop_all()


def test_38_fs10_dept_db_wipe_and_cli_fault_harness(tmp_path: Path) -> None:
    """TEST-38 / FS-10: wipe tb1-rev.db -> TB-2 root & DM-12 bundle remain intact."""
    stack = _E33Stack(tmp_path)
    stack.start_all()
    try:
        rev_wf = stack.dept_servers["tb1-rev"].app.state.workflow
        issued = rev_wf.issue_certificate(
            record_type="caste_certificate",
            mock_inbox_handle="inbox-fs10",
            synthetic_claims={"band": "SYNTH_KEEP"},
        )
        stack.drain_and_checkpoint()

        # Save citizen DM-12 bundle, VC doc, and public log Merkle root BEFORE wipe
        outbox_item = stack.dept_servers["tb1-rev"].app.state.store.get_outbox_item(
            issued["event_id"]
        )
        assert outbox_item is not None and outbox_item.bundle_json is not None
        saved_bundle = json.loads(outbox_item.bundle_json)
        rev_rec = stack.dept_servers["tb1-rev"].app.state.store.get_latest_record(
            "mh-revenue-demo", issued["record_ref"]
        )
        assert rev_rec is not None
        saved_vc_doc = json.loads(rev_rec.payload_json)

        entries_before = httpx.get(
            f"{stack.core_url}/v1/entries", params={"start": 0, "end": 0}, timeout=5.0
        ).json()["entries"]
        tree_before = MerkleTree()
        for e in entries_before:
            tree_before.append(base64.b64decode(e["envelope_bytes_b64"]))
        root_before = tree_before.root_b64()

        # Stop tb1-rev and COMPLETELY WIPE its SQLite DB (+ WAL/SHM)
        stack.dept_servers["tb1-rev"].stop()
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(stack.dept_dbs["tb1-rev"]) + suffix)
            if p.exists():
                p.unlink()
        assert not stack.dept_dbs["tb1-rev"].exists()

        # Public BTL log root, entries, and proof endpoint MUST remain completely intact
        entries_after = httpx.get(
            f"{stack.core_url}/v1/entries", params={"start": 0, "end": 0}, timeout=5.0
        ).json()["entries"]
        tree_after = MerkleTree()
        for e in entries_after:
            tree_after.append(base64.b64decode(e["envelope_bytes_b64"]))
        assert tree_after.root_b64() == root_before

        proof_resp = httpx.get(f"{stack.core_url}/v1/proofs/{issued['event_id']}", timeout=5.0)
        assert proof_resp.status_code == 200
        proof_data = proof_resp.json()
        cp = proof_data["checkpoint"]
        assert cp["root_hash_b64"] == root_before

        # Independently verify citizen's saved VC doc & DM-12 bundle completely offline
        rev_keys = stack.manifest["trust_zones"]["TB-1"]["departments"]["tb1-rev"]["keys"]
        rev_approver_pub = next(k["public_key_b64"] for k in rev_keys if k["role"] == "approver")
        rev_service_pub = next(k["public_key_b64"] for k in rev_keys if k["role"] == "service")
        assert verify_proof(saved_vc_doc, rev_approver_pub) is True
        assert verify_proof(saved_bundle, rev_service_pub) is True
        nonce = base64.b64decode(saved_bundle["nonce_b64"])
        expected_c = saved_bundle["event"]["data"]["record_commitment"]
        assert verify_commitment(saved_vc_doc, nonce, expected_c) is True
        audit_path = [base64.b64decode(x) for x in saved_bundle["inclusion_proof_b64"]]
        leaf_bytes = canonicalize(saved_bundle["event"])
        root_bytes = base64.b64decode(saved_bundle["checkpoint"]["root_hash_b64"])
        assert (
            verify_inclusion_proof(
                leaf_bytes,
                saved_bundle["leaf_index"],
                saved_bundle["checkpoint"]["tree_size"],
                audit_path,
                root_bytes,
            )
            is True
        )
        witnessed = verify_witness_quorum(
            saved_bundle["checkpoint"]["witness_cosignatures"],
            stack.witness_pubkeys,
            LOG_ORIGIN,
            saved_bundle["checkpoint"]["tree_size"],
            root_bytes,
            expected_body_time=saved_bundle["checkpoint"]["timestamp"],
            min_quorum=2,
        )
        assert len(witnessed) >= 2
    finally:
        stack.stop_all()

    # Smoke-test standalone CLI fault-injection harness (FS-01..FS-11)
    repo_root = Path(__file__).resolve().parent.parent.parent
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(repo_root / "scripts" / "simulate_faults.py"), "--drill", "fs08"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"simulate_faults fs08 failed: {proc.stderr}\n{proc.stdout}"
    assert "PASS" in proc.stdout
    assert "FS-08" in proc.stdout
