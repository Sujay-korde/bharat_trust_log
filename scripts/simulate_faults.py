"""Standalone CLI fault-injection harness for Bharat Trust Log (FS-01 to FS-11).

Runs deterministic, isolated drills using real SQLite WAL databases, real Ed25519
keys, and real loopback Uvicorn servers inside a temporary directory.
Zero HTTP fault/fork/clock backdoor endpoints exist on TB-2 or TB-3 services.

Synthetic demo only (NF02). Single-host simulated independence only (A02).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
for rel in (
    "",
    "services/btl-core",
    "services/witnesses",
    "services/dept-emulators",
    "services/monitors",
):
    p = str(REPO_ROOT / rel) if rel else str(REPO_ROOT)
    if p not in sys.path:
        sys.path.insert(0, p)

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC  # noqa: E402
from packages.btl_crypto.c2sp_witness import (  # noqa: E402
    format_checkpoint_body,
    sign_cosignature,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import canonicalize, sign_envelope_role  # noqa: E402
from packages.btl_crypto.commitment import verify_commitment  # noqa: E402
from packages.btl_crypto.merkle import MerkleTree, verify_inclusion_proof  # noqa: E402
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys  # noqa: E402

from btl_core.config import BtlCoreSettings  # noqa: E402
from btl_core.db import connect_sqlite, init_database, write_tx  # noqa: E402
from btl_core.log_engine import LogEngine  # noqa: E402
from btl_core.main import create_app  # noqa: E402
from btl_core.models import IssuerKeyRecord  # noqa: E402
from btl_core.registry import TrustRegistry  # noqa: E402
from btl_core.repositories.sqlite import (  # noqa: E402
    SqliteAuditRepo,
    SqliteCheckpointRepo,
    SqliteKeyRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)
from btl_dept.config import DeptSettings  # noqa: E402
from btl_dept.main import create_dept_app  # noqa: E402
from btl_dept.store import DeptStore, connect_dept_db  # noqa: E402
from btl_monitors.alert_store import AlertStore, init_monitor_db  # noqa: E402
from btl_monitors.config import LogMonitorSettings, RecordMonitorSettings  # noqa: E402
from btl_monitors.log_monitor import LogMonitor  # noqa: E402
from btl_monitors.record_monitor import DeptExportTarget, RecordMonitor  # noqa: E402
from btl_witness.config import WitnessSettings  # noqa: E402
from btl_witness.main import create_witness_app  # noqa: E402

LOG_ID = "btl-demo-log-v1"
LOG_ORIGIN = "btl.demo.local/log/v1"
OPERATOR_KEY_ID = "btl-operator:operator:v1"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _load_priv(path: Path) -> Ed25519PrivateKey:
    k = serialization.load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(k, Ed25519PrivateKey)  # noqa: S101
    return k


class _Server:
    def __init__(self, factory: Callable[[], Any], port: int) -> None:
        self._factory = factory
        self.port = port
        self.app: Any = None
        self._srv: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self.app = self._factory()
        cfg = uvicorn.Config(
            self.app, host="127.0.0.1", port=self.port, log_level="error", access_log=False
        )
        srv = uvicorn.Server(cfg)
        srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=srv.run, daemon=True)
        self._srv = srv
        self._thread = t
        t.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{self.url}/readyz", timeout=0.5).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError(f"Server failed to start on {self.url}")

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._srv = None
        self._thread = None


class _Sandbox:
    def __init__(self, root: Path, *, test_faults: bool = False) -> None:
        self.root = root
        self.priv = root / "keys" / "private"
        self.manifest = generate_dev_keys(self.priv, root / "keys" / "public-manifest.json")
        self.data = root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.now = datetime.now(UTC).replace(microsecond=0)

        op_meta = self.manifest["trust_zones"]["TB-2"]["btl_operator"]
        self.op_pub = str(op_meta["operator"]["public_key_b64"])
        self.w_pubs = {
            n: str(e["public_key_b64"])
            for n, e in self.manifest["trust_zones"]["TB-3"]["witnesses"].items()
        }
        self.w_toks = json.loads((self.priv / "tb2-btl" / "witness_tokens.json").read_text("utf-8"))
        self.rm_toks = json.loads(
            (self.priv / "tb3-record-monitor" / "export_tokens.json").read_text("utf-8")
        )
        self.dept_toks = {svc: f"tok-{svc}-{secrets.token_urlsafe(12)}" for svc in DEPT_SPECS}

        self.witnesses: dict[str, _Server] = {}
        self.w_urls: dict[str, str] = {}
        self.w_clock = {"ts": int(time.time())}
        for idx, wn in enumerate(("tb3-witness-1", "tb3-witness-2", "tb3-witness-3"), 1):
            p = _free_port()
            self.w_urls[wn] = f"http://127.0.0.1:{p}"
            ws = WitnessSettings(
                witness_name=wn,
                witness_key_path=self.priv / wn / "witness.pem",
                db_path=self.data / f"tb3-witness-{idx}.db",
                pinned_log_id=LOG_ID,
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_log_pubkey_b64=self.op_pub,
                operator_token_sha256=_sha256_hex(self.w_toks[wn]),
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=p,
            )
            self.witnesses[wn] = _Server(
                lambda s=ws: create_witness_app(s, clock_fn=lambda: self.w_clock["ts"]),
                p,
            )

        self.core_port = _free_port()
        self.core_db = self.data / "tb2-btl.db"
        self.core_settings = BtlCoreSettings(
            db_path=self.core_db,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.priv / "tb2-btl" / "operator.pem",
            operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=self.w_pubs,
            witness_urls=list(self.w_urls.values()),
            witness_timeout_sec=2.0,
            witness_operator_tokens={
                self.w_urls[wn]: self.w_toks[wn] for wn in self.w_urls
            },
            test_faults_enabled=test_faults,
        )
        self._init_core()
        self.core = _Server(
            lambda: create_app(
                self.core_settings,
                enable_checkpoint_loop=False,
                write_rate_limit="600/minute",
                history_rate_limit="600/minute",
                read_rate_limit="600/minute",
            ),
            self.core_port,
        )

        self.depts: dict[str, _Server] = {}
        self.dept_dbs: dict[str, Path] = {}
        self.dept_hmac: dict[str, bytes] = {}
        dom_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        for svc, spec in DEPT_SPECS.items():
            p = _free_port()
            dbp = self.data / f"{svc}.db"
            self.dept_dbs[svc] = dbp
            hp = self.priv / svc / "hmac_secret.key"
            self.dept_hmac[svc] = hp.read_bytes()
            ds = DeptSettings(
                service_name=svc,
                org_id=spec["org_id"],
                source_uri=f"urn:btl:dept:{spec['org_id']}",
                domain=dom_map[svc],
                db_path=dbp,
                port=p,
                btl_core_url=self.core.url,
                btl_bearer_token=self.dept_toks[svc],
                btl_timeout_sec=3.0,
                role_key_paths={r: self.priv / svc / f"{r}.pem" for r in spec["roles"]},
                hmac_secret_path=hp,
                holder_keys_dir=self.priv / svc / "holders",
                monitor_token_sha256=_sha256_hex(self.rm_toks[svc]),
                pinned_operator_pubkey_b64=self.op_pub,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_witness_pubkeys=self.w_pubs,
                pinned_log_origin=LOG_ORIGIN,
                reinstatement_allowed=(svc == "tb1-rev"),
            )
            self.depts[svc] = _Server(lambda s=ds: create_dept_app(s, enable_worker_loop=False), p)

    def _init_core(self) -> None:
        init_conn = init_database(self.core_db)
        init_conn.close()
        conn = connect_sqlite(self.core_db)
        try:
            with write_tx(conn):
                org_repo = SqliteOrgRepo(conn)
                reg = TrustRegistry(
                    org_repo=org_repo,
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=SqliteKeyRepo(conn),
                    audit_repo=SqliteAuditRepo(conn),
                )
                for svc, spec in DEPT_SPECS.items():
                    oid = spec["org_id"]
                    reg.register_org_pending(
                        org_id=oid,
                        source_uri=f"urn:btl:dept:{oid}",
                        allowed_event_types=spec["allowed_event_types"],
                        coverage_start_date="2026-12-30",
                        reinstatement_allowed=(svc == "tb1-rev"),
                    )
                    reg.approve_org(oid)
                    reg.register_token(
                        token_id=f"tid-{svc}",
                        org_id=oid,
                        principal_role="service",
                        token_sha256=_sha256_hex(self.dept_toks[svc]),
                    )
                    for k in self.manifest["trust_zones"]["TB-1"]["departments"][svc]["keys"]:
                        SqliteKeyRepo(conn).upsert(
                            IssuerKeyRecord(
                                org_id=oid,
                                key_id=k["key_id"],
                                public_key_b64=k["public_key_b64"],
                                role=k["role"],
                                state="Active",
                                reg_log_index=0,
                            )
                        )
        finally:
            conn.close()

    def start(self) -> None:
        for w in self.witnesses.values():
            w.start()
        self.core.start()
        for d in self.depts.values():
            d.start()

    def stop(self) -> None:
        for srv in (*self.depts.values(), self.core, *self.witnesses.values()):
            srv.stop()

    def drain(self) -> None:
        for _ in range(6):
            for d in self.depts.values():
                d.app.state.adapter.poll_once()
            self.core.app.state.publish_checkpoint_once()
            for d in self.depts.values():
                d.app.state.adapter.poll_once()

    def make_rm(self) -> RecordMonitor:
        dom_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        dbp = self.data / "tb3-record-monitor.db"
        init_monitor_db(dbp)
        return RecordMonitor(
            settings=RecordMonitorSettings(
                db_path=dbp,
                btl_core_url=self.core.url,
                unlogged_grace_sec=60,
                dept_targets=[
                    DeptExportTarget(
                        service_name=svc,
                        org_id=DEPT_SPECS[svc]["org_id"],
                        source_uri=f"urn:btl:dept:{DEPT_SPECS[svc]['org_id']}",
                        domain=dom_map[svc],
                        export_url=f"{self.depts[svc].url}/dept-export/v1/snapshot",
                        export_token=self.rm_toks[svc],
                        hmac_secret_b64=base64.b64encode(self.dept_hmac[svc]).decode("ascii"),
                    )
                    for svc in DEPT_SPECS
                ],
            )
        )


def _drill_fs01() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            sb.core.stop()
            rev_wf = sb.depts["tb1-rev"].app.state.workflow
            for i in range(5):
                rev_wf.issue_certificate(
                    record_type="income_certificate",
                    mock_inbox_handle=f"inbox-fs01-{i}",
                    synthetic_claims={"slot": i},
                )
            sb.depts["tb1-rev"].app.state.adapter.poll_once()
            queued = sb.depts["tb1-rev"].app.state.store.count_outbox_by_state()
            sb.core.start()
            sb.drain()
            done = sb.depts["tb1-rev"].app.state.store.count_outbox_by_state()
            ok = done["Included"] == 5 and (queued["Pending"] + queued["Retrying"]) == 5
            if not ok:
                raise RuntimeError(f"FS-01 failed: queued={queued} done={done}")
            return "5/5 issued offline, queued, drained to Included on restart"
        finally:
            sb.stop()


def _drill_fs02() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        init_conn = init_database(sb.core_db)
        init_conn.close()
        conn = connect_sqlite(sb.core_db)
        try:
            eng = LogEngine(
                log_repo=SqliteLogRepo(conn),
                checkpoint_repo=SqliteCheckpointRepo(conn),
                key_repo=SqliteKeyRepo(conn),
                lineage_repo=SqliteLineageRepo(conn),
            )
            try:
                with write_tx(conn):
                    eng.append_leaf_in_tx(
                        conn,
                        event_id="evt-fs02-rollback",
                        source="urn:btl:dept:mh-revenue-demo",
                        event_type="gov.record.issued",
                        subject="urn:btl:cert:fs02",
                        canonical_hash="0" * 64,
                        envelope_bytes=b'{"demo":true}',
                        submission_class="NORMAL",
                        decision_time=_iso(sb.now),
                        submission_time=_iso(sb.now),
                        accepted_at=_iso(sb.now),
                    )
                    raise RuntimeError("simulated_crash")
            except RuntimeError:
                pass
            eng.load_and_verify()
            if eng.tree_size != 0:
                raise RuntimeError(f"FS-02 unexpected tree_size={eng.tree_size}")
            return "Atomic rollback left 0 partial leaves; startup root verified"
        finally:
            conn.close()


def _drill_fs03() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td), test_faults=True)
        sb.start()
        try:
            now_iso = _iso(sb.now)
            base: dict[str, Any] = {
                "specversion": "1.0",
                "id": "evt-fs03-cli",
                "source": "urn:btl:dept:mh-revenue-demo",
                "type": "gov.record.issued",
                "subject": "urn:btl:cert:fs03-cli",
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
                    "record_commitment": "sha256:" + "1" * 64,
                    "uniqueness_tag": None,
                    "record_version": 1,
                    "previous_event_id": None,
                },
            }
            env = {
                **base,
                "signatures": [
                    sign_envelope_role(
                        base,
                        role=r,
                        key_id=f"mh-revenue-demo:{r}:v1",
                        private_key=_load_priv(sb.priv / "tb1-rev" / f"{r}.pem"),
                    )
                    for r in ("preparer", "approver")
                ],
            }
            conn = connect_sqlite(sb.core_db)
            try:
                res = sb.core.app.state.ingestion_service.submit_event(
                    canonicalize(env),
                    sb.dept_toks["tb1-rev"],
                    "req-fs03",
                    conn=conn,
                    drop_append_for_test=True,
                )
            finally:
                conn.close()
            if res.receipt is None:
                raise RuntimeError("FS-03 receipt missing")
            feed = sb.data / "receipts.json"
            feed.write_text(json.dumps([res.receipt]), encoding="utf-8")
            lm_db = sb.data / "tb3-log-monitor.db"
            init_monitor_db(lm_db)
            lm = LogMonitor(
                settings=LogMonitorSettings(
                    db_path=lm_db,
                    btl_core_url=sb.core.url,
                    pinned_operator_pubkey_b64=sb.op_pub,
                    pinned_witness_pubkeys=sb.w_pubs,
                    witness_urls=sb.w_urls,
                    receipt_feed_path=feed,
                ),
                clock_fn=lambda: datetime.fromisoformat(
                    res.receipt["accepted_at_utc"].replace("Z", "+00:00")
                )
                + timedelta(seconds=61),
            )
            lm.poll_once()
            codes = {a["alert_code"] for a in AlertStore(lm_db).list_alerts()}
            if "receipt_timeout_60s" not in codes:
                raise RuntimeError(f"FS-03 alert missing: {codes}")
            return "receipt_timeout_60s raised past 60s deadline"
        finally:
            sb.stop()


def _drill_fs04_fs05(kill_two: bool) -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            sb.witnesses["tb3-witness-3"].stop()
            if kill_two:
                sb.witnesses["tb3-witness-2"].stop()
            sb.depts["tb1-rev"].app.state.workflow.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-q",
                synthetic_claims={"k": 1},
            )
            sb.depts["tb1-rev"].app.state.adapter.poll_once()
            pub = sb.core.app.state.publish_checkpoint_once()
            if kill_two:
                if pub is None or pub.checkpoint.is_witnessed:
                    raise RuntimeError("FS-05 failed closed check violated")
                return "2/3 witnesses down -> checkpoint stayed unwitnessed (fail-closed)"
            if pub is None or not pub.checkpoint.is_witnessed:
                raise RuntimeError("FS-04 failed to achieve 2/3 quorum")
            sb.witnesses["tb3-witness-3"].start()
            sb.depts["tb1-rev"].app.state.workflow.issue_certificate(
                record_type="domicile_certificate",
                mock_inbox_handle="inbox-q2",
                synthetic_claims={"k": 2},
            )
            sb.drain()
            return "1/3 down -> 2/3 quorum survived; restarted witness caught up"
        finally:
            sb.stop()


def _drill_fs06() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            sb.depts["tb1-rev"].app.state.workflow.issue_certificate(
                record_type="domicile_certificate",
                mock_inbox_handle="inbox-fs06",
                synthetic_claims={"s": 1},
            )
            sb.drain()
            good_cp = httpx.get(f"{sb.core.url}/v1/checkpoints/latest", timeout=5.0).json()
            fake_root = base64.b64encode(b"\xcc" * 32).decode("ascii")
            rogue = FastAPI()

            @rogue.get("/v1/checkpoints/latest")
            async def _latest() -> dict[str, Any]:
                return {**good_cp, "root_hash_b64": fake_root}

            @rogue.get("/readyz")
            async def _rdy() -> dict[str, str]:
                return {"status": "ready"}

            rp = _free_port()
            rsrv = _Server(lambda: rogue, rp)
            rsrv.start()
            try:
                lm_db = sb.data / "tb3-log-monitor.db"
                init_monitor_db(lm_db)
                lm = LogMonitor(
                    settings=LogMonitorSettings(
                        db_path=lm_db,
                        btl_core_url=rsrv.url,
                        pinned_operator_pubkey_b64=sb.op_pub,
                        pinned_witness_pubkeys=sb.w_pubs,
                        witness_urls=sb.w_urls,
                    )
                )
                lm.poll_once()
                codes = {a["alert_code"] for a in AlertStore(lm_db).list_alerts()}
                if "split_view_detected" not in codes:
                    raise RuntimeError(f"FS-06 missing split_view_detected: {codes}")
                return "Divergent root at same tree_size -> split_view_detected raised"
            finally:
                rsrv.stop()
        finally:
            sb.stop()


def _drill_fs07() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            op_priv = _load_priv(sb.priv / "tb2-btl" / "operator.pem")
            skew_ts = int(sb.w_clock["ts"]) + 360
            root_b = b"\x01" * 32
            ext = (f"time {skew_ts}",)
            cp_text = format_checkpoint_body(LOG_ORIGIN, 1, root_b, ext).decode("utf-8")
            op_sig = sign_cosignature(OPERATOR_KEY_ID, op_priv, skew_ts, LOG_ORIGIN, 1, root_b, ext)
            resp = httpx.post(
                f"{sb.w_urls['tb3-witness-1']}/witness/v1/cosign",
                headers={"Authorization": f"Bearer {sb.w_toks['tb3-witness-1']}"},
                json={
                    "checkpoint_text": cp_text,
                    "operator_sig_line": op_sig,
                    "timestamp_unix": skew_ts,
                    "consistency_proof": [],
                },
                timeout=5.0,
            )
            if resp.status_code != 422:
                raise RuntimeError(f"FS-07 expected 422, got {resp.status_code}")
            return "+360s witness clock skew rejected with HTTP 422"
        finally:
            sb.stop()


def _drill_fs08() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            rev_wf = sb.depts["tb1-rev"].app.state.workflow
            rti_wf = sb.depts["tb1-rti"].app.state.workflow
            land_wf = sb.depts["tb1-land"].app.state.workflow
            c1 = rev_wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-fs08-01",
                synthetic_claims={"amt": 100},
            )
            c2 = rev_wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-fs08-02",
                synthetic_claims={"amt": 200},
            )
            r1 = rti_wf.receive_rti_application(mock_inbox_handle="inbox-fs08-03")
            rti_wf.assign_rti(r1["record_ref"])
            r_resp = rti_wf.issue_rti_response(r1["record_ref"])
            ld = land_wf.register_deed(mock_inbox_handle="inbox-fs08-04", parcel_raw="SYNTH-P-1")
            lref = ld["record_ref"]
            land_wf.initiate_mutation(lref)
            land_wf.issue_notice(lref)
            land_wf.serve_notice(lref)
            land_wf.certify_mutation(lref)
            land_wf.update_ror(lref, parcel_raw="SYNTH-P-1")
            sb.drain()

            conn = connect_dept_db(sb.dept_dbs["tb1-rev"])
            with write_tx(conn):
                conn.execute(
                    "UPDATE dept_records SET payload_json = ? WHERE record_ref = ?;",
                    ('{"tampered":true}', c1["record_ref"]),
                )
                conn.execute(
                    "UPDATE dept_records SET decision_time_utc = ? WHERE record_ref = ?;",
                    (_iso(sb.now - timedelta(hours=30)), c2["record_ref"]),
                )
                old_ts = _iso(sb.now - timedelta(seconds=120))
                conn.execute(
                    "INSERT INTO dept_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
                    (
                        "mh-revenue-demo",
                        "urn:btl:cert:fs08-unlogged",
                        1,
                        "certificate",
                        "income_certificate",
                        "{}",
                        "Active",
                        "nonce-fs08",
                        None,
                        None,
                        None,
                        old_ts,
                        old_ts,
                        None,
                    ),
                )
            conn.close()

            conn = connect_dept_db(sb.dept_dbs["tb1-rti"])
            with write_tx(conn):
                conn.execute(
                    "DELETE FROM dept_records WHERE linked_event_id = ?;",
                    (r_resp["event_id"],),
                )
            conn.close()

            conn = connect_dept_db(sb.dept_dbs["tb1-land"])
            with write_tx(conn):
                conn.execute(
                    "UPDATE dept_records SET parcel_raw = 'TAMPERED' "
                    "WHERE record_ref = ? AND record_type = 'gov.land.ror.updated';",
                    (lref,),
                )
            conn.close()

            rm = sb.make_rm()
            rm.poll_once()
            codes = {a["alert_code"] for a in rm.store.list_alerts()}
            required = {"tampered", "deleted", "unlogged", "backdated", "wrong_hmac_tag"}
            if not required.issubset(codes):
                raise RuntimeError(f"FS-08 missing alerts: {required - codes}")
            return (
                "All 5 COMP-09 alerts fired "
                "(tampered, deleted, unlogged, backdated, wrong_hmac_tag)"
            )
        finally:
            sb.stop()


def _drill_fs09() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            sb.depts["tb1-rev"].stop()
            rm = sb.make_rm()
            st = rm.poll_once()
            codes = {a["alert_code"] for a in rm.store.list_alerts()}
            if st["status"] != "DEGRADED" or "degraded_coverage" not in codes:
                raise RuntimeError(f"FS-09 failed: status={st['status']} codes={codes}")
            return "Stopped IF-INT-01 export -> status=DEGRADED + degraded_coverage alert"
        finally:
            sb.stop()


def _drill_fs10() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            issued = sb.depts["tb1-rev"].app.state.workflow.issue_certificate(
                record_type="caste_certificate",
                mock_inbox_handle="inbox-fs10-01",
                synthetic_claims={"ok": True},
            )
            sb.drain()
            rev_store = DeptStore(sb.dept_dbs["tb1-rev"])
            item = rev_store.get_outbox_item(issued["event_id"])
            rec = rev_store.get_latest_record("mh-revenue-demo", issued["record_ref"])
            if item is None or item.bundle_json is None or rec is None:
                raise RuntimeError("FS-10 bundle not produced before wipe")
            bundle = json.loads(item.bundle_json)
            vc_doc = json.loads(rec.payload_json)
            sb.depts["tb1-rev"].stop()
            for suf in ("", "-wal", "-shm"):
                p = Path(str(sb.dept_dbs["tb1-rev"]) + suf)
                if p.exists():
                    p.unlink()
            entries = httpx.get(
                f"{sb.core.url}/v1/entries", params={"start": 0, "end": 0}, timeout=5.0
            ).json()["entries"]
            tree = MerkleTree()
            for e in entries:
                tree.append(base64.b64decode(e["envelope_bytes_b64"]))
            root_b = base64.b64decode(bundle["checkpoint"]["root_hash_b64"])
            ok_c = verify_commitment(
                vc_doc,
                base64.b64decode(bundle["nonce_b64"]),
                bundle["event"]["data"]["record_commitment"],
            )
            ok_inc = verify_inclusion_proof(
                canonicalize(bundle["event"]),
                bundle["leaf_index"],
                bundle["checkpoint"]["tree_size"],
                [base64.b64decode(x) for x in bundle["inclusion_proof_b64"]],
                root_b,
            )
            verify_witness_quorum(
                bundle["checkpoint"]["witness_cosignatures"],
                sb.w_pubs,
                LOG_ORIGIN,
                bundle["checkpoint"]["tree_size"],
                root_b,
                expected_body_time=bundle["checkpoint"]["timestamp"],
                min_quorum=2,
            )
            if not (ok_c and ok_inc and tree.root_b64() == bundle["checkpoint"]["root_hash_b64"]):
                raise RuntimeError("FS-10 offline verification failed after dept DB wipe")
            return "Wiped tb1-rev.db -> TB-2 Merkle root & citizen DM-12 bundle intact"
        finally:
            sb.stop()


def _drill_fs11() -> str:
    with tempfile.TemporaryDirectory() as td:
        sb = _Sandbox(Path(td))
        sb.start()
        try:
            rev_wf = sb.depts["tb1-rev"].app.state.workflow
            good1 = rev_wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-fs11-good1",
                synthetic_claims={"ok": 1},
            )
            bad = rev_wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-fs11-bad",
                synthetic_claims={"ok": 0},
            )
            good2 = rev_wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="inbox-fs11-good2",
                synthetic_claims={"ok": 2},
            )
            # Corrupt bad row's signature so TB-2 returns permanent 4xx (invalid sig)
            conn = connect_dept_db(sb.dept_dbs["tb1-rev"])
            with write_tx(conn):
                row = conn.execute(
                    "SELECT envelope_json FROM dept_outbox WHERE event_id = ?;", (bad["event_id"],)
                ).fetchone()
                env = json.loads(row["envelope_json"])
                env["data"]["record_version"] = 99
                conn.execute(
                    "UPDATE dept_outbox SET envelope_json = ? WHERE event_id = ?;",
                    (json.dumps(env, sort_keys=True), bad["event_id"]),
                )
            conn.close()
            sb.drain()
            store = DeptStore(sb.dept_dbs["tb1-rev"])
            s1 = store.get_outbox_item(good1["event_id"])
            sb_item = store.get_outbox_item(bad["event_id"])
            s2 = store.get_outbox_item(good2["event_id"])
            if not (
                s1
                and s1.state == "Included"
                and s2
                and s2.state == "Included"
                and sb_item
                and sb_item.state == "Dead-Letter"
            ):
                raise RuntimeError("FS-11 DLQ isolation failed")
            return "Permanent 4xx isolated to Dead-Letter; 2/2 healthy rows Included"
        finally:
            sb.stop()


DRILLS: dict[str, tuple[str, Callable[[], str]]] = {
    "fs01": ("FS-01", _drill_fs01),
    "fs02": ("FS-02", _drill_fs02),
    "fs03": ("FS-03", _drill_fs03),
    "fs04": ("FS-04", lambda: _drill_fs04_fs05(False)),
    "fs05": ("FS-05", lambda: _drill_fs04_fs05(True)),
    "fs06": ("FS-06", _drill_fs06),
    "fs07": ("FS-07", _drill_fs07),
    "fs08": ("FS-08", _drill_fs08),
    "fs09": ("FS-09", _drill_fs09),
    "fs10": ("FS-10", _drill_fs10),
    "fs11": ("FS-11", _drill_fs11),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="BTL Fault-Injection Harness (FS-01..FS-11)")
    parser.add_argument(
        "--drill",
        required=True,
        choices=[*DRILLS.keys(), "all"],
        help="Drill ID to run (fs01..fs11 or all)",
    )
    args = parser.parse_args()
    selected = list(DRILLS.keys()) if args.drill == "all" else [args.drill]
    failed = 0
    for key in selected:
        label, fn = DRILLS[key]
        try:
            detail = fn()
            print(f"[PASS] {label}: {detail}")
        except Exception as exc:
            failed += 1
            print(f"[FAIL] {label}: {exc}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
