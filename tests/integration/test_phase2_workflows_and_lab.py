"""Phase 2 integration tests: full Revenue/RTI/Land routes & sandboxed Attack Lab.

Verifies:
- MH Revenue: issue -> correct -> revoke -> reinstate + dispute submit -> resolve (2-key)
- RTI MH v2.0-style: receive -> assign -> transfer -> respond -> supplement -> appeal -> decide
  (proving zero request/reply text enters TB-2)
- Mahabhumi e-Ferfar-style: register -> initiate -> issue_notice -> serve_notice -> certify -> ror
  - negative precondition: certify before notice -> real HTTP 409 INVALID_TRANSITION
  - negative uniqueness: duplicate active parcel -> real HTTP 409 DUPLICATE_UNIQUENESS_TAG
- Sandboxed Insider Attack Lab (gated by BTL_ENABLE_ATTACK_LAB=1):
  - Disabled by default -> HTTP 403 ATTACK_LAB_DISABLED
  - Enabled -> all 7 drills pass against real isolated services with zero secret/nonce leaks
"""

from __future__ import annotations

import hashlib
import json
import secrets
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys

from btl_core.config import BtlCoreSettings
from btl_core.db import init_database, write_tx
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
from btl_witness.config import WitnessSettings
from btl_witness.main import create_witness_app

LOG_ID = "btl-demo-log-v1"
LOG_ORIGIN = "btl.demo.local/log/v1"
OPERATOR_KEY_ID = "btl-operator:operator:v1"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


class _Server:
    def __init__(self, factory: Callable[[], Any], port: int, label: str) -> None:
        self._factory = factory
        self.port = port
        self.label = label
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
        t = threading.Thread(target=srv.run, daemon=True, name=f"p2-{self.label}")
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
        raise RuntimeError(f"{self.label} failed to start on {self.url}")

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._srv = None
        self._thread = None


class _Phase2Stack:
    def __init__(self, root: Path, *, enable_attack_lab: bool = False) -> None:
        self.root = root
        self.priv = root / "keys" / "private"
        self.manifest = generate_dev_keys(self.priv, root / "keys" / "public-manifest.json")
        self.data = root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.now = datetime.now(UTC).replace(microsecond=0)

        op_pub = str(
            self.manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]["public_key_b64"]
        )
        w_pubs = {
            n: str(e["public_key_b64"])
            for n, e in self.manifest["trust_zones"]["TB-3"]["witnesses"].items()
        }
        w_toks = json.loads((self.priv / "tb2-btl" / "witness_tokens.json").read_text("utf-8"))
        rm_toks = json.loads(
            (self.priv / "tb3-record-monitor" / "export_tokens.json").read_text("utf-8")
        )
        self.dept_toks = {svc: f"dtok-{svc}-{secrets.token_urlsafe(12)}" for svc in DEPT_SPECS}

        self.witnesses: list[_Server] = []
        w_urls: dict[str, str] = {}
        for idx, wn in enumerate(("tb3-witness-1", "tb3-witness-2", "tb3-witness-3"), 1):
            p = _free_port()
            w_urls[wn] = f"http://127.0.0.1:{p}"
            ws = WitnessSettings(
                witness_name=wn,
                witness_key_path=self.priv / wn / "witness.pem",
                db_path=self.data / f"tb3-witness-{idx}.db",
                pinned_log_id=LOG_ID,
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_log_pubkey_b64=op_pub,
                operator_token_sha256=_sha256_hex(w_toks[wn]),
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=p,
            )
            self.witnesses.append(
                _Server(lambda s=ws: create_witness_app(s, rate_limit="1000/minute"), p, wn)
            )

        self.core_db = self.data / "tb2-btl.db"
        self.core_port = _free_port()
        cs = BtlCoreSettings(
            db_path=self.core_db,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.priv / "tb2-btl" / "operator.pem",
            operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=w_pubs,
            witness_urls=list(w_urls.values()),
            witness_timeout_sec=2.0,
            witness_operator_tokens={w_urls[wn]: w_toks[wn] for wn in w_urls},
        )
        self.core = _Server(
            lambda: create_app(
                cs,
                enable_checkpoint_loop=False,
                write_rate_limit="1000/minute",
                history_rate_limit="1000/minute",
                read_rate_limit="1000/minute",
            ),
            self.core_port,
            "tb2-btl",
        )

        self.depts: dict[str, _Server] = {}
        dom_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        for svc, spec in DEPT_SPECS.items():
            p = _free_port()
            ds = DeptSettings(
                service_name=svc,
                org_id=str(spec["org_id"]),
                source_uri=f"urn:btl:dept:{spec['org_id']}",
                domain=dom_map[svc],  # type: ignore[arg-type]
                db_path=self.data / f"{svc}.db",
                port=p,
                btl_core_url=self.core.url,
                btl_bearer_token=self.dept_toks[svc],
                btl_timeout_sec=3.0,
                role_key_paths={r: self.priv / svc / f"{r}.pem" for r in spec["roles"]},
                hmac_secret_path=self.priv / svc / "hmac_secret.key",
                holder_keys_dir=self.data / f"{svc}-holders",
                monitor_token_sha256=_sha256_hex(rm_toks[svc]),
                pinned_operator_pubkey_b64=op_pub,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_witness_pubkeys=w_pubs,
                pinned_log_origin=LOG_ORIGIN,
                reinstatement_allowed=(svc == "tb1-rev"),
                attack_lab_enabled=(enable_attack_lab and svc == "tb1-rev"),
            )
            self.depts[svc] = _Server(
                lambda s=ds: create_dept_app(s, enable_worker_loop=False), p, svc
            )

    def start(self) -> None:
        for w in self.witnesses:
            w.start()
        self.core.start()
        conn = init_database(self.core_db)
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
                    oid = str(spec["org_id"])
                    reg.register_org_pending(
                        org_id=oid,
                        source_uri=f"urn:btl:dept:{oid}",
                        allowed_event_types=spec["allowed_event_types"],
                        coverage_start_date="2026-12-30",
                        reinstatement_allowed=(svc == "tb1-rev"),
                    )
                    reg.approve_org(oid)
                    reg.register_token(
                        token_id=f"tok-{svc}",
                        org_id=oid,
                        principal_role="service",
                        token_sha256=_sha256_hex(self.dept_toks[svc]),
                    )
                    for k in self.manifest["trust_zones"]["TB-1"]["departments"][svc]["keys"]:
                        krepo.upsert(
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
        for d in self.depts.values():
            d.start()

    def stop(self) -> None:
        for srv in (*self.depts.values(), self.core, *self.witnesses):
            srv.stop()

    def flush(self) -> None:
        for _ in range(3):
            for d in self.depts.values():
                d.app.state.adapter.poll_once()
            self.core.app.state.publish_checkpoint_once()
            for d in self.depts.values():
                d.app.state.adapter.poll_once()


def _assert_no_secrets(payload: Any) -> None:
    text = json.dumps(payload)
    assert "BEGIN PRIVATE KEY" not in text
    assert "nonce_b64" not in text
    assert "parcel_raw" not in text
    assert "hmac_secret" not in text


def _session_headers(base_url: str, role: str = "officer") -> dict[str, str]:
    r = httpx.post(f"{base_url}/dept/demo-session", json={"role": role}, timeout=5.0)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_revenue_full_linked_lifecycle_and_dispute_resolve(tmp_path: Path) -> None:
    """Issue -> Correct -> Revoke -> Reinstate + Dispute Raise & 2-key Resolve via HTTP."""
    stack = _Phase2Stack(tmp_path)
    stack.start()
    try:
        base = stack.depts["tb1-rev"].url
        hdrs = _session_headers(base, "officer")

        # Issue (v1)
        r_iss = httpx.post(
            f"{base}/dept/records/issue",
            headers=hdrs,
            json={
                "record_type": "income_certificate",
                "mock_inbox_handle": "citizen-p2-01",
                "synthetic_claims": {"band": "SYNTH_A"},
                "submission_class": "NORMAL",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_iss.status_code in {200, 202}, r_iss.text
        iss = r_iss.json()
        ref = iss["record_ref"]
        evt_v1 = iss["event_id"]

        # Correct (v2)
        r_cor = httpx.post(
            f"{base}/dept/records/correct",
            headers=hdrs,
            json={
                "record_ref": ref,
                "synthetic_claims": {"band": "SYNTH_B"},
                "correction_reason_code": "CLERICAL_ERROR",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_cor.status_code in {200, 202}, r_cor.text

        # Revoke
        r_rev = httpx.post(
            f"{base}/dept/records/revoke",
            headers=hdrs,
            json={
                "record_ref": ref,
                "revocation_reason_code": "ISSUED_IN_ERROR",
                "effective_date": "2026-12-30",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_rev.status_code in {200, 202}, r_rev.text

        # Reinstate
        r_rst = httpx.post(
            f"{base}/dept/records/reinstate",
            headers=hdrs,
            json={
                "record_ref": ref,
                "reinstatement_reason_code": "APPEAL_ALLOWED",
                "order_ref": "SYNTH-ORDER-P2",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_rst.status_code in {200, 202}, r_rst.text

        # Citizen dispute -> non-mutating
        r_disp = httpx.post(
            f"{base}/dept/disputes/submit",
            headers=hdrs,
            json={
                "record_ref": ref,
                "target_event_id": evt_v1,
                "reason_code": "FACTUAL_ERROR",
            },
            timeout=5.0,
        )
        assert r_disp.status_code == 202, r_disp.text
        disp = r_disp.json()

        # 2-key Dispute Resolve
        r_dres = httpx.post(
            f"{base}/dept/disputes/resolve",
            headers=hdrs,
            json={
                "record_ref": ref,
                "dispute_id": disp["dispute_id"],
                "dispute_event_id": disp["event_id"],
                "outcome_code": "REJECTED_VALID",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_dres.status_code in {200, 202}, r_dres.text

        hist = httpx.get(f"{stack.core.url}/v1/records/{ref}/history", timeout=5.0).json()
        assert hist["current_state"] == "Reinstated"
        assert hist["dispute_state"] == "Dispute Resolved"
        assert [v["version_state"] for v in hist["versions"]] == [
            "Superseded",
            "Superseded",
            "Revoked",
            "Reinstated",
        ]
    finally:
        stack.stop()


def test_rti_full_workflow_and_zero_text_in_tb2(tmp_path: Path) -> None:
    """Receive -> Assign -> Transfer -> Assign -> Respond -> Supplement -> Appeal -> Decide."""
    stack = _Phase2Stack(tmp_path)
    stack.start()
    try:
        base = stack.depts["tb1-rti"].url
        hdrs = _session_headers(base, "officer")
        secret_req_text = "CONFIDENTIAL_SYNTH_RTI_QUESTION_XYZ_987"
        secret_rep_text = "CONFIDENTIAL_SYNTH_RTI_REPLY_ABC_654"

        r_rcv = httpx.post(
            f"{base}/dept/rti/receive",
            headers=hdrs,
            json={
                "mock_inbox_handle": "rti-citizen-p2",
                "office_code": "RTI_MH_01",
                "synthetic_body": {"topic": secret_req_text},
                "submission_class": "NORMAL",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_rcv.status_code in {200, 202}, r_rcv.text
        ref = r_rcv.json()["record_ref"]

        r_asg = httpx.post(
            f"{base}/dept/rti/assign",
            headers=hdrs,
            json={"record_ref": ref, "cpio_office_code": "CPIO_MH_01", "sync_submit": True},
            timeout=5.0,
        )
        assert r_asg.status_code in {200, 202}, r_asg.text

        r_xfr = httpx.post(
            f"{base}/dept/rti/transfer",
            headers=hdrs,
            json={"record_ref": ref, "target_authority_code": "DEPT_MH_02", "sync_submit": True},
            timeout=5.0,
        )
        assert r_xfr.status_code in {200, 202}, r_xfr.text

        r_asg2 = httpx.post(
            f"{base}/dept/rti/assign",
            headers=hdrs,
            json={"record_ref": ref, "cpio_office_code": "CPIO_MH_02", "sync_submit": True},
            timeout=5.0,
        )
        assert r_asg2.status_code in {200, 202}, r_asg2.text

        r_rsp = httpx.post(
            f"{base}/dept/rti/respond",
            headers=hdrs,
            json={
                "record_ref": ref,
                "synthetic_reply": {"reply": secret_rep_text},
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_rsp.status_code in {200, 202}, r_rsp.text

        r_sup = httpx.post(
            f"{base}/dept/rti/supplement",
            headers=hdrs,
            json={
                "record_ref": ref,
                "response_version": 2,
                "synthetic_reply": {"reply": "SYNTH_SUPP"},
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_sup.status_code in {200, 202}, r_sup.text

        r_apl = httpx.post(
            f"{base}/dept/rti/appeal",
            headers=hdrs,
            json={"record_ref": ref, "appeal_basis_code": "RESPONSE", "sync_submit": True},
            timeout=5.0,
        )
        assert r_apl.status_code in {200, 202}, r_apl.text

        r_dec = httpx.post(
            f"{base}/dept/rti/appeal/decide",
            headers=hdrs,
            json={"record_ref": ref, "outcome_code": "ALLOWED", "sync_submit": True},
            timeout=5.0,
        )
        assert r_dec.status_code in {200, 202}, r_dec.text

        # Prove zero request/reply text entered TB-2 SQLite database
        db_bytes = stack.core_db.read_bytes()
        assert secret_req_text.encode("utf-8") not in db_bytes
        assert secret_rep_text.encode("utf-8") not in db_bytes

        # Cross-domain guard: RTI routes reject on Revenue service
        rev_hdrs = _session_headers(stack.depts["tb1-rev"].url, "officer")
        r_wrong = httpx.post(
            f"{stack.depts['tb1-rev'].url}/dept/rti/receive",
            headers=rev_hdrs,
            json={"mock_inbox_handle": "x", "office_code": "RTI_MH_01"},
            timeout=5.0,
        )
        assert r_wrong.status_code == 404
    finally:
        stack.stop()


def test_land_workflow_and_real_409_negative_preconditions(tmp_path: Path) -> None:
    """Register -> Initiate -> Certify BEFORE notice (409) -> Notice -> Serve -> Certify -> RoR
    -> Duplicate Active Parcel (409)."""
    stack = _Phase2Stack(tmp_path)
    stack.start()
    try:
        base = stack.depts["tb1-land"].url
        hdrs = _session_headers(base, "officer")
        parcel = "SYNTH-SURVEY-P2-777/A"

        # Chain 1: Register -> Initiate
        r_reg = httpx.post(
            f"{base}/dept/land/register",
            headers=hdrs,
            json={
                "mock_inbox_handle": "land-p2-01",
                "parcel_raw": parcel,
                "sro_code": "SRO_MH_01",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        assert r_reg.status_code in {200, 202}, r_reg.text
        lref1 = r_reg.json()["record_ref"]

        r_ini = httpx.post(
            f"{base}/dept/land/initiate",
            headers=hdrs,
            json={"record_ref": lref1, "tehsil_code": "TEH_MH_01", "sync_submit": True},
            timeout=5.0,
        )
        assert r_ini.status_code in {200, 202}, r_ini.text

        # NEGATIVE 1: Try certifying BEFORE notice issued/served -> real HTTP 409!
        r_early = httpx.post(
            f"{base}/dept/land/certify",
            headers=hdrs,
            json={"record_ref": lref1, "sync_submit": True},
            timeout=5.0,
        )
        assert r_early.status_code == 409, r_early.text
        assert r_early.json()["error_code"] == "INVALID_TRANSITION"

        # Continue valid chain: Issue Notice -> Serve Notice -> Certify -> Update RoR
        assert (
            httpx.post(
                f"{base}/dept/land/notice/issue",
                headers=hdrs,
                json={"record_ref": lref1, "sync_submit": True},
                timeout=5.0,
            ).status_code
            in {200, 202}
        )
        assert (
            httpx.post(
                f"{base}/dept/land/notice/serve",
                headers=hdrs,
                json={"record_ref": lref1, "sync_submit": True},
                timeout=5.0,
            ).status_code
            in {200, 202}
        )
        assert (
            httpx.post(
                f"{base}/dept/land/certify",
                headers=hdrs,
                json={"record_ref": lref1, "sync_submit": True},
                timeout=5.0,
            ).status_code
            in {200, 202}
        )
        r_ror1 = httpx.post(
            f"{base}/dept/land/ror",
            headers=hdrs,
            json={"record_ref": lref1, "parcel_raw": parcel, "sync_submit": True},
            timeout=5.0,
        )
        assert r_ror1.status_code in {200, 202}, r_ror1.text

        # NEGATIVE 2: Duplicate active parcel HMAC uniqueness tag -> real HTTP 409!
        r_reg2 = httpx.post(
            f"{base}/dept/land/register",
            headers=hdrs,
            json={
                "mock_inbox_handle": "land-p2-02",
                "parcel_raw": parcel,
                "sro_code": "SRO_MH_01",
                "sync_submit": True,
            },
            timeout=5.0,
        )
        lref2 = r_reg2.json()["record_ref"]
        for ep, body in (
            ("initiate", {"record_ref": lref2, "tehsil_code": "TEH_MH_01", "sync_submit": True}),
            ("notice/issue", {"record_ref": lref2, "sync_submit": True}),
            ("notice/serve", {"record_ref": lref2, "sync_submit": True}),
            ("certify", {"record_ref": lref2, "sync_submit": True}),
        ):
            r = httpx.post(f"{base}/dept/land/{ep}", headers=hdrs, json=body, timeout=5.0)
            assert r.status_code in {200, 202}, f"{ep}: {r.text}"

        r_dup = httpx.post(
            f"{base}/dept/land/ror",
            headers=hdrs,
            json={"record_ref": lref2, "parcel_raw": parcel, "sync_submit": True},
            timeout=5.0,
        )
        assert r_dup.status_code == 409, r_dup.text
        assert r_dup.json()["error_code"] == "DUPLICATE_UNIQUENESS_TAG"

        # Raw parcel never enters TB-2 DB
        assert parcel.encode("utf-8") not in stack.core_db.read_bytes()
    finally:
        stack.stop()


def test_attack_lab_disabled_by_default(tmp_path: Path) -> None:
    """Attack Lab endpoints MUST return HTTP 403 when BTL_ENABLE_ATTACK_LAB is not enabled."""
    stack = _Phase2Stack(tmp_path, enable_attack_lab=False)
    stack.start()
    try:
        base = stack.depts["tb1-rev"].url
        hdrs = _session_headers(base, "auditor")
        r_status = httpx.get(f"{base}/dept/attack-lab/status", headers=hdrs, timeout=5.0)
        assert r_status.status_code == 403
        assert r_status.json()["error_code"] == "ATTACK_LAB_DISABLED"

        r_run = httpx.post(
            f"{base}/dept/attack-lab/drills/single_key_forgery",
            headers=hdrs,
            timeout=5.0,
        )
        assert r_run.status_code == 403
        assert r_run.json()["error_code"] == "ATTACK_LAB_DISABLED"
    finally:
        stack.stop()


def test_attack_lab_all_7_drills_real_proofs_no_secrets(tmp_path: Path) -> None:
    """All 7 Insider Attack Lab drills run against real isolated TB-1/TB-2/TB-3 services."""
    stack = _Phase2Stack(tmp_path, enable_attack_lab=True)
    stack.start()
    try:
        base = stack.depts["tb1-rev"].url
        hdrs = _session_headers(base, "auditor")
        r_status = httpx.get(f"{base}/dept/attack-lab/status", headers=hdrs, timeout=5.0)
        assert r_status.status_code == 200
        status = r_status.json()
        assert status["enabled"] is True
        assert len(status["drills"]) == 7

        expected = {
            "single_key_forgery": (422, "INVALID_SIGNATURES"),
            "backdated_normal": (422, "BACKDATED_NORMAL_EVENT"),
            "duplicate_parcel": (409, "DUPLICATE_UNIQUENESS_TAG"),
            "db_edit_rti_delete": (200, "tampered"),
            "split_view_fork": (409, "split_view_detected"),
            "dropped_event_60s": (200, "receipt_timeout_60s"),
            "revoked_issuer_key": (403, "KEY_REVOKED"),
        }
        for drill_id, (exp_http, exp_token) in expected.items():
            resp = httpx.post(
                f"{base}/dept/attack-lab/drills/{drill_id}",
                headers=hdrs,
                timeout=30.0,
            )
            assert resp.status_code == 200, f"{drill_id}: {resp.text}"
            body = resp.json()
            _assert_no_secrets(body)
            assert body["passed"] is True, f"{drill_id} failed: {body}"
            assert body["drill_id"] == drill_id
            assert body["http_status"] == exp_http, f"{drill_id}: {body}"
            assert exp_token in json.dumps(body), f"{drill_id} missing {exp_token}: {body}"
            for col in ("attack_attempted", "legacy_blind_spot", "btl_response", "proof"):
                assert body.get(col), f"{drill_id} missing {col}"
    finally:
        stack.stop()
