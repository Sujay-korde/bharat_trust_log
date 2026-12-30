"""Sandboxed Insider Attack Lab (BTL_ENABLE_ATTACK_LAB=1 ONLY — disabled in production).

Promotes the isolated drills from ``scripts/simulate_faults.py`` into a clean,
zero-backdoor sandbox runner executing against fresh temporary SQLite WAL DBs,
real Ed25519 keys, real BTL Core ingestion/lifecycle/key services, real C2SP
witness verification, and real COMP-09 / COMP-10 monitors.

NEVER mutates live seeded records. NEVER leaks private keys, nonces N, tokens,
or parcel_raw in responses or logs (NF05).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.c2sp_witness import (
    format_checkpoint_body,
    sign_cosignature,
)
from packages.btl_crypto.canonical import (
    canonicalize,
    public_key_raw_bytes,
    sign_envelope_role,
)
from packages.btl_crypto.commitment import compute_commitment, generate_nonce
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys

from btl_dept.adapter import OutboxAdapter
from btl_dept.config import DeptSettings
from btl_dept.errors import DeptError
from btl_dept.store import DeptStore, connect_dept_db, init_dept_db, write_tx
from btl_dept.workflows import DeptWorkflowService

_LOG_ID: Final[str] = "btl-lab-log-v1"
_LOG_ORIGIN: Final[str] = "btl.demo.local/lab/v1"
_OP_KEY_ID: Final[str] = "btl-operator:operator:v1"

_FORBIDDEN_KEYS: Final[frozenset[str]] = frozenset(
    {
        "nonce",
        "nonce_b64",
        "private_key",
        "hmac_secret",
        "parcel_raw",
        "token",
        "bearer_token",
    }
)


def _ensure_service_paths() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    for rel in ("", "services/btl-core", "services/witnesses", "services/monitors"):
        p = str(repo_root / rel) if rel else str(repo_root)
        if p not in sys.path:
            sys.path.insert(0, p)


def _sanitize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            str(k): _sanitize(v)
            for k, v in obj.items()
            if str(k).casefold() not in _FORBIDDEN_KEYS
        }
    if isinstance(obj, list):
        return [_sanitize(item) for item in obj]
    if isinstance(obj, str) and "BEGIN PRIVATE KEY" in obj:
        return "[REDACTED_KEY_MATERIAL]"
    return obj


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _load_priv(path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key.")
    return loaded


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


class _InProcessLab:
    """Fast isolated TB-1/TB-2/TB-3 sandbox using real SQLite WAL DBs & ASGI transport."""

    def __init__(self, root: Path, *, test_faults: bool = False) -> None:
        _ensure_service_paths()
        from btl_core.config import BtlCoreSettings
        from btl_core.db import connect_sqlite, init_database
        from btl_core.log_engine import LogEngine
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
        from btl_witness.config import WitnessSettings
        from btl_witness.main import create_witness_app

        self.root = root
        self.priv = root / "keys" / "private"
        self.manifest = generate_dev_keys(self.priv, root / "keys" / "public-manifest.json")
        self.data = root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.now = datetime.now(UTC).replace(microsecond=0)

        op_meta = self.manifest["trust_zones"]["TB-2"]["btl_operator"]
        self.op_priv = _load_priv(self.priv / "tb2-btl" / "operator.pem")
        self.op_pub = str(op_meta["operator"]["public_key_b64"])
        self.onboard_priv = _load_priv(self.priv / "tb2-btl" / "onboarding_auth.pem")
        self.w_pubs = {
            str(n): str(e["public_key_b64"])
            for n, e in self.manifest["trust_zones"]["TB-3"]["witnesses"].items()
        }
        self.w_toks = json.loads(
            (self.priv / "tb2-btl" / "witness_tokens.json").read_text(encoding="utf-8")
        )
        self.dept_toks = {svc: f"labtok-{svc}-{secrets.token_urlsafe(12)}" for svc in DEPT_SPECS}
        self.onboard_tok = f"labonb-{secrets.token_urlsafe(12)}"

        # Build 3 real in-process witnesses
        self.witness_apps: dict[str, FastAPI] = {}
        self.witness_urls: dict[str, str] = {}
        for idx, wn in enumerate(("tb3-witness-1", "tb3-witness-2", "tb3-witness-3"), 1):
            w_url = f"http://{wn}"
            self.witness_urls[wn] = w_url
            ws = WitnessSettings(
                witness_name=wn,
                witness_key_path=self.priv / wn / "witness.pem",
                db_path=self.data / f"tb3-witness-{idx}.db",
                pinned_log_id=_LOG_ID,
                pinned_log_origin=_LOG_ORIGIN,
                pinned_operator_key_id=_OP_KEY_ID,
                pinned_log_pubkey_b64=self.op_pub,
                operator_token_sha256=_sha256_hex(self.w_toks[wn]),
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=8100 + idx,
            )
            w_app = create_witness_app(ws, rate_limit="1000/minute")
            from btl_witness.service import WitnessService
            from btl_witness.store import WitnessStore, init_witness_db

            init_witness_db(ws.db_path)
            w_priv = _load_priv(ws.witness_key_path)
            w_store = WitnessStore(ws.db_path)
            w_app.state.witness_private_key = w_priv
            w_app.state.witness_store = w_store
            w_app.state.witness_service = WitnessService(
                settings=ws, witness_private_key=w_priv, store=w_store
            )
            self.witness_apps[wn] = w_app

        # Build real TB-2 Core SQLite DB, LogEngine, IngestionService, and FastAPI app
        self.core_db = self.data / "tb2-btl.db"
        init_conn = init_database(self.core_db)
        init_conn.close()
        conn = connect_sqlite(self.core_db)
        try:
            with write_tx(conn):
                reg = TrustRegistry(
                    org_repo=SqliteOrgRepo(conn),
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=SqliteKeyRepo(conn),
                    audit_repo=SqliteAuditRepo(conn),
                )
                krepo = SqliteKeyRepo(conn)
                # Onboarding authority for key revocation drills
                reg.register_org_pending(
                    org_id="btl-onboarding-auth",
                    source_uri="urn:btl:onboarding-auth",
                    allowed_event_types=["gov.issuer.key.registered", "gov.issuer.key.revoked"],
                    coverage_start_date="2026-12-30",
                    reinstatement_allowed=False,
                )
                reg.approve_org("btl-onboarding-auth")
                reg.register_token(
                    token_id="tid-onboard",
                    org_id="btl-onboarding-auth",
                    principal_role="onboarding_auth",
                    token_sha256=_sha256_hex(self.onboard_tok),
                )
                krepo.upsert(
                    IssuerKeyRecord(
                        org_id="btl-onboarding-auth",
                        key_id="btl-operator:onboarding_auth:v1",
                        public_key_b64=str(op_meta["onboarding_auth"]["public_key_b64"]),
                        role="onboarding_auth",
                        state="Active",
                        reg_log_index=0,
                    )
                )
                for svc, spec in DEPT_SPECS.items():
                    oid = str(spec["org_id"])
                    reg.register_org_pending(
                        org_id=oid,
                        source_uri=f"urn:btl:dept:{oid}",
                        allowed_event_types=list(
                            dict.fromkeys([*spec["allowed_event_types"], "gov.issuer.key.revoked"])
                        ),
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
                        krepo.upsert(
                            IssuerKeyRecord(
                                org_id=oid,
                                key_id=str(k["key_id"]),
                                public_key_b64=str(k["public_key_b64"]),
                                role=str(k["role"]),
                                state="Active",
                                reg_log_index=0,
                            )
                        )
        finally:
            conn.close()

        self.core_settings = BtlCoreSettings(
            db_path=self.core_db,
            log_id=_LOG_ID,
            log_origin=_LOG_ORIGIN,
            operator_key_path=self.priv / "tb2-btl" / "operator.pem",
            operator_key_id=_OP_KEY_ID,
            pinned_witness_pubkeys=self.w_pubs,
            witness_urls=[],
            test_faults_enabled=test_faults,
        )
        from btl_core.ingestion import IngestionService
        from btl_core.main import create_app

        self.core_app = create_app(
            self.core_settings,
            enable_checkpoint_loop=False,
            operator_private_key=self.op_priv,
            clock=lambda: self.now,
            write_rate_limit="1000/minute",
            history_rate_limit="1000/minute",
            read_rate_limit="1000/minute",
        )
        init_c = connect_sqlite(self.core_db)
        self.engine = LogEngine(
            log_repo=SqliteLogRepo(init_c),
            checkpoint_repo=SqliteCheckpointRepo(init_c),
            key_repo=SqliteKeyRepo(init_c),
            lineage_repo=SqliteLineageRepo(init_c),
        )
        init_c.close()
        self.ingestion = IngestionService(
            settings=self.core_settings,
            log_engine=self.engine,
            operator_private_key=self.op_priv,
            clock=lambda: self.now,
        )
        self.core_app.state.log_engine = self.engine
        self.core_app.state.ingestion_service = self.ingestion

        # Sync-bridge ASGI router so httpx.Client talks directly to real FastAPI apps!
        self.core_url = "http://tb2-btl"
        self.core_transport = _SyncAsgiDispatch(
            {
                "tb2-btl": self.core_app,
                **self.witness_apps,
            }
        )

        # Build 3 real TB-1 dept stores + workflows pointing to core_transport
        self.dept_dbs: dict[str, Path] = {}
        self.dept_stores: dict[str, DeptStore] = {}
        self.dept_adapters: dict[str, OutboxAdapter] = {}
        self.dept_wfs: dict[str, DeptWorkflowService] = {}
        self.dept_hmac: dict[str, bytes] = {}
        dom_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        for svc, spec in DEPT_SPECS.items():
            dbp = self.data / f"{svc}.db"
            init_dept_db(dbp)
            self.dept_dbs[svc] = dbp
            hp = self.priv / svc / "hmac_secret.key"
            self.dept_hmac[svc] = hp.read_bytes()
            ds = DeptSettings(
                service_name=svc,
                org_id=str(spec["org_id"]),
                source_uri=f"urn:btl:dept:{spec['org_id']}",
                domain=dom_map[svc],  # type: ignore[arg-type]
                db_path=dbp,
                port=8201,
                btl_core_url=self.core_url,
                btl_bearer_token=self.dept_toks[svc],
                btl_timeout_sec=5.0,
                role_key_paths={r: self.priv / svc / f"{r}.pem" for r in spec["roles"]},
                hmac_secret_path=hp,
                holder_keys_dir=self.data / f"{svc}-holders",
                monitor_token_sha256=_sha256_hex("unused-in-lab"),
                pinned_log_origin=_LOG_ORIGIN,
                pinned_operator_key_id=_OP_KEY_ID,
                pinned_operator_pubkey_b64=self.op_pub,
                pinned_witness_pubkeys=self.w_pubs,
                reinstatement_allowed=(svc == "tb1-rev"),
            )
            store = DeptStore(dbp)
            adapter = OutboxAdapter(settings=ds, store=store, transport=self.core_transport)
            wf = DeptWorkflowService(
                settings=ds, store=store, adapter=adapter, transport=self.core_transport
            )
            self.dept_stores[svc] = store
            self.dept_adapters[svc] = adapter
            self.dept_wfs[svc] = wf

    def publish_checkpoint_with_witnesses(
        self,
        *,
        witness_names: tuple[str, ...] = ("tb3-witness-1", "tb3-witness-2", "tb3-witness-3"),
    ) -> dict[str, Any]:
        """Request real C2SP v1.1.0 cosignatures from real witness apps and save checkpoint."""
        from btl_core.db import connect_sqlite
        from btl_core.repositories.sqlite import SqliteCheckpointRepo

        class _DispatchWitnessClient:
            def __init__(self, lab: _InProcessLab) -> None:
                self._lab = lab

            def request_cosign(
                self,
                checkpoint_text: str,
                operator_sig_line: str,
                tree_size: int,
                root_hash_b64: str,
                consistency_proof: list[str],
            ) -> list[str]:
                del tree_size, root_hash_b64
                ts_val = int(time.time())
                for line in checkpoint_text.splitlines():
                    if line.startswith("time "):
                        ts_val = int(line.split(" ", 1)[1])
                        break
                cosigs: list[str] = []
                with httpx.Client(transport=self._lab.core_transport, timeout=5.0) as client:
                    for wn in witness_names:
                        resp = client.post(
                            f"http://{wn}/witness/v1/cosign",
                            headers={"Authorization": f"Bearer {self._lab.w_toks[wn]}"},
                            json={
                                "checkpoint_text": checkpoint_text,
                                "operator_sig_line": operator_sig_line,
                                "timestamp_unix": ts_val,
                                "consistency_proof": consistency_proof,
                            },
                        )
                        if resp.status_code == 200:
                            cosigs.append(str(resp.json()["cosignature_line"]))
                return cosigs

        conn = connect_sqlite(self.core_db)
        try:
            pub = self.engine.publish_checkpoint_once(
                _DispatchWitnessClient(self),
                operator_private_key=self.op_priv,
                operator_key_id=_OP_KEY_ID,
                log_id=_LOG_ID,
                log_origin=_LOG_ORIGIN,
                pinned_witness_pubkeys=self.w_pubs,
                now_unix=int(time.time()),
                checkpoint_repo=SqliteCheckpointRepo(conn),
            )
            if pub is None:
                raise RuntimeError("No leaves to checkpoint.")
            return {
                "tree_size": pub.checkpoint.tree_size,
                "root_hash_b64": pub.checkpoint.root_hash_b64,
                "timestamp_unix": pub.checkpoint.timestamp_unix,
                "cosignatures": list(json.loads(pub.checkpoint.cosignatures_json)),
                "is_witnessed": pub.checkpoint.is_witnessed,
            }
        finally:
            conn.close()

    def post_core_event(self, svc: str, envelope: dict[str, Any]) -> httpx.Response:
        with httpx.Client(transport=self.core_transport, timeout=5.0) as client:
            return client.post(
                f"{self.core_url}/v1/events",
                headers={
                    "Authorization": f"Bearer {self.dept_toks[svc]}",
                    "Content-Type": "application/json",
                },
                content=canonicalize(envelope),
            )

    def make_export_transport(self) -> httpx.BaseTransport:
        """Read-only mock-export transport reading straight from isolated temp DeptStores."""

        lab = self

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                host = request.url.host
                if host in {"tb2-btl", *lab.witness_apps.keys()}:
                    return lab.core_transport.handle_request(request)
                if host in lab.dept_stores and request.url.path == "/dept-export/v1/snapshot":
                    spec = DEPT_SPECS[host]
                    rows = lab.dept_stores[host].list_snapshot_since(str(spec["org_id"]))
                    return httpx.Response(
                        200,
                        json={
                            "org_id": str(spec["org_id"]),
                            "records": [
                                {
                                    "org_id": r.org_id,
                                    "record_ref": r.record_ref,
                                    "version": r.version,
                                    "domain": r.domain,
                                    "record_type": r.record_type,
                                    "payload_json": r.payload_json,
                                    "workflow_status": r.workflow_status,
                                    "nonce_b64": r.nonce_b64,
                                    "parcel_raw": r.parcel_raw,
                                    "holder_pubkey_b64": r.holder_pubkey_b64,
                                    "created_at_utc": r.created_at_utc,
                                    "decision_time_utc": r.decision_time_utc,
                                    "linked_event_id": r.linked_event_id,
                                }
                                for r in rows
                            ],
                        },
                    )
                return httpx.Response(404, json={"error_code": "NOT_FOUND"})

        return _T()


class _SyncAsgiDispatch(httpx.BaseTransport):
    """Lightweight synchronous dispatcher calling real FastAPI ASGI apps in-process."""

    def __init__(self, apps: dict[str, FastAPI]) -> None:
        self._apps = apps

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        import anyio

        app = self._apps.get(request.url.host)
        if app is None:
            return httpx.Response(404, json={"error_code": "UNKNOWN_HOST"})

        async def _call() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=f"http://{request.url.host}",
            ) as ac:
                r = await ac.request(
                    request.method,
                    request.url.raw_path.decode("ascii"),
                    headers=list(request.headers.raw),
                    content=request.content,
                )
                body = await r.aread()
                return httpx.Response(
                    status_code=r.status_code,
                    headers=list(r.headers.raw),
                    content=body,
                )

        return anyio.run(_call)


def _base_cert_envelope(
    *,
    event_id: str,
    record_ref: str,
    decision_dt: datetime,
    submission_dt: datetime,
    submission_class: str = "NORMAL",
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": event_id,
        "source": "urn:btl:dept:mh-revenue-demo",
        "type": "gov.record.issued",
        "subject": record_ref,
        "time": _iso(submission_dt),
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": _iso(decision_dt),
            "submission_time": _iso(submission_dt),
            "submission_class": submission_class,
            "coverage_start_date": "2026-12-30",
            "record_type": "income_certificate",
            "record_commitment": compute_commitment({"slot": "lab"}, generate_nonce()),
            "uniqueness_tag": None,
            "record_version": 1,
            "previous_event_id": None,
        },
    }


def _drill_single_key_forgery() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        lab = _InProcessLab(Path(td))
        prep = _load_priv(lab.priv / "tb1-rev" / "preparer.pem")
        base = _base_cert_envelope(
            event_id="evt-lab-1key",
            record_ref="urn:btl:lab:1key",
            decision_dt=lab.now,
            submission_dt=lab.now,
        )
        one_key_env = {
            **base,
            "signatures": [
                sign_envelope_role(
                    base, role="preparer", key_id="mh-revenue-demo:preparer:v1", private_key=prep
                )
            ],
        }
        dup_key_env = {
            **base,
            "id": "evt-lab-samekey",
            "signatures": [
                sign_envelope_role(
                    {**base, "id": "evt-lab-samekey"},
                    role="preparer",
                    key_id="mh-revenue-demo:preparer:v1",
                    private_key=prep,
                ),
                sign_envelope_role(
                    {**base, "id": "evt-lab-samekey"},
                    role="approver",
                    key_id="mh-revenue-demo:preparer:v1",
                    private_key=prep,
                ),
            ],
        }
        r1 = lab.post_core_event("tb1-rev", one_key_env)
        r2 = lab.post_core_event("tb1-rev", dup_key_env)
        b1 = r1.json()
        b2 = r2.json()
        passed = r1.status_code == 422 and r2.status_code == 422 and lab.engine.tree_size == 0
        return {
            "drill_id": "single_key_forgery",
            "title": "Unilateral 1-Key / Same-Key Forgery",
            "passed": passed,
            "http_status": r1.status_code,
            "error_code": b1.get("error_code"),
            "attack_attempted": (
                "Single preparer attempts to issue a certificate alone, then submits two "
                "signatures reusing the same preparer key as approver."
            ),
            "legacy_blind_spot": (
                "Shared admin database credentials let one insider insert or approve a record "
                "without independent second-person cryptographic proof."
            ),
            "btl_response": (
                "TB-2 rejects both submissions with HTTP 422 before appending any Merkle leaf "
                "(dual distinct Ed25519 role keys enforced)."
            ),
            "proof": {
                "one_key_http": r1.status_code,
                "one_key_error_code": b1.get("error_code"),
                "same_key_http": r2.status_code,
                "same_key_error_code": b2.get("error_code"),
                "leaves_appended": lab.engine.tree_size,
            },
        }


def _drill_backdated_normal() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        lab = _InProcessLab(Path(td))
        prep = _load_priv(lab.priv / "tb1-rev" / "preparer.pem")
        appr = _load_priv(lab.priv / "tb1-rev" / "approver.pem")
        old_dt = lab.now - timedelta(hours=30)

        bad_base = _base_cert_envelope(
            event_id="evt-lab-backdate-normal",
            record_ref="urn:btl:lab:backdate-normal",
            decision_dt=old_dt,
            submission_dt=lab.now,
            submission_class="NORMAL",
        )
        bad_env = {
            **bad_base,
            "signatures": [
                sign_envelope_role(
                    bad_base,
                    role="preparer",
                    key_id="mh-revenue-demo:preparer:v1",
                    private_key=prep,
                ),
                sign_envelope_role(
                    bad_base,
                    role="approver",
                    key_id="mh-revenue-demo:approver:v1",
                    private_key=appr,
                ),
            ],
        }
        honest_base = _base_cert_envelope(
            event_id="evt-lab-backdate-backfill",
            record_ref="urn:btl:lab:backdate-backfill",
            decision_dt=old_dt,
            submission_dt=lab.now,
            submission_class="BACKFILL",
        )
        honest_env = {
            **honest_base,
            "signatures": [
                sign_envelope_role(
                    honest_base,
                    role="preparer",
                    key_id="mh-revenue-demo:preparer:v1",
                    private_key=prep,
                ),
                sign_envelope_role(
                    honest_base,
                    role="approver",
                    key_id="mh-revenue-demo:approver:v1",
                    private_key=appr,
                ),
            ],
        }
        r_bad = lab.post_core_event("tb1-rev", bad_env)
        r_honest = lab.post_core_event("tb1-rev", honest_env)
        b_bad = r_bad.json()
        passed = r_bad.status_code == 422 and r_honest.status_code == 202
        return {
            "drill_id": "backdated_normal",
            "title": "Silent Backdated Record (NORMAL > 24h)",
            "passed": passed,
            "http_status": r_bad.status_code,
            "error_code": b_bad.get("error_code"),
            "attack_attempted": (
                "Insider submits a certificate claiming decision_time 30 hours ago disguised "
                "as a NORMAL on-time issuance."
            ),
            "legacy_blind_spot": (
                "Portal databases store only mutable issue_date columns with no independent "
                "logged acceptance timestamp to expose backdating."
            ),
            "btl_response": (
                "NORMAL submission older than 24h is rejected with HTTP 422. Contrast: honest "
                "historical records labeled BACKFILL are accepted (HTTP 202) and visibly badged."
            ),
            "proof": {
                "normal_30h_http": r_bad.status_code,
                "normal_30h_error_code": b_bad.get("error_code"),
                "honest_backfill_http": r_honest.status_code,
                "honest_backfill_class": "BACKFILL",
                "backdating_window_hours": 24,
            },
        }


def _drill_duplicate_parcel() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        lab = _InProcessLab(Path(td))
        lwf = lab.dept_wfs["tb1-land"]
        parcel = "DEMO-PARCEL-LAB-01"

        # Chain 1: clean RoR Updated
        c1 = lwf.register_deed(
            mock_inbox_handle="lab-land-1", parcel_raw=parcel, sync_submit=True
        )
        r1 = c1["record_ref"]
        lwf.initiate_mutation(r1, sync_submit=True)
        lwf.issue_notice(r1, sync_submit=True)
        lwf.serve_notice(r1, sync_submit=True)
        lwf.certify_mutation(r1, sync_submit=True)
        ror1 = lwf.update_ror(r1, parcel_raw=parcel, sync_submit=True)

        # Chain 2: duplicate active parcel -> real HTTP 409 from TB-2
        c2 = lwf.register_deed(
            mock_inbox_handle="lab-land-2", parcel_raw=parcel, sync_submit=True
        )
        r2 = c2["record_ref"]
        lwf.initiate_mutation(r2, sync_submit=True)
        lwf.issue_notice(r2, sync_submit=True)
        lwf.serve_notice(r2, sync_submit=True)
        lwf.certify_mutation(r2, sync_submit=True)

        dup_http = 0
        dup_code = "NONE"
        try:
            lwf.update_ror(r2, parcel_raw=parcel, sync_submit=True)
        except DeptError as exc:
            dup_http = exc.http_status
            dup_code = exc.code

        passed = dup_http == 409 and dup_code == "DUPLICATE_UNIQUENESS_TAG"
        return {
            "drill_id": "duplicate_parcel",
            "title": "Duplicate Active Land Parcel",
            "passed": passed,
            "http_status": dup_http,
            "error_code": dup_code,
            "attack_attempted": (
                "Insider creates a second active land mutation and RoR update for an already "
                "active synthetic parcel without revoking the first entry."
            ),
            "legacy_blind_spot": (
                "Without a keyed uniqueness index across registries, parallel entries for the "
                "same parcel silently coexist until a dispute arises."
            ),
            "btl_response": (
                "TB-2 checks the HMAC-SHA256 uniqueness_tag (never storing the raw parcel ID) "
                "and rejects the duplicate active entry with HTTP 409 Conflict."
            ),
            "proof": {
                "first_ror_http": ror1.get("http_status", 202),
                "duplicate_ror_http": dup_http,
                "error_code": dup_code,
                "raw_parcel_stored_in_tb2": False,
            },
        }


def _drill_db_edit_rti_delete() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        from btl_monitors.alert_store import init_monitor_db
        from btl_monitors.config import RecordMonitorSettings
        from btl_monitors.record_monitor import DeptExportTarget, RecordMonitor

        lab = _InProcessLab(Path(td))
        rev_wf = lab.dept_wfs["tb1-rev"]
        rti_wf = lab.dept_wfs["tb1-rti"]

        cert = rev_wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="lab-tamper-01",
            synthetic_claims={"band": "SYNTH_ORIG"},
            sync_submit=True,
        )
        rti = rti_wf.receive_rti_application(
            mock_inbox_handle="lab-rti-01", sync_submit=True
        )
        rti_wf.assign_rti(rti["record_ref"], sync_submit=True)
        rti_resp = rti_wf.issue_rti_response(rti["record_ref"], sync_submit=True)
        lab.publish_checkpoint_with_witnesses()

        # Silent DB edit on isolated temp TB-1 Revenue DB
        c_rev = connect_dept_db(lab.dept_dbs["tb1-rev"])
        with write_tx(c_rev):
            c_rev.execute(
                "UPDATE dept_records SET payload_json = ? WHERE record_ref = ?;",
                ('{"band":"SYNTH_SILENTLY_ALTERED"}', cert["record_ref"]),
            )
        c_rev.close()

        # Silent reply deletion on isolated temp TB-1 RTI DB
        c_rti = connect_dept_db(lab.dept_dbs["tb1-rti"])
        with write_tx(c_rti):
            c_rti.execute(
                "DELETE FROM dept_records WHERE linked_event_id = ?;",
                (rti_resp["event_id"],),
            )
        c_rti.close()

        rm_db = lab.data / "tb3-rm.db"
        init_monitor_db(rm_db)
        dom_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        rm = RecordMonitor(
            settings=RecordMonitorSettings(
                db_path=rm_db,
                btl_core_url=lab.core_url,
                dept_targets=[
                    DeptExportTarget(
                        service_name=svc,
                        org_id=str(DEPT_SPECS[svc]["org_id"]),
                        source_uri=f"urn:btl:dept:{DEPT_SPECS[svc]['org_id']}",
                        domain=dom_map[svc],
                        export_url=f"http://{svc}/dept-export/v1/snapshot",
                        export_token="lab-only",
                        hmac_secret_b64=base64.b64encode(lab.dept_hmac[svc]).decode("ascii"),
                    )
                    for svc in DEPT_SPECS
                ],
            ),
            transport=lab.make_export_transport(),
        )
        rm.poll_once()
        alerts = rm.store.list_alerts()
        codes = sorted({a["alert_code"] for a in alerts})
        passed = "tampered" in codes and "deleted" in codes
        return {
            "drill_id": "db_edit_rti_delete",
            "title": "Silent DB Edit & RTI Reply Deletion",
            "passed": passed,
            "http_status": 200,
            "error_code": "MONITOR_ALERTS_RAISED",
            "attack_attempted": (
                "DBA silently edits a Revenue certificate payload in TB-1 SQLite AND deletes "
                "an issued RTI reply row from the RTI database."
            ),
            "legacy_blind_spot": (
                "Direct SQL mutations bypass portal audit tables; citizens and oversight teams "
                "see only the altered or missing state with no proof it changed."
            ),
            "btl_response": (
                "Independent COMP-09 Record Monitor diffs TB-1 exports against public Merkle "
                "commitments and raises live CRITICAL tampered and deleted alerts."
            ),
            "proof": {
                "alert_codes": codes,
                "alerts": [
                    {
                        "alert_code": a["alert_code"],
                        "severity": a["severity"],
                        "leaf_index": a["leaf_index"],
                        "mismatch_summary": a["mismatch_summary"],
                    }
                    for a in alerts
                ],
            },
        }


def _drill_split_view_fork() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        from btl_monitors.alert_store import init_monitor_db
        from btl_monitors.config import LogMonitorSettings
        from btl_monitors.log_monitor import LogMonitor

        lab = _InProcessLab(Path(td))
        lab.dept_wfs["tb1-rev"].issue_certificate(
            record_type="domicile_certificate",
            mock_inbox_handle="lab-fork-01",
            synthetic_claims={"s": 1},
            sync_submit=True,
        )
        good_cp = lab.publish_checkpoint_with_witnesses()
        fake_root = b"\xcc" * 32
        fake_root_b64 = base64.b64encode(fake_root).decode("ascii")
        ts_val = int(good_cp["timestamp_unix"])
        ext = (f"time {ts_val}",)
        cp_text = format_checkpoint_body(_LOG_ORIGIN, 1, fake_root, ext).decode("utf-8")
        op_sig = sign_cosignature(
            _OP_KEY_ID, lab.op_priv, ts_val, _LOG_ORIGIN, 1, fake_root, ext
        )

        # Honest witnesses refuse divergent root at same tree_size=1
        w_statuses: dict[str, int] = {}
        with httpx.Client(transport=lab.core_transport, timeout=5.0) as client:
            for wn in ("tb3-witness-1", "tb3-witness-2"):
                resp = client.post(
                    f"http://{wn}/witness/v1/cosign",
                    headers={"Authorization": f"Bearer {lab.w_toks[wn]}"},
                    json={
                        "checkpoint_text": cp_text,
                        "operator_sig_line": op_sig,
                        "timestamp_unix": ts_val,
                        "consistency_proof": [],
                    },
                )
                w_statuses[wn] = resp.status_code

        # Rogue operator serves forked root while witnesses keep honest root
        rogue_app = FastAPI()

        @rogue_app.get("/v1/checkpoints/latest")
        async def _rogue_latest() -> dict[str, Any]:
            return {**good_cp, "root_hash_b64": fake_root_b64}

        rogue_dispatch = _SyncAsgiDispatch({"tb2-btl": rogue_app, **lab.witness_apps})
        lm_db = lab.data / "tb3-lm.db"
        init_monitor_db(lm_db)
        lm = LogMonitor(
            settings=LogMonitorSettings(
                db_path=lm_db,
                btl_core_url="http://tb2-btl",
                log_id=_LOG_ID,
                log_origin=_LOG_ORIGIN,
                pinned_operator_pubkey_b64=lab.op_pub,
                pinned_witness_pubkeys=lab.w_pubs,
                witness_urls=lab.witness_urls,
            ),
            transport=rogue_dispatch,
        )
        lm.poll_once()
        alerts = lm.store.list_alerts()
        codes = sorted({a["alert_code"] for a in alerts})
        refused_409 = all(code == 409 for code in w_statuses.values())
        passed = refused_409 and "split_view_detected" in codes
        return {
            "drill_id": "split_view_fork",
            "title": "Rogue Operator Split-View Fork",
            "passed": passed,
            "http_status": 409 if refused_409 else max(w_statuses.values()),
            "error_code": "split_view_detected",
            "attack_attempted": (
                "Compromised log operator attempts to present a rewritten Merkle root at "
                "tree_size=1 to witnesses and the public Log Monitor."
            ),
            "legacy_blind_spot": (
                "A centralized log without independent witnesses can silently serve different "
                "histories to different viewers."
            ),
            "btl_response": (
                "Honest witnesses refuse the non-extending root (HTTP 409) and COMP-10 Log "
                "Monitor raises CRITICAL split_view_detected comparing TB-2 against witnesses."
            ),
            "proof": {
                "witness_http_statuses": w_statuses,
                "monitor_alert_codes": codes,
                "tree_size": 1,
            },
        }


def _drill_dropped_event_60s() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        from btl_core.db import connect_sqlite
        from btl_monitors.alert_store import init_monitor_db
        from btl_monitors.config import LogMonitorSettings
        from btl_monitors.log_monitor import LogMonitor

        lab = _InProcessLab(Path(td), test_faults=True)
        prep = _load_priv(lab.priv / "tb1-rev" / "preparer.pem")
        appr = _load_priv(lab.priv / "tb1-rev" / "approver.pem")
        base = _base_cert_envelope(
            event_id="evt-lab-dropped-60s",
            record_ref="urn:btl:lab:dropped-60s",
            decision_dt=lab.now,
            submission_dt=lab.now,
        )
        env = {
            **base,
            "signatures": [
                sign_envelope_role(
                    base,
                    role="preparer",
                    key_id="mh-revenue-demo:preparer:v1",
                    private_key=prep,
                ),
                sign_envelope_role(
                    base,
                    role="approver",
                    key_id="mh-revenue-demo:approver:v1",
                    private_key=appr,
                ),
            ],
        }
        conn = connect_sqlite(lab.core_db)
        try:
            res = lab.ingestion.submit_event(
                canonicalize(env),
                lab.dept_toks["tb1-rev"],
                "req-lab-drop",
                conn=conn,
                drop_append_for_test=True,
            )
        finally:
            conn.close()
        if res.receipt is None:
            raise RuntimeError("Inclusion receipt missing in dropped-event drill.")
        feed = lab.data / "receipts.json"
        feed.write_text(json.dumps([res.receipt]), encoding="utf-8")

        lm_db = lab.data / "tb3-lm.db"
        init_monitor_db(lm_db)
        accepted_dt = datetime.fromisoformat(
            res.receipt["accepted_at_utc"].replace("Z", "+00:00")
        )
        lm = LogMonitor(
            settings=LogMonitorSettings(
                db_path=lm_db,
                btl_core_url=lab.core_url,
                log_id=_LOG_ID,
                log_origin=_LOG_ORIGIN,
                pinned_operator_pubkey_b64=lab.op_pub,
                pinned_witness_pubkeys=lab.w_pubs,
                witness_urls=lab.witness_urls,
                receipt_feed_path=feed,
            ),
            clock_fn=lambda: accepted_dt + timedelta(seconds=61),
            transport=lab.core_transport,
        )
        lm.poll_once()
        alerts = lm.store.list_alerts()
        codes = sorted({a["alert_code"] for a in alerts})
        passed = "receipt_timeout_60s" in codes
        return {
            "drill_id": "dropped_event_60s",
            "title": "Dropped Accepted Event (>60s)",
            "passed": passed,
            "http_status": 200,
            "error_code": "receipt_timeout_60s",
            "attack_attempted": (
                "Operator returns HTTP 202 with a signed receipt promising inclusion within "
                "60 seconds, then silently drops the event instead of appending a leaf."
            ),
            "legacy_blind_spot": (
                "Clients holding unsigned acknowledgement numbers cannot prove the operator "
                "promised to record their submission."
            ),
            "btl_response": (
                "The operator-signed inclusion receipt convicts the operator past the 60s "
                "deadline: COMP-10 raises CRITICAL receipt_timeout_60s."
            ),
            "proof": {
                "event_id": "evt-lab-dropped-60s",
                "elapsed_sec": 61,
                "deadline_sec": 60,
                "alert_codes": codes,
            },
        }


def _drill_revoked_issuer_key() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        lab = _InProcessLab(Path(td))
        wf = lab.dept_wfs["tb1-rev"]
        c0 = wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="lab-revkey-0",
            synthetic_claims={"slot": 0},
            sync_submit=True,
        )
        c1 = wf.issue_certificate(
            record_type="income_certificate",
            mock_inbox_handle="lab-revkey-1",
            synthetic_claims={"slot": 1},
            sync_submit=True,
        )
        # Revoke preparer key via mh-revenue-demo's key_admin (compromise_start_index = 1)
        rev_key_admin = _load_priv(lab.priv / "tb1-rev" / "key_admin.pem")
        rev_base = {
            "specversion": "1.0",
            "id": "evt-lab-key-revoke",
            "source": "urn:btl:dept:mh-revenue-demo",
            "type": "gov.issuer.key.revoked",
            "subject": "mh-revenue-demo:preparer:v1",
            "time": _iso(lab.now),
            "datacontenttype": "application/json",
            "data": {
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": _iso(lab.now),
                "submission_time": _iso(lab.now),
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "target_org_id": "mh-revenue-demo",
                "target_key_id": "mh-revenue-demo:preparer:v1",
                "compromise_start_index": 1,
                "reason_code": "KEY_COMPROMISE",
            },
        }
        rev_env = {
            **rev_base,
            "signatures": [
                sign_envelope_role(
                    rev_base,
                    role="key_admin",
                    key_id="mh-revenue-demo:key_admin:v1",
                    private_key=rev_key_admin,
                )
            ],
        }
        with httpx.Client(transport=lab.core_transport, timeout=5.0) as client:
            r_krev = client.post(
                f"{lab.core_url}/v1/organizations/mh-revenue-demo/keys/"
                "mh-revenue-demo:preparer:v1/revoke",
                headers={
                    "Authorization": f"Bearer {lab.dept_toks['tb1-rev']}",
                    "Content-Type": "application/json",
                },
                content=canonicalize(rev_env),
            )
        if r_krev.status_code != 202:
            raise RuntimeError(f"Key revoke failed: {r_krev.status_code} {r_krev.text}")

        # Post-revocation attempt with revoked key -> HTTP 403 KEY_REVOKED
        post_http = 0
        post_code = "NONE"
        try:
            wf.issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="lab-revkey-post",
                synthetic_claims={"slot": 2},
                sync_submit=True,
            )
        except DeptError as exc:
            post_http = exc.http_status
            post_code = exc.code

        with httpx.Client(transport=lab.core_transport, timeout=5.0) as client:
            h0 = client.get(f"{lab.core_url}/v1/records/{c0['record_ref']}/history").json()
            h1 = client.get(f"{lab.core_url}/v1/records/{c1['record_ref']}/history").json()

        passed = (
            post_http == 403
            and post_code == "KEY_REVOKED"
            and h0["suspect"] is False
            and h1["suspect"] is True
        )
        return {
            "drill_id": "revoked_issuer_key",
            "title": "Revoked / Compromised Issuer Key",
            "passed": passed,
            "http_status": post_http,
            "error_code": post_code,
            "attack_attempted": (
                "An officer's signing key is revoked with compromise_start_index=1, then "
                "reused to submit a fresh certificate."
            ),
            "legacy_blind_spot": (
                "Without immutable revocation windows tied to log index, historical records "
                "cannot be separated cleanly into clean vs. suspect periods."
            ),
            "btl_response": (
                "Post-revocation submissions reject immediately with HTTP 403 KEY_REVOKED; "
                "leaf 1 inside the compromise window is flagged amber Suspect while leaf 0 "
                "remains clean."
            ),
            "proof": {
                "post_revocation_http": post_http,
                "error_code": post_code,
                "compromise_start_index": 1,
                "leaf_0_suspect": h0["suspect"],
                "leaf_1_suspect": h1["suspect"],
            },
        }


LAB_DRILLS: Final[dict[str, tuple[str, str, Callable[[], dict[str, Any]]]]] = {
    "single_key_forgery": (
        "Unilateral 1-Key / Same-Key Forgery",
        "HTTP 422 INVALID_SIGNATURES",
        _drill_single_key_forgery,
    ),
    "backdated_normal": (
        "Silent Backdated Record (NORMAL > 24h)",
        "HTTP 422 BACKDATED_NORMAL_EVENT",
        _drill_backdated_normal,
    ),
    "duplicate_parcel": (
        "Duplicate Active Land Parcel",
        "HTTP 409 DUPLICATE_UNIQUENESS_TAG",
        _drill_duplicate_parcel,
    ),
    "db_edit_rti_delete": (
        "Silent DB Edit & RTI Reply Deletion",
        "COMP-09 tampered + deleted",
        _drill_db_edit_rti_delete,
    ),
    "split_view_fork": (
        "Rogue Operator Split-View Fork",
        "HTTP 409 + COMP-10 split_view_detected",
        _drill_split_view_fork,
    ),
    "dropped_event_60s": (
        "Dropped Accepted Event (>60s)",
        "COMP-10 receipt_timeout_60s",
        _drill_dropped_event_60s,
    ),
    "revoked_issuer_key": (
        "Revoked / Compromised Issuer Key",
        "HTTP 403 KEY_REVOKED + Suspect window",
        _drill_revoked_issuer_key,
    ),
}


def list_lab_drills() -> list[dict[str, str]]:
    return [
        {"drill_id": did, "title": title, "expected_proof": expected}
        for did, (title, expected, _) in LAB_DRILLS.items()
    ]


def run_lab_drill(drill_id: str) -> dict[str, Any]:
    entry = LAB_DRILLS.get(drill_id)
    if entry is None:
        raise DeptError("DRILL_NOT_FOUND", "Unknown Attack Lab drill ID.", 404)
    _, _, fn = entry
    result = fn()
    return _sanitize(result)
