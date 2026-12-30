"""Cross-platform native 1-command launcher for all 9 BTL backend/oversight services.

Runs TB-3 (3 witnesses + 2 monitors), TB-2 (btl-core), and TB-1 (3 mock depts)
as real isolated loopback Uvicorn servers with separate SQLite WAL DB files and
separate keys/tokens per trust zone (single-host simulated independence A02).

Optional ``--with-pwa`` also serves ``apps/verifier-pwa/dist`` (or ``--pwa-dist``)
with nginx-matching strict CSP/security headers and same-origin ``/api/*`` proxies
so the entire stack works natively without Docker.

Optional ``--smoke-test`` executes a clean reproducible TEST-28 native check:
fresh temp dir -> keygen -> boot all 9 -> /readyz on all 9 -> seed_synthetic -> shutdown.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
for _rel in (
    "",
    "services/btl-core",
    "services/witnesses",
    "services/dept-emulators",
    "services/monitors",
):
    _p = str(REPO_ROOT / _rel) if _rel else str(REPO_ROOT)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from packages.btl_common.constants import (  # noqa: E402
    CHECKPOINT_INTERVAL_SEC,
    WITNESS_CLOCK_SKEW_SEC,
)
from scripts.gen_dev_keys import DEPT_SPECS, generate_dev_keys  # noqa: E402
from scripts.seed_synthetic import seed_all  # noqa: E402

from btl_core.config import BtlCoreSettings  # noqa: E402
from btl_core.db import connect_sqlite, init_database, write_tx  # noqa: E402
from btl_core.main import create_app  # noqa: E402
from btl_core.models import IssuerKeyRecord  # noqa: E402
from btl_core.registry import TrustRegistry  # noqa: E402
from btl_core.repositories.sqlite import (  # noqa: E402
    SqliteAuditRepo,
    SqliteKeyRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)
from btl_dept.config import DeptSettings  # noqa: E402
from btl_dept.main import create_dept_app  # noqa: E402
from btl_monitors.config import LogMonitorSettings, RecordMonitorSettings  # noqa: E402
from btl_monitors.log_monitor import LogMonitor  # noqa: E402
from btl_monitors.main import create_log_monitor_app, create_record_monitor_app  # noqa: E402
from btl_monitors.record_monitor import DeptExportTarget, RecordMonitor  # noqa: E402
from btl_witness.config import WitnessSettings  # noqa: E402
from btl_witness.main import create_witness_app  # noqa: E402

LOG_ID = "btl-demo-log-v1"
LOG_ORIGIN = "btl.demo.local/log/v1"
OPERATOR_KEY_ID = "btl-operator:operator:v1"

PWA_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": (
        "camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()"
    ),
}
_HSTS_VALUE = "max-age=31536000; includeSubDomains"
_NO_STORE_API_PREFIXES = (
    "/api/btl/v1/",
    "/api/rm/monitor/v1/",
    "/api/lm/monitor/v1/",
    "/api/rev/dept/",
    "/api/rti/dept/",
    "/api/land/dept/",
)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def build_pinned_keys_json(manifest: dict[str, Any]) -> dict[str, Any]:
    """Build TB-4 public-only pinnedKeys.json from generated public-manifest.json."""
    op = manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]
    witnesses_in = manifest["trust_zones"]["TB-3"]["witnesses"]
    depts_in = manifest["trust_zones"]["TB-1"]["departments"]
    witnesses_out = {
        name: {
            "witness_name": name,
            "key_id": entry["key_id"],
            "c2sp_key_id_hex": entry["c2sp_key_id_hex"],
            "public_key_b64": entry["public_key_b64"],
        }
        for name, entry in witnesses_in.items()
    }
    issuers_out: dict[str, Any] = {}
    for svc, entry in depts_in.items():
        org_id = str(entry["org_id"])
        issuers_out[org_id] = {
            "org_id": org_id,
            "service_id": svc,
            "coverage_start_date": entry["coverage_start_date"],
            "allowed_event_types": entry["allowed_event_types"],
            "keys": [
                {
                    "key_id": k["key_id"],
                    "role": k["role"],
                    "alg": k["alg"],
                    "public_key_b64": k["public_key_b64"],
                    "status": "active",
                    "compromise_start_index": None,
                }
                for k in entry["keys"]
            ],
        }
    return {
        "schema_version": "1.0",
        "synthetic_demo_only": True,
        "warning": "PUBLIC KEYS ONLY — SYNTHETIC DEMO FIXTURES (ADR-12/A02). ZERO PRIVATE KEYS.",
        "origin": LOG_ORIGIN,
        "log_id": LOG_ID,
        "coverage_start_date": manifest["coverage_start_date"],
        "min_witness_quorum": 2,
        "operator": {
            "key_id": op["key_id"],
            "alg": op["alg"],
            "public_key_b64": op["public_key_b64"],
        },
        "witnesses": witnesses_out,
        "issuers": issuers_out,
    }


class ManagedServer:
    """In-process daemon-thread Uvicorn server (loopback-only by default)."""

    def __init__(
        self,
        name: str,
        app_factory: Callable[[], FastAPI],
        port: int,
        host: str = "127.0.0.1",
    ) -> None:
        self.name = name
        self._app_factory = app_factory
        self.port = port
        self.host = host
        self.app: FastAPI | None = None
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self, ready_path: str = "/readyz") -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.app = self._app_factory()
        cfg = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="error",
            access_log=False,
            server_header=False,
        )
        srv = uvicorn.Server(cfg)
        srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=srv.run, name=f"btl-{self.name}", daemon=True)
        self._server = srv
        self._thread = t
        t.start()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.url}{ready_path}", timeout=0.5)
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError(
            f"Service '{self.name}' failed readiness check at {self.url}{ready_path}"
        )

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None


def create_pwa_gateway_app(dist_dir: Path, proxy_map: dict[str, str]) -> FastAPI:
    """Serve built static PWA dist/ with nginx-parity CSP headers & /api/* proxies."""
    resolved_dist = dist_dir.resolve()
    app = FastAPI(title="BTL Native PWA Gateway", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: Callable[[Request], Any]) -> Response:
        response: Response = await call_next(request)
        path = request.url.path
        if not path.startswith("/api/"):
            for k, v in PWA_SECURITY_HEADERS.items():
                response.headers[k] = v
            if path == "/sw.js":
                response.headers["Cache-Control"] = "no-cache"
        else:
            response.headers["Permissions-Policy"] = PWA_SECURITY_HEADERS["Permissions-Policy"]
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            if path.startswith(_NO_STORE_API_PREFIXES):
                response.headers["Cache-Control"] = "no-store"
        xfp = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        if request.url.scheme == "https" or xfp == "https":
            response.headers["Strict-Transport-Security"] = _HSTS_VALUE
        # Always strip duplicated/leaky server headers at the gateway edge.
        if "server" in response.headers:
            del response.headers["server"]
        return response

    @app.api_route(
        "/dept-export/{subpath:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )
    async def _block_direct_dept_export(subpath: str) -> Response:
        del subpath
        return Response(
            content='{"error_code":"FORBIDDEN","message":"Export endpoint blocked at gateway."}',
            status_code=403,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    @app.api_route(
        "/api/{prefix}/{subpath:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )
    async def _proxy(prefix: str, subpath: str, request: Request) -> Response:
        if subpath.lstrip("/").startswith("dept-export"):
            return Response(
                content='{"error_code":"FORBIDDEN","message":"Export endpoint blocked at gateway."}',
                status_code=403,
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )
        target_base = proxy_map.get(prefix)
        if target_base is None:
            return Response(content='{"error_code":"NOT_FOUND"}', status_code=404)
        qs = request.url.query
        upstream_url = f"{target_base.rstrip('/')}/{subpath}" + (f"?{qs}" if qs else "")
        fwd_headers = {
            k: v
            for k, v in request.headers.items()
            if k.lower() not in {"host", "content-length", "connection"}
        }
        body = await request.body()
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
                up = await client.request(
                    request.method,
                    upstream_url,
                    headers=fwd_headers,
                    content=body,
                )
        except httpx.HTTPError:
            return Response(
                content=(
                    '{"error_code":"UPSTREAM_UNREACHABLE",'
                    '"message":"Local service unreachable."}'
                ),
                status_code=502,
                media_type="application/json",
            )
        hop_headers = {
            "content-encoding",
            "transfer-encoding",
            "connection",
            "content-length",
            "server",
            "date",
        }
        resp_headers = {k: v for k, v in up.headers.items() if k.lower() not in hop_headers}
        return Response(content=up.content, status_code=up.status_code, headers=resp_headers)

    @app.get("/{full_path:path}")
    async def _static(full_path: str) -> Response:
        if not full_path or full_path == "/":
            return FileResponse(resolved_dist / "index.html")
        candidate = (resolved_dist / full_path).resolve()
        if str(candidate).startswith(str(resolved_dist)) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(resolved_dist / "index.html")

    return app


class NativeBtlStack:
    """Manages all 9 real isolated BTL services + optional PWA gateway."""

    def __init__(
        self,
        work_dir: Path,
        *,
        ephemeral_ports: bool = False,
        enable_loops: bool = True,
        checkpoint_interval_sec: int = CHECKPOINT_INTERVAL_SEC,
        worker_poll_interval_sec: float = 1.0,
        monitor_poll_interval_sec: float = 2.0,
    ) -> None:
        self.work_dir = work_dir
        self.keys_dir = work_dir / "keys"
        self.priv_root = self.keys_dir / "private"
        self.manifest_path = self.keys_dir / "public-manifest.json"
        self.data_dir = work_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.ephemeral_ports = ephemeral_ports
        self.enable_loops = enable_loops
        self.checkpoint_interval_sec = checkpoint_interval_sec
        self.worker_poll_interval_sec = worker_poll_interval_sec
        self.monitor_poll_interval_sec = monitor_poll_interval_sec

        self.manifest: dict[str, Any] = {}
        self.pinned_keys: dict[str, Any] = {}
        self.services: dict[str, ManagedServer] = {}
        self.dept_dbs: dict[str, Path] = {}
        self.core_db: Path = self.data_dir / "tb2-btl.db"
        self.rm_db: Path = self.data_dir / "tb3-record-monitor.db"
        self.lm_db: Path = self.data_dir / "tb3-log-monitor.db"
        self.dept_tokens: dict[str, str] = {}
        self.pwa_gateway: ManagedServer | None = None

    def _port(self, default_port: int) -> int:
        return find_free_port() if self.ephemeral_ports else default_port

    def prepare_keys_and_core(self) -> None:
        if not self.manifest_path.exists():
            self.manifest = generate_dev_keys(self.priv_root, self.manifest_path)
        else:
            self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.pinned_keys = build_pinned_keys_json(self.manifest)
        (self.keys_dir / "pinnedKeys.json").write_text(
            json.dumps(self.pinned_keys, indent=2) + "\n", encoding="utf-8"
        )

        # Persist per-dept TB-2 bearer tokens strictly inside each dept's private dir
        # (and hash-only inside tb2-btl.db).
        self.dept_tokens = {}
        for svc in DEPT_SPECS:
            tok_file = self.priv_root / svc / "btl_bearer_token.secret"
            if tok_file.exists():
                self.dept_tokens[svc] = tok_file.read_text(encoding="utf-8").strip()
            else:
                tok = secrets.token_urlsafe(32)
                tok_file.parent.mkdir(parents=True, exist_ok=True)
                tok_file.write_text(tok + "\n", encoding="utf-8")
                self.dept_tokens[svc] = tok

        init_conn = init_database(self.core_db)
        init_conn.close()
        conn = connect_sqlite(self.core_db)
        try:
            with write_tx(conn):
                org_repo = SqliteOrgRepo(conn)
                key_repo = SqliteKeyRepo(conn)
                reg = TrustRegistry(
                    org_repo=org_repo,
                    token_repo=SqliteTokenRepo(conn),
                    key_repo=key_repo,
                    audit_repo=SqliteAuditRepo(conn),
                )
                for svc, spec in DEPT_SPECS.items():
                    oid = str(spec["org_id"])
                    if org_repo.get_by_id(oid) is None:
                        reg.register_org_pending(
                            org_id=oid,
                            source_uri=f"urn:btl:dept:{oid}",
                            allowed_event_types=spec["allowed_event_types"],
                            coverage_start_date=str(self.manifest["coverage_start_date"]),
                            reinstatement_allowed=(svc == "tb1-rev"),
                        )
                        reg.approve_org(oid)
                        reg.register_token(
                            token_id=f"tid-{svc}",
                            org_id=oid,
                            principal_role="service",
                            token_sha256=_sha256_hex(self.dept_tokens[svc]),
                        )
                    for k in self.manifest["trust_zones"]["TB-1"]["departments"][svc]["keys"]:
                        if key_repo.get(oid, str(k["key_id"])) is None:
                            key_repo.upsert(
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

    def start_all(
        self,
        *,
        pwa_dist: Path | None = None,
        pwa_port: int | None = None,
        pwa_host: str = "127.0.0.1",
    ) -> None:
        self.prepare_keys_and_core()

        op_pub = str(
            self.manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]["public_key_b64"]
        )
        w_pubs = {
            str(n): str(e["public_key_b64"])
            for n, e in self.manifest["trust_zones"]["TB-3"]["witnesses"].items()
        }
        w_toks = json.loads((self.priv_root / "tb2-btl" / "witness_tokens.json").read_text("utf-8"))
        rm_toks = json.loads(
            (self.priv_root / "tb3-record-monitor" / "export_tokens.json").read_text("utf-8")
        )
        rm_hmac = json.loads(
            (self.priv_root / "tb3-record-monitor" / "hmac_audit_keys.json").read_text("utf-8")
        )

        # 1. Start 3 standalone C2SP witnesses (TB-3)
        w_ports = {
            "tb3-witness-1": self._port(8101),
            "tb3-witness-2": self._port(8102),
            "tb3-witness-3": self._port(8103),
        }
        w_urls: dict[str, str] = {}
        for wn, wp in w_ports.items():
            w_urls[wn] = f"http://127.0.0.1:{wp}"
            ws = WitnessSettings(
                witness_name=wn,
                witness_key_path=self.priv_root / wn / "witness.pem",
                db_path=self.data_dir / f"{wn}.db",
                pinned_log_id=LOG_ID,
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_log_pubkey_b64=op_pub,
                operator_token_sha256=_sha256_hex(w_toks[wn]),
                clock_skew_sec=WITNESS_CLOCK_SKEW_SEC,
                port=wp,
            )
            srv = ManagedServer(
                wn, lambda s=ws: create_witness_app(s, rate_limit="1200/minute"), wp
            )
            self.services[wn] = srv
            srv.start()

        # 2. Start TB-2 BTL Core (BTL_TEST_FAULTS strictly False)
        core_port = self._port(8000)
        core_url = f"http://127.0.0.1:{core_port}"
        cs = BtlCoreSettings(
            db_path=self.core_db,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            operator_key_path=self.priv_root / "tb2-btl" / "operator.pem",
            operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=w_pubs,
            witness_urls=list(w_urls.values()),
            witness_timeout_sec=2.0,
            witness_operator_tokens={w_urls[wn]: w_toks[wn] for wn in w_urls},
            checkpoint_interval_sec=self.checkpoint_interval_sec,
            test_faults_enabled=False,
        )
        core_srv = ManagedServer(
            "tb2-btl",
            lambda s=cs: create_app(
                s,
                enable_checkpoint_loop=self.enable_loops,
                write_rate_limit="1200/minute",
                history_rate_limit="1200/minute",
                read_rate_limit="1200/minute",
            ),
            core_port,
        )
        self.services["tb2-btl"] = core_srv
        core_srv.start()

        # 3. Start 3 TB-1 mock departments
        dept_defaults = {
            "tb1-rev": (8201, "certificate", True),
            "tb1-rti": (8202, "rti", False),
            "tb1-land": (8203, "land", False),
        }
        dept_urls: dict[str, str] = {}
        for svc, (def_port, dom, reinst) in dept_defaults.items():
            dp = self._port(def_port)
            dept_urls[svc] = f"http://127.0.0.1:{dp}"
            dbp = self.data_dir / f"{svc}.db"
            self.dept_dbs[svc] = dbp
            spec = DEPT_SPECS[svc]
            ds = DeptSettings(
                service_name=svc,
                org_id=str(spec["org_id"]),
                source_uri=f"urn:btl:dept:{spec['org_id']}",
                domain=dom,  # type: ignore[arg-type]
                db_path=dbp,
                port=dp,
                btl_core_url=core_url,
                btl_bearer_token=self.dept_tokens[svc],
                btl_timeout_sec=3.0,
                monitor_token_sha256=_sha256_hex(rm_toks[svc]),
                hmac_secret_path=self.priv_root / svc / "hmac_secret.key",
                role_key_paths={r: self.priv_root / svc / f"{r}.pem" for r in spec["roles"]},
                holder_keys_dir=self.data_dir / f"{svc}-holders",
                pinned_log_origin=LOG_ORIGIN,
                pinned_operator_key_id=OPERATOR_KEY_ID,
                pinned_operator_pubkey_b64=op_pub,
                pinned_witness_pubkeys=w_pubs,
                reinstatement_allowed=reinst,
                attack_lab_enabled=(svc == "tb1-rev"),
                worker_poll_interval_sec=self.worker_poll_interval_sec,
            )
            dsrv = ManagedServer(
                svc,
                lambda s=ds: create_dept_app(s, enable_worker_loop=self.enable_loops),
                dp,
            )
            self.services[svc] = dsrv
            dsrv.start()

        # 4. Start TB-3 Record Monitor (COMP-09) & Log Monitor (COMP-10)
        rm_port = self._port(8301)
        rms = RecordMonitorSettings(
            db_path=self.rm_db,
            port=rm_port,
            btl_core_url=core_url,
            poll_interval_sec=self.monitor_poll_interval_sec,
            dept_targets=[
                DeptExportTarget(
                    service_name=svc,
                    org_id=str(DEPT_SPECS[svc]["org_id"]),
                    source_uri=f"urn:btl:dept:{DEPT_SPECS[svc]['org_id']}",
                    domain=dept_defaults[svc][1],
                    export_url=f"{dept_urls[svc]}/dept-export/v1/snapshot",
                    export_token=rm_toks[svc],
                    hmac_secret_b64=rm_hmac[svc],
                )
                for svc in DEPT_SPECS
            ],
        )
        rm_srv = ManagedServer(
            "tb3-record-monitor",
            lambda s=rms: create_record_monitor_app(s, enable_poll_loop=self.enable_loops),
            rm_port,
        )
        self.services["tb3-record-monitor"] = rm_srv
        rm_srv.start()

        lm_port = self._port(8302)
        lms = LogMonitorSettings(
            db_path=self.lm_db,
            port=lm_port,
            btl_core_url=core_url,
            log_id=LOG_ID,
            log_origin=LOG_ORIGIN,
            pinned_operator_pubkey_b64=op_pub,
            pinned_operator_key_id=OPERATOR_KEY_ID,
            pinned_witness_pubkeys=w_pubs,
            witness_urls=w_urls,
            poll_interval_sec=self.monitor_poll_interval_sec,
        )
        lm_srv = ManagedServer(
            "tb3-log-monitor",
            lambda s=lms: create_log_monitor_app(s, enable_poll_loop=self.enable_loops),
            lm_port,
        )
        self.services["tb3-log-monitor"] = lm_srv
        lm_srv.start()

        if pwa_dist is not None:
            gp = pwa_port if (pwa_port is not None and pwa_port > 0) else self._port(4173)
            proxy_map = {
                "btl": core_url,
                "rev": dept_urls["tb1-rev"],
                "rti": dept_urls["tb1-rti"],
                "land": dept_urls["tb1-land"],
                "rm": rm_srv.url,
                "lm": lm_srv.url,
            }
            self.pwa_gateway = ManagedServer(
                "tb4-pwa-gateway",
                lambda: create_pwa_gateway_app(pwa_dist, proxy_map),
                gp,
                host=pwa_host,
            )
            self.pwa_gateway.start(ready_path="/")

    def seed(self) -> dict[str, int]:
        wfs = {svc: self.services[svc].app.state.workflow for svc in DEPT_SPECS}  # type: ignore[union-attr]
        return seed_all(dept_workflows=wfs)

    def stop_all(self) -> None:
        if self.pwa_gateway is not None:
            self.pwa_gateway.stop()
        for name in (
            "tb3-log-monitor",
            "tb3-record-monitor",
            "tb1-land",
            "tb1-rti",
            "tb1-rev",
            "tb2-btl",
            "tb3-witness-3",
            "tb3-witness-2",
            "tb3-witness-1",
        ):
            srv = self.services.get(name)
            if srv is not None:
                srv.stop()


def run_smoke_test() -> int:
    """TEST-28 native fallback smoke test inside a fresh temp directory."""
    tmp = Path(tempfile.mkdtemp(prefix="btl-smoke-"))
    stack = NativeBtlStack(tmp, ephemeral_ports=True, enable_loops=False)
    try:
        t0 = time.perf_counter()
        stack.start_all()
        if len(stack.services) != 9:
            raise RuntimeError(f"Expected 9 services, got {len(stack.services)}")
        for name, srv in stack.services.items():
            r = httpx.get(f"{srv.url}/readyz", timeout=2.0)
            if r.status_code != 200:
                raise RuntimeError(f"{name} /readyz returned HTTP {r.status_code}")
            print(f"[READY] {name:20s} {srv.url}/readyz -> HTTP {r.status_code}")
        summary = stack.seed()
        # Drive one submit + checkpoint + proof cycle
        for _ in range(3):
            for svc in DEPT_SPECS:
                stack.services[svc].app.state.adapter.poll_once()  # type: ignore[union-attr]
            stack.services["tb2-btl"].app.state.publish_checkpoint_once()  # type: ignore[union-attr]
            for svc in DEPT_SPECS:
                stack.services[svc].app.state.adapter.poll_once()  # type: ignore[union-attr]
        cp = httpx.get(f"{stack.services['tb2-btl'].url}/v1/checkpoints/latest", timeout=2.0).json()
        # Verify monitors respond cleanly
        rm_mon: RecordMonitor = stack.services["tb3-record-monitor"].app.state.monitor  # type: ignore[union-attr]
        lm_mon: LogMonitor = stack.services["tb3-log-monitor"].app.state.monitor  # type: ignore[union-attr]
        rm_st = rm_mon.poll_once()
        lm_st = lm_mon.poll_once()
        elapsed = time.perf_counter() - t0
        print(
            f"[SMOKE PASS] 9/9 ready | seeded={summary} | tree_size={cp['tree_size']} "
            f"| witnesses={len(cp['cosignatures'])} | rm={rm_st['status']} | lm={lm_st['status']} "
            f"| elapsed={elapsed:.2f}s"
        )
        return 0
    finally:
        stack.stop_all()
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Native 1-command launcher for BTL (9 services).")
    parser.add_argument("--work-dir", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--with-pwa", action="store_true", help="Also serve apps/verifier-pwa/dist on :4173"
    )
    parser.add_argument(
        "--pwa-dist", type=Path, default=REPO_ROOT / "apps" / "verifier-pwa" / "dist"
    )
    parser.add_argument("--seed", action="store_true", help="Seed synthetic fixtures after startup")
    parser.add_argument(
        "--smoke-test", action="store_true", help="Run fresh-temp TEST-28 native smoke test"
    )
    args = parser.parse_args()

    if args.smoke_test:
        return run_smoke_test()

    stack = NativeBtlStack(args.work_dir.resolve(), ephemeral_ports=False, enable_loops=True)
    stop_event = threading.Event()

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        stack.start_all(pwa_dist=args.pwa_dist if args.with_pwa else None, pwa_port=4173)
        if args.seed:
            print(f"Seeded synthetic fixtures: {stack.seed()}")
        print(
            "All 9 BTL services ready "
            "(SINGLE-HOST SIMULATED INDEPENDENCE A02, SYNTHETIC DEMO ONLY):"
        )
        for name, srv in stack.services.items():
            print(f"  - {name:20s}: {srv.url}")
        if stack.pwa_gateway is not None:
            print(f"  - {'tb4-verifier-pwa':20s}: {stack.pwa_gateway.url}")
        print("Press Ctrl+C to stop cleanly.")
        while not stop_event.wait(0.5):
            pass
        return 0
    finally:
        stack.stop_all()
        print("All BTL services stopped cleanly.")


if __name__ == "__main__":
    raise SystemExit(main())
