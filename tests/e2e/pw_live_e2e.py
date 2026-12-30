"""Real full-stack live browser E2E (Stage E5.1) using system Chrome via Playwright.

Zero mocked APIs, zero golden vector test keyset for live verification:
1. Generates fresh isolated keys + synced pinnedKeys.json inside a temp dir.
2. Builds apps/verifier-pwa into <tmpdir>/pwa-dist via BTL_PINNED_KEYS_OVERRIDE.
3. Boots all 9 real backend/oversight Uvicorn services + strict-CSP PWA gateway.
4. Executes in real system Chrome:
   - Confirms strict HTTP CSP/security headers on / and /sw.js
   - Confirms SW registers and NEVER caches /api/* requests
   - Issues a real MH Revenue income cert -> waits for real 3-witness C2SP quorum
   - Fetches real DM-12 bundle -> disconnects Chrome OFFLINE -> verifies against
     LIVE pinnedKeys.json (zero outbound requests, exact wording, metadata, no test badge)
   - Toggles Simulate Stale Checkpoint (>24h) -> MATCH_STALE amber badge
   - Performs real v2 correction + real Revocation on tb1-rev -> reconnects online ->
     clicks "Check Latest Status & Lineage Online" -> flips to Crimson Revoked with
     full linked v1 (Superseded) -> v2 (Superseded) -> Revoked lineage (FS-12 live!)
   - Submits real holder_pubkey_sha256-bound dispute via Demo Console -> verifies
     "Dispute: Dispute Open" renders beside record without mutating record state
   - Triggers real COMP-09 DB tamper -> confirms MonitorsView renders 'tampered'
   - Stops tb3-log-monitor -> confirms MonitorsView renders 'DEGRADED (Unreachable)'
5. Tears down all servers and deletes the temp dir (zero repo leftovers).
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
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
from playwright.sync_api import sync_playwright  # noqa: E402
from scripts.dev_stack import NativeBtlStack, build_pinned_keys_json  # noqa: E402
from scripts.gen_dev_keys import generate_dev_keys  # noqa: E402

from btl_dept.store import connect_dept_db, write_tx  # noqa: E402

CHROME_EXE = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def _wait_for_bundle(rev_url: str, event_id: str, timeout_sec: float = 30.0) -> dict[str, object]:
    tok = httpx.post(f"{rev_url}/dept/demo-session", json={"role": "officer"}, timeout=5.0).json()[
        "token"
    ]
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        r = httpx.get(
            f"{rev_url}/dept/bundles/{event_id}",
            headers={"Authorization": f"Bearer {tok}"},
            timeout=5.0,
        )
        if r.status_code == 200:
            return r.json()  # type: ignore[no-any-return]
        time.sleep(0.5)
    raise TimeoutError(f"Timed out waiting for DM-12 bundle for {event_id}")


def _wait_for_included(rev_app: object, event_id: str, timeout_sec: float = 30.0) -> None:
    store = rev_app.state.store  # type: ignore[attr-defined]
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        item = store.get_outbox_item(event_id)
        if item is not None and item.state == "Included":
            return
        time.sleep(0.5)
    raise TimeoutError(f"Timed out waiting for {event_id} to reach Included")


def _wait_for_history_state(
    core_url: str,
    record_ref: str,
    *,
    expected_state: str | None = None,
    expected_dispute: str | None = None,
    timeout_sec: float = 25.0,
) -> dict[str, object]:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        r = httpx.get(f"{core_url}/v1/records/{record_ref}/history", timeout=5.0)
        if r.status_code == 200:
            h = r.json()
            ok_state = expected_state is None or h.get("current_state") == expected_state
            ok_disp = expected_dispute is None or h.get("dispute_state") == expected_dispute
            if ok_state and ok_disp:
                return h  # type: ignore[no-any-return]
        time.sleep(0.5)
    raise TimeoutError(
        f"History timeout for {record_ref} "
        f"(want state={expected_state}, dispute={expected_dispute})"
    )


def _assert_security_headers(url: str, label: str) -> None:
    r = httpx.get(url, timeout=5.0)
    assert r.status_code == 200, f"{label} returned {r.status_code}"
    csp = r.headers.get("content-security-policy", "")
    assert "frame-ancestors 'none'" in csp, f"{label} missing frame-ancestors 'none': {csp}"
    assert "connect-src 'self'" in csp, f"{label} missing connect-src 'self': {csp}"
    assert r.headers.get("x-content-type-options") == "nosniff", f"{label} missing nosniff"
    assert r.headers.get("referrer-policy") == "no-referrer", f"{label} missing referrer-policy"
    if label == "/sw.js":
        assert "no-cache" in r.headers.get("cache-control", ""), (
            "sw.js missing Cache-Control: no-cache"
        )
    print(f"[HEADERS OK] {label}: CSP+nosniff+Referrer-Policy verified")


def run_live_e2e() -> int:
    if not CHROME_EXE.exists():
        print(f"BLOCKED: Chrome not found at {CHROME_EXE}")
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="btl-e2e-"))
    stack = NativeBtlStack(
        tmp,
        ephemeral_ports=True,
        enable_loops=True,
        checkpoint_interval_sec=2,
        worker_poll_interval_sec=0.5,
        monitor_poll_interval_sec=1.0,
    )
    try:
        # 1. Fresh isolated keys + pinnedKeys.json inside temp dir
        manifest = generate_dev_keys(
            tmp / "keys" / "private", tmp / "keys" / "public-manifest.json"
        )
        pinned = build_pinned_keys_json(manifest)
        pinned_path = tmp / "pinnedKeys.json"
        pinned_path.write_text(json.dumps(pinned, indent=2) + "\n", encoding="utf-8")

        # 2. Build PWA into temp outDir with fresh pinnedKeys.json (zero repo mutation)
        pwa_dist = tmp / "pwa-dist"
        env = dict(__import__("os").environ)
        env["BTL_PINNED_KEYS_OVERRIDE"] = str(pinned_path)
        npm_cmd = shutil.which("npm") or "npm"
        build = subprocess.run(  # noqa: S603
            [npm_cmd, "exec", "vite", "--", "build", "--outDir", str(pwa_dist), "--emptyOutDir"],
            cwd=str(REPO_ROOT / "apps" / "verifier-pwa"),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if build.returncode != 0:
            raise RuntimeError(f"Temp PWA build failed:\n{build.stdout}\n{build.stderr}")
        sw_text = (pwa_dist / "sw.js").read_text(encoding="utf-8")
        bypass = 'if (url.pathname.startsWith("/api/")) return;'
        assert bypass in sw_text, "sw.js missing /api/ bypass!"
        print("[SW BUILD OK] Temp PWA built with fresh pinnedKeys.json; /api/* bypass confirmed")

        # 3. Boot all 9 real backend/oversight services + strict-CSP PWA gateway
        stack.start_all(pwa_dist=pwa_dist, pwa_port=None)
        assert stack.pwa_gateway is not None
        pwa_url = stack.pwa_gateway.url
        core_url = stack.services["tb2-btl"].url
        rev_url = stack.services["tb1-rev"].url
        _assert_security_headers(f"{pwa_url}/", "/")
        _assert_security_headers(f"{pwa_url}/sw.js", "/sw.js")
        print(f"[STACK UP] 9 real services + PWA gateway at {pwa_url}")

        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=str(CHROME_EXE),
                headless=True,
                args=["--no-sandbox"],
            )
            context = browser.new_context()
            page = context.new_page()
            console_errors: list[str] = []
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            # Navigate & wait for Service Worker installation ("Offline Ready")
            page.goto(pwa_url, wait_until="networkidle")
            page.get_by_text("Offline Ready").wait_for(timeout=15000)
            print("[CHROME OK] PWA loaded and Service Worker registered (Offline Ready)")

            # Switch to Demo Console -> probe real local services
            page.get_by_role("button", name="Demo Console").click()
            page.get_by_role("button", name="Check Local Services").click()
            page.wait_for_function(
                "() => document.body.innerText.split('Ready').length - 1 >= 4",
                timeout=10000,
            )
            # Confirm sw.js NEVER cached /api/* requests
            cached_urls: list[str] = page.evaluate(
                """async () => {
                  const names = await caches.keys();
                  const out = [];
                  for (const n of names) {
                    const c = await caches.open(n);
                    const reqs = await c.keys();
                    for (const r of reqs) out.push(r.url);
                  }
                  return out;
                }"""
            )
            api_cached = [u for u in cached_urls if "/api/" in u]
            assert not api_cached, f"Service Worker cached API URLs: {api_cached}"
            print(f"[SW ISOLATION OK] {len(cached_urls)} static asset(s) cached, 0 /api/* cached")

            # Issue real MH Revenue Income cert via Demo Console UI
            page.get_by_role("button", name="Issue Certificate (TB-1)").click()
            page.wait_for_function(
                "() => document.body.innerText.includes('\"record_ref\"')",
                timeout=10000,
            )
            issue_pre = page.locator("form pre").first.inner_text()
            issued = json.loads(issue_pre)
            record_ref = str(issued["record_ref"])
            event_id = str(issued["event_id"])
            print(f"[ISSUED] ref={record_ref} evt={event_id}")

            # Wait for REAL 3-witness C2SP quorum & DM-12 bundle assembly
            bundle = _wait_for_bundle(rev_url, event_id, timeout_sec=30.0)
            cosigs = bundle["checkpoint"]["witness_cosignatures"]  # type: ignore[index]
            assert len(cosigs) == 3, f"Expected 3-witness cosigs, got {len(cosigs)}"
            print(f"[QUORUM OK] Real DM-12 bundle ready with {len(cosigs)}/3 witness C2SP cosigs")

            # Verify UI 'Get DM-12 Bundle' button works cleanly too
            page.get_by_role("button", name="Get DM-12 Bundle").click()
            page.wait_for_function(
                "() => document.body.innerText.includes('BtlProofBundle')",
                timeout=10000,
            )

            # Switch to Verify Proof Bundle tab & GO OFFLINE in real Chrome
            page.get_by_role("button", name="Verify Proof Bundle").click()
            outbound_offline: list[str] = []
            page.on("request", lambda req: outbound_offline.append(req.url))
            context.set_offline(True)

            # Paste REAL DM-12 bundle -> verify against LIVE pinnedKeys.json (NOT golden!)
            bundle_json = json.dumps(bundle, indent=2)
            page.locator("#bundle-json-input").fill(bundle_json)
            assert page.get_by_label("Pinned keyset selection").input_value() == "live"
            assert page.get_by_test_id("test-keyset-badge").count() == 0
            page.get_by_role("button", name="Verify Bundle Offline").click()

            card = page.get_by_test_id("verification-result-card")
            card.wait_for(timeout=10000)
            assert card.get_attribute("data-verdict") == "MATCH_BOUNDED", card.inner_text()
            wording = page.get_by_test_id("mandatory-offline-wording").inner_text()
            assert wording.startswith(
                "This record matches an entry in the log as of the saved checkpoint, dated "
            ), f"Unexpected wording: {wording}"
            tail_msg = (
                "Offline, it cannot show later corrections or revocations, "
                "or that others saw the same log."
            )
            assert tail_msg in wording
            card_text = card.inner_text()
            assert "NORMAL" in card_text
            assert "2026-12-30" in card_text
            assert "mh-revenue-demo" in card_text
            assert "Test Vector Keyset" not in card_text
            assert outbound_offline == [], f"Outbound requests while offline: {outbound_offline}"
            print("[OFFLINE VERIFY OK] Real DM-12 MATCH_BOUNDED offline; 0 outbound requests")

            # Toggle Simulate Stale Checkpoint (>24h) -> MATCH_STALE amber warning
            page.get_by_label("Simulate Stale Checkpoint (>24h)").click()
            page.wait_for_function(
                "() => document.querySelector('[data-testid=\"verification-result-card\"]')"
                "?.getAttribute('data-verdict') === 'MATCH_STALE'",
                timeout=5000,
            )
            page.get_by_test_id("stale-checkpoint-badge").wait_for(timeout=5000)
            assert outbound_offline == [], f"Outbound requests on stale toggle: {outbound_offline}"
            print("[STALE TOGGLE OK] Amber MATCH_STALE badge shown; 0 outbound requests")

            # Perform REAL v2 correction + REAL Revocation on tb1-rev
            rev_app = stack.services["tb1-rev"].app
            assert rev_app is not None
            rev_wf = rev_app.state.workflow
            corr = rev_wf.correct_certificate(
                record_ref=record_ref,
                synthetic_claims={"band": "SYNTH_BAND_B", "cohort": 43},
                correction_reason_code="CLERICAL_ERROR",
            )
            _wait_for_included(rev_app, corr["event_id"], timeout_sec=30.0)
            rev = rev_wf.revoke_certificate(
                record_ref=record_ref,
                revocation_reason_code="ISSUED_IN_ERROR",
                effective_date="2026-12-30",
            )
            _wait_for_included(rev_app, rev["event_id"], timeout_sec=30.0)
            _wait_for_history_state(core_url, record_ref, expected_state="Revoked")
            print("[LIFECYCLE OK] Real v2 correction + revocation included on TB-2")

            # Reconnect online -> click Check Latest Status & Lineage Online (FS-12 live!)
            context.set_offline(False)
            page.get_by_role("button", name="Check Latest Status & Lineage Online").click()
            page.get_by_test_id("online-lineage-panel").wait_for(timeout=10000)
            assert page.get_by_test_id("online-current-state").inner_text().strip() == "Revoked"
            panel_text = page.get_by_test_id("online-lineage-panel").inner_text()
            assert panel_text.count("Superseded") >= 2, f"Expected v1 & v2 Superseded: {panel_text}"
            assert "gov.record.issued" in panel_text
            assert "gov.record.corrected" in panel_text
            assert "gov.record.revoked" in panel_text
            print("[FS-12 LIVE OK] Flipped to Revoked with v1(Superseded)->v2(Superseded)->Revoked")

            # Submit real holder_pubkey_sha256-bound dispute via Demo Console
            page.get_by_role("button", name="Demo Console").click()
            page.get_by_label("Record Ref", exact=True).fill(record_ref)
            page.get_by_label("Target Event ID", exact=True).fill(event_id)
            page.get_by_role("button", name="Submit Signed Dispute").click()
            page.wait_for_function(
                "() => document.body.innerText.includes('\"dispute_id\"')",
                timeout=10000,
            )
            _wait_for_history_state(
                core_url,
                record_ref,
                expected_state="Revoked",
                expected_dispute="Dispute Open",
            )
            # Re-verify dispute renders beside record without mutating record state
            page.get_by_role("button", name="Verify Proof Bundle").click()
            page.locator("#bundle-json-input").fill(bundle_json)
            page.get_by_role("button", name="Verify Bundle Offline").click()
            page.get_by_test_id("verification-result-card").wait_for(timeout=10000)
            page.get_by_role("button", name="Check Latest Status & Lineage Online").click()
            page.get_by_test_id("online-lineage-panel").wait_for(timeout=10000)
            lineage_after_disp = page.get_by_test_id("online-lineage-panel").inner_text()
            assert "Dispute: Dispute Open" in lineage_after_disp, lineage_after_disp
            assert page.get_by_test_id("online-current-state").inner_text().strip() == "Revoked"
            print("[DISPUTE OK] Dispute displays 'Dispute: Dispute Open' beside Revoked record")

            # Trigger ONE real COMP-09 DB tamper (FS-08 subset)
            conn = connect_dept_db(stack.dept_dbs["tb1-rev"])
            with write_tx(conn):
                conn.execute(
                    "UPDATE dept_records SET payload_json = ? "
                    "WHERE record_ref = ? AND version = 1;",
                    ('{"tampered":true}', record_ref),
                )
            conn.close()
            # Trigger immediate monitor poll and verify MonitorsView displays 'tampered'
            rm_app = stack.services["tb3-record-monitor"].app
            assert rm_app is not None
            rm_app.state.monitor.poll_once()
            page.get_by_role("button", name="Oversight & Monitors").click()
            page.get_by_role("button", name="Refresh Monitors").click()
            page.wait_for_function(
                "() => document.body.innerText.includes('ALERTS') "
                "&& document.querySelectorAll('li').length >= 1",
                timeout=10000,
            )
            mon_text = page.locator("main").inner_text()
            assert "tampered" in mon_text.lower(), mon_text
            # Sanity-check zero nonce leakage in monitor alerts UI
            nonce_b64 = str(bundle["nonce_b64"])
            assert nonce_b64 not in mon_text, "CRITICAL: nonce_b64 leaked into monitor alerts UI!"
            print("[COMP-09 UI OK] MonitorsView rendered real 'tampered' alert (zero nonce leak)")

            # Stop tb3-log-monitor -> MonitorsView MUST show DEGRADED, never '0 recorded alerts'
            stack.services["tb3-log-monitor"].stop()
            page.get_by_role("button", name="Refresh Monitors").click()
            page.get_by_text("DEGRADED (Unreachable)").wait_for(timeout=10000)
            mon_degraded = page.locator("main").inner_text()
            assert "0 recorded alerts" not in mon_degraded, mon_degraded
            print("[DEGRADED UI OK] Stopped log monitor -> 'DEGRADED (Unreachable)'")

            # Note: console errors from intentional offline/stopped-monitor probes are expected;
            # verify no CSP violation or uncaught JS errors!
            csp_errs = [e for e in console_errors if "content security policy" in e.lower()]
            assert not csp_errs, f"CSP violations detected in Chrome: {csp_errs}"
            browser.close()

        # Verify nonce_b64 absent from tb2-btl.db raw bytes
        core_bytes = stack.core_db.read_bytes()
        assert str(bundle["nonce_b64"]).encode("utf-8") not in core_bytes
        # Verify raw base64 decoded substring check isn't accidentally skipped
        assert base64.b64decode(str(bundle["nonce_b64"])) not in core_bytes
        print("[PRIVACY OK] nonce_b64 absent from tb2-btl.db raw bytes and monitor UI")
        print("[LIVE E2E PASS] All Stage E5.1 full-stack Chrome assertions succeeded!")
        return 0
    finally:
        stack.stop_all()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(run_live_e2e())
