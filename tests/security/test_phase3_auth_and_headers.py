"""Phase 3 TDD tests: TB-1 demo-session auth (401/403), proxy/middleware security headers,
and /dept-export/* gateway blocking."""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from scripts.dev_stack import NativeBtlStack, create_pwa_gateway_app


def _make_gateway_client(tmp_path: Path) -> TestClient:
    dist = tmp_path / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text("<!doctype html><html><body>ok</body></html>", "utf-8")
    (dist / "sw.js").write_text("/* sw */", "utf-8")
    app = create_pwa_gateway_app(
        dist,
        proxy_map={
            "btl": "http://127.0.0.1:9",
            "rev": "http://127.0.0.1:9",
        },
    )
    return TestClient(app)


def test_tb1_protected_routes_require_demo_session_401_and_403(tmp_path: Path) -> None:
    """Mutating & private-read TB-1 routes reject missing/bad tokens (401) and wrong role (403)."""
    stack = NativeBtlStack(tmp_path, ephemeral_ports=True, enable_loops=False)
    try:
        stack.start_all()
        rev_url = stack.services["tb1-rev"].url
        rti_url = stack.services["tb1-rti"].url
        land_url = stack.services["tb1-land"].url

        # Unauthenticated calls MUST return 401
        unauth_cases = [
            (
                "POST",
                f"{rev_url}/dept/records/issue",
                {
                    "record_type": "income_certificate",
                    "mock_inbox_handle": "h1",
                    "synthetic_claims": {"band": "A"},
                    "submission_class": "NORMAL",
                },
            ),
            (
                "POST",
                f"{rev_url}/dept/disputes/submit",
                {
                    "record_ref": "urn:btl:cert:x",
                    "target_event_id": "evt-x",
                    "reason_code": "FACTUAL_ERROR",
                },
            ),
            (
                "POST",
                f"{rti_url}/dept/rti/receive",
                {"mock_inbox_handle": "h-rti", "office_code": "RTI_MH_01"},
            ),
            (
                "POST",
                f"{land_url}/dept/land/register",
                {"mock_inbox_handle": "h-land", "parcel_raw": "DEMO-P1"},
            ),
            ("GET", f"{rev_url}/dept/inbox/h1", None),
            ("GET", f"{rev_url}/dept/bundles/evt-missing", None),
        ]
        for method, url, body in unauth_cases:
            r = httpx.request(method, url, json=body, timeout=3.0)
            assert r.status_code == 401, f"{method} {url} expected 401, got {r.status_code}"
            assert r.headers.get("cache-control") == "no-store"
            assert "permissions-policy" in {k.lower() for k in r.headers}

        # Bad bearer token MUST return 401
        r_bad = httpx.get(
            f"{rev_url}/dept/inbox/h1",
            headers={"Authorization": "Bearer not-a-real-token"},
            timeout=3.0,
        )
        assert r_bad.status_code == 401

        # Issue auditor demo session -> Cache-Control: no-store
        r_aud = httpx.post(
            f"{rev_url}/dept/demo-session",
            json={"role": "auditor"},
            timeout=3.0,
        )
        assert r_aud.status_code == 200, r_aud.text
        assert r_aud.headers.get("cache-control") == "no-store"
        aud_tok = r_aud.json()["token"]
        assert isinstance(aud_tok, str) and len(aud_tok) >= 24

        # Auditor token MUST be rejected with 403 on officer-only write/private-read routes
        r_forbid_write = httpx.post(
            f"{rev_url}/dept/records/issue",
            headers={"Authorization": f"Bearer {aud_tok}"},
            json={
                "record_type": "income_certificate",
                "mock_inbox_handle": "h1",
                "synthetic_claims": {"band": "A"},
                "submission_class": "NORMAL",
            },
            timeout=3.0,
        )
        assert r_forbid_write.status_code == 403
        r_forbid_bundle = httpx.get(
            f"{rev_url}/dept/bundles/evt-missing",
            headers={"Authorization": f"Bearer {aud_tok}"},
            timeout=3.0,
        )
        assert r_forbid_bundle.status_code == 403

        # Officer demo session succeeds on authenticated TB-1 calls (and public core stays open)
        r_off = httpx.post(
            f"{rev_url}/dept/demo-session",
            json={"role": "officer"},
            timeout=3.0,
        )
        assert r_off.status_code == 200, r_off.text
        off_tok = r_off.json()["token"]
        r_inbox = httpx.get(
            f"{rev_url}/dept/inbox/h1",
            headers={"Authorization": f"Bearer {off_tok}"},
            timeout=3.0,
        )
        assert r_inbox.status_code == 200
        assert r_inbox.headers.get("cache-control") == "no-store"

        # Public transparency endpoints remain unauthenticated & emit security headers
        core_url = stack.services["tb2-btl"].url
        stack.services["tb2-btl"].app.state.publish_checkpoint_once()  # type: ignore[union-attr]
        r_cp = httpx.get(f"{core_url}/v1/checkpoints/latest", timeout=3.0)
        assert r_cp.status_code in {200, 404}
        assert r_cp.headers.get("cache-control") == "no-store"
        assert "camera=()" in r_cp.headers.get("permissions-policy", "")
        r_cp_https = httpx.get(
            f"{core_url}/v1/checkpoints/latest",
            headers={"X-Forwarded-Proto": "https"},
            timeout=3.0,
        )
        assert r_cp_https.status_code in {200, 404}
        assert "max-age=31536000" in r_cp_https.headers.get("strict-transport-security", "")
    finally:
        stack.stop_all()


def test_pwa_gateway_security_headers_and_dept_export_blocked(tmp_path: Path) -> None:
    """Gateway strips upstream server/date, sets Permissions-Policy/HSTS, blocks /dept-export/*."""
    client = _make_gateway_client(tmp_path)

    # Static HTML headers: no 'unsafe-inline' in style-src, Permissions-Policy present
    r_html = client.get("/")
    assert r_html.status_code == 200
    csp = r_html.headers.get("content-security-policy", "")
    assert "style-src 'self'" in csp
    assert "'unsafe-inline'" not in csp
    assert "connect-src 'self'" in csp
    assert "camera=()" in r_html.headers.get("permissions-policy", "")
    assert "strict-transport-security" not in {k.lower() for k in r_html.headers}

    # HSTS enabled when X-Forwarded-Proto: https
    r_https = client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert r_https.status_code == 200
    assert (
        r_https.headers.get("strict-transport-security")
        == "max-age=31536000; includeSubDomains"
    )

    # Confidential /dept-export/* MUST be blocked (403/404) at gateway
    r_exp1 = client.get("/api/rev/dept-export/v1/snapshot")
    assert r_exp1.status_code in {403, 404}
    assert r_exp1.headers.get("cache-control") == "no-store"
    r_exp2 = client.get("/dept-export/v1/snapshot")
    assert r_exp2.status_code in {403, 404}
