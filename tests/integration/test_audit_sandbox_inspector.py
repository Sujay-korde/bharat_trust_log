"""TDD tests for the real sandboxed Audit Ledger Side-by-Side Inspector endpoint."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from scripts.dev_stack import NativeBtlStack


def _auth(base_url: str, role: str = "auditor") -> dict[str, str]:
    r = httpx.post(f"{base_url}/dept/demo-session", json={"role": role}, timeout=5.0)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_audit_sandbox_compare_requires_auth_and_runs_real_monitor(tmp_path: Path) -> None:
    """POST /dept/audit-sandbox/compare enforces 401/403 and runs real COMP-09 diffs."""
    stack = NativeBtlStack(tmp_path, ephemeral_ports=True, enable_loops=False)
    try:
        stack.start_all()
        base = stack.services["tb1-rev"].url

        # Unauthenticated -> 401
        r_unauth = httpx.post(
            f"{base}/dept/audit-sandbox/compare",
            json={"domain": "certificate", "action": "clean"},
            timeout=5.0,
        )
        assert r_unauth.status_code == 401

        hdrs = _auth(base, "auditor")

        # 1. Clean baseline -> MATCH, zero alerts
        r_clean = httpx.post(
            f"{base}/dept/audit-sandbox/compare",
            headers=hdrs,
            json={"domain": "certificate", "action": "clean"},
            timeout=20.0,
        )
        assert r_clean.status_code == 200, r_clean.text
        clean = r_clean.json()
        assert clean["verdict"] == "MATCH"
        assert clean["department_db"]["present"] is True
        assert clean["monitor_alert"] is None
        assert "nonce_b64" not in json.dumps(clean)
        assert "BEGIN PRIVATE KEY" not in json.dumps(clean)

        # 2. Edit value in DB -> TAMPERED, real COMP-09 alert, changed field highlighted
        r_edit = httpx.post(
            f"{base}/dept/audit-sandbox/compare",
            headers=hdrs,
            json={
                "domain": "certificate",
                "action": "edit",
                "edited_value": "SYNTH_BAND_Z",
            },
            timeout=20.0,
        )
        assert r_edit.status_code == 200, r_edit.text
        edit = r_edit.json()
        assert edit["verdict"] == "TAMPERED"
        assert edit["monitor_alert"] is not None
        assert edit["monitor_alert"]["alert_code"] == "tampered"
        changed_fields = [f for f in edit["department_db"]["fields"] if f["changed"]]
        assert len(changed_fields) >= 1
        assert changed_fields[0]["value"] == "SYNTH_BAND_Z"
        assert "nonce_b64" not in json.dumps(edit)

        # 3. Delete row from DB -> DELETED, present=False, real COMP-09 alert
        r_del = httpx.post(
            f"{base}/dept/audit-sandbox/compare",
            headers=hdrs,
            json={"domain": "rti", "action": "delete"},
            timeout=20.0,
        )
        assert r_del.status_code == 200, r_del.text
        deleted = r_del.json()
        assert deleted["verdict"] == "DELETED"
        assert deleted["department_db"]["present"] is False
        assert deleted["monitor_alert"] is not None
        assert deleted["monitor_alert"]["alert_code"] == "deleted"

        # 4. Backdate decision date in DB -> BACKDATED, real COMP-09 alert
        r_back = httpx.post(
            f"{base}/dept/audit-sandbox/compare",
            headers=hdrs,
            json={"domain": "certificate", "action": "backdate"},
            timeout=20.0,
        )
        assert r_back.status_code == 200, r_back.text
        back = r_back.json()
        assert back["verdict"] == "BACKDATED"
        assert back["monitor_alert"] is not None
        assert back["monitor_alert"]["alert_code"] in {"backdated", "tampered"}
    finally:
        stack.stop_all()
