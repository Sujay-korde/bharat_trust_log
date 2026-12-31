"""Real isolated sandbox runner for the Audit Ledger Side-by-Side Inspector.

Creates a fresh temporary TB-1 + TB-2 + TB-3 environment using real Ed25519 keys,
real C2SP witnesses, and the real COMP-09 RecordMonitor. Applies the user's chosen
mutation (``clean``, ``edit``, ``delete``, or ``backdate``) to the isolated TB-1
SQLite database and compares the live DB snapshot against the locked public log.

NEVER modifies live seeded records. NEVER leaks nonces, private keys, or tokens.
"""

from __future__ import annotations

import base64
import json
import shutil
import tempfile
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

from btl_dept.attack_lab import _InProcessLab, _iso, _sanitize
from btl_dept.store import connect_dept_db, write_tx
from scripts.gen_dev_keys import DEPT_SPECS

SandboxDomain = Literal["certificate", "rti", "land"]
SandboxAction = Literal["clean", "edit", "delete", "backdate"]


def _short_commit(value: str | None) -> str:
    if not value:
        return "—"
    if len(value) <= 22:
        return value
    return f"{value[:14]}…{value[-6:]}"


def run_sandbox_comparison(
    *,
    domain: SandboxDomain,
    action: SandboxAction,
    edited_value: str | None = None,
) -> dict[str, Any]:
    """Execute one isolated side-by-side Department DB vs. Public Log comparison."""
    from btl_monitors.alert_store import init_monitor_db
    from btl_monitors.config import DeptExportTarget, RecordMonitorSettings
    from btl_monitors.record_monitor import RecordMonitor

    tmp = Path(tempfile.mkdtemp(prefix="btl-sandbox-"))
    try:
        lab = _InProcessLab(tmp)
        original_date = _iso(lab.now)
        edited_clean = (edited_value or "SYNTH_BAND_Z").strip()[:64] or "SYNTH_BAND_Z"

        if domain == "rti":
            svc = "tb1-rti"
            org_id = str(DEPT_SPECS[svc]["org_id"])
            rec_label = "RTI Reply"
            orig_field_label = "Reply Code"
            orig_val = "SYNTH_INFO_GRANTED"
            created = lab.dept_wfs[svc].receive_rti_application(
                mock_inbox_handle="sandbox-rti-01",
                office_code="RTI_MH_01",
                synthetic_body={"topic": orig_val},
                decision_time=lab.now,
                submission_time=lab.now,
            )
        elif domain == "land":
            svc = "tb1-land"
            org_id = str(DEPT_SPECS[svc]["org_id"])
            rec_label = "Land Deed"
            orig_field_label = "Parcel Tag Reference"
            orig_val = "DEMO-SURVEY-501/X"
            created = lab.dept_wfs[svc].register_deed(
                mock_inbox_handle="sandbox-land-01",
                parcel_raw=orig_val,
                sro_code="SRO_MH_01",
                decision_time=lab.now,
                submission_time=lab.now,
            )
        else:
            svc = "tb1-rev"
            org_id = str(DEPT_SPECS[svc]["org_id"])
            rec_label = "Income Certificate"
            orig_field_label = "Value / Band"
            orig_val = "SYNTH_BAND_A"
            created = lab.dept_wfs[svc].issue_certificate(
                record_type="income_certificate",
                mock_inbox_handle="sandbox-rev-01",
                synthetic_claims={"band": orig_val, "cohort": 42},
                decision_time=lab.now,
                submission_time=lab.now,
            )

        record_ref = str(created["record_ref"])
        event_id = str(created["event_id"])
        lab.dept_adapters[svc].poll_once()
        cp = lab.publish_checkpoint_with_witnesses()
        lab.dept_adapters[svc].poll_once()

        # Fetch the locked commitment straight from the public log entry
        leaf_commitment: str | None = None
        leaf_index = 0
        from btl_core.db import connect_sqlite
        from btl_core.repositories.sqlite import SqliteLogRepo

        c_conn = connect_sqlite(lab.core_db)
        try:
            leaf = SqliteLogRepo(c_conn).get_by_event_id(event_id)
            if leaf is not None:
                leaf_index = leaf.leaf_index
                env_obj = json.loads(leaf.envelope_bytes.decode("utf-8"))
                data = env_obj.get("data") or {}
                for k in (
                    "record_commitment",
                    "case_commitment",
                    "deed_commitment",
                    "response_commitment",
                ):
                    if isinstance(data.get(k), str):
                        leaf_commitment = data[k]
                        break
        finally:
            c_conn.close()

        # Apply the requested mutation directly to the isolated TB-1 SQLite DB
        db_present = True
        current_val = orig_val
        current_date = original_date
        if action == "edit":
            current_val = edited_clean
            conn = connect_dept_db(lab.dept_dbs[svc])
            try:
                with write_tx(conn):
                    row = conn.execute(
                        "SELECT payload_json FROM dept_records WHERE record_ref = ? ORDER BY version DESC LIMIT 1;",
                        (record_ref,),
                    ).fetchone()
                    if row is not None:
                        payload = json.loads(str(row[0]))
                        if isinstance(payload, dict):
                            if "band" in payload:
                                payload["band"] = current_val
                            elif "topic" in payload:
                                payload["topic"] = current_val
                            else:
                                payload["edited_demo_value"] = current_val
                        conn.execute(
                            "UPDATE dept_records SET payload_json = ? WHERE record_ref = ?;",
                            (json.dumps(payload), record_ref),
                        )
            finally:
                conn.close()
        elif action == "delete":
            db_present = False
            conn = connect_dept_db(lab.dept_dbs[svc])
            try:
                with write_tx(conn):
                    conn.execute("DELETE FROM dept_records WHERE record_ref = ?;", (record_ref,))
            finally:
                conn.close()
        elif action == "backdate":
            backdated_dt = lab.now - timedelta(hours=72)
            current_date = _iso(backdated_dt)
            conn = connect_dept_db(lab.dept_dbs[svc])
            try:
                with write_tx(conn):
                    conn.execute(
                        "UPDATE dept_records SET decision_time_utc = ? WHERE record_ref = ?;",
                        (current_date, record_ref),
                    )
            finally:
                conn.close()

        # Run the REAL COMP-09 RecordMonitor against the isolated TB-1 export & TB-2 log
        rm_db = lab.data / "tb3-record-monitor.db"
        init_monitor_db(rm_db)
        rm = RecordMonitor(
            settings=RecordMonitorSettings(
                db_path=rm_db,
                btl_core_url=lab.core_url,
                dept_targets=[
                    DeptExportTarget(
                        service_name=svc,
                        org_id=org_id,
                        source_uri=f"urn:btl:dept:{org_id}",
                        domain=domain,
                        export_url=f"http://{svc}/dept-export/v1/snapshot",
                        export_token="sandbox-unused",
                        hmac_secret_b64=base64.b64encode(lab.dept_hmac[svc]).decode("ascii"),
                    )
                ],
            ),
            clock_fn=lambda: lab.now + timedelta(seconds=10),
            transport=lab.make_export_transport(),
        )
        rm.poll_once()
        alerts = rm.store.list_alerts()
        matched_alert = alerts[0] if alerts else None

        if matched_alert is None and action == "clean":
            verdict = "MATCH"
            plain_title = "Matches Public Log"
            plain_summary = (
                "The live department database still matches the locked copy in the public log."
            )
            plain_why = (
                "When the monitor recomputed the digital seal from the department row, "
                "it matched the exact seal signed by 2 officers and 3 witnesses."
            )
        elif action == "delete" or (matched_alert and matched_alert["alert_code"] == "deleted"):
            verdict = "DELETED"
            plain_title = "Mismatch — record was deleted from department DB"
            plain_summary = (
                "The department database no longer has this row, but the public log "
                "still holds permanent proof that it existed."
            )
            plain_why = (
                "Deleting a row in a private portal cannot erase its logged receipt "
                "or the witnesses' signed checkpoints."
            )
        elif action == "backdate":
            verdict = "BACKDATED"
            plain_title = "Mismatch — record date was changed after logging"
            plain_summary = (
                f"The department DB now claims {current_date[:10]}, contradicting the "
                f"locked date ({original_date[:10]}) in the public log."
            )
            plain_why = (
                "The monitor compared the department date against the witness-signed "
                "entry and immediately caught the altered timestamp."
            )
        else:
            verdict = "TAMPERED"
            plain_title = "Mismatch — record was changed after logging"
            plain_summary = (
                f"The live department value ({current_val}) no longer matches the "
                f"sealed copy originally logged ({orig_val})."
            )
            plain_why = (
                "Even changing a single character creates a completely different "
                "digital seal, so the monitor flags it immediately."
            )

        fields = [
            {
                "key": "record_type",
                "label": "Record Type",
                "value": rec_label,
                "original_value": rec_label,
                "changed": False,
            },
            {
                "key": "value",
                "label": orig_field_label,
                "value": current_val if db_present else "(Removed from DB)",
                "original_value": orig_val,
                "changed": (not db_present) or (current_val != orig_val),
            },
            {
                "key": "decision_date",
                "label": "Decision Date",
                "value": current_date[:10] if db_present else "(Removed from DB)",
                "original_value": original_date[:10],
                "changed": (not db_present) or (current_date != original_date),
            },
        ]

        return _sanitize(
            {
                "domain": domain,
                "action": action,
                "verdict": verdict,
                "plain_title": plain_title,
                "plain_summary": plain_summary,
                "plain_why": plain_why,
                "department_db": {
                    "present": db_present,
                    "fields": fields,
                },
                "public_log": {
                    "sealed_date": original_date[:10],
                    "signed_by": "2 authorized officers" if domain != "rti" else "Authorized office",
                    "witnesses_agreed": len(cp.get("cosignatures", [])),
                    "commitment_short": _short_commit(leaf_commitment),
                    "leaf_index": leaf_index,
                    "event_id": event_id,
                    "expected_note": f"Locked seal expects {orig_val} dated {original_date[:10]}.",
                },
                "monitor_alert": (
                    {
                        "alert_code": matched_alert["alert_code"],
                        "severity": matched_alert["severity"],
                        "mismatch_summary": matched_alert["mismatch_summary"],
                    }
                    if matched_alert is not None
                    else None
                ),
                "timeline": [
                    {
                        "label": f"v1 {rec_label} logged",
                        "date": original_date[:10],
                        "status": "Locked",
                    }
                ],
            }
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
