"""Deterministic synthetic fixture generator for BTL Phase E3.2 (`make seed`).

Creates 100% synthetic, idempotent fixtures across all 3 mock departments (TB-1):
- MH Revenue (Aaple Sarkar-style): 3 Income, 2 Domicile, 2 Caste certs (7 total),
  incl. 1 full lineage (v1 -> v2 -> Revoked -> Reinstated), 1 LATE_SUBMISSION, 1 BACKFILL.
- RTI MH v2.0-style: 3 cases (1 full answered+supplement+appeal+decision,
  1 answered pending deletion drill, 1 >30d unanswered OVERDUE_30D logged as BACKFILL).
- Mahabhumi e-Ferfar-style: 2 full chains (1 clean RoR Updated, 1 Notice -> Objection ->
  Certified -> RoR Updated ready for duplicate-parcel-tag check).

Zero real PII, zero Aadhaar/PAN/phone digits, zero hardcoded private keys (NF02/NF05).
"""

from __future__ import annotations

import random
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "services" / "dept-emulators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "services" / "dept-emulators"))


def seed_all(
    *,
    dept_workflows: Mapping[str, Any],
    now_utc: datetime | None = None,
    seed: int = 202704,
) -> dict[str, int]:
    """Deterministically and idempotently seed all 3 TB-1 department workflows."""
    rng = random.Random(seed)  # noqa: S311 — deterministic synthetic fixture PRNG only
    now_dt = (now_utc or datetime.now(UTC)).replace(microsecond=0)
    today_iso = now_dt.date().isoformat()

    rev_wf = dept_workflows["tb1-rev"]
    rti_wf = dept_workflows["tb1-rti"]
    land_wf = dept_workflows["tb1-land"]

    # ------------------------------------------------------------------
    # 1. MH Revenue (7 certificates: 3 Income, 2 Domicile, 2 Caste)
    # ------------------------------------------------------------------
    # 1a. Full lineage: v1 -> v2 -> Revoked -> Reinstated (ADR-09)
    r1 = "urn:btl:seed:rev-01"
    rev_wf.issue_certificate(
        record_ref=r1,
        event_id="evt-seed-rev-01-v1",
        record_type="income_certificate",
        mock_inbox_handle="inbox-synth-rev-01",
        synthetic_claims={"band": "SYNTH_BAND_A", "cohort": rng.randint(10, 99)},
        decision_time=now_dt - timedelta(minutes=20),
        submission_time=now_dt - timedelta(minutes=19),
    )
    rev_wf.correct_certificate(
        record_ref=r1,
        event_id="evt-seed-rev-01-v2",
        synthetic_claims={"band": "SYNTH_BAND_B", "cohort": 42},
        correction_reason_code="CLERICAL_ERROR",
        decision_time=now_dt - timedelta(minutes=15),
        submission_time=now_dt - timedelta(minutes=14),
    )
    rev_wf.revoke_certificate(
        record_ref=r1,
        event_id="evt-seed-rev-01-rev",
        revocation_reason_code="ISSUED_IN_ERROR",
        effective_date=today_iso,
        decision_time=now_dt - timedelta(minutes=10),
        submission_time=now_dt - timedelta(minutes=9),
    )
    rev_wf.reinstate_certificate(
        record_ref=r1,
        event_id="evt-seed-rev-01-rst",
        reinstatement_reason_code="APPEAL_ALLOWED",
        order_ref="SYNTH-ORDER-REV-01",
        decision_time=now_dt - timedelta(minutes=5),
        submission_time=now_dt - timedelta(minutes=4),
    )

    # 1b. LATE_SUBMISSION (>24h old decision_time declared honestly)
    rev_wf.issue_certificate(
        record_ref="urn:btl:seed:rev-02",
        event_id="evt-seed-rev-02-v1",
        record_type="income_certificate",
        mock_inbox_handle="inbox-synth-rev-02",
        synthetic_claims={"band": "SYNTH_BAND_C", "cohort": rng.randint(10, 99)},
        decision_time=now_dt - timedelta(hours=36),
        submission_time=now_dt,
        submission_class="LATE_SUBMISSION",
    )

    # 1c. BACKFILL (historical pre-cutover record labeled honestly)
    rev_wf.issue_certificate(
        record_ref="urn:btl:seed:rev-03",
        event_id="evt-seed-rev-03-v1",
        record_type="income_certificate",
        mock_inbox_handle="inbox-synth-rev-03",
        synthetic_claims={"band": "SYNTH_BAND_A", "cohort": rng.randint(10, 99)},
        decision_time=now_dt - timedelta(hours=72),
        submission_time=now_dt,
        submission_class="BACKFILL",
    )

    # 1d. 2 Domicile + 2 Caste NORMAL certs
    for idx, rtype in (
        (4, "domicile_certificate"),
        (5, "domicile_certificate"),
        (6, "caste_certificate"),
        (7, "caste_certificate"),
    ):
        rev_wf.issue_certificate(
            record_ref=f"urn:btl:seed:rev-0{idx}",
            event_id=f"evt-seed-rev-0{idx}-v1",
            record_type=rtype,
            mock_inbox_handle=f"inbox-synth-rev-0{idx}",
            synthetic_claims={"slot": idx, "tag": "SYNTH_DEMO_ONLY"},
            decision_time=now_dt - timedelta(minutes=idx),
            submission_time=now_dt,
        )

    # ------------------------------------------------------------------
    # 2. RTI Online MH v2.0-style (3 synthetic cases)
    # ------------------------------------------------------------------
    # 2a. Full answered + supplementary + appeal + decision
    rti1 = "urn:btl:seed:rti-01"
    rti_wf.receive_rti_application(
        record_ref=rti1,
        event_id="evt-seed-rti-01-rcv",
        mock_inbox_handle="inbox-synth-rti-01",
        office_code="RTI_MH_01",
        synthetic_body={"topic_code": "SYNTH_ROAD_BUDGET"},
        decision_time=now_dt - timedelta(hours=10),
        submission_time=now_dt - timedelta(hours=10),
    )
    rti_wf.assign_rti(
        rti1,
        event_id="evt-seed-rti-01-asg1",
        cpio_office_code="CPIO_MH_01",
        decision_time=now_dt - timedelta(hours=9),
    )
    rti_wf.transfer_rti(
        rti1,
        event_id="evt-seed-rti-01-xfr",
        target_authority_code="DEPT_MH_02",
        transfer_ref="SYNTH-XFR-01",
        decision_time=now_dt - timedelta(hours=8),
    )
    rti_wf.assign_rti(
        rti1,
        event_id="evt-seed-rti-01-asg2",
        cpio_office_code="CPIO_MH_02",
        decision_time=now_dt - timedelta(hours=7),
    )
    rti_wf.issue_rti_response(
        rti1,
        event_id="evt-seed-rti-01-rsp",
        synthetic_reply={"reply_code": "SYNTH_INFO_GRANTED"},
        decision_time=now_dt - timedelta(hours=6),
    )
    rti_wf.supplement_rti_response(
        rti1,
        event_id="evt-seed-rti-01-sup",
        response_version=2,
        synthetic_reply={"reply_code": "SYNTH_ANNEX_SUPP"},
        decision_time=now_dt - timedelta(hours=5),
    )
    rti_wf.receive_rti_appeal(
        rti1,
        event_id="evt-seed-rti-01-apl",
        appeal_basis_code="RESPONSE",
        appeal_ref="SYNTH-APL-01",
        decision_time=now_dt - timedelta(hours=4),
    )
    rti_wf.decide_rti_appeal(
        rti1,
        event_id="evt-seed-rti-01-dec",
        outcome_code="ALLOWED",
        synthetic_decision={"decision_code": "SYNTH_DIRECTIVE"},
        decision_time=now_dt - timedelta(hours=3),
    )

    # 2b. Answered case pending deletion drill (E3.3 Record Monitor)
    rti2 = "urn:btl:seed:rti-02"
    rti_wf.receive_rti_application(
        record_ref=rti2,
        event_id="evt-seed-rti-02-rcv",
        mock_inbox_handle="inbox-synth-rti-02",
        office_code="RTI_MH_02",
        synthetic_body={"topic_code": "SYNTH_GRANT_LIST"},
        decision_time=now_dt - timedelta(hours=4),
        submission_time=now_dt - timedelta(hours=4),
    )
    rti_wf.assign_rti(
        rti2,
        event_id="evt-seed-rti-02-asg",
        cpio_office_code="CPIO_MH_02",
        decision_time=now_dt - timedelta(hours=3),
    )
    rti_wf.issue_rti_response(
        rti2,
        event_id="evt-seed-rti-02-rsp",
        synthetic_reply={"reply_code": "SYNTH_SUMMARY_SENT"},
        decision_time=now_dt - timedelta(hours=2),
    )

    # 2c. >30d unanswered OVERDUE_30D case logged honestly as BACKFILL
    rti_wf.receive_rti_application(
        record_ref="urn:btl:seed:rti-03",
        event_id="evt-seed-rti-03-rcv",
        mock_inbox_handle="inbox-synth-rti-03",
        office_code="RTI_MH_03",
        synthetic_body={"topic_code": "SYNTH_OVERDUE_DEMO"},
        decision_time=now_dt - timedelta(days=45),
        submission_time=now_dt,
        submission_class="BACKFILL",
    )

    # ------------------------------------------------------------------
    # 3. Mahabhumi / e-Ferfar-style (2 full chains)
    # ------------------------------------------------------------------
    # 3a. Clean RoR Updated
    l1 = "urn:btl:seed:land-01"
    p1 = "DEMO-SURVEY-101/A"
    land_wf.register_deed(
        record_ref=l1,
        event_id="evt-seed-land-01-reg",
        mock_inbox_handle="inbox-synth-land-01",
        parcel_raw=p1,
        sro_code="SRO_MH_01",
        decision_time=now_dt - timedelta(hours=8),
        submission_time=now_dt - timedelta(hours=8),
    )
    land_wf.initiate_mutation(
        l1,
        event_id="evt-seed-land-01-ini",
        tehsil_code="TEH_MH_01",
        decision_time=now_dt - timedelta(hours=7),
    )
    land_wf.issue_notice(
        l1,
        event_id="evt-seed-land-01-nis",
        decision_time=now_dt - timedelta(hours=6),
    )
    land_wf.serve_notice(
        l1,
        event_id="evt-seed-land-01-nsv",
        decision_time=now_dt - timedelta(hours=5),
    )
    land_wf.certify_mutation(
        l1,
        event_id="evt-seed-land-01-crt",
        decision_time=now_dt - timedelta(hours=4),
    )
    land_wf.update_ror(
        l1,
        event_id="evt-seed-land-01-ror",
        parcel_raw=p1,
        record_version=1,
        decision_time=now_dt - timedelta(hours=3),
    )

    # 3b. Notice Issued -> Objection Open -> Certified -> RoR Updated
    l2 = "urn:btl:seed:land-02"
    p2 = "DEMO-SURVEY-202/B"
    land_wf.register_deed(
        record_ref=l2,
        event_id="evt-seed-land-02-reg",
        mock_inbox_handle="inbox-synth-land-02",
        parcel_raw=p2,
        sro_code="SRO_MH_02",
        decision_time=now_dt - timedelta(hours=8),
        submission_time=now_dt - timedelta(hours=8),
    )
    land_wf.initiate_mutation(
        l2,
        event_id="evt-seed-land-02-ini",
        tehsil_code="TEH_MH_02",
        decision_time=now_dt - timedelta(hours=7),
    )
    land_wf.issue_notice(
        l2,
        event_id="evt-seed-land-02-nis",
        decision_time=now_dt - timedelta(hours=6),
    )
    land_wf.record_objection(
        l2,
        event_id="evt-seed-land-02-obj",
        objection_class="BOUNDARY_DISPUTE",
        decision_time=now_dt - timedelta(hours=5),
    )
    land_wf.certify_mutation(
        l2,
        event_id="evt-seed-land-02-crt",
        decision_time=now_dt - timedelta(hours=4),
    )
    land_wf.update_ror(
        l2,
        event_id="evt-seed-land-02-ror",
        parcel_raw=p2,
        record_version=1,
        decision_time=now_dt - timedelta(hours=3),
    )

    return {"rev_records": 7, "rti_cases": 3, "land_chains": 2}


def main() -> None:
    """CLI entrypoint for `make seed`: seeds local data/tb1-{rev,rti,land}.db from keys/."""
    import json

    from btl_dept.adapter import OutboxAdapter
    from btl_dept.config import DeptSettings
    from btl_dept.store import DeptStore, init_dept_db
    from btl_dept.workflows import DeptWorkflowService

    priv_root = REPO_ROOT / "keys" / "private"
    manifest_path = REPO_ROOT / "keys" / "public-manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError("Run `make keys` first to generate synthetic dev keys.")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    op_pub = str(manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]["public_key_b64"])
    w_pubs = {
        str(k): str(v["public_key_b64"])
        for k, v in manifest["trust_zones"]["TB-3"]["witnesses"].items()
    }
    data_dir = REPO_ROOT / "data"
    specs = (
        ("tb1-rev", "mh-revenue-demo", "certificate", 8201, True),
        ("tb1-rti", "mh-rti-demo", "rti", 8202, False),
        ("tb1-land", "mh-land-demo", "land", 8203, False),
    )
    workflows: dict[str, DeptWorkflowService] = {}
    for svc, org_id, domain, port, reinst in specs:
        keys_dir = priv_root / svc
        mon_sha = (keys_dir / "monitor_export_token.sha256").read_text(encoding="utf-8").strip()
        role_paths = {p.stem: p for p in sorted(keys_dir.glob("*.pem"))}
        db_path = data_dir / f"{svc}.db"
        init_dept_db(db_path)
        settings = DeptSettings(
            service_name=svc,
            org_id=org_id,
            source_uri=f"urn:btl:dept:{org_id}",
            domain=domain,  # type: ignore[arg-type]
            db_path=db_path,
            port=port,
            btl_core_url="http://127.0.0.1:8000",
            btl_bearer_token="",
            monitor_token_sha256=mon_sha,
            hmac_secret_path=keys_dir / "hmac_secret.key",
            role_key_paths=role_paths,
            holder_keys_dir=data_dir / f"{svc}-holders",
            pinned_operator_pubkey_b64=op_pub,
            pinned_witness_pubkeys=w_pubs,
            reinstatement_allowed=reinst,
        )
        store = DeptStore(db_path)
        adapter = OutboxAdapter(settings=settings, store=store)
        workflows[svc] = DeptWorkflowService(settings=settings, store=store, adapter=adapter)

    summary = seed_all(dept_workflows=workflows)
    print(f"Seeded deterministic synthetic fixtures: {summary}")


if __name__ == "__main__":
    main()
