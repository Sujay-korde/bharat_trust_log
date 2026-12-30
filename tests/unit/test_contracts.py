"""Stage E0 unit tests: all 24 canonical CloudEvents contracts, signer policy, and schemas."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest
from packages.btl_contracts import (
    EVENT_DATA_MODELS,
    EVENT_SIGNER_POLICY,
    KEY_LIFECYCLE_DUAL_PROOF_TYPES,
    SENSITIVE_DUAL_KEY_TYPES,
    ContractError,
    SignerPolicyError,
    parse_cloud_event_bytes,
    parse_cloud_event_dict,
)
from packages.btl_contracts.export_schemas import (
    _assert_no_additional_properties,
    build_envelope_schema,
    export_all_schemas,
)

VALID_COMMITMENT = "sha256:" + ("a1b2c3d4" * 8)
VALID_HMAC_TAG = "hmac-sha256:" + ("f0e1d2c3" * 8)
VALID_PUBKEY_B64 = base64.b64encode(bytes(range(32))).decode("ascii")
VALID_SIG_1_B64 = base64.b64encode(bytes([0x11]) * 64).decode("ascii")
VALID_SIG_2_B64 = base64.b64encode(bytes([0x22]) * 64).decode("ascii")
TS_DECISION = "2026-12-30T03:00:00Z"
TS_SUBMIT = "2026-12-30T03:00:05+00:00"
COVERAGE_DATE = "2026-12-30"


def _common(issuer_id: str = "mh-revenue-demo") -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "issuer_id": issuer_id,
        "decision_time": TS_DECISION,
        "submission_time": TS_SUBMIT,
        "submission_class": "NORMAL",
        "coverage_start_date": COVERAGE_DATE,
    }


def _sigs_for(event_type: str) -> list[dict[str, str]]:
    policy = EVENT_SIGNER_POLICY[event_type]
    if policy.required_count == 2:
        r1, r2 = sorted(policy.required_roles)
        return [
            {"role": r1, "key_id": f"key-{r1}-01", "alg": "Ed25519", "value": VALID_SIG_1_B64},
            {"role": r2, "key_id": f"key-{r2}-01", "alg": "Ed25519", "value": VALID_SIG_2_B64},
        ]
    role = sorted(policy.allowed_roles)[0]
    return [{"role": role, "key_id": f"key-{role}-01", "alg": "Ed25519", "value": VALID_SIG_1_B64}]


def _sample_data_map() -> dict[str, dict[str, Any]]:
    return {
        # Certificates (4)
        "gov.record.issued": {
            **_common(),
            "record_type": "income_certificate",
            "record_commitment": VALID_COMMITMENT,
            "uniqueness_tag": VALID_HMAC_TAG,
            "record_version": 1,
            "previous_event_id": None,
        },
        "gov.record.corrected": {
            **_common(),
            "record_type": "domicile_certificate",
            "record_commitment": VALID_COMMITMENT,
            "record_version": 2,
            "previous_event_id": "evt-0001",
            "correction_reason_code": "CLERICAL_ERROR",
        },
        "gov.record.revoked": {
            **_common(),
            "record_type": "caste_certificate",
            "previous_event_id": "evt-0002",
            "revocation_reason_code": "ISSUED_IN_ERROR",
            "effective_date": "2026-12-30",
        },
        "gov.record.reinstated": {
            **_common(),
            "record_type": "income_certificate",
            "previous_event_id": "evt-0003",
            "reinstatement_reason_code": "APPEAL_ALLOWED",
            "order_ref_hash": VALID_COMMITMENT,
        },
        # Land Mutation (8)
        "gov.land.registration.recorded": {
            **_common("mh-land-demo"),
            "registration_ref": "REG-SYNTH-001",
            "deed_commitment": VALID_COMMITMENT,
            "sro_code": "SRO_PNQ_01",
        },
        "gov.land.mutation.initiated": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "registration_event_id": "evt-land-01",
            "tehsil_code": "TEH_HAVELI",
        },
        "gov.land.notice.issued": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-02",
            "notice_commitment": VALID_COMMITMENT,
        },
        "gov.land.notice.served": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-03",
            "service_proof_commitment": VALID_COMMITMENT,
        },
        "gov.land.objection.recorded": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-04",
            "objection_class": "BOUNDARY_DISPUTE",
        },
        "gov.land.mutation.certified": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-05",
            "order_commitment": VALID_COMMITMENT,
        },
        "gov.land.ror.updated": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-06",
            "ror_commitment": VALID_COMMITMENT,
            "uniqueness_tag": VALID_HMAC_TAG,
            "record_version": 1,
        },
        "gov.land.mutation.corrected": {
            **_common("mh-land-demo"),
            "case_ref": "MUT-SYNTH-001",
            "previous_event_id": "evt-land-07",
            "order_commitment": VALID_COMMITMENT,
            "record_version": 2,
        },
        # RTI Process (7)
        "gov.rti.application.received": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "case_commitment": VALID_COMMITMENT,
            "office_code": "GAD_MH_01",
        },
        "gov.rti.application.assigned": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-01",
            "cpio_office_code": "CPIO_MH_02",
        },
        "gov.rti.application.transferred": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-02",
            "target_authority_code": "REV_MH_01",
            "transfer_ref": "TRF-001",
        },
        "gov.rti.response.issued": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-03",
            "response_commitment": VALID_COMMITMENT,
            "response_version": 1,
        },
        "gov.rti.response.supplemented": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-04",
            "response_commitment": VALID_COMMITMENT,
            "response_version": 2,
        },
        "gov.rti.appeal.received": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-05",
            "appeal_ref": "APP-001",
            "appeal_basis_code": "OVERDUE_30D",
        },
        "gov.rti.appeal.decided": {
            **_common("mh-rti-demo"),
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-06",
            "decision_commitment": VALID_COMMITMENT,
            "outcome_code": "ALLOWED",
        },
        # Issuer Key Lifecycle (3)
        "gov.issuer.key.registered": {
            **_common(),
            "target_org_id": "mh-revenue-demo",
            "key_id": "mh-revenue-demo:preparer:v2",
            "public_key_b64": VALID_PUBKEY_B64,
            "role_enum": "preparer",
            "allowed_event_types": ["gov.record.issued", "gov.record.corrected"],
        },
        "gov.issuer.key.rotated": {
            **_common(),
            "target_org_id": "mh-revenue-demo",
            "old_key_id": "mh-revenue-demo:preparer:v1",
            "new_key_id": "mh-revenue-demo:preparer:v2",
            "new_public_key_b64": VALID_PUBKEY_B64,
            "cutover_mode": "GRACE_PERIOD",
        },
        "gov.issuer.key.revoked": {
            **_common(),
            "target_org_id": "mh-revenue-demo",
            "target_key_id": "mh-revenue-demo:preparer:v1",
            "reason_code": "KEY_COMPROMISE",
            "compromise_start_index": 42,
        },
        # Dispute Lifecycle (2)
        "gov.record.dispute.raised": {
            **_common("holder-ephemeral"),
            "target_event_id": "evt-cert-01",
            "dispute_id": "DSP-SYNTH-001",
            "dispute_commitment": VALID_COMMITMENT,
            "reason_code": "ALTERED_CONTENT",
            "holder_pubkey_b64": VALID_PUBKEY_B64,
        },
        "gov.record.dispute.resolved": {
            **_common("mh-revenue-demo"),
            "dispute_id": "DSP-SYNTH-001",
            "previous_event_id": "evt-dsp-01",
            "outcome_code": "UPHELD_CORRECTED",
            "linked_corrective_event_id": "evt-cert-02",
        },
    }


def _make_envelope(event_type: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    sample_data = _sample_data_map()[event_type] if data is None else data
    return {
        "specversion": "1.0",
        "id": f"evt-{event_type.replace('.', '-')}-001",
        "source": "urn:btl:mh:demo",
        "type": event_type,
        "subject": "ref-opaque-0123456789abcdef",
        "time": TS_SUBMIT,
        "datacontenttype": "application/json",
        "data": sample_data,
        "signatures": _sigs_for(event_type),
    }


def test_exact_24_canonical_events_and_policy_counts() -> None:
    assert len(EVENT_DATA_MODELS) == 24
    assert len(EVENT_SIGNER_POLICY) == 24
    assert set(EVENT_DATA_MODELS.keys()) == set(EVENT_SIGNER_POLICY.keys())
    assert len(SENSITIVE_DUAL_KEY_TYPES) == 11
    assert len(KEY_LIFECYCLE_DUAL_PROOF_TYPES) == 2
    assert "gov.record.reinstated" in SENSITIVE_DUAL_KEY_TYPES
    assert EVENT_SIGNER_POLICY["gov.record.reinstated"].required_roles == frozenset(
        {"preparer", "approver"}
    )


@pytest.mark.parametrize("event_type", sorted(EVENT_DATA_MODELS.keys()))
def test_all_24_valid_synthetic_envelopes_parse(event_type: str) -> None:
    env_dict = _make_envelope(event_type)
    raw = json.dumps(env_dict).encode("utf-8")
    parsed = parse_cloud_event_bytes(raw)
    assert parsed.type == event_type
    assert parsed.specversion == "1.0"
    assert parsed.datacontenttype == "application/json"


def test_legacy_aliases_rejected() -> None:
    for legacy in ("CERTIFICATE_ISSUED", "MUTATION_APPLIED", "RTI_OFFICER_ASSIGNED"):
        env = _make_envelope("gov.record.issued")
        env["type"] = legacy
        with pytest.raises(ContractError) as exc_info:
            parse_cloud_event_dict(env)
        assert exc_info.value.http_status == 422


def test_mismatched_data_for_declared_type_rejected() -> None:
    env = _make_envelope("gov.record.issued", data=_sample_data_map()["gov.land.ror.updated"])
    with pytest.raises(ContractError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.http_status == 422


def test_missing_uniqueness_tag_on_land_ror_updated_rejected() -> None:
    data = copy.deepcopy(_sample_data_map()["gov.land.ror.updated"])
    del data["uniqueness_tag"]
    env = _make_envelope("gov.land.ror.updated", data=data)
    with pytest.raises(ContractError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.http_status == 422


def test_optional_uniqueness_tag_on_record_issued_allowed_when_omitted() -> None:
    data = copy.deepcopy(_sample_data_map()["gov.record.issued"])
    del data["uniqueness_tag"]
    env = _make_envelope("gov.record.issued", data=data)
    parsed = parse_cloud_event_dict(env)
    assert parsed.type == "gov.record.issued"


def test_same_key_dual_role_rejected_test_09() -> None:
    env = _make_envelope("gov.record.issued")
    env["signatures"] = [
        {"role": "preparer", "key_id": "same-key-01", "alg": "Ed25519", "value": VALID_SIG_1_B64},
        {"role": "approver", "key_id": "same-key-01", "alg": "Ed25519", "value": VALID_SIG_2_B64},
    ]
    with pytest.raises(SignerPolicyError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.code == "DUPLICATE_SIGNER_KEY"
    assert exc_info.value.http_status == 422


def test_single_sig_on_all_11_dual_key_events_rejected() -> None:
    for event_type in sorted(SENSITIVE_DUAL_KEY_TYPES):
        env = _make_envelope(event_type)
        env["signatures"] = [env["signatures"][0]]
        with pytest.raises(SignerPolicyError) as exc_info:
            parse_cloud_event_dict(env)
        assert exc_info.value.code == "SIGNER_COUNT_MISMATCH"
        assert exc_info.value.http_status == 422


def test_key_rotation_requires_distinct_old_and_new_key_ids() -> None:
    data = copy.deepcopy(_sample_data_map()["gov.issuer.key.rotated"])
    data["new_key_id"] = data["old_key_id"]
    env = _make_envelope("gov.issuer.key.rotated", data=data)
    with pytest.raises(ContractError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.http_status == 422


def test_required_version_fields_cannot_be_omitted() -> None:
    for field in ("specversion", "datacontenttype"):
        env = _make_envelope("gov.record.issued")
        del env[field]
        with pytest.raises(ContractError) as exc_info:
            parse_cloud_event_dict(env)
        assert exc_info.value.http_status == 422

    data = copy.deepcopy(_sample_data_map()["gov.record.issued"])
    del data["schema_version"]
    env = _make_envelope("gov.record.issued", data=data)
    with pytest.raises(ContractError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.http_status == 422


def test_exported_schemas_draft_2020_12_and_strict(tmp_path: Path) -> None:
    written = export_all_schemas(tmp_path)
    assert len(written) == 25  # 1 envelope + 24 event data schemas
    for path in written:
        schema = json.loads(path.read_text(encoding="utf-8"))
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        _assert_no_additional_properties(schema)

    envelope_schema = build_envelope_schema()
    assert len(envelope_schema["allOf"]) == 24
