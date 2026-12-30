"""Stage E0 security & negative fuzz tests for safe JSON parsing and strict schemas."""

from __future__ import annotations

import base64
import copy
import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from packages.btl_common.constants import MAX_JSON_DEPTH, MAX_PAYLOAD_BYTES, MAX_STRING_LEN
from packages.btl_contracts import (
    DuplicateJsonKeyError,
    FloatNotAllowedError,
    IntegerOutOfRangeError,
    InvalidUnicodeError,
    InvalidUtf8Error,
    MalformedJsonError,
    MaxDepthExceededError,
    NonFiniteNumberError,
    PayloadTooLargeError,
    ProhibitedFieldError,
    SchemaValidationError,
    StringTooLongError,
    parse_cloud_event_bytes,
    parse_cloud_event_dict,
    parse_safe_json,
    parse_safe_json_object,
)

VALID_COMMITMENT = "sha256:" + ("01234567" * 8)
VALID_SIG_1_B64 = base64.b64encode(bytes([0x11]) * 64).decode("ascii")
VALID_SIG_2_B64 = base64.b64encode(bytes([0x22]) * 64).decode("ascii")


def _valid_record_issued() -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": "evt-sec-001",
        "source": "urn:btl:mh:demo",
        "type": "gov.record.issued",
        "subject": "ref-opaque-abcdef0123456789",
        "time": "2026-12-30T03:00:05Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": "2026-12-30T03:00:00Z",
            "submission_time": "2026-12-30T03:00:05Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "record_type": "income_certificate",
            "record_commitment": VALID_COMMITMENT,
            "record_version": 1,
            "previous_event_id": None,
        },
        "signatures": [
            {
                "role": "preparer",
                "key_id": "key-prep-01",
                "alg": "Ed25519",
                "value": VALID_SIG_1_B64,
            },
            {
                "role": "approver",
                "key_id": "key-appr-01",
                "alg": "Ed25519",
                "value": VALID_SIG_2_B64,
            },
        ],
    }


def test_payload_size_limit_exact_boundary() -> None:
    padding_len = MAX_PAYLOAD_BYTES - len(b'{"a":""}')
    at_limit = b'{"a":"' + (b"x" * padding_len) + b'"}'
    assert len(at_limit) == MAX_PAYLOAD_BYTES
    # String length check catches strings > 256, so use multiple short keys for exact 16384B pass.
    # Build valid nested object list of <= 256-char strings hitting exactly MAX_PAYLOAD_BYTES.
    items: list[str] = []
    while (
        len(json.dumps({"items": items}, separators=(",", ":")).encode("utf-8")) + 204
        < MAX_PAYLOAD_BYTES
    ):
        items.append("a" * 200)
    raw = json.dumps({"items": items}, separators=(",", ":")).encode("utf-8")
    pad_needed = MAX_PAYLOAD_BYTES - len(raw) - 3
    if pad_needed >= 0:
        items.append("b" * pad_needed)
    raw_exact = json.dumps({"items": items}, separators=(",", ":")).encode("utf-8")
    assert len(raw_exact) == MAX_PAYLOAD_BYTES
    assert isinstance(parse_safe_json_object(raw_exact), dict)

    # 16,385 bytes must fail with HTTP 413
    oversized = b" " + raw_exact
    assert len(oversized) == MAX_PAYLOAD_BYTES + 1
    with pytest.raises(PayloadTooLargeError) as exc_info:
        parse_safe_json_object(oversized)
    assert exc_info.value.http_status == 413


def test_json_depth_6_allowed_depth_7_rejected() -> None:
    # depth 6: {"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}
    obj_depth_6: dict[str, Any] = {"f": 1}
    for k in ("e", "d", "c", "b", "a"):
        obj_depth_6 = {k: obj_depth_6}
    assert parse_safe_json_object(json.dumps(obj_depth_6).encode("utf-8")) == obj_depth_6

    # depth 7 must reject
    obj_depth_7 = {"root": obj_depth_6}
    with pytest.raises(MaxDepthExceededError) as exc_info:
        parse_safe_json_object(json.dumps(obj_depth_7).encode("utf-8"))
    assert exc_info.value.http_status == 400

    # Deeply nested array DoS must fail cleanly without RecursionError
    with pytest.raises(MaxDepthExceededError):
        parse_safe_json(b"[" * 5000 + b"]" * 5000)


def test_string_length_256_allowed_257_rejected() -> None:
    ok_payload = json.dumps({"s": "x" * MAX_STRING_LEN}).encode("utf-8")
    assert parse_safe_json_object(ok_payload)["s"] == "x" * MAX_STRING_LEN

    bad_val = json.dumps({"s": "x" * (MAX_STRING_LEN + 1)}).encode("utf-8")
    with pytest.raises(StringTooLongError):
        parse_safe_json_object(bad_val)

    bad_key = json.dumps({"k" * (MAX_STRING_LEN + 1): 1}).encode("utf-8")
    with pytest.raises(StringTooLongError):
        parse_safe_json_object(bad_key)


def test_duplicate_json_keys_rejected() -> None:
    raw = b'{"a":1,"a":2}'
    with pytest.raises(DuplicateJsonKeyError) as exc_info:
        parse_safe_json_object(raw)
    assert exc_info.value.http_status == 400

    nested_dup = b'{"outer":{"k":"v1","k":"v2"}}'
    with pytest.raises(DuplicateJsonKeyError):
        parse_safe_json_object(nested_dup)


@pytest.mark.parametrize("raw", [b'{"x":1.0}', b'{"x":0.5}', b'{"x":1e5}', b'{"x":-2.3e-4}'])
def test_floats_rejected(raw: bytes) -> None:
    with pytest.raises(FloatNotAllowedError) as exc_info:
        parse_safe_json_object(raw)
    assert exc_info.value.http_status == 400


@pytest.mark.parametrize("raw", [b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}'])
def test_non_finite_constants_rejected(raw: bytes) -> None:
    with pytest.raises(NonFiniteNumberError) as exc_info:
        parse_safe_json_object(raw)
    assert exc_info.value.http_status == 400


def test_integer_out_of_safe_range_rejected() -> None:
    too_big = json.dumps({"n": 1 << 53}).encode("utf-8")
    with pytest.raises(IntegerOutOfRangeError):
        parse_safe_json_object(too_big)


@pytest.mark.parametrize("raw", [b"\xff\xfe", b'{"a":"\x80"}', b'{"a":"\xc3\x28"}'])
def test_invalid_utf8_rejected(raw: bytes) -> None:
    with pytest.raises(InvalidUtf8Error) as exc_info:
        parse_safe_json_object(raw)
    assert exc_info.value.http_status == 400


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":"\\uD800"}',
        b'{"a":"\\uDFFF"}',
        b'{"\\uD83D":"ok"}',
        b'{"a":"foo\\u0000bar"}',
        b'{"a":"foo\x00bar"}',
    ],
)
def test_lone_surrogates_and_nul_bytes_rejected(raw: bytes) -> None:
    with pytest.raises(InvalidUnicodeError) as exc_info:
        parse_safe_json_object(raw)
    assert exc_info.value.http_status == 400


def test_non_object_root_rejected_and_error_does_not_echo_secret() -> None:
    with pytest.raises(MalformedJsonError):
        parse_safe_json_object(b"[1,2,3]")

    secret_marker = "TOP_SECRET_NONCE_XYZ_987"
    raw = json.dumps({"s": secret_marker * 15}).encode("utf-8")
    with pytest.raises(StringTooLongError) as exc_info:
        parse_safe_json_object(raw)
    assert secret_marker not in str(exc_info.value)


def test_extra_fields_rejected_at_root_and_nested() -> None:
    env_root = _valid_record_issued()
    env_root["unexpected_root_field"] = "probe"
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env_root)

    env_nested = _valid_record_issued()
    env_nested["data"]["unexpected_nested_field"] = "probe"
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env_nested)

    env_sig = _valid_record_issued()
    env_sig["signatures"][0]["extra_sig_field"] = "probe"
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env_sig)


@pytest.mark.parametrize(
    "pii_key",
    ["name", "aadhaar", "pan", "mobile", "email", "address", "reply_text", "notes", "nonce"],
)
def test_pii_field_probes_rejected_and_not_echoed(pii_key: str) -> None:
    secret_val = "SYNTH_PROBE_VALUE_12345"
    env = _valid_record_issued()
    env["data"][pii_key] = secret_val
    with pytest.raises(ProhibitedFieldError) as exc_info:
        parse_cloud_event_dict(env)
    assert exc_info.value.http_status == 422
    assert pii_key not in str(exc_info.value)
    assert secret_val not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_ts",
    [
        "2026-12-30T03:00:00+05:30",
        "2026-12-30T03:00:00-00:00",
        "2026-12-30 03:00:00Z",
        "2026-12-30T03:00:00",
        "2026-02-30T03:00:00Z",
        "2026-12-30T03:00:00z",
    ],
)
def test_bad_utc_timestamps_rejected(bad_ts: str) -> None:
    env = _valid_record_issued()
    env["time"] = bad_ts
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env)


def test_uppercase_hex_commitment_and_bad_enums_rejected() -> None:
    env = _valid_record_issued()
    env["data"]["record_commitment"] = "sha256:" + ("A1B2C3D4" * 8)
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env)

    env_enum = _valid_record_issued()
    env_enum["data"]["record_type"] = "passport"
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(env_enum)


def test_bool_cannot_spoof_int_version_under_strict_mode() -> None:
    for bool_val in (True, False):
        env = copy.deepcopy(_valid_record_issued())
        env["data"]["record_version"] = bool_val
        with pytest.raises(SchemaValidationError):
            parse_cloud_event_dict(env)

    # Also verify RTI response_version=1 and key revocation compromise_start_index
    rti_env = {
        "specversion": "1.0",
        "id": "evt-rti-bool-001",
        "source": "urn:btl:mh:demo",
        "type": "gov.rti.response.issued",
        "subject": "ref-rti-opaque-01234567",
        "time": "2026-12-30T03:00:05Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-rti-demo",
            "decision_time": "2026-12-30T03:00:00Z",
            "submission_time": "2026-12-30T03:00:05Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "case_ref": "RTI-SYNTH-001",
            "previous_event_id": "evt-rti-001",
            "response_commitment": VALID_COMMITMENT,
            "response_version": True,
        },
        "signatures": [
            {
                "role": "preparer",
                "key_id": "key-prep-01",
                "alg": "Ed25519",
                "value": VALID_SIG_1_B64,
            },
            {
                "role": "approver",
                "key_id": "key-appr-01",
                "alg": "Ed25519",
                "value": VALID_SIG_2_B64,
            },
        ],
    }
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(rti_env)

    rev_env = {
        "specversion": "1.0",
        "id": "evt-key-bool-001",
        "source": "urn:btl:mh:demo",
        "type": "gov.issuer.key.revoked",
        "subject": "ref-key-opaque-01234567",
        "time": "2026-12-30T03:00:05Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": "2026-12-30T03:00:00Z",
            "submission_time": "2026-12-30T03:00:05Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "target_org_id": "mh-revenue-demo",
            "target_key_id": "key-prep-01",
            "reason_code": "KEY_COMPROMISE",
            "compromise_start_index": True,
        },
        "signatures": [
            {
                "role": "key_admin",
                "key_id": "key-admin-01",
                "alg": "Ed25519",
                "value": VALID_SIG_1_B64,
            },
        ],
    }
    with pytest.raises(SchemaValidationError):
        parse_cloud_event_dict(rev_env)


def test_bracket_chars_inside_string_do_not_trigger_false_depth_error() -> None:
    # String containing '{' repeated 20 times is depth 1, NOT depth 20!
    raw = json.dumps({"s": "{" * 20 + "[" * 20}).encode("utf-8")
    parsed = parse_safe_json_object(raw)
    assert parsed["s"] == "{" * 20 + "[" * 20


@given(st.binary(min_size=1, max_size=512))
@settings(max_examples=100, deadline=None)
def test_fuzz_random_bytes_never_crash_parser(blob: bytes) -> None:
    try:
        parse_cloud_event_bytes(blob)
    except Exception as exc:
        from packages.btl_contracts.errors import ContractError

        assert isinstance(exc, ContractError), f"Unexpected exception type: {type(exc).__name__}"
        assert exc.http_status in (400, 413, 422)


def test_max_json_depth_constant_locked() -> None:
    assert MAX_JSON_DEPTH == 6
