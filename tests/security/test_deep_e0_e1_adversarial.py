"""Deep adversarial security & crypto tests for Build Phase 1 (E0 + E1).

Covers TEST-11, TEST-17, TEST-30, TEST-32, TEST-39, TEST-40, and DEEP-01..11.
Uses benign placeholder strings ('SYNTH_PII_TEST_VAL') — zero real-looking IDs.
Zero mocks of Ed25519, RFC 8785, RFC 9162, C2SP, or Pydantic validation.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import pathlib
import random
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_common.constants import MAX_PAYLOAD_BYTES
from packages.btl_contracts.errors import (
    ContractError,
    DuplicateJsonKeyError,
    FloatNotAllowedError,
    InvalidUnicodeError,
    InvalidUtf8Error,
    MaxDepthExceededError,
    NonFiniteNumberError,
    PayloadTooLargeError,
    ProhibitedFieldError,
    SchemaValidationError,
    StringTooLongError,
)
from packages.btl_contracts.events import (
    EVENT_DATA_MODELS,
    parse_cloud_event_bytes,
    parse_cloud_event_dict,
)
from packages.btl_contracts.safe_json import parse_safe_json_object
from packages.btl_crypto.c2sp_witness import (
    compute_c2sp_key_id,
    sign_cosignature,
    verify_cosignature_line,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import (
    canonicalize,
    hash_event_canonical,
    public_key_raw_bytes,
    sign_envelope_role,
    verify_envelope_signatures,
)
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
    generate_nonce,
    normalize_uniqueness_key,
    verify_commitment,
)
from packages.btl_crypto.errors import (
    CanonicalizationError,
    CommitmentError,
    CosignatureError,
    SignatureVerificationError,
)
from packages.btl_crypto.merkle import (
    EMPTY_ROOT,
    MerkleTree,
    leaf_hash,
    node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from packages.btl_crypto.vc_eddsa_jcs import (
    create_proof,
    multibase_encode_b58btc,
    verify_proof,
)

SCHEMAS_DIR = pathlib.Path(__file__).resolve().parents[2] / "packages" / "schemas"
SYNTH_PII = "SYNTH_PII_TEST_VAL"


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _naive_mth(leaves: list[bytes]) -> bytes:
    """Straightforward recursive RFC 9162 MTH oracle directly from §2.1."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + _naive_mth(leaves[:k]) + _naive_mth(leaves[k:])
    ).digest()


# --- E0 Deep Parser & Schema Probes (DEEP-01..04) ---


def test_deep_01_all_25_json_schemas_forbid_additional_properties() -> None:
    schema_files = sorted(SCHEMAS_DIR.glob("*.schema.json"))
    assert len(schema_files) == 25
    assert len(EVENT_DATA_MODELS) == 24

    missing: list[tuple[str, str]] = []

    def _walk(node: Any, path: str, name: str) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and node.get("additionalProperties") is not False:
                missing.append((name, path))
            for k, v in node.items():
                _walk(v, f"{path}.{k}", name)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", name)

    for schema_path in schema_files:
        _walk(json.loads(schema_path.read_text(encoding="utf-8")), "$", schema_path.name)

    assert missing == []


@pytest.mark.parametrize(
    "pii_key",
    ["name", "aadhaar", "pan", "mobile", "email", "address", "reply_text", "notes"],
)
def test_deep_02_pii_keys_blocked_at_root_and_nested(pii_key: str) -> None:
    priv1 = Ed25519PrivateKey.generate()
    priv2 = Ed25519PrivateKey.generate()
    base = {
        "specversion": "1.0",
        "id": "evt-pii-probe-1",
        "source": "urn:btl:dept:mh-revenue",
        "type": "gov.record.issued",
        "subject": "ref-pii-probe-1",
        "time": "2026-12-30T10:00:00Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": "2026-12-30T10:00:00Z",
            "submission_time": "2026-12-30T10:00:00Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "record_type": "caste_certificate",
            "record_commitment": f"sha256:{'a' * 64}",
            "record_version": 1,
            "previous_event_id": None,
        },
    }
    sigs = [
        sign_envelope_role(base, "preparer", "mh-prep:v1", priv1),
        sign_envelope_role(base, "approver", "mh-appr:v1", priv2),
    ]

    nested_env = {**copy.deepcopy(base), "signatures": sigs}
    nested_env["data"][pii_key] = SYNTH_PII
    with pytest.raises(ProhibitedFieldError) as exc_nested:
        parse_cloud_event_dict(nested_env)
    assert SYNTH_PII not in exc_nested.value.message

    root_env = {**copy.deepcopy(base), "signatures": sigs, pii_key: SYNTH_PII}
    with pytest.raises(ProhibitedFieldError) as exc_root:
        parse_cloud_event_dict(root_env)
    assert SYNTH_PII not in exc_root.value.message


@pytest.mark.parametrize(
    ("raw_payload", "expected_exc"),
    [
        (b'{"x":"' + (b"a" * MAX_PAYLOAD_BYTES) + b'"}', PayloadTooLargeError),
        (b'{"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}}', MaxDepthExceededError),
        (b'{"a":"' + (b"x" * 257) + b'"}', StringTooLongError),
        (b'{"a":1,"a":2}', DuplicateJsonKeyError),
        (b'{"a":1.0}', FloatNotAllowedError),
        (b'{"a":1e5}', FloatNotAllowedError),
        (b'{"a":NaN}', NonFiniteNumberError),
        (b'{"a":Infinity}', NonFiniteNumberError),
        (b'{"a":-Infinity}', NonFiniteNumberError),
        (b"\xff\xfe", InvalidUtf8Error),
        (b'{"a":"hello\x00world"}', InvalidUnicodeError),
        (b'{"a":"\\u0000"}', InvalidUnicodeError),
        (b'{"a":"\\ud800"}', InvalidUnicodeError),
    ],
)
def test_deep_03_safe_json_rejects_hostile_raw_inputs(
    raw_payload: bytes,
    expected_exc: type[ContractError],
) -> None:
    with pytest.raises(expected_exc) as exc_info:
        parse_safe_json_object(raw_payload)
    assert exc_info.value.message


def test_deep_04_schema_rejects_bad_timestamps_hex_and_versions() -> None:
    priv1 = Ed25519PrivateKey.generate()
    priv2 = Ed25519PrivateKey.generate()

    def _base_env(
        data_overrides: dict[str, Any], *, time_val: str = "2026-12-30T10:00:00Z"
    ) -> bytes:
        base: dict[str, Any] = {
            "specversion": "1.0",
            "id": "evt-schema-probe",
            "source": "urn:btl:dept:mh-revenue",
            "type": "gov.record.issued",
            "subject": "ref-schema-probe",
            "time": time_val,
            "datacontenttype": "application/json",
            "data": {
                "schema_version": "1.0",
                "issuer_id": "mh-revenue-demo",
                "decision_time": "2026-12-30T10:00:00Z",
                "submission_time": "2026-12-30T10:00:00Z",
                "submission_class": "NORMAL",
                "coverage_start_date": "2026-12-30",
                "record_type": "caste_certificate",
                "record_commitment": f"sha256:{'a' * 64}",
                "record_version": 1,
                "previous_event_id": None,
                **data_overrides,
            },
        }
        sigs = [
            sign_envelope_role(base, "preparer", "mh-prep:v1", priv1),
            sign_envelope_role(base, "approver", "mh-appr:v1", priv2),
        ]
        return json.dumps({**base, "signatures": sigs}).encode("utf-8")

    # Naive timestamp, non-UTC offset, uppercase hex commitment, record_version=0 or 2
    cases = [
        _base_env({}, time_val="2026-12-30T10:00:00"),
        _base_env({}, time_val="2026-12-30T15:30:00+05:30"),
        _base_env({"record_commitment": f"sha256:{'A' * 64}"}),
        _base_env({"uniqueness_tag": f"hmac-sha256:{'B' * 64}"}),
        _base_env({"record_version": 0}),
        _base_env({"record_version": 2}),
    ]
    for raw in cases:
        with pytest.raises(SchemaValidationError):
            parse_cloud_event_bytes(raw)


# --- E1 Deep Crypto Attacks (DEEP-05..11) ---


def test_deep_05_merkle_naive_oracle_and_second_preimage_resistance() -> None:
    leaves = [f"leaf-{i}".encode() for i in range(33)]
    tree = MerkleTree()
    assert tree.root() == EMPTY_ROOT
    assert tree.root() == _naive_mth([])

    for n in range(1, 33):
        tree.append(leaves[n - 1])
        assert tree.root() == _naive_mth(leaves[:n])
        for m in range(n + 1):
            proof = tree.consistency_proof(m, n)
            assert len(proof) <= (0 if n < 2 else 2 * math.ceil(math.log2(n)))
            assert verify_consistency_proof(m, n, tree.root(m), tree.root(n), proof) is True

    # Second-preimage attack: feed node interior concatenation as raw leaf data
    la = leaf_hash(b"alpha")
    lb = leaf_hash(b"beta")
    interior = node_hash(la, lb)
    forged_leaf = leaf_hash(la + lb)
    assert interior != forged_leaf
    assert not verify_inclusion_proof(la + lb, 0, 2, [], interior)

    # 1,000-leaf random spot-check (deterministic seed for test reproducibility)
    rng = random.Random(2027)  # noqa: S311
    big = MerkleTree([f"big-{i}".encode() for i in range(1000)])
    for _ in range(25):
        m = rng.randint(0, 1000)
        n = rng.randint(m, 1000)
        cproof = big.consistency_proof(m, n)
        assert verify_consistency_proof(m, n, big.root(m), big.root(n), cproof) is True
        if n > 0:
            idx = rng.randint(0, n - 1)
            iproof = big.inclusion_proof(idx, n)
            assert verify_inclusion_proof(
                f"big-{idx}".encode(), idx, n, iproof, big.root(n)
            ) is True


def test_deep_06_test_39_consistency_attacks() -> None:
    tree = MerkleTree([f"item-{i}".encode() for i in range(8)])
    r3 = tree.root(3)
    r4 = tree.root(4)
    r7 = tree.root(7)
    r8 = tree.root(8)

    # Fake (4 -> 8) proof [old_root, 0x00*32, 0x00*32]
    assert verify_consistency_proof(4, 8, r4, r8, [r4, b"\x00" * 32, b"\x00" * 32]) is False
    # Relabeled (3 -> 7) proof used as (4 -> 8)
    p37 = tree.consistency_proof(3, 7)
    assert verify_consistency_proof(4, 8, r4, r8, p37) is False
    # Equal-size non-empty path
    assert verify_consistency_proof(4, 4, r4, r4, [b"\x01" * 32]) is False
    # first > second
    assert verify_consistency_proof(7, 3, r7, r3, p37) is False
    # Oversized path > 2*ceil(log2(8)) = 6
    oversized = [*p37] + [b"\x00" * 32] * 7
    assert verify_consistency_proof(3, 7, r3, r7, oversized) is False
    # Trailing extra hash
    assert verify_consistency_proof(3, 7, r3, r7, [*p37, b"\xaa" * 32]) is False
    # Single-bit flips in old_root, new_root, and path element
    flip = lambda b: bytes([b[0] ^ 1, *b[1:]])  # noqa: E731
    assert verify_consistency_proof(3, 7, flip(r3), r7, p37) is False
    assert verify_consistency_proof(3, 7, r3, flip(r7), p37) is False
    assert verify_consistency_proof(3, 7, r3, r7, [flip(p37[0]), *p37[1:]]) is False


def test_deep_07_test_30_commitment_bruteforce_and_hmac_nfc() -> None:
    nonce = generate_nonce()
    target = compute_commitment({"income_band": "BAND_42000", "caste_code": "SYNTH_A"}, nonce)
    # Brute-force 10,000 candidates with fresh wrong nonces -> 0 matches
    matches = 0
    for i in range(10_000):
        cand_nonce = hashlib.sha256(f"guess-{i}".encode()).digest()
        cand_doc = {"income_band": f"BAND_{i}", "caste_code": "SYNTH_A"}
        if verify_commitment(cand_doc, cand_nonce, target):
            matches += 1
    assert matches == 0

    # Wrong nonce lengths (31, 33)
    for bad_len in (31, 33):
        with pytest.raises(CommitmentError):
            compute_commitment(b"doc", b"\x01" * bad_len)

    # Empty HMAC secret rejected
    with pytest.raises(CommitmentError):
        compute_uniqueness_tag(b"", "MH/PARCEL/1")

    # Unicode NFC normalization parity (e + combining acute == precomposed é)
    secret = b"s" * 32
    decomposed = "Case-\u0065\u0301-01"
    precomposed = "Case-\u00e9-01"
    assert normalize_uniqueness_key(decomposed) == normalize_uniqueness_key(precomposed)
    assert compute_uniqueness_tag(secret, decomposed) == compute_uniqueness_tag(secret, precomposed)


def test_deep_08_test_40_jcs_immutability_and_holder_mismatch() -> None:
    d1 = {"z": 1, "a": {"d": 4, "b": [3, 2, 1]}}
    d2 = {"a": {"b": [3, 2, 1], "d": 4}, "z": 1}
    snap = copy.deepcopy(d1)
    assert canonicalize(d1) == canonicalize(d2)
    assert d1 == snap

    # Float rejected in canonicalize
    with pytest.raises(CanonicalizationError):
        canonicalize({"x": 1.5})

    # Signing does not mutate dict; signature mismatch rejected
    priv = Ed25519PrivateKey.generate()
    wrong_priv = Ed25519PrivateKey.generate()
    env = {
        "specversion": "1.0",
        "id": "evt-disp-jcs",
        "source": "urn:btl:holder:ephemeral",
        "type": "gov.record.dispute.raised",
        "subject": "ref-1",
        "time": "2026-12-30T10:00:00Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "holder-ephemeral",
            "target_event_id": "evt-target-1",
            "dispute_id": "disp-1",
            "dispute_commitment": f"sha256:{'c' * 64}",
            "reason_code": "FACTUAL_ERROR",
            "holder_pubkey_b64": _pub_b64(priv),
            "decision_time": "2026-12-30T10:00:00Z",
            "submission_time": "2026-12-30T10:00:00Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
        },
    }
    env_snap = copy.deepcopy(env)
    sig_ok = sign_envelope_role(env, "holder", "eph-1", priv)
    assert env == env_snap
    signed_ok = {**env, "signatures": [sig_ok]}
    assert hash_event_canonical(signed_ok) == hash_event_canonical({**signed_ok})
    verify_envelope_signatures(signed_ok, lambda _kid: _pub_b64(priv))

    # Wrong ephemeral key rejected (HTTP 401 class)
    sig_wrong = sign_envelope_role(env, "holder", "eph-1", wrong_priv)
    with pytest.raises(SignatureVerificationError):
        verify_envelope_signatures(
            {**env, "signatures": [sig_wrong]}, lambda _kid: _pub_b64(wrong_priv)
        )


def test_deep_09_c2sp_v110_adversarial_mutations_and_quorum() -> None:
    w1 = Ed25519PrivateKey.generate()
    w2 = Ed25519PrivateKey.generate()
    ts = 1_798_600_000
    origin = "btl.demo.local/log/v1"
    root = hashlib.sha256(b"root").digest()
    exts = ("ext-key ext-val",)

    line1 = sign_cosignature("w1", w1, ts, origin, 5, root, exts)
    line2 = sign_cosignature("w2", w2, ts, origin, 5, root, exts)

    # Key ID uses 0x04 prefix per C2SP Ed25519 spec
    expected_kid = hashlib.sha256(
        b"w1\n\x04" + public_key_raw_bytes(w1.public_key())
    ).digest()[:4]
    assert compute_c2sp_key_id("w1", w1.public_key()) == expected_kid

    # Valid at clock skew == 300s, fails at 301s
    verify_cosignature_line(
        line1, "w1", w1.public_key(), ts, origin, 5, root, exts, witness_now_sec=ts + 300
    )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "w1", w1.public_key(), ts, origin, 5, root, exts, witness_now_sec=ts + 301
        )

    # Mutated origin / tree_size / root / time / extension line all fail
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "w1", w1.public_key(), ts, "evil.origin/log/v1", 5, root, exts
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(line1, "w1", w1.public_key(), ts, origin, 6, root, exts)
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1,
            "w1",
            w1.public_key(),
            ts,
            origin,
            5,
            hashlib.sha256(b"other").digest(),
            exts,
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(line1, "w1", w1.public_key(), ts + 1, origin, 5, root, exts)
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "w1", w1.public_key(), ts, origin, 5, root, ("ext-key tampered",)
        )
    # Leading zeros rejected
    with pytest.raises(CosignatureError):
        sign_cosignature("w1", w1, "0123", origin, 5, root, exts)  # type: ignore[arg-type]

    # Duplicate cosignature from SAME witness fails 2-of-3 quorum
    pins = {"w1": w1.public_key(), "w2": w2.public_key()}
    with pytest.raises(CosignatureError):
        verify_witness_quorum(
            [line1, line1], pins, origin, 5, root, exts, expected_body_time=ts, min_quorum=2
        )
    # 2 distinct valid witnesses pass
    assert sorted(
        verify_witness_quorum(
            [line1, line2], pins, origin, 5, root, exts, expected_body_time=ts, min_quorum=2
        )
    ) == ["w1", "w2"]


def test_deep_10_w3c_eddsa_jcs_2022_tamper_and_context_injection() -> None:
    op = Ed25519PrivateKey.generate()
    doc = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://btl.demo/contexts/v1",
        ],
        "id": "urn:btl:bundle:evt-1",
        "type": ["VerifiableCredential", "BtlProofBundle"],
        "claim": "synthetic-ok",
    }
    opts = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "urn:btl:op#v1",
        "proofPurpose": "assertionMethod",
        "created": "2026-12-30T10:00:00Z",
    }
    secured = create_proof(doc, opts, op)
    assert verify_proof(secured, op.public_key()) is True

    # Flipped proofValue char
    bad_sig = copy.deepcopy(secured)
    pv = bad_sig["proof"]["proofValue"]
    bad_sig["proof"]["proofValue"] = pv[:-1] + ("A" if pv[-1] != "A" else "B")
    assert verify_proof(bad_sig, op.public_key()) is False

    # Invalid Base58 char ('0')
    bad_b58 = copy.deepcopy(secured)
    bad_b58["proof"]["proofValue"] = "z" + ("0" * 86)
    assert verify_proof(bad_b58, op.public_key()) is False

    # Missing 'z' multibase prefix
    no_z = copy.deepcopy(secured)
    no_z["proof"]["proofValue"] = pv[1:]
    assert verify_proof(no_z, op.public_key()) is False

    # Wrong signature length (63 bytes)
    short_sig = copy.deepcopy(secured)
    short_sig["proof"]["proofValue"] = multibase_encode_b58btc(b"\x01" * 63)
    assert verify_proof(short_sig, op.public_key()) is False

    # Reordered @context -> context-injection defense rejects
    reordered_ctx = copy.deepcopy(secured)
    reordered_ctx["@context"] = list(reversed(doc["@context"]))
    assert verify_proof(reordered_ctx, op.public_key()) is False

    # Dropped @context -> rejects
    dropped_ctx = copy.deepcopy(secured)
    del dropped_ctx["@context"]
    assert verify_proof(dropped_ctx, op.public_key()) is False
