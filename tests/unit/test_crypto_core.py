"""Stage E1 crypto core tests: TEST-30, TEST-40, C2SP v1.1.0, W3C eddsa-jcs-2022, DM-12."""

from __future__ import annotations

import base64
import copy
import hashlib
import struct
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from packages.btl_contracts.errors import SignerPolicyError
from packages.btl_crypto.c2sp_witness import (
    compute_c2sp_key_id,
    format_cosignature_body,
    parse_cosignature_line,
    sign_cosignature,
    sign_inclusion_receipt,
    validate_checkpoint_for_witness,
    verify_cosignature_line,
    verify_inclusion_receipt,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import (
    canonicalize,
    hash_event_canonical,
    sign_envelope_role,
    signing_payload,
    verify_envelope_signatures,
)
from packages.btl_crypto.commitment import (
    assert_unique_nonces,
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
    ProofBundleError,
    SignatureVerificationError,
)
from packages.btl_crypto.merkle import MerkleTree
from packages.btl_crypto.vc_eddsa_jcs import (
    assemble_proof_bundle,
    base58btc_decode,
    base58btc_encode,
    create_proof,
    verify_proof,
)


def _raw_pub_b64(priv: Ed25519PrivateKey) -> str:
    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def _raw_pub_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _make_dispute_envelope(holder_pub_b64: str) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": "evt-disp-0001",
        "source": "urn:btl:holder:ephemeral",
        "type": "gov.record.dispute.raised",
        "subject": "ref:disp-0001",
        "time": "2026-12-29T10:00:00Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "holder-ephemeral",
            "decision_time": "2026-12-29T09:59:00Z",
            "submission_time": "2026-12-29T10:00:00Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-01",
            "target_event_id": "evt-cert-0001",
            "dispute_id": "disp-0001",
            "dispute_commitment": "sha256:" + "ab" * 32,
            "reason_code": "WRONG_DATA",
            "holder_pubkey_b64": holder_pub_b64,
        },
        "signatures": [],
    }


def _make_cert_issued_envelope(commitment: str) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": "evt-cert-0001",
        "source": "urn:btl:dept:tb1-rev",
        "type": "gov.record.issued",
        "subject": "ref:cert-0001",
        "time": "2026-12-29T09:00:00Z",
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "tb1-rev",
            "decision_time": "2026-12-29T08:55:00Z",
            "submission_time": "2026-12-29T09:00:00Z",
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-01",
            "record_type": "income_certificate",
            "record_commitment": commitment,
            "record_version": 1,
            "previous_event_id": None,
        },
        "signatures": [],
    }


# --- TEST-40: RFC 8785 JCS parity & wrong holder key (HTTP 401) ---
def test_test40_rfc8785_key_reorder_parity_and_no_mutation() -> None:
    """TEST-40a: Key-reordered JSON envelopes produce identical JCS bytes and SHA-256."""
    holder_priv = Ed25519PrivateKey.generate()
    env_a = _make_dispute_envelope(_raw_pub_b64(holder_priv))
    env_a["signatures"] = [sign_envelope_role(env_a, "holder", "holder-key-01", holder_priv)]

    # Reverse key ordering at root and nested data levels
    env_b: dict[str, Any] = {
        k: (
            {dk: env_a["data"][dk] for dk in reversed(list(env_a["data"].keys()))}
            if k == "data"
            else env_a[k]
        )
        for k in reversed(list(env_a.keys()))
    }

    snapshot = copy.deepcopy(env_a)
    assert signing_payload(env_a) == signing_payload(env_b)
    assert env_a == snapshot  # signing_payload never mutates input
    assert canonicalize(env_a) == canonicalize(env_b)
    assert hash_event_canonical(env_a) == hash_event_canonical(env_b)


def test_test40_wrong_ephemeral_holder_key_fails_with_401() -> None:
    """TEST-40b: Wrong/ephemeral holder key fails gov.record.dispute.raised with HTTP 401."""
    registered_holder = Ed25519PrivateKey.generate()
    attacker_holder = Ed25519PrivateKey.generate()
    env = _make_dispute_envelope(_raw_pub_b64(registered_holder))
    env["signatures"] = [
        sign_envelope_role(env, "holder", "holder-eph-01", attacker_holder)
    ]

    with pytest.raises(SignatureVerificationError) as exc_info:
        verify_envelope_signatures(
            env, lambda _key_id: registered_holder.public_key()
        )
    assert exc_info.value.http_status == 401

    # Also verify valid ephemeral signature passes when key matches holder_pubkey_b64
    env_ok = _make_dispute_envelope(_raw_pub_b64(registered_holder))
    env_ok["signatures"] = [
        sign_envelope_role(env_ok, "holder", "holder-eph-01", registered_holder)
    ]
    policy = verify_envelope_signatures(
        env_ok, lambda _key_id: registered_holder.public_key()
    )
    assert policy.required_count == 1

    # Mismatched data.holder_pubkey_b64 vs resolved signing key must also fail 401
    with pytest.raises(SignatureVerificationError) as exc_info_mismatch:
        verify_envelope_signatures(
            env_ok, lambda _key_id: attacker_holder.public_key()
        )
    assert exc_info_mismatch.value.http_status == 401


def test_canonicalize_rejects_floats_and_non_str_keys() -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize({"amount": 1.5})
    with pytest.raises(CanonicalizationError):
        canonicalize({"nan": float("nan")})
    with pytest.raises(CanonicalizationError):
        canonicalize({1: "int-key"})  # type: ignore[dict-item]
    with pytest.raises(CanonicalizationError):
        canonicalize({"big": 2**53})


def test_dual_key_envelope_verification_and_same_key_rejection() -> None:
    prep = Ed25519PrivateKey.generate()
    appr = Ed25519PrivateKey.generate()
    keys = {
        "prep-key-01": prep.public_key(),
        "appr-key-01": appr.public_key(),
    }
    env = _make_cert_issued_envelope("sha256:" + "11" * 32)
    env["signatures"] = [
        sign_envelope_role(env, "preparer", "prep-key-01", prep),
        sign_envelope_role(env, "approver", "appr-key-01", appr),
    ]
    policy = verify_envelope_signatures(env, lambda kid: keys.get(kid))
    assert policy.is_sensitive_dual_key is True

    # Same key reused under two roles must fail policy (TEST-09)
    env_dup = _make_cert_issued_envelope("sha256:" + "11" * 32)
    env_dup["signatures"] = [
        sign_envelope_role(env_dup, "preparer", "prep-key-01", prep),
        sign_envelope_role(env_dup, "approver", "prep-key-01", prep),
    ]
    with pytest.raises(SignerPolicyError) as exc_info:
        verify_envelope_signatures(env_dup, lambda kid: keys.get(kid))
    assert exc_info.value.code == "DUPLICATE_SIGNER_KEY"


# --- TEST-30: BTL:v1 salted commitment & HMAC uniqueness tag ---
def test_test30_bruteforce_10000_candidates_without_nonce_yields_zero_matches() -> None:
    """TEST-30: 10,000 realistic synthetic doc candidates fail to match C without nonce N."""
    target_doc = {
        "doc_type": "income_certificate",
        "district": "MH-PUN",
        "fy": "2025-26",
        "income_band_inr": 420000,
        "seq": 4242,
    }
    nonce = generate_nonce()
    assert len(nonce) == 32
    commitment = compute_commitment(target_doc, nonce)
    assert commitment.startswith("sha256:")
    assert len(commitment) == 71

    # Attacker tries 10,000 candidate documents with fixed zero/empty guess (no real N)
    fake_nonce = b"\x00" * 32
    matches = 0
    for i in range(10_000):
        candidate = {
            "doc_type": "income_certificate" if i < 5000 else "caste_certificate",
            "district": "MH-PUN",
            "fy": "2025-26",
            "income_band_inr": (i % 100) * 10000,
            "seq": i,
        }
        if verify_commitment(candidate, fake_nonce, commitment):
            matches += 1
        # Also test raw SHA-256 without BTL:v1 / nonce
        raw_digest = "sha256:" + hashlib.sha256(canonicalize(candidate)).hexdigest()
        if raw_digest == commitment:
            matches += 1
    assert matches == 0

    # Exact nonce N verifies True; wrong nonce returns False
    assert verify_commitment(target_doc, nonce, commitment)
    assert not verify_commitment(target_doc, generate_nonce(), commitment)

    # Reusing nonce N must fail uniqueness helper
    assert_unique_nonces([nonce, generate_nonce()])
    with pytest.raises(CommitmentError) as exc_info:
        assert_unique_nonces([nonce, nonce])
    assert nonce.hex() not in str(exc_info.value)


def test_commitment_and_hmac_uniqueness_tag_validation() -> None:
    # Bad nonce length rejected without leaking nonce value
    short_nonce = b"secret-short"
    with pytest.raises(CommitmentError) as exc_info:
        compute_commitment(b"raw-pdf", short_nonce)
    assert "secret-short" not in str(exc_info.value)

    # Deterministic NFC + strip + casefold normalization
    secret = b"synthetic-dept-hmac-secret-32b!!"
    tag_a = compute_uniqueness_tag(secret, "  MH-Khasra-01\u00e9 ")
    tag_b = compute_uniqueness_tag(secret, "mh-khasra-01e\u0301")
    assert tag_a.startswith("hmac-sha256:")
    assert tag_a == tag_b
    assert normalize_uniqueness_key("  A ") == "a"

    with pytest.raises(CommitmentError):
        compute_uniqueness_tag(b"", "MH-1")
    with pytest.raises(CommitmentError):
        compute_uniqueness_tag(secret, "   ")


# --- C2SP tlog-cosignature v1.1.0 + Receipt ---
def test_c2sp_v110_cosignature_tamper_and_quorum() -> None:
    w1 = Ed25519PrivateKey.generate()
    w2 = Ed25519PrivateKey.generate()
    w3 = Ed25519PrivateKey.generate()
    pinned = {
        "wit-1.btl.local": _raw_pub_bytes(w1),
        "wit-2.btl.local": _raw_pub_bytes(w2),
        "wit-3.btl.local": _raw_pub_bytes(w3),
    }
    origin = "btl.demo/log-v1"
    tree_size = 7
    root_hash = hashlib.sha256(b"root-7").digest()
    ts = 1767000000
    ext = ("ext-note=synthetic",)

    body = format_cosignature_body(ts, origin, tree_size, root_hash, ext)
    root_b64 = base64.b64encode(root_hash).decode("ascii")
    expected_body = (
        f"cosignature/v1\ntime {ts}\n{origin}\n{tree_size}\n{root_b64}\next-note=synthetic\n"
    ).encode()
    assert body == expected_body

    line1 = sign_cosignature("wit-1.btl.local", w1, ts, origin, tree_size, root_hash, ext)
    line2 = sign_cosignature("wit-2.btl.local", w2, ts, origin, tree_size, root_hash, ext)
    assert line1.startswith("\u2014 wit-1.btl.local ")

    parsed = parse_cosignature_line(line1)
    assert parsed.key_id == compute_c2sp_key_id("wit-1.btl.local", pinned["wit-1.btl.local"])
    assert parsed.timestamp == ts

    # Valid verification at exact 300s skew boundary; rejected at 301s
    verify_cosignature_line(
        line1,
        "wit-1.btl.local",
        pinned["wit-1.btl.local"],
        ts,
        origin,
        tree_size,
        root_hash,
        ext,
        witness_now_sec=ts + 300,
    )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1,
            "wit-1.btl.local",
            pinned["wit-1.btl.local"],
            ts,
            origin,
            tree_size,
            root_hash,
            ext,
            witness_now_sec=ts + 301,
        )

    # Tamper tests: origin, tree_size, root_hash, time, extension line, key_id, struct timestamp
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts, "other/origin", tree_size, root_hash, ext,
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts, origin, tree_size + 1, root_hash, ext,
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts, origin, tree_size, hashlib.sha256(b"bad").digest(), ext,
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts + 1, origin, tree_size, root_hash, ext,
        )
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts, origin, tree_size, root_hash, ("ext-note=tampered",),
        )
    # Wrong key_id / wrong pubkey
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            line1, "wit-1.btl.local", pinned["wit-2.btl.local"],
            ts, origin, tree_size, root_hash, ext,
        )
    # Mismatch between body time and struct timestamp
    raw_sig = w1.sign(format_cosignature_body(ts, origin, tree_size, root_hash, ext))
    bad_ts_blob = parsed.key_id + struct.pack(">Q", ts + 5) + raw_sig
    bad_ts_line = f"\u2014 wit-1.btl.local {base64.b64encode(bad_ts_blob).decode('ascii')}"
    with pytest.raises(CosignatureError):
        verify_cosignature_line(
            bad_ts_line, "wit-1.btl.local", pinned["wit-1.btl.local"],
            ts, origin, tree_size, root_hash, ext,
        )

    # Duplicate cosig from same witness counts as 1, NOT 2
    with pytest.raises(CosignatureError):
        verify_witness_quorum(
            [line1, line1], pinned, origin, tree_size, root_hash, ext,
            expected_body_time=ts, min_quorum=2,
        )
    valid_names = verify_witness_quorum(
        [line1, line2], pinned, origin, tree_size, root_hash, ext,
        expected_body_time=ts, min_quorum=2,
    )
    assert set(valid_names) == {"wit-1.btl.local", "wit-2.btl.local"}

    # Formatting rejects newlines in origin and negative timestamps
    with pytest.raises(CosignatureError):
        format_cosignature_body(-1, origin, tree_size, root_hash)
    with pytest.raises(CosignatureError):
        format_cosignature_body(ts, "bad\norigin", tree_size, root_hash)


def test_witness_checkpoint_validation_monotonic_consistency_and_skew() -> None:
    tree = MerkleTree()
    for i in range(4):
        tree.append(f"item-{i}".encode())
    old_root = tree.root()
    for i in range(4, 7):
        tree.append(f"item-{i}".encode())
    new_root = tree.root()
    cproof = tree.consistency_proof(4, 7)

    validate_checkpoint_for_witness(
        prev_tree_size=4,
        prev_root=old_root,
        new_tree_size=7,
        new_root=new_root,
        consistency_path=cproof,
        checkpoint_ts=1767000000,
        witness_now_sec=1767000300,
    )
    # Non-monotonic rollback rejected
    with pytest.raises(CosignatureError):
        validate_checkpoint_for_witness(
            prev_tree_size=7,
            prev_root=new_root,
            new_tree_size=4,
            new_root=old_root,
            consistency_path=[],
            checkpoint_ts=1767000000,
            witness_now_sec=1767000000,
        )
    # Clock skew > 300s rejected
    with pytest.raises(CosignatureError):
        validate_checkpoint_for_witness(
            prev_tree_size=4,
            prev_root=old_root,
            new_tree_size=7,
            new_root=new_root,
            consistency_path=cproof,
            checkpoint_ts=1767000000,
            witness_now_sec=1767000301,
        )


def test_signed_inclusion_receipt_roundtrip_and_tamper() -> None:
    op = Ed25519PrivateKey.generate()
    receipt = sign_inclusion_receipt(
        log_id="btl.demo/log-v1",
        event_id="evt-cert-0001",
        event_hash_sha256="sha256:" + "cd" * 32,
        accepted_at_utc="2026-12-29T10:00:00Z",
        operator_key_id="tb2-op-01",
        operator_private_key=op,
    )
    assert receipt["inclusion_deadline_utc"] == "2026-12-29T10:01:00Z"
    assert verify_inclusion_receipt(receipt, op.public_key())

    tampered = dict(receipt)
    tampered["event_id"] = "evt-cert-9999"
    assert not verify_inclusion_receipt(tampered, op.public_key())


# --- W3C VC 2.0 eddsa-jcs-2022 & DM-12 Proof Bundle ---
def test_base58btc_roundtrip_and_invalid_chars() -> None:
    for sample in [b"", b"\x00", b"\x00\x00abc", bytes(range(64))]:
        enc = base58btc_encode(sample)
        assert base58btc_decode(enc) == sample
    with pytest.raises(ValueError):
        base58btc_decode("0OIl")


def test_w3c_eddsa_jcs_2022_roundtrip_tamper_and_context_injection() -> None:
    issuer = Ed25519PrivateKey.generate()
    doc: dict[str, Any] = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://btl.demo/contexts/v1",
        ],
        "id": "urn:btl:vc:0001",
        "type": ["VerifiableCredential", "BtlProofCredential"],
        "issuer": "did:key:btl-demo-tb2",
        "credentialSubject": {"record_commitment": "sha256:" + "ef" * 32},
    }
    opts = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "did:key:btl-demo-tb2#key-1",
        "proofPurpose": "assertionMethod",
        "created": "2026-12-29T10:00:00Z",
    }
    secured = create_proof(doc, opts, issuer)
    assert secured["proof"]["proofValue"].startswith("z")
    assert secured["proof"]["@context"] == doc["@context"]
    assert verify_proof(secured, issuer.public_key())

    # Flipped proofValue character fails
    flipped = copy.deepcopy(secured)
    pv = flipped["proof"]["proofValue"]
    flipped["proof"]["proofValue"] = pv[:-1] + ("1" if pv[-1] != "1" else "2")
    assert not verify_proof(flipped, issuer.public_key())

    # Context injection mismatch (reordered / substituted @context) fails
    ctx_attack = copy.deepcopy(secured)
    ctx_attack["@context"] = [
        "https://attacker.example/evil",
        "https://btl.demo/contexts/v1",
    ]
    assert not verify_proof(ctx_attack, issuer.public_key())


def test_assemble_dm12_proof_bundle_fails_closed_when_incomplete() -> None:
    prep = Ed25519PrivateKey.generate()
    appr = Ed25519PrivateKey.generate()
    op = Ed25519PrivateKey.generate()
    w1 = Ed25519PrivateKey.generate()
    w2 = Ed25519PrivateKey.generate()
    pinned = {
        "wit-1.btl.local": _raw_pub_bytes(w1),
        "wit-2.btl.local": _raw_pub_bytes(w2),
    }

    record_doc = {"record_type": "income_certificate", "band": "B2"}
    nonce = generate_nonce()
    commitment = compute_commitment(record_doc, nonce)
    env = _make_cert_issued_envelope(commitment)
    env["signatures"] = [
        sign_envelope_role(env, "preparer", "prep-key-01", prep),
        sign_envelope_role(env, "approver", "appr-key-01", appr),
    ]

    tree = MerkleTree()
    leaf_bytes = canonicalize(env)
    leaf_idx = tree.append(leaf_bytes)
    root = tree.root()
    inc_proof = tree.inclusion_proof(leaf_idx)
    origin = "btl.demo/log-v1"
    ts = 1767000000

    c1 = sign_cosignature("wit-1.btl.local", w1, ts, origin, tree.size, root)
    c2 = sign_cosignature("wit-2.btl.local", w2, ts, origin, tree.size, root)

    # <2 witness cosigs must fail closed!
    with pytest.raises(ProofBundleError):
        assemble_proof_bundle(
            origin=origin,
            event=env,
            nonce=nonce,
            record_doc=record_doc,
            leaf_index=leaf_idx,
            tree_size=tree.size,
            root_hash=root,
            inclusion_proof=inc_proof,
            checkpoint_ts=ts,
            witness_cosigs=[c1],
            pinned_witnesses=pinned,
            operator_signing_key=op,
            operator_key_id="tb2-op-01",
            created_utc="2026-12-29T10:00:00Z",
        )

    # Complete bundle with 2 distinct valid cosigs succeeds and verifies W3C proof
    bundle = assemble_proof_bundle(
        origin=origin,
        event=env,
        nonce=nonce,
        record_doc=record_doc,
        leaf_index=leaf_idx,
        tree_size=tree.size,
        root_hash=root,
        inclusion_proof=inc_proof,
        checkpoint_ts=ts,
        witness_cosigs=[c1, c2],
        pinned_witnesses=pinned,
        operator_signing_key=op,
        operator_key_id="tb2-op-01",
        created_utc="2026-12-29T10:00:00Z",
    )
    assert bundle["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    assert verify_proof(bundle, op.public_key())
    assert len(bundle["checkpoint"]["witness_cosignatures"]) == 2
