"""W3C VC 2.0 DataIntegrityProof (eddsa-jcs-2022) and DM-12 proof bundle assembly.

Pure offline primitives aligned with P3-D05 §1, ADR-02, and ADR-10:
- RFC 8785 JCS transformation of unsecured document and proof configuration
- ``hashData = SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecured_doc))``
- Context-injection defense: clones ``@context`` into proof; verifies exact prefix match
- Pure-Python ``base58-btc`` Multibase (``'z'`` prefix) for 64-byte Ed25519 signatures
- ``assemble_proof_bundle`` fails closed if commitment, inclusion, or >=2 witnesses fail
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Mapping, Sequence
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from packages.btl_common.constants import ED25519_SIGNATURE_LEN, NONCE_BYTE_LEN
from packages.btl_crypto.c2sp_witness import verify_witness_quorum
from packages.btl_crypto.canonical import canonicalize, decode_ed25519_public_key
from packages.btl_crypto.commitment import verify_commitment
from packages.btl_crypto.errors import (
    CanonicalizationError,
    CommitmentError,
    CosignatureError,
    DataIntegrityProofError,
    ProofBundleError,
    SignatureVerificationError,
)
from packages.btl_crypto.merkle import HASH_LEN, verify_inclusion_proof

_B58_ALPHABET: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP: Final[dict[str, int]] = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_REQUIRED_PROOF_TYPE: Final[str] = "DataIntegrityProof"
_REQUIRED_CRYPTOSUITE: Final[str] = "eddsa-jcs-2022"
_COMMITMENT_FIELD_NAMES: Final[tuple[str, ...]] = (
    "record_commitment",
    "deed_commitment",
    "notice_commitment",
    "service_proof_commitment",
    "order_commitment",
    "ror_commitment",
    "case_commitment",
    "response_commitment",
    "decision_commitment",
    "dispute_commitment",
)


def base58btc_encode(data: bytes) -> str:
    """Encode raw bytes using the Bitcoin Base58 alphabet."""
    if not isinstance(data, bytes):
        raise ValueError("Input to base58btc_encode must be bytes.")
    if not data:
        return ""
    leading_zeros = 0
    for byte in data:
        if byte == 0:
            leading_zeros += 1
        else:
            break
    value = int.from_bytes(data, "big")
    chars: list[str] = []
    while value > 0:
        value, rem = divmod(value, 58)
        chars.append(_B58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58btc_decode(text: str) -> bytes:
    """Decode a Bitcoin Base58 string, rejecting any invalid character."""
    if not isinstance(text, str):
        raise ValueError("Input to base58btc_decode must be a string.")
    if not text:
        return b""
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    value = 0
    for ch in text:
        digit = _B58_MAP.get(ch)
        if digit is None:
            raise ValueError("Invalid character in base58-btc string.")
        value = value * 58 + digit
    if value == 0:
        return b"\x00" * leading_zeros
    byte_len = (value.bit_length() + 7) // 8
    return (b"\x00" * leading_zeros) + value.to_bytes(byte_len, "big")


def multibase_encode_b58btc(data: bytes) -> str:
    """Encode raw bytes as Multibase ``base58-btc`` (leading ``'z'``)."""
    return "z" + base58btc_encode(data)


def multibase_decode_b58btc(value: str) -> bytes:
    """Decode Multibase ``base58-btc`` string (requires leading ``'z'``)."""
    if not isinstance(value, str) or len(value) < 2 or not value.startswith("z"):
        raise DataIntegrityProofError(
            code="INVALID_MULTIBASE",
            message="proofValue must use base58-btc Multibase ('z' prefix).",
        )
    try:
        return base58btc_decode(value[1:])
    except ValueError as exc:
        raise DataIntegrityProofError(
            code="INVALID_MULTIBASE",
            message="proofValue contains invalid base58-btc characters.",
        ) from exc


def _as_context_list(ctx: Any) -> list[Any]:
    if isinstance(ctx, str):
        return [ctx]
    if isinstance(ctx, list):
        return ctx
    raise DataIntegrityProofError(
        code="INVALID_CONTEXT",
        message="@context must be a string or list.",
    )


def _compute_hash_data(proof_config: Mapping[str, Any], unsecured_doc: Mapping[str, Any]) -> bytes:
    config_hash = hashlib.sha256(canonicalize(proof_config)).digest()
    doc_hash = hashlib.sha256(canonicalize(unsecured_doc)).digest()
    return config_hash + doc_hash


def create_proof(
    unsecured_doc: Mapping[str, Any],
    options: Mapping[str, Any],
    signing_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Create a W3C VC 2.0 ``DataIntegrityProof`` (``eddsa-jcs-2022``) without mutating inputs."""
    if not isinstance(unsecured_doc, Mapping) or not isinstance(options, Mapping):
        raise DataIntegrityProofError(
            code="INVALID_PROOF_INPUT",
            message="Document and proof options must be JSON objects.",
        )
    if (
        options.get("type") != _REQUIRED_PROOF_TYPE
        or options.get("cryptosuite") != _REQUIRED_CRYPTOSUITE
    ):
        raise DataIntegrityProofError(
            code="UNSUPPORTED_CRYPTOSUITE",
            message="Only DataIntegrityProof with cryptosuite eddsa-jcs-2022 is supported.",
        )
    if not isinstance(options.get("verificationMethod"), str) or not options["verificationMethod"]:
        raise DataIntegrityProofError(
            code="MISSING_VERIFICATION_METHOD",
            message="Proof options require non-empty verificationMethod.",
        )
    if not isinstance(options.get("proofPurpose"), str) or not options["proofPurpose"]:
        raise DataIntegrityProofError(
            code="MISSING_PROOF_PURPOSE",
            message="Proof options require non-empty proofPurpose.",
        )

    doc_copy: dict[str, Any] = copy.deepcopy(dict(unsecured_doc))
    if "proof" in doc_copy:
        raise DataIntegrityProofError(
            code="PROOF_ALREADY_PRESENT",
            message="Unsecured document must not already contain a proof object.",
        )
    proof_config: dict[str, Any] = copy.deepcopy(dict(options))
    proof_config.pop("proofValue", None)

    if "@context" in doc_copy:
        proof_config["@context"] = copy.deepcopy(doc_copy["@context"])

    hash_data = _compute_hash_data(proof_config, doc_copy)
    raw_sig = signing_key.sign(hash_data)
    proof = {
        **proof_config,
        "proofValue": multibase_encode_b58btc(raw_sig),
    }
    return {**doc_copy, "proof": proof}


def verify_proof(
    secured_doc: Mapping[str, Any],
    public_key: Ed25519PublicKey | bytes | str,
) -> bool:
    """Verify a W3C VC 2.0 ``DataIntegrityProof`` (``eddsa-jcs-2022``).

    Enforces W3C context-injection protection: if ``@context`` is present on
    ``secured_doc`` or ``proof``, ``secured_doc["@context"]`` must begin with all
    elements of ``proof["@context"]`` in the exact same order.
    """
    if not isinstance(secured_doc, Mapping):
        return False
    proof = secured_doc.get("proof")
    if not isinstance(proof, Mapping):
        return False
    if (
        proof.get("type") != _REQUIRED_PROOF_TYPE
        or proof.get("cryptosuite") != _REQUIRED_CRYPTOSUITE
    ):
        return False
    proof_value = proof.get("proofValue")
    if not isinstance(proof_value, str):
        return False

    try:
        # Context-injection defense per W3C VC-DI-EdDSA (eddsa-jcs-2022)
        doc_has_ctx = "@context" in secured_doc
        proof_has_ctx = "@context" in proof
        if doc_has_ctx != proof_has_ctx:
            return False
        if doc_has_ctx and proof_has_ctx:
            doc_ctx = _as_context_list(secured_doc["@context"])
            proof_ctx = _as_context_list(proof["@context"])
            if len(doc_ctx) < len(proof_ctx):
                return False
            if doc_ctx[: len(proof_ctx)] != proof_ctx:
                return False

        sig_bytes = multibase_decode_b58btc(proof_value)
        if len(sig_bytes) != ED25519_SIGNATURE_LEN:
            return False

        unsecured_doc = {k: v for k, v in secured_doc.items() if k != "proof"}
        proof_config = {k: v for k, v in proof.items() if k != "proofValue"}
        hash_data = _compute_hash_data(proof_config, unsecured_doc)
        pubkey = decode_ed25519_public_key(public_key)
        pubkey.verify(sig_bytes, hash_data)
    except (
        DataIntegrityProofError,
        CanonicalizationError,
        SignatureVerificationError,
        InvalidSignature,
    ):
        return False
    return True


def _extract_commitment(event: Mapping[str, Any]) -> str:
    data = event.get("data")
    if not isinstance(data, Mapping):
        raise ProofBundleError(
            code="EVENT_DATA_MISSING",
            message="Event missing data object for commitment check.",
        )
    for field_name in _COMMITMENT_FIELD_NAMES:
        value = data.get(field_name)
        if isinstance(value, str):
            return value
    raise ProofBundleError(
        code="EVENT_COMMITMENT_MISSING",
        message="Event data does not contain a verifiable commitment field.",
    )


def assemble_proof_bundle(
    *,
    origin: str,
    event: Mapping[str, Any],
    nonce: bytes,
    record_doc: bytes | Mapping[str, Any] | Sequence[Any],
    leaf_index: int,
    tree_size: int,
    root_hash: bytes,
    inclusion_proof: Sequence[bytes],
    checkpoint_ts: int,
    witness_cosigs: Sequence[str],
    pinned_witnesses: Mapping[str, Ed25519PublicKey | bytes],
    operator_signing_key: Ed25519PrivateKey,
    operator_key_id: str,
    created_utc: str,
    extension_lines: Sequence[str] = (),
    holder_pubkey_b64: str | None = None,
    min_witness_quorum: int = 2,
) -> dict[str, Any]:
    """Assemble and sign a portable DM-12 W3C VC 2.0 proof bundle (fail-closed).

    Refuses to export unless:
    1. ``nonce`` is 32 bytes and reproduces the event's BTL:v1 commitment over ``record_doc``
    2. RFC 9162 inclusion proof verifies for ``canonicalize(event)`` against ``root_hash``
    3. At least ``min_witness_quorum`` (default 2) distinct pinned witnesses cosigned
    """
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_BYTE_LEN:
        raise ProofBundleError(
            code="INVALID_NONCE",
            message="Bundle requires a 32-byte nonce N.",
        )
    if not isinstance(root_hash, bytes) or len(root_hash) != HASH_LEN:
        raise ProofBundleError(
            code="INVALID_ROOT_HASH",
            message="Checkpoint root_hash must be 32 bytes.",
        )

    expected_commitment = _extract_commitment(event)
    try:
        commitment_ok = verify_commitment(record_doc, nonce, expected_commitment)
    except (CommitmentError, CanonicalizationError) as exc:
        raise ProofBundleError(
            code="COMMITMENT_CHECK_FAILED",
            message="Record commitment validation failed.",
        ) from exc
    if not commitment_ok:
        raise ProofBundleError(
            code="COMMITMENT_MISMATCH",
            message="Record document and nonce do not match event commitment.",
        )

    leaf_bytes = canonicalize(event)
    if not verify_inclusion_proof(leaf_bytes, leaf_index, tree_size, inclusion_proof, root_hash):
        raise ProofBundleError(
            code="INCLUSION_PROOF_INVALID",
            message="RFC 9162 inclusion proof failed verification.",
        )

    try:
        verified_witnesses = verify_witness_quorum(
            witness_cosigs,
            pinned_witnesses,
            origin,
            tree_size,
            root_hash,
            extension_lines,
            expected_body_time=checkpoint_ts,
            min_quorum=min_witness_quorum,
        )
    except CosignatureError as exc:
        raise ProofBundleError(
            code="WITNESS_QUORUM_NOT_MET",
            message="Bundle requires at least 2 distinct valid witness cosignatures.",
        ) from exc

    data = event["data"]
    bundle_doc: dict[str, Any] = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://btl.demo/contexts/v1",
        ],
        "id": f"urn:btl:bundle:{event['id']}",
        "type": ["VerifiableCredential", "BtlProofBundle"],
        "issuer": f"urn:btl:operator:{operator_key_id}",
        "bundle_version": "1.0",
        "coverage_start_date": data["coverage_start_date"],
        "submission_class": data["submission_class"],
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "event": copy.deepcopy(dict(event)),
        "leaf_index": leaf_index,
        "inclusion_proof_b64": [base64.b64encode(h).decode("ascii") for h in inclusion_proof],
        "checkpoint": {
            "origin": origin,
            "tree_size": tree_size,
            "root_hash_b64": base64.b64encode(root_hash).decode("ascii"),
            "timestamp": checkpoint_ts,
            "extension_lines": list(extension_lines),
            "witness_cosignatures": list(witness_cosigs),
            "verified_witness_count": len(verified_witnesses),
        },
    }
    if holder_pubkey_b64 is not None:
        bundle_doc["holder_pubkey_b64"] = holder_pubkey_b64

    proof_options = {
        "type": _REQUIRED_PROOF_TYPE,
        "cryptosuite": _REQUIRED_CRYPTOSUITE,
        "verificationMethod": f"urn:btl:operator:{operator_key_id}#{operator_key_id}",
        "proofPurpose": "assertionMethod",
        "created": created_utc,
    }
    return create_proof(bundle_doc, proof_options, operator_signing_key)
