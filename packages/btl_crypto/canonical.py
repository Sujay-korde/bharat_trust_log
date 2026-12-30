"""RFC 8785 JSON Canonicalization Scheme (JCS) and Ed25519 envelope signing.

Pure, side-effect-free primitives aligned with P3-D03 §3, P3-D05 §1, ADR-01,
TEST-09, and TEST-40. Never mutates caller input dictionaries.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from packages.btl_common.constants import ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN
from packages.btl_contracts.signer_policy import SignerPolicy, validate_signer_policy
from packages.btl_crypto.errors import CanonicalizationError, SignatureVerificationError

_MAX_SAFE_INT: Final[int] = (1 << 53) - 1
_MIN_SAFE_INT: Final[int] = -_MAX_SAFE_INT


@dataclass(frozen=True, slots=True)
class _ParsedSignature:
    role: str
    key_id: str
    alg: str
    sig_bytes: bytes


KeyResolver = Callable[[str], Ed25519PublicKey | bytes | str | None]


def _validate_jcs_value(value: Any) -> None:
    """Recursively enforce BTL's strict no-float, str-key, safe-int JCS subset."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, float):
        raise CanonicalizationError(
            code="FLOAT_NOT_ALLOWED",
            message="Floating-point numbers are rejected under BTL JCS policy.",
        )
    if isinstance(value, int):
        if value < _MIN_SAFE_INT or value > _MAX_SAFE_INT:
            raise CanonicalizationError(
                code="INTEGER_OUT_OF_RANGE",
                message="Integer exceeds IEEE-754 safe precision range.",
            )
        return
    if isinstance(value, str):
        return
    if isinstance(value, list):
        for item in value:
            _validate_jcs_value(item)
        return
    if isinstance(value, tuple):
        raise CanonicalizationError(
            code="UNSUPPORTED_TYPE",
            message="Tuples are not valid JSON arrays; use lists.",
        )
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    code="NON_STRING_KEY",
                    message="Object keys must be strings.",
                )
            _validate_jcs_value(item)
        return
    raise CanonicalizationError(
        code="UNSUPPORTED_TYPE",
        message="Unsupported value type for RFC 8785 canonicalization.",
    )


def _normalize_for_jcs(value: Any) -> Any:
    """Convert Mapping/Sequence read-only containers into plain dict/list without mutating."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    code="NON_STRING_KEY",
                    message="Object keys must be strings.",
                )
            out[key] = _normalize_for_jcs(item)
        return out
    if isinstance(value, list):
        return [_normalize_for_jcs(item) for item in value]
    return value


def canonicalize(obj: Any) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes for a strict JSON value.

    Rejects floats, NaN/Infinity, out-of-range integers, non-str dict keys,
    tuples, and unsupported Python types with ``CanonicalizationError``.
    """
    normalized = _normalize_for_jcs(obj)
    _validate_jcs_value(normalized)
    try:
        return rfc8785.dumps(normalized)
    except rfc8785.CanonicalizationError as exc:
        raise CanonicalizationError(
            code="CANONICALIZATION_ERROR",
            message="Value failed RFC 8785 JCS canonicalization.",
        ) from exc


def signing_payload(envelope_dict: Mapping[str, Any]) -> bytes:
    """Canonicalize an event envelope with ``"signatures"`` removed (non-mutating)."""
    if not isinstance(envelope_dict, Mapping):
        raise CanonicalizationError(
            code="INVALID_ENVELOPE",
            message="Envelope must be a JSON object.",
        )
    stripped = {key: value for key, value in envelope_dict.items() if key != "signatures"}
    return canonicalize(stripped)


def hash_event_canonical(envelope_dict: Mapping[str, Any]) -> bytes:
    """Return the 32-byte SHA-256 digest of the canonical envelope (including signatures)."""
    return hashlib.sha256(canonicalize(envelope_dict)).digest()


def _strict_b64decode(value: str, expected_len: int, error_code: str, label: str) -> bytes:
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise SignatureVerificationError(code=error_code, message=f"Invalid {label} encoding.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise SignatureVerificationError(
            code=error_code, message=f"Invalid {label} base64 encoding."
        ) from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise SignatureVerificationError(
            code=error_code, message=f"Non-canonical {label} base64 encoding."
        )
    if len(decoded) != expected_len:
        raise SignatureVerificationError(
            code=error_code, message=f"Invalid {label} byte length."
        )
    return decoded


def decode_ed25519_public_key(key: Ed25519PublicKey | bytes | str) -> Ed25519PublicKey:
    """Normalize an Ed25519 public key object, raw 32 bytes, or canonical base64 string."""
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, str):
        raw = _strict_b64decode(key, ED25519_PUBLIC_KEY_LEN, "INVALID_PUBLIC_KEY", "public key")
    elif isinstance(key, bytes):
        if len(key) != ED25519_PUBLIC_KEY_LEN:
            raise SignatureVerificationError(
                code="INVALID_PUBLIC_KEY",
                message="Ed25519 public key must be exactly 32 bytes.",
            )
        raw = key
    else:
        raise SignatureVerificationError(
            code="INVALID_PUBLIC_KEY",
            message="Unsupported public key representation.",
        )
    return Ed25519PublicKey.from_public_bytes(raw)


def public_key_raw_bytes(key: Ed25519PublicKey) -> bytes:
    """Extract raw 32-byte Ed25519 public key material."""
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def decode_ed25519_signature(sig: bytes | str) -> bytes:
    """Decode a canonical base64 or raw 64-byte Ed25519 signature."""
    if isinstance(sig, str):
        return _strict_b64decode(sig, ED25519_SIGNATURE_LEN, "INVALID_SIGNATURE", "signature")
    if isinstance(sig, bytes) and len(sig) == ED25519_SIGNATURE_LEN:
        return sig
    raise SignatureVerificationError(
        code="INVALID_SIGNATURE",
        message="Ed25519 signature must be exactly 64 bytes.",
    )


def sign_envelope_role(
    envelope_dict: Mapping[str, Any],
    role: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
) -> dict[str, str]:
    """Sign ``signing_payload(envelope_dict)`` for a single role using Ed25519.

    Never mutates ``envelope_dict`` or leaks private key material.
    """
    if not role or not key_id:
        raise SignatureVerificationError(
            code="INVALID_SIGNATURE_METADATA",
            message="Signature role and key_id must be non-empty.",
        )
    payload = signing_payload(envelope_dict)
    raw_sig = private_key.sign(payload)
    return {
        "role": role,
        "key_id": key_id,
        "alg": "Ed25519",
        "value": base64.b64encode(raw_sig).decode("ascii"),
    }


def _parse_signatures(raw_signatures: Any) -> list[_ParsedSignature]:
    if not isinstance(raw_signatures, Sequence) or isinstance(raw_signatures, (str, bytes)):
        raise SignatureVerificationError(
            code="INVALID_SIGNATURES_FIELD",
            message="Envelope signatures must be a list.",
        )
    parsed: list[_ParsedSignature] = []
    for entry in raw_signatures:
        if not isinstance(entry, Mapping):
            raise SignatureVerificationError(
                code="INVALID_SIGNATURE_ENTRY",
                message="Each signature entry must be an object.",
            )
        if set(entry.keys()) != {"role", "key_id", "alg", "value"}:
            raise SignatureVerificationError(
                code="INVALID_SIGNATURE_ENTRY",
                message="Signature entry contains missing or unexpected fields.",
            )
        role = entry["role"]
        key_id = entry["key_id"]
        alg = entry["alg"]
        value = entry["value"]
        if not isinstance(role, str) or not isinstance(key_id, str) or alg != "Ed25519":
            raise SignatureVerificationError(
                code="UNSUPPORTED_SIGNATURE_ALG",
                message="Only Ed25519 signatures with string role and key_id are allowed.",
            )
        sig_bytes = decode_ed25519_signature(value)
        parsed.append(_ParsedSignature(role=role, key_id=key_id, alg=alg, sig_bytes=sig_bytes))
    return parsed


def verify_envelope_signatures(
    envelope_dict: Mapping[str, Any],
    key_resolver: KeyResolver,
) -> SignerPolicy:
    """Verify signer policy and all Ed25519 signatures on a CloudEvents envelope.

    - Enforces ``EVENT_SIGNER_POLICY`` (role cardinality and distinct ``key_id``s;
      raises ``SignerPolicyError`` HTTP 422 on duplicate key or wrong role).
    - Verifies each signature over RFC 8785 canonical ``signing_payload``.
    - For ``gov.record.dispute.raised``, additionally enforces constant-time
      equality between the resolved key and ``data.holder_pubkey_b64``.
    - Raises ``SignatureVerificationError`` (HTTP 401) on unknown key, key
      mismatch, malformed signature, or failed Ed25519 verification.
    """
    if not isinstance(envelope_dict, Mapping):
        raise SignatureVerificationError(
            code="INVALID_ENVELOPE",
            message="Envelope must be a JSON object.",
        )
    event_type = envelope_dict.get("type")
    if not isinstance(event_type, str):
        raise SignatureVerificationError(
            code="MISSING_EVENT_TYPE",
            message="Envelope type must be a string.",
        )

    parsed_sigs = _parse_signatures(envelope_dict.get("signatures"))
    policy = validate_signer_policy(event_type, parsed_sigs)
    payload = signing_payload(envelope_dict)

    expected_holder_raw: bytes | None = None
    if event_type == "gov.record.dispute.raised":
        data = envelope_dict.get("data")
        if not isinstance(data, Mapping) or not isinstance(data.get("holder_pubkey_b64"), str):
            raise SignatureVerificationError(
                code="MISSING_HOLDER_KEY",
                message="Dispute event missing holder_pubkey_b64.",
            )
        expected_holder_raw = public_key_raw_bytes(
            decode_ed25519_public_key(data["holder_pubkey_b64"])
        )

    for sig in parsed_sigs:
        resolved = key_resolver(sig.key_id)
        if resolved is None:
            raise SignatureVerificationError(
                code="UNKNOWN_SIGNING_KEY",
                message="Signing key is not recognized or authorized.",
            )
        pubkey = decode_ed25519_public_key(resolved)
        if expected_holder_raw is not None and not hmac.compare_digest(
            public_key_raw_bytes(pubkey), expected_holder_raw
        ):
            raise SignatureVerificationError(
                code="HOLDER_KEY_MISMATCH",
                message="Dispute signing key does not match declared holder_pubkey_b64.",
            )
        try:
            pubkey.verify(sig.sig_bytes, payload)
        except InvalidSignature as exc:
            raise SignatureVerificationError(
                code="INVALID_ED25519_SIGNATURE",
                message="Ed25519 signature verification failed.",
            ) from exc

    return policy
