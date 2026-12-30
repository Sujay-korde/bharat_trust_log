"""BTL:v1 salted SHA-256 record commitments and HMAC-SHA256 uniqueness tags.

Pure primitives aligned with P3-D03 §2, P3-D05 §1, ADR-07, NF05, and TEST-30.
Never emits raw nonce N or HMAC secret bytes in error messages or logs.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, Final

from packages.btl_common.constants import COMMITMENT_DOMAIN_TAG, NONCE_BYTE_LEN
from packages.btl_crypto.canonical import canonicalize
from packages.btl_crypto.errors import CommitmentError

_SHA256_PREFIXED_RE: Final[re.Pattern[str]] = re.compile(r"^sha256:[0-9a-f]{64}$")


def generate_nonce() -> bytes:
    """Generate a cryptographically random 32-byte nonce N."""
    return secrets.token_bytes(NONCE_BYTE_LEN)


def _validate_nonce(nonce: bytes) -> None:
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_BYTE_LEN:
        raise CommitmentError(
            code="INVALID_NONCE_LENGTH",
            message=f"Nonce must be exactly {NONCE_BYTE_LEN} raw bytes.",
        )


def compute_commitment(
    doc_bytes_or_obj: bytes | Mapping[str, Any] | Sequence[Any],
    nonce: bytes,
) -> str:
    """Compute ``SHA-256(b"BTL:v1" || nonce || SHA-256(D))``.

    - ``D`` is exact raw ``bytes`` (e.g., PDF/file bytes) OR RFC 8785 JCS
      canonical bytes when given a ``dict``/``Mapping`` or ``list``.
    - Returns ``"sha256:<64_lowercase_hex>"``.
    """
    _validate_nonce(nonce)
    if isinstance(doc_bytes_or_obj, bytes):
        doc_bytes = doc_bytes_or_obj
    elif isinstance(doc_bytes_or_obj, (Mapping, list)):
        doc_bytes = canonicalize(doc_bytes_or_obj)
    else:
        raise CommitmentError(
            code="INVALID_DOCUMENT_TYPE",
            message="Commitment input must be raw bytes, a JSON object, or a JSON array.",
        )

    doc_digest = hashlib.sha256(doc_bytes).digest()
    commitment_digest = hashlib.sha256(COMMITMENT_DOMAIN_TAG + nonce + doc_digest).digest()
    return f"sha256:{commitment_digest.hex()}"


def verify_commitment(
    doc_bytes_or_obj: bytes | Mapping[str, Any] | Sequence[Any],
    nonce: bytes,
    expected_commitment: str,
) -> bool:
    """Verify a BTL:v1 commitment in constant time using ``hmac.compare_digest``."""
    _validate_nonce(nonce)
    if not isinstance(expected_commitment, str) or not _SHA256_PREFIXED_RE.fullmatch(
        expected_commitment
    ):
        return False
    computed = compute_commitment(doc_bytes_or_obj, nonce)
    return hmac.compare_digest(computed, expected_commitment)


def normalize_uniqueness_key(raw_key: str) -> str:
    """Deterministically normalize a logical uniqueness key (NFC + strip + casefold).

    Policy:
    1. Reject non-strings, NUL bytes, and empty/whitespace-only inputs.
    2. Apply Unicode NFC composition so canonically equivalent sequences collide.
    3. Strip leading/trailing whitespace.
    4. Apply Unicode casefold for case-insensitive matching.
    """
    if not isinstance(raw_key, str) or "\x00" in raw_key:
        raise CommitmentError(
            code="INVALID_UNIQUENESS_KEY",
            message="Uniqueness key must be a valid string without NUL bytes.",
        )
    normalized = unicodedata.normalize("NFC", raw_key).strip().casefold()
    if not normalized:
        raise CommitmentError(
            code="EMPTY_UNIQUENESS_KEY",
            message="Uniqueness key must not be empty or whitespace-only.",
        )
    return normalized


def compute_uniqueness_tag(secret: bytes, raw_key: str) -> str:
    """Compute ``"hmac-sha256:<64_lowercase_hex>"`` over a normalized logical key.

    Never echoes ``secret`` or ``raw_key`` in error messages.
    """
    if not isinstance(secret, bytes) or len(secret) == 0:
        raise CommitmentError(
            code="INVALID_HMAC_SECRET",
            message="HMAC uniqueness secret must be non-empty bytes.",
        )
    normalized = normalize_uniqueness_key(raw_key)
    digest = hmac.new(secret, normalized.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def assert_unique_nonces(nonces: Sequence[bytes]) -> None:
    """Validate that all supplied nonces are 32 bytes and pairwise distinct.

    Hashes each nonce internally before set insertion so raw nonces are neither
    retained in exception state nor printed in errors (NF05).
    """
    seen: set[bytes] = set()
    for nonce in nonces:
        _validate_nonce(nonce)
        fingerprint = hashlib.sha256(nonce).digest()
        if fingerprint in seen:
            raise CommitmentError(
                code="NONCE_REUSED",
                message="Duplicate nonce detected; each commitment requires a fresh nonce.",
            )
        seen.add(fingerprint)
