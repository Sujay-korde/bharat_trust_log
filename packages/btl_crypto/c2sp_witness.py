"""C2SP tlog-cosignature v1.1.0 formatting, witness checks, and inclusion receipts.

Aligned with P3-D05 §1 (canonical patched 5-line body), ADR-06, ADR-09, and NF05:
- Exact UTF-8 LF-terminated signing body:
    cosignature/v1
    time {posix_sec}
    {origin}
    {tree_size}
    {root_hash_b64}
    [extension_lines...]
- 4-byte key ID: SHA-256(witness_name_utf8 + b"\\n" + b"\\x04" + raw_32b_pubkey)[:4]
- 72-byte timestamped_signature: struct.pack(">Q", posix_sec) + raw_64b_ed25519_sig
- Signed-note line: "— {witness_name} " + base64(key_id + timestamped_signature)
- Clock skew tolerance: WITNESS_CLOCK_SKEW_SEC (300s)
- Signed Inclusion Receipt: deadline = accepted_at + INCLUSION_DEADLINE_SEC (60s)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from packages.btl_common.constants import (
    ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
    INCLUSION_DEADLINE_SEC,
    WITNESS_CLOCK_SKEW_SEC,
)
from packages.btl_crypto.canonical import (
    canonicalize,
    decode_ed25519_public_key,
    public_key_raw_bytes,
)
from packages.btl_crypto.errors import (
    CanonicalizationError,
    CosignatureError,
    SignatureVerificationError,
)
from packages.btl_crypto.merkle import HASH_LEN, verify_consistency_proof

_EM_DASH_PREFIX: Final[str] = "\u2014 "
_KEY_ID_LEN: Final[int] = 4
_TIMESTAMP_LEN: Final[int] = 8
_COSIG_BLOB_LEN: Final[int] = _KEY_ID_LEN + _TIMESTAMP_LEN + ED25519_SIGNATURE_LEN
_UINT64_MAX: Final[int] = (1 << 64) - 1
_ASCII_UINT_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0|[1-9][0-9]*)$")
_RFC3339_UTC_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)


@dataclass(frozen=True, slots=True)
class ParsedCosignature:
    """Parsed components of a C2SP tlog-cosignature v1.1.0 signed-note line."""

    witness_name: str
    key_id: bytes
    timestamp: int
    signature: bytes


def _validate_ascii_uint(value: int | str, field_name: str) -> int:
    if isinstance(value, bool):
        raise CosignatureError(
            code="INVALID_UNSIGNED_INT",
            message=f"{field_name} must be a non-negative integer.",
        )
    if isinstance(value, int):
        if value < 0 or value > _UINT64_MAX:
            raise CosignatureError(
                code="INVALID_UNSIGNED_INT",
                message=f"{field_name} must fit within uint64 range.",
            )
        return value
    if isinstance(value, str) and _ASCII_UINT_RE.fullmatch(value):
        parsed = int(value)
        if parsed <= _UINT64_MAX:
            return parsed
    raise CosignatureError(
        code="INVALID_UNSIGNED_INT",
        message=f"{field_name} must be an ASCII decimal integer without leading zeros.",
    )


def _validate_line_text(value: str, field_name: str, *, allow_whitespace: bool = True) -> str:
    if not isinstance(value, str) or not value:
        raise CosignatureError(
            code="INVALID_LINE_TEXT",
            message=f"{field_name} must be a non-empty string.",
        )
    if "\n" in value or "\r" in value or "\x00" in value:
        raise CosignatureError(
            code="INVALID_LINE_TEXT",
            message=f"{field_name} must not contain newlines or NUL bytes.",
        )
    if not allow_whitespace and any(ch.isspace() for ch in value):
        raise CosignatureError(
            code="INVALID_WITNESS_NAME",
            message=f"{field_name} must not contain whitespace.",
        )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CosignatureError(
            code="INVALID_UTF8_LINE",
            message=f"{field_name} must be valid UTF-8.",
        ) from exc
    return value


def _validate_root_hash(root_hash: bytes) -> bytes:
    if not isinstance(root_hash, bytes) or len(root_hash) != HASH_LEN:
        raise CosignatureError(
            code="INVALID_ROOT_HASH",
            message="root_hash must be exactly 32 raw bytes.",
        )
    return root_hash


def _validate_extensions(extension_lines: Sequence[str]) -> tuple[str, ...]:
    validated: list[str] = []
    for line in extension_lines:
        validated.append(_validate_line_text(line, "extension_line", allow_whitespace=True))
    return tuple(validated)


def format_checkpoint_body(
    origin: str,
    tree_size: int | str,
    root_hash: bytes,
    extension_lines: Sequence[str] = (),
) -> bytes:
    """Format LF-terminated C2SP checkpoint text body."""
    clean_origin = _validate_line_text(origin, "origin", allow_whitespace=True)
    clean_size = _validate_ascii_uint(tree_size, "tree_size")
    clean_root = _validate_root_hash(root_hash)
    clean_exts = _validate_extensions(extension_lines)
    root_b64 = base64.b64encode(clean_root).decode("ascii")
    lines = [clean_origin, str(clean_size), root_b64, *clean_exts]
    return ("\n".join(lines) + "\n").encode("utf-8")


def format_cosignature_body(
    posix_sec: int | str,
    origin: str,
    tree_size: int | str,
    root_hash: bytes,
    extension_lines: Sequence[str] = (),
) -> bytes:
    """Format exact C2SP ``tlog-cosignature`` v1.1.0 LF-terminated signing body."""
    clean_ts = _validate_ascii_uint(posix_sec, "posix_sec")
    clean_origin = _validate_line_text(origin, "origin", allow_whitespace=True)
    clean_size = _validate_ascii_uint(tree_size, "tree_size")
    clean_root = _validate_root_hash(root_hash)
    clean_exts = _validate_extensions(extension_lines)
    root_b64 = base64.b64encode(clean_root).decode("ascii")
    lines = [
        "cosignature/v1",
        f"time {clean_ts}",
        clean_origin,
        str(clean_size),
        root_b64,
        *clean_exts,
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def compute_c2sp_key_id(witness_name: str, public_key: Ed25519PublicKey | bytes) -> bytes:
    """Compute the 4-byte C2SP v1 key ID for an Ed25519 witness key."""
    clean_name = _validate_line_text(witness_name, "witness_name", allow_whitespace=False)
    if isinstance(public_key, Ed25519PublicKey):
        raw_pub = public_key_raw_bytes(public_key)
    elif isinstance(public_key, bytes) and len(public_key) == ED25519_PUBLIC_KEY_LEN:
        raw_pub = public_key
    else:
        raise CosignatureError(
            code="INVALID_WITNESS_KEY",
            message="Witness public key must be 32 raw Ed25519 bytes.",
        )
    digest = hashlib.sha256(clean_name.encode("utf-8") + b"\n" + b"\x04" + raw_pub).digest()
    return digest[:_KEY_ID_LEN]


def sign_cosignature(
    witness_name: str,
    private_key: Ed25519PrivateKey,
    posix_sec: int,
    origin: str,
    tree_size: int,
    root_hash: bytes,
    extension_lines: Sequence[str] = (),
) -> str:
    """Sign a C2SP v1.1.0 cosignature and return its signed-note line."""
    clean_name = _validate_line_text(witness_name, "witness_name", allow_whitespace=False)
    clean_ts = _validate_ascii_uint(posix_sec, "posix_sec")
    body = format_cosignature_body(clean_ts, origin, tree_size, root_hash, extension_lines)
    raw_sig = private_key.sign(body)
    key_id = compute_c2sp_key_id(clean_name, private_key.public_key())
    blob = key_id + struct.pack(">Q", clean_ts) + raw_sig
    encoded = base64.b64encode(blob).decode("ascii")
    return f"{_EM_DASH_PREFIX}{clean_name} {encoded}"


def parse_cosignature_line(line: str) -> ParsedCosignature:
    """Strictly parse a C2SP v1.1.0 signed-note cosignature line."""
    if not isinstance(line, str) or "\n" in line or "\r" in line:
        raise CosignatureError(
            code="MALFORMED_COSIG_LINE",
            message="Cosignature line must be a single line string.",
        )
    if not line.startswith(_EM_DASH_PREFIX):
        raise CosignatureError(
            code="MALFORMED_COSIG_LINE",
            message="Cosignature line must start with U+2014 em-dash and space.",
        )
    rest = line[len(_EM_DASH_PREFIX) :]
    parts = rest.split(" ")
    if len(parts) != 2:
        raise CosignatureError(
            code="MALFORMED_COSIG_LINE",
            message="Cosignature line must contain witness name and base64 payload.",
        )
    witness_name, b64_blob = parts
    clean_name = _validate_line_text(witness_name, "witness_name", allow_whitespace=False)
    if not b64_blob:
        raise CosignatureError(
            code="MALFORMED_COSIG_LINE",
            message="Cosignature base64 payload is empty.",
        )
    try:
        blob = base64.b64decode(b64_blob.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise CosignatureError(
            code="MALFORMED_COSIG_BASE64",
            message="Cosignature payload is not valid canonical base64.",
        ) from exc
    if base64.b64encode(blob).decode("ascii") != b64_blob or len(blob) != _COSIG_BLOB_LEN:
        raise CosignatureError(
            code="INVALID_COSIG_LENGTH",
            message="Cosignature payload must decode canonically to 76 bytes.",
        )
    key_id = blob[:_KEY_ID_LEN]
    timestamp = int(struct.unpack(">Q", blob[_KEY_ID_LEN : _KEY_ID_LEN + _TIMESTAMP_LEN])[0])
    signature = blob[_KEY_ID_LEN + _TIMESTAMP_LEN :]
    return ParsedCosignature(
        witness_name=clean_name,
        key_id=key_id,
        timestamp=timestamp,
        signature=signature,
    )


def verify_cosignature_line(
    line: str,
    expected_witness_name: str,
    pinned_pubkey: Ed25519PublicKey | bytes,
    posix_sec: int,
    origin: str,
    tree_size: int,
    root_hash: bytes,
    extension_lines: Sequence[str] = (),
    *,
    witness_now_sec: int | None = None,
    max_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC,
) -> ParsedCosignature:
    """Verify a single C2SP v1.1.0 cosignature line against body, key_id, and clock skew."""
    parsed = parse_cosignature_line(line)
    if parsed.witness_name != expected_witness_name:
        raise CosignatureError(
            code="WITNESS_NAME_MISMATCH",
            message="Cosignature witness name does not match expected pinned witness.",
        )
    clean_ts = _validate_ascii_uint(posix_sec, "posix_sec")
    if parsed.timestamp != clean_ts:
        raise CosignatureError(
            code="COSIG_TIMESTAMP_MISMATCH",
            message="Cosignature binary timestamp does not match signed body time.",
        )
    if witness_now_sec is not None:
        clean_now = _validate_ascii_uint(witness_now_sec, "witness_now_sec")
        if abs(clean_ts - clean_now) > max_clock_skew_sec:
            raise CosignatureError(
                code="CLOCK_SKEW_EXCEEDED",
                message="Cosignature timestamp exceeds allowed clock skew.",
            )

    try:
        pubkey = decode_ed25519_public_key(pinned_pubkey)
    except SignatureVerificationError as exc:
        raise CosignatureError(
            code="INVALID_WITNESS_KEY",
            message="Pinned witness public key is invalid.",
        ) from exc

    expected_key_id = compute_c2sp_key_id(expected_witness_name, pubkey)
    if not hmac.compare_digest(parsed.key_id, expected_key_id):
        raise CosignatureError(
            code="WITNESS_KEY_ID_MISMATCH",
            message="Cosignature key ID does not match pinned witness key.",
        )

    body = format_cosignature_body(clean_ts, origin, tree_size, root_hash, extension_lines)
    try:
        pubkey.verify(parsed.signature, body)
    except InvalidSignature as exc:
        raise CosignatureError(
            code="INVALID_COSIG_SIGNATURE",
            message="Witness Ed25519 cosignature verification failed.",
        ) from exc
    return parsed


def validate_checkpoint_for_witness(
    *,
    prev_tree_size: int,
    prev_root: bytes,
    new_tree_size: int,
    new_root: bytes,
    consistency_path: Sequence[bytes],
    checkpoint_ts: int,
    witness_now_sec: int,
    max_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC,
) -> None:
    """Validate monotonic tree size, full RFC 9162 consistency proof, and <=300s skew."""
    clean_prev = _validate_ascii_uint(prev_tree_size, "prev_tree_size")
    clean_new = _validate_ascii_uint(new_tree_size, "new_tree_size")
    clean_ts = _validate_ascii_uint(checkpoint_ts, "checkpoint_ts")
    clean_now = _validate_ascii_uint(witness_now_sec, "witness_now_sec")

    if clean_new < clean_prev:
        raise CosignatureError(
            code="NON_MONOTONIC_TREE_SIZE",
            message="Checkpoint tree_size must not decrease.",
        )
    if abs(clean_ts - clean_now) > max_clock_skew_sec:
        raise CosignatureError(
            code="CLOCK_SKEW_EXCEEDED",
            message="Checkpoint timestamp exceeds allowed witness clock skew.",
        )
    if not verify_consistency_proof(
        clean_prev, clean_new, prev_root, new_root, consistency_path
    ):
        raise CosignatureError(
            code="CONSISTENCY_PROOF_INVALID",
            message="RFC 9162 dual-root consistency proof failed verification.",
        )


def verify_witness_quorum(
    cosignature_lines: Sequence[str],
    pinned_witnesses: Mapping[str, Ed25519PublicKey | bytes],
    origin: str,
    tree_size: int,
    root_hash: bytes,
    extension_lines: Sequence[str] = (),
    *,
    expected_body_time: int | None = None,
    witness_now_sec: int | None = None,
    min_quorum: int = 2,
    max_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC,
) -> list[str]:
    """Verify at least ``min_quorum`` distinct pinned witness cosignatures.

    Duplicate cosignatures from the same witness name or key ID are counted once.
    """
    if min_quorum < 1:
        raise CosignatureError(
            code="INVALID_QUORUM",
            message="Minimum witness quorum must be at least 1.",
        )

    valid_witnesses: dict[str, bytes] = {}
    seen_key_ids: set[bytes] = set()

    for line in cosignature_lines:
        parsed = parse_cosignature_line(line)
        pinned_key = pinned_witnesses.get(parsed.witness_name)
        if pinned_key is None:
            continue
        body_ts = parsed.timestamp if expected_body_time is None else expected_body_time
        try:
            verified = verify_cosignature_line(
                line,
                parsed.witness_name,
                pinned_key,
                body_ts,
                origin,
                tree_size,
                root_hash,
                extension_lines,
                witness_now_sec=witness_now_sec,
                max_clock_skew_sec=max_clock_skew_sec,
            )
        except CosignatureError:
            continue
        if verified.witness_name not in valid_witnesses and verified.key_id not in seen_key_ids:
            valid_witnesses[verified.witness_name] = verified.key_id
            seen_key_ids.add(verified.key_id)

    if len(valid_witnesses) < min_quorum:
        raise CosignatureError(
            code="WITNESS_QUORUM_NOT_MET",
            message=f"Checkpoint requires at least {min_quorum} distinct valid witnesses.",
        )
    return list(valid_witnesses.keys())


def _parse_utc_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        raise SignatureVerificationError(
            code="INVALID_RECEIPT_TIMESTAMP",
            message="Timestamp must be valid RFC 3339 UTC.",
        )
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo != UTC:
        raise SignatureVerificationError(
            code="INVALID_RECEIPT_TIMESTAMP",
            message="Timestamp must use UTC timezone.",
        )
    return dt


def _format_utc_timestamp(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def sign_inclusion_receipt(
    *,
    log_id: str,
    event_id: str,
    event_hash_sha256: str,
    accepted_at_utc: str,
    operator_key_id: str,
    operator_private_key: Ed25519PrivateKey,
    inclusion_deadline_sec: int = INCLUSION_DEADLINE_SEC,
) -> dict[str, str]:
    """Create and sign a BTL Inclusion Receipt (deadline = accepted_at + 60s)."""
    accepted_dt = _parse_utc_timestamp(accepted_at_utc)
    deadline_utc = _format_utc_timestamp(accepted_dt + timedelta(seconds=inclusion_deadline_sec))
    payload: dict[str, str] = {
        "log_id": log_id,
        "event_id": event_id,
        "event_hash_sha256": event_hash_sha256,
        "accepted_at_utc": accepted_at_utc,
        "inclusion_deadline_utc": deadline_utc,
        "operator_key_id": operator_key_id,
    }
    raw_sig = operator_private_key.sign(canonicalize(payload))
    return {
        **payload,
        "signature_b64": base64.b64encode(raw_sig).decode("ascii"),
    }


def verify_inclusion_receipt(
    receipt: Mapping[str, Any],
    operator_public_key: Ed25519PublicKey | bytes | str,
    *,
    expected_deadline_sec: int = INCLUSION_DEADLINE_SEC,
) -> bool:
    """Verify signed inclusion receipt payload, deadline delta, and Ed25519 signature."""
    required_fields = {
        "log_id",
        "event_id",
        "event_hash_sha256",
        "accepted_at_utc",
        "inclusion_deadline_utc",
        "operator_key_id",
        "signature_b64",
    }
    if not isinstance(receipt, Mapping) or set(receipt.keys()) != required_fields:
        return False
    if not all(isinstance(v, str) and v for v in receipt.values()):
        return False

    try:
        accepted_dt = _parse_utc_timestamp(receipt["accepted_at_utc"])
        deadline_dt = _parse_utc_timestamp(receipt["inclusion_deadline_utc"])
        if (deadline_dt - accepted_dt) != timedelta(seconds=expected_deadline_sec):
            return False
        sig_bytes = base64.b64decode(receipt["signature_b64"].encode("ascii"), validate=True)
        if (
            len(sig_bytes) != ED25519_SIGNATURE_LEN
            or base64.b64encode(sig_bytes).decode("ascii") != receipt["signature_b64"]
        ):
            return False
        pubkey = decode_ed25519_public_key(operator_public_key)
        unsigned_payload = {k: v for k, v in receipt.items() if k != "signature_b64"}
        pubkey.verify(sig_bytes, canonicalize(unsigned_payload))
    except (
        SignatureVerificationError,
        CanonicalizationError,
        InvalidSignature,
        UnicodeEncodeError,
        binascii.Error,
    ):
        return False
    return True
