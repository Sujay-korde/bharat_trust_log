"""COMP-08 C2SP tlog-cosignature v1.1.0 witness cosigning state machine (TB-3).

Reuses ``packages.btl_crypto.c2sp_witness`` and ``packages.btl_crypto.merkle``
directly — zero duplicated or simplified cryptography.
All state transitions are serialized inside SQLite ``BEGIN IMMEDIATE``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import sqlite3
import time
from collections.abc import Callable
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from packages.btl_common.constants import MAX_PAYLOAD_BYTES
from packages.btl_contracts.errors import ContractError
from packages.btl_contracts.errors import PayloadTooLargeError as ContractPayloadTooLargeError
from packages.btl_contracts.safe_json import parse_safe_json_object
from packages.btl_crypto.c2sp_witness import (
    compute_c2sp_key_id,
    sign_cosignature,
    validate_checkpoint_for_witness,
    verify_cosignature_line,
)
from packages.btl_crypto.canonical import decode_ed25519_public_key
from packages.btl_crypto.errors import CosignatureError, SignatureVerificationError
from packages.btl_crypto.merkle import HASH_LEN
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from btl_witness.config import WitnessSettings
from btl_witness.errors import WitnessError
from btl_witness.store import (
    WitnessStateRecord,
    WitnessStore,
    connect_witness_db,
    utc_now_iso,
    write_tx,
)

ClockFn = Callable[[], int]
_ASCII_UINT_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0|[1-9][0-9]*)$")
_UINT64_MAX: Final[int] = (1 << 64) - 1


class CosignRequest(BaseModel):
    """Strict IF-EXT-18 request body (extra='forbid')."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    checkpoint_text: str = Field(min_length=1, max_length=MAX_PAYLOAD_BYTES)
    operator_sig_line: str = Field(min_length=1, max_length=256)
    timestamp_unix: int = Field(ge=0, le=_UINT64_MAX)
    consistency_proof: list[str] = Field(default_factory=list, max_length=128)


def _default_unix_clock() -> int:
    return int(time.time())


def _decode_canonical_hash_b64(raw_b64: str, field_name: str) -> bytes:
    if not isinstance(raw_b64, str) or not raw_b64:
        raise WitnessError("INVALID_HASH", f"{field_name} must be canonical base64.", 400)
    try:
        decoded = base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise WitnessError("INVALID_HASH", f"{field_name} is not valid base64.", 400) from exc
    if len(decoded) != HASH_LEN or base64.b64encode(decoded).decode("ascii") != raw_b64:
        raise WitnessError(
            "INVALID_HASH",
            f"{field_name} must decode canonically to 32 bytes.",
            400,
        )
    return decoded


def _parse_checkpoint_text(
    checkpoint_text: str,
    timestamp_unix: int,
) -> tuple[str, int, str, bytes, tuple[str, ...]]:
    if not checkpoint_text.endswith("\n") or "\r" in checkpoint_text or "\x00" in checkpoint_text:
        raise WitnessError(
            "MALFORMED_CHECKPOINT",
            "Checkpoint text must be LF-terminated without CR or NUL bytes.",
            400,
        )
    lines = checkpoint_text[:-1].split("\n")
    if len(lines) < 3:
        raise WitnessError(
            "MALFORMED_CHECKPOINT",
            "Checkpoint text must contain origin, tree_size, and root_hash lines.",
            400,
        )
    origin, tree_size_str, root_hash_b64 = lines[0], lines[1], lines[2]
    ext_lines = tuple(lines[3:])
    if not origin:
        raise WitnessError("MALFORMED_CHECKPOINT", "Checkpoint origin must not be empty.", 400)
    if not _ASCII_UINT_RE.fullmatch(tree_size_str):
        raise WitnessError(
            "MALFORMED_CHECKPOINT",
            "Checkpoint tree_size must be an ASCII decimal integer without leading zeros.",
            400,
        )
    tree_size = int(tree_size_str)
    if tree_size > _UINT64_MAX:
        raise WitnessError("MALFORMED_CHECKPOINT", "Checkpoint tree_size exceeds uint64.", 400)
    root_bytes = _decode_canonical_hash_b64(root_hash_b64, "root_hash_b64")
    for ext in ext_lines:
        if not ext:
            raise WitnessError(
                "MALFORMED_CHECKPOINT",
                "Checkpoint extension lines must not be empty.",
                400,
            )
        if ext.startswith("time "):
            ext_ts_str = ext[5:]
            if not _ASCII_UINT_RE.fullmatch(ext_ts_str) or int(ext_ts_str) != timestamp_unix:
                raise WitnessError(
                    "CHECKPOINT_TIMESTAMP_MISMATCH",
                    "Checkpoint time extension does not match timestamp_unix.",
                    400,
                )
    return origin, tree_size, root_hash_b64, root_bytes, ext_lines


def _extract_bearer_token(auth_header: str | None) -> str:
    if not auth_header:
        raise WitnessError("UNAUTHENTICATED", "Missing Authorization bearer token.", 401)
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise WitnessError("UNAUTHENTICATED", "Malformed Authorization bearer header.", 401)
    return parts[1].strip()


class WitnessService:
    """Stateless-facade cosigning engine over isolated SQLite WAL ``WitnessStore``."""

    def __init__(
        self,
        *,
        settings: WitnessSettings,
        witness_private_key: Ed25519PrivateKey,
        store: WitnessStore,
        clock_fn: ClockFn | None = None,
    ) -> None:
        self._settings = settings
        self._private_key = witness_private_key
        self._store = store
        self._clock_fn: ClockFn = clock_fn or _default_unix_clock
        try:
            self._pinned_log_pubkey: Ed25519PublicKey = decode_ed25519_public_key(
                settings.pinned_log_pubkey_b64
            )
        except SignatureVerificationError as exc:
            raise ValueError("pinned_log_pubkey_b64 is not a valid Ed25519 public key.") from exc
        self._key_id_hex: str = compute_c2sp_key_id(
            settings.witness_name,
            witness_private_key.public_key(),
        ).hex()

    @property
    def key_id_hex(self) -> str:
        """Return 8-char hex C2SP v1.1.0 4-byte witness key ID."""
        return self._key_id_hex

    def _authenticate(self, auth_header: str | None, request_id: str) -> None:
        try:
            raw_token = _extract_bearer_token(auth_header)
        except WitnessError as exc:
            self._store.append_audit(
                request_id=request_id,
                event_code=exc.code,
                http_status=exc.http_status,
                reason=exc.message,
                log_id=self._settings.pinned_log_id,
            )
            raise
        candidate_sha256 = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(candidate_sha256, self._settings.operator_token_sha256):
            self._store.append_audit(
                request_id=request_id,
                event_code="FORBIDDEN",
                http_status=403,
                reason="Invalid operator bearer token.",
                log_id=self._settings.pinned_log_id,
            )
            raise WitnessError("FORBIDDEN", "Invalid operator bearer token.", 403)

    def cosign(
        self,
        raw_body: bytes,
        *,
        auth_header: str | None,
        request_id: str,
    ) -> dict[str, Any]:
        """Validate auth, operator sig, clock skew, and RFC 9162 consistency; persist DM-10."""
        self._authenticate(auth_header, request_id)

        try:
            parsed_json = parse_safe_json_object(
                raw_body,
                max_bytes=self._settings.max_payload_bytes,
            )
        except ContractPayloadTooLargeError as exc:
            raise WitnessError(
                "PAYLOAD_TOO_LARGE",
                "Request body exceeds maximum allowed payload size.",
                413,
            ) from exc
        except ContractError as exc:
            raise WitnessError(exc.code, exc.message, 400) from exc

        try:
            req = CosignRequest.model_validate(parsed_json)
        except PydanticValidationError as exc:
            raise WitnessError(
                "SCHEMA_VALIDATION_ERROR",
                "Cosign request payload failed strict validation.",
                422,
            ) from exc

        origin, tree_size, root_hash_b64, root_bytes, ext_lines = _parse_checkpoint_text(
            req.checkpoint_text,
            req.timestamp_unix,
        )

        if origin != self._settings.pinned_log_origin:
            self._store.append_audit(
                request_id=request_id,
                event_code="WRONG_LOG_ORIGIN",
                http_status=403,
                reason="Checkpoint origin does not match pinned log origin.",
                log_id=self._settings.pinned_log_id,
                tree_size=tree_size,
            )
            raise WitnessError(
                "WRONG_LOG_ORIGIN",
                "Checkpoint origin does not match pinned log origin.",
                403,
            )

        proof_bytes = [
            _decode_canonical_hash_b64(item, "consistency_proof")
            for item in req.consistency_proof
        ]

        # Verify operator Ed25519 signature over checkpoint + extension lines.
        try:
            verify_cosignature_line(
                line=req.operator_sig_line,
                expected_witness_name=self._settings.pinned_operator_key_id,
                pinned_pubkey=self._pinned_log_pubkey,
                posix_sec=req.timestamp_unix,
                origin=origin,
                tree_size=tree_size,
                root_hash=root_bytes,
                extension_lines=ext_lines,
            )
        except CosignatureError as exc:
            self._store.append_audit(
                request_id=request_id,
                event_code="INVALID_OPERATOR_SIGNATURE",
                http_status=403,
                reason="Operator Ed25519 checkpoint signature failed verification.",
                log_id=self._settings.pinned_log_id,
                tree_size=tree_size,
            )
            raise WitnessError(
                "INVALID_OPERATOR_SIGNATURE",
                "Operator Ed25519 checkpoint signature failed verification.",
                403,
            ) from exc

        # Enforce clock skew tolerance (<= WITNESS_CLOCK_SKEW_SEC = 300s).
        now_sec = int(self._clock_fn())
        if abs(req.timestamp_unix - now_sec) > self._settings.clock_skew_sec:
            self._store.append_audit(
                request_id=request_id,
                event_code="CLOCK_SKEW_EXCEEDED",
                http_status=422,
                reason="Checkpoint timestamp exceeded allowed witness clock skew.",
                log_id=self._settings.pinned_log_id,
                tree_size=tree_size,
            )
            raise WitnessError(
                "CLOCK_SKEW_EXCEEDED",
                "Checkpoint timestamp exceeds allowed witness clock skew.",
                422,
            )

        # Serialize check + signing + DM-10 persistence inside BEGIN IMMEDIATE.
        conn = connect_witness_db(self._store.db_path)
        try:
            with write_tx(conn):
                existing = self._store.get_state(conn, self._settings.pinned_log_id)
                if existing is not None:
                    if existing.origin != origin:
                        self._store.append_audit(
                            request_id=request_id,
                            event_code="WRONG_LOG_ORIGIN",
                            http_status=403,
                            reason="Checkpoint origin differs from persisted witness state.",
                            log_id=self._settings.pinned_log_id,
                            tree_size=tree_size,
                            conn=conn,
                        )
                        raise WitnessError(
                            "WRONG_LOG_ORIGIN",
                            "Checkpoint origin does not match pinned log origin.",
                            403,
                        )
                    if tree_size < existing.last_tree_size:
                        self._store.append_audit(
                            request_id=request_id,
                            event_code="NON_MONOTONIC_TREE",
                            http_status=409,
                            reason="Proposed tree_size is smaller than persisted witness head.",
                            log_id=self._settings.pinned_log_id,
                            tree_size=tree_size,
                            conn=conn,
                        )
                        raise WitnessError(
                            "NON_MONOTONIC_TREE",
                            "Checkpoint tree_size must not decrease.",
                            409,
                        )
                    if tree_size == existing.last_tree_size:
                        if not hmac.compare_digest(root_hash_b64, existing.last_root_hash_b64):
                            self._store.append_audit(
                                request_id=request_id,
                                event_code="SPLIT_VIEW_DETECTED",
                                http_status=409,
                                reason="Same tree_size presented with conflicting root hash.",
                                log_id=self._settings.pinned_log_id,
                                tree_size=tree_size,
                                conn=conn,
                            )
                            raise WitnessError(
                                "SPLIT_VIEW_DETECTED",
                                "Split-view detected: conflicting root for same tree_size.",
                                409,
                            )
                        # Idempotent return of cached cosignature (zero state regression).
                        return {
                            "witness_name": self._settings.witness_name,
                            "key_id_hex": self._key_id_hex,
                            "cosignature_line": existing.last_cosig_line,
                            "tree_size": existing.last_tree_size,
                            "root_hash_b64": existing.last_root_hash_b64,
                        }

                    # tree_size > existing.last_tree_size -> full RFC 9162 dual-root verification.
                    prev_root_bytes = base64.b64decode(
                        existing.last_root_hash_b64.encode("ascii"),
                        validate=True,
                    )
                    try:
                        validate_checkpoint_for_witness(
                            prev_tree_size=existing.last_tree_size,
                            prev_root=prev_root_bytes,
                            new_tree_size=tree_size,
                            new_root=root_bytes,
                            consistency_path=proof_bytes,
                            checkpoint_ts=req.timestamp_unix,
                            witness_now_sec=now_sec,
                            max_clock_skew_sec=self._settings.clock_skew_sec,
                        )
                    except CosignatureError as exc:
                        err_code = (
                            "CLOCK_SKEW_EXCEEDED"
                            if exc.code == "CLOCK_SKEW_EXCEEDED"
                            else "INCONSISTENT_TREE"
                        )
                        status = 422 if err_code == "CLOCK_SKEW_EXCEEDED" else 409
                        self._store.append_audit(
                            request_id=request_id,
                            event_code=err_code,
                            http_status=status,
                            reason="Checkpoint rejected during consistency/clock verification.",
                            log_id=self._settings.pinned_log_id,
                            tree_size=tree_size,
                            conn=conn,
                        )
                        raise WitnessError(err_code, exc.message, status) from exc
                else:
                    if proof_bytes:
                        self._store.append_audit(
                            request_id=request_id,
                            event_code="INVALID_CONSISTENCY_PROOF",
                            http_status=400,
                            reason="Initial checkpoint must supply an empty consistency proof.",
                            log_id=self._settings.pinned_log_id,
                            tree_size=tree_size,
                            conn=conn,
                        )
                        raise WitnessError(
                            "INVALID_CONSISTENCY_PROOF",
                            "Initial checkpoint must supply an empty consistency proof.",
                            400,
                        )

                # Sign exact C2SP tlog-cosignature v1.1.0 5-line body (matches TB-2 LogEngine).
                cosig_line = sign_cosignature(
                    witness_name=self._settings.witness_name,
                    private_key=self._private_key,
                    posix_sec=req.timestamp_unix,
                    origin=origin,
                    tree_size=tree_size,
                    root_hash=root_bytes,
                    extension_lines=(),
                )
                record = WitnessStateRecord(
                    log_id=self._settings.pinned_log_id,
                    origin=origin,
                    last_tree_size=tree_size,
                    last_root_hash_b64=root_hash_b64,
                    last_timestamp_unix=req.timestamp_unix,
                    last_checkpoint_text=req.checkpoint_text,
                    last_operator_sig_line=req.operator_sig_line,
                    last_cosig_line=cosig_line,
                    updated_at_utc=utc_now_iso(),
                )
                self._store.upsert_state(conn, record)
                return {
                    "witness_name": self._settings.witness_name,
                    "key_id_hex": self._key_id_hex,
                    "cosignature_line": cosig_line,
                    "tree_size": tree_size,
                    "root_hash_b64": root_hash_b64,
                }
        except sqlite3.IntegrityError as exc:
            raise WitnessError(
                "WITNESS_STATE_REGRESSION",
                "Persisted witness monotonicity invariant blocked the update.",
                409,
            ) from exc
        finally:
            conn.close()

    def get_latest(self) -> dict[str, Any]:
        """Return latest witnessed checkpoint state for public/monitor reads (IF-EXT-19)."""
        latest = self._store.get_latest(self._settings.pinned_log_id)
        if latest is None:
            raise WitnessError("CHECKPOINT_NOT_FOUND", "No witnessed checkpoint yet.", 404)
        return {
            "witness_name": self._settings.witness_name,
            "key_id_hex": self._key_id_hex,
            "log_id": latest.log_id,
            "origin": latest.origin,
            "tree_size": latest.last_tree_size,
            "root_hash_b64": latest.last_root_hash_b64,
            "timestamp_unix": latest.last_timestamp_unix,
            "checkpoint_text": latest.last_checkpoint_text,
            "operator_sig_line": latest.last_operator_sig_line,
            "cosignature_line": latest.last_cosig_line,
            "updated_at_utc": latest.updated_at_utc,
        }
