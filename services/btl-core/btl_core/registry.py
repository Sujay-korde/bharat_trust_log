"""COMP-04 Trust Registry: org onboarding, hash-only tokens, and log-position keys.

Postgres-portable: depends solely on repository Protocols in
``btl_core.repositories.protocols`` and pure crypto helpers in ``btl_crypto``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from packages.btl_common.constants import MAX_STRING_LEN
from packages.btl_contracts.events import EVENT_DATA_MODELS
from packages.btl_crypto.canonical import decode_ed25519_public_key
from packages.btl_crypto.errors import SignatureVerificationError

from btl_core.errors import ConflictError, NotFoundError, UnauthorizedError, ValidationError
from btl_core.models import (
    AuditLogRecord,
    IssuerKeyRecord,
    KeyCheckResult,
    OrganizationRecord,
    ServiceTokenRecord,
)
from btl_core.repositories.protocols import AuditRepo, KeyRepo, OrgRepo, TokenRepo

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

_BEARER_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_SENSITIVE_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(token|nonce|secret|password|private_key|authorization|api_key)\s*[:=]\s*\S+"
)
_LONG_SECRET_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
_PEM_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
    re.DOTALL,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_strict_nonneg_int(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def redact_audit_reason(reason: str) -> str:
    """Strip tokens, nonces, secrets, PEM blocks, and long hex digests (NF05)."""
    sanitized = _PEM_BLOCK_RE.sub("[REDACTED]", reason)
    sanitized = _BEARER_RE.sub("Bearer [REDACTED]", sanitized)
    sanitized = _SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", sanitized)
    sanitized = _LONG_SECRET_RE.sub("[REDACTED]", sanitized)
    if len(sanitized) > MAX_STRING_LEN:
        sanitized = sanitized[: MAX_STRING_LEN - 12] + "...[TRUNC]"
    return sanitized


class TrustRegistry:
    """COMP-04 Trust Registry composed over Postgres-portable repository Protocols."""

    def __init__(
        self,
        *,
        org_repo: OrgRepo,
        token_repo: TokenRepo,
        key_repo: KeyRepo,
        audit_repo: AuditRepo,
    ) -> None:
        self._org_repo = org_repo
        self._token_repo = token_repo
        self._key_repo = key_repo
        self._audit_repo = audit_repo

    @staticmethod
    def hash_token(raw_token: str) -> str:
        """Compute lowercase SHA-256 hex digest of a raw bearer token."""
        if not isinstance(raw_token, str) or not raw_token:
            raise ValidationError("INVALID_TOKEN", "Token must be a non-empty string.")
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def register_org_pending(
        self,
        *,
        org_id: str,
        source_uri: str,
        allowed_event_types: Sequence[str],
        coverage_start_date: str,
        reinstatement_allowed: bool = False,
        created_at_utc: str | None = None,
    ) -> OrganizationRecord:
        """Create a ``Pending`` organization with zero active keys (IF-EXT-01)."""
        if not org_id or not source_uri:
            raise ValidationError("INVALID_ORG", "org_id and source_uri must be non-empty.")
        if not _ISO_DATE_RE.fullmatch(coverage_start_date):
            raise ValidationError(
                "INVALID_COVERAGE_DATE",
                "coverage_start_date must use YYYY-MM-DD format.",
            )
        if not allowed_event_types:
            raise ValidationError(
                "EMPTY_EVENT_TYPES",
                "allowed_event_types must contain at least one canonical event type.",
            )
        if len(set(allowed_event_types)) != len(allowed_event_types):
            raise ValidationError(
                "DUPLICATE_EVENT_TYPE",
                "allowed_event_types must not contain duplicates.",
            )
        for event_type in allowed_event_types:
            if event_type not in EVENT_DATA_MODELS:
                raise ValidationError(
                    "UNKNOWN_EVENT_TYPE",
                    "allowed_event_types contains an unsupported event type.",
                )

        if self._org_repo.get_by_id(org_id) is not None:
            raise ConflictError("ORG_ALREADY_EXISTS", "Organization ID already exists.")
        if self._org_repo.get_by_source_uri(source_uri) is not None:
            raise ConflictError("SOURCE_URI_ALREADY_EXISTS", "Source URI already registered.")

        record = OrganizationRecord(
            org_id=org_id,
            source_uri=source_uri,
            status="Pending",
            allowed_event_types_json=json.dumps(sorted(allowed_event_types)),
            coverage_start_date=coverage_start_date,
            reinstatement_allowed=reinstatement_allowed,
            created_at_utc=created_at_utc or _utc_now_iso(),
        )
        self._org_repo.create(record)
        return record

    def approve_org(self, org_id: str) -> OrganizationRecord:
        """Transition ``Pending`` -> ``Active`` strictly separate from key activation."""
        existing = self._org_repo.get_by_id(org_id)
        if existing is None:
            raise NotFoundError("ORG_NOT_FOUND", "Organization does not exist.")
        if existing.status != "Pending":
            raise ConflictError(
                "ORG_INVALID_STATE",
                "Only Pending organizations can be approved.",
            )
        self._org_repo.update_status(org_id, "Active")
        updated = self._org_repo.get_by_id(org_id)
        if updated is None:
            raise NotFoundError("ORG_NOT_FOUND", "Organization disappeared after update.")
        return updated

    def register_token(
        self,
        *,
        token_id: str,
        org_id: str,
        principal_role: str,
        token_sha256: str,
    ) -> ServiceTokenRecord:
        """Persist hash-only service bearer token metadata (NF05)."""
        if not _SHA256_HEX_RE.fullmatch(token_sha256):
            raise ValidationError(
                "INVALID_TOKEN_HASH",
                "Token digest must be a 64-character lowercase hex SHA-256.",
            )
        if self._org_repo.get_by_id(org_id) is None:
            raise NotFoundError("ORG_NOT_FOUND", "Organization does not exist.")
        if self._token_repo.get_by_id(token_id) is not None:
            raise ConflictError("TOKEN_ID_EXISTS", "Token ID already exists.")
        if self._token_repo.get_by_sha256(token_sha256) is not None:
            raise ConflictError("TOKEN_HASH_EXISTS", "Token digest already registered.")

        record = ServiceTokenRecord(
            token_id=token_id,
            org_id=org_id,
            principal_role=principal_role,
            token_sha256=token_sha256,
            revoked_at_utc=None,
        )
        self._token_repo.create(record)
        return record

    def revoke_token(
        self,
        token_id: str,
        revoked_at_utc: str | None = None,
    ) -> ServiceTokenRecord:
        """Revoke an existing service token immediately."""
        existing = self._token_repo.get_by_id(token_id)
        if existing is None:
            raise NotFoundError("TOKEN_NOT_FOUND", "Token does not exist.")
        ts = revoked_at_utc or _utc_now_iso()
        self._token_repo.revoke(token_id, ts)
        updated = self._token_repo.get_by_id(token_id)
        if updated is None:
            raise NotFoundError("TOKEN_NOT_FOUND", "Token disappeared after revocation.")
        return updated

    def authenticate_token(self, raw_bearer_token: str) -> ServiceTokenRecord:
        """Verify bearer token via SHA-256 + ``hmac.compare_digest``; reject revoked tokens."""
        if (
            not isinstance(raw_bearer_token, str)
            or not raw_bearer_token
            or len(raw_bearer_token) > MAX_STRING_LEN
            or any(ch.isspace() for ch in raw_bearer_token)
        ):
            raise UnauthorizedError("TOKEN_INVALID", "Authentication credentials are invalid.")

        candidate_sha256 = hashlib.sha256(raw_bearer_token.encode("utf-8")).hexdigest()
        record = self._token_repo.get_by_sha256(candidate_sha256)
        if record is None or not hmac.compare_digest(record.token_sha256, candidate_sha256):
            raise UnauthorizedError("TOKEN_INVALID", "Authentication credentials are invalid.")
        if record.revoked_at_utc is not None:
            raise UnauthorizedError("TOKEN_REVOKED", "Authentication token has been revoked.")
        return record

    def is_key_valid_at_index(
        self,
        org_id: str,
        key_id: str,
        role: str,
        target_log_index: int,
    ) -> KeyCheckResult:
        """Evaluate issuer key validity strictly at ``target_log_index``."""
        if not _is_strict_nonneg_int(target_log_index):
            return KeyCheckResult(
                valid=False,
                status="InvalidIndex",
                reason="target_log_index must be a non-negative integer.",
                key=None,
            )

        key = self._key_repo.get(org_id, key_id)
        if key is None:
            return KeyCheckResult(
                valid=False,
                status="Unknown",
                reason="Signing key is not registered for organization.",
                key=None,
            )

        if key.role != role:
            return KeyCheckResult(
                valid=False,
                status="RoleMismatch",
                reason="Signing key role does not match required role.",
                key=key,
            )

        if key.state == "Pending":
            return KeyCheckResult(
                valid=False,
                status="Pending",
                reason="Signing key is not yet activated.",
                key=key,
            )

        if target_log_index < key.reg_log_index:
            return KeyCheckResult(
                valid=False,
                status="NotYetActive",
                reason="Signing key was not active at target log index.",
                key=key,
            )

        if key.revoked_log_index is not None and target_log_index >= key.revoked_log_index:
            return KeyCheckResult(
                valid=False,
                status="Revoked",
                reason="Signing key was revoked at or before target log index.",
                key=key,
            )

        if key.retired_log_index is not None and target_log_index >= key.retired_log_index:
            return KeyCheckResult(
                valid=False,
                status="Retired",
                reason="Signing key was retired at or before target log index.",
                key=key,
            )

        if key.state == "Retiring":
            return KeyCheckResult(
                valid=True,
                status="Retiring",
                reason="Signing key is valid during rotation grace period.",
                key=key,
            )

        return KeyCheckResult(
            valid=True,
            status="Active",
            reason="Signing key is valid at target log index.",
            key=key,
        )

    def is_leaf_suspect(self, org_id: str, key_id: str, leaf_index: int) -> bool:
        """Return True iff ``leaf_index`` is in ``[compromise_start_index, revoked_log_index)``."""
        if not _is_strict_nonneg_int(leaf_index):
            return False
        key = self._key_repo.get(org_id, key_id)
        if key is None:
            return False
        if key.compromise_start_index is None or key.revoked_log_index is None:
            return False
        return key.compromise_start_index <= leaf_index < key.revoked_log_index

    def record_audit_event(
        self,
        *,
        request_id: str,
        http_status: int,
        error_code: str,
        route: str,
        reason: str,
        org_id: str | None = None,
        event_type: str | None = None,
        timestamp_utc: str | None = None,
    ) -> int:
        """Write a redacted security audit entry into ``security_audit_logs``."""
        record = AuditLogRecord(
            timestamp_utc=timestamp_utc or _utc_now_iso(),
            request_id=request_id,
            http_status=http_status,
            error_code=error_code,
            route=route,
            org_id=org_id,
            event_type=event_type,
            reason=redact_audit_reason(reason),
        )
        return self._audit_repo.append(record)

    def apply_key_event(
        self,
        *,
        event_type: str,
        org_id: str,
        key_id: str,
        log_index: int,
        public_key_b64: str | None = None,
        role: str | None = None,
        new_key_id: str | None = None,
        new_public_key_b64: str | None = None,
        cutover_mode: str | None = None,
        compromise_start_index: int | None = None,
    ) -> IssuerKeyRecord:
        """Apply a key-lifecycle event to ``issuer_keys`` (helper for E2.2 replay/ingestion)."""
        if not _is_strict_nonneg_int(log_index):
            raise ValidationError("INVALID_LOG_INDEX", "log_index must be a non-negative integer.")
        if self._org_repo.get_by_id(org_id) is None:
            raise NotFoundError("ORG_NOT_FOUND", "Organization does not exist.")

        if event_type == "gov.issuer.key.registered":
            if not public_key_b64 or not role:
                raise ValidationError(
                    "MISSING_KEY_FIELDS",
                    "public_key_b64 and role are required for key registration.",
                )
            try:
                decode_ed25519_public_key(public_key_b64)
            except SignatureVerificationError as exc:
                raise ValidationError(
                    "INVALID_PUBLIC_KEY",
                    "public_key_b64 is not a valid Ed25519 public key.",
                ) from exc
            if self._key_repo.get(org_id, key_id) is not None:
                raise ConflictError("KEY_ALREADY_EXISTS", "Issuer key already registered.")
            record = IssuerKeyRecord(
                org_id=org_id,
                key_id=key_id,
                public_key_b64=public_key_b64,
                role=role,
                state="Active",
                reg_log_index=log_index,
            )
            self._key_repo.upsert(record)
            return record

        if event_type == "gov.issuer.key.rotated":
            if not new_key_id or not new_public_key_b64 or cutover_mode not in {
                "IMMEDIATE",
                "GRACE_PERIOD",
            }:
                raise ValidationError(
                    "INVALID_ROTATION",
                    "new_key_id, new_public_key_b64, and valid cutover_mode are required.",
                )
            if new_key_id == key_id:
                raise ValidationError(
                    "DUPLICATE_ROTATION_KEY",
                    "new_key_id must differ from old key_id.",
                )
            try:
                decode_ed25519_public_key(new_public_key_b64)
            except SignatureVerificationError as exc:
                raise ValidationError(
                    "INVALID_PUBLIC_KEY",
                    "new_public_key_b64 is not a valid Ed25519 public key.",
                ) from exc
            old_key = self._key_repo.get(org_id, key_id)
            if old_key is None:
                raise NotFoundError("KEY_NOT_FOUND", "Old issuer key does not exist.")
            if old_key.state in {"Retired", "Revoked"}:
                raise ConflictError(
                    "KEY_INVALID_STATE",
                    "Retired or revoked keys cannot be rotated.",
                )
            if self._key_repo.get(org_id, new_key_id) is not None:
                raise ConflictError("KEY_ALREADY_EXISTS", "New issuer key ID already exists.")

            if cutover_mode == "IMMEDIATE":
                self._key_repo.update_state(
                    org_id,
                    key_id,
                    "Retired",
                    retired_log_index=log_index,
                    revoked_log_index=old_key.revoked_log_index,
                    compromise_start_index=old_key.compromise_start_index,
                )
            else:
                self._key_repo.update_state(
                    org_id,
                    key_id,
                    "Retiring",
                    retired_log_index=old_key.retired_log_index,
                    revoked_log_index=old_key.revoked_log_index,
                    compromise_start_index=old_key.compromise_start_index,
                )

            new_record = IssuerKeyRecord(
                org_id=org_id,
                key_id=new_key_id,
                public_key_b64=new_public_key_b64,
                role=old_key.role,
                state="Active",
                reg_log_index=log_index,
            )
            self._key_repo.upsert(new_record)
            return new_record

        if event_type == "gov.issuer.key.revoked":
            target = self._key_repo.get(org_id, key_id)
            if target is None:
                raise NotFoundError("KEY_NOT_FOUND", "Target issuer key does not exist.")
            if target.state == "Revoked":
                raise ConflictError("KEY_ALREADY_REVOKED", "Issuer key is already revoked.")
            if compromise_start_index is not None and (
                not _is_strict_nonneg_int(compromise_start_index)
                or compromise_start_index > log_index
            ):
                raise ValidationError(
                    "INVALID_COMPROMISE_INDEX",
                    "compromise_start_index must satisfy 0 <= index <= revoked_log_index.",
                )
            self._key_repo.update_state(
                org_id,
                key_id,
                "Revoked",
                retired_log_index=target.retired_log_index,
                revoked_log_index=log_index,
                compromise_start_index=compromise_start_index,
            )
            updated = self._key_repo.get(org_id, key_id)
            if updated is None:
                raise NotFoundError("KEY_NOT_FOUND", "Target issuer key disappeared after revoke.")
            return updated

        raise ValidationError(
            "UNSUPPORTED_KEY_EVENT",
            "Event type is not a supported issuer key lifecycle event.",
        )
