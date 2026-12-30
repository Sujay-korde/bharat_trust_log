"""Typed, redacted error hierarchy for BTL Core Service (TB-2).

All error messages are intentionally static/generic and never echo attacker
payload values, bearer tokens, nonces N, private keys, or PII (NF05).
"""

from typing import Final


class BtlCoreError(Exception):
    """Base error for BTL Core storage, registry, lifecycle, and log engine failures."""

    def __init__(self, code: str, message: str, http_status: int = 500) -> None:
        super().__init__(message)
        self.code: Final[str] = code
        self.message: Final[str] = message
        self.http_status: Final[int] = http_status

    @property
    def error_code(self) -> str:
        """Alias for canonical ``code`` attribute."""
        return self.code

    @property
    def safe_message(self) -> str:
        """Alias for redacted static ``message`` attribute."""
        return self.message

    def to_error_body(self) -> dict[str, str]:
        """Return a redacted deterministic JSON error body."""
        return {"code": self.code, "message": self.message}


class InvalidJsonError(BtlCoreError):
    """Raised on malformed JSON, UTF-8, depth, string, duplicate key, or float (HTTP 400)."""

    def __init__(
        self,
        code: str = "INVALID_JSON",
        message: str = "Request body failed strict JSON parsing.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=400)


class InvalidRangeError(BtlCoreError):
    """Raised when a log entry pagination range is invalid or exceeds limits (HTTP 400)."""

    def __init__(
        self,
        code: str = "INVALID_RANGE",
        message: str = "Requested log entry range is invalid.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=400)


class UnauthorizedError(BtlCoreError):
    """Raised on missing, invalid, or revoked bearer/holder authentication (HTTP 401)."""

    def __init__(
        self,
        code: str = "UNAUTHENTICATED",
        message: str = "Authentication credentials are invalid or revoked.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=401)


class ForbiddenError(BtlCoreError):
    """Raised when an authenticated principal lacks required authorization (HTTP 403)."""

    def __init__(
        self,
        code: str = "FORBIDDEN",
        message: str = "Principal is not authorized for this operation.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=403)


class KeyRevokedError(ForbiddenError):
    """Raised when a signing key is unknown, inactive, or revoked at target index (HTTP 403)."""

    def __init__(
        self,
        code: str = "KEY_REVOKED",
        message: str = "Signing key is revoked or not active at current log index.",
    ) -> None:
        super().__init__(code=code, message=message)


class NotFoundError(BtlCoreError):
    """Raised when a referenced entity does not exist (HTTP 404)."""

    def __init__(
        self,
        code: str = "NOT_FOUND",
        message: str = "Requested resource was not found.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=404)


class ConflictError(BtlCoreError):
    """Raised on duplicate entities or invalid state transitions (HTTP 409)."""

    def __init__(
        self,
        code: str = "CONFLICT",
        message: str = "Resource conflict or invalid state transition.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=409)


class IdempotencyConflictError(ConflictError):
    """Raised when ``(source, event_id)`` is replayed with a different canonical hash."""

    def __init__(
        self,
        message: str = "Event ID already submitted with a different payload hash.",
    ) -> None:
        super().__init__(code="IDEMPOTENCY_CONFLICT", message=message)


class InvalidTransitionError(ConflictError):
    """Raised when a lifecycle event violates the D2 v2 state machine (HTTP 409)."""

    def __init__(
        self,
        message: str = "Requested event is not a valid transition from current state.",
    ) -> None:
        super().__init__(code="INVALID_TRANSITION", message=message)


class DuplicateUniquenessTagError(ConflictError):
    """Raised when an active record already holds the same HMAC uniqueness tag (HTTP 409)."""

    def __init__(
        self,
        message: str = "An active record already exists for this uniqueness tag.",
    ) -> None:
        super().__init__(code="DUPLICATE_UNIQUENESS_TAG", message=message)


class PayloadTooLargeError(BtlCoreError):
    """Raised when raw request bytes exceed MAX_PAYLOAD_BYTES (HTTP 413)."""

    def __init__(
        self,
        message: str = "Request body exceeds maximum allowed payload size.",
    ) -> None:
        super().__init__(code="PAYLOAD_TOO_LARGE", message=message, http_status=413)


class ValidationError(BtlCoreError):
    """Raised on invalid registry, lifecycle, or key-lifecycle inputs (HTTP 422)."""

    def __init__(
        self,
        code: str = "SCHEMA_VALIDATION_ERROR",
        message: str = "Input failed domain validation.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)


class SchemaValidationError(ValidationError):
    """Raised when payload fails strict Pydantic v2 allowlist validation (HTTP 422)."""

    def __init__(
        self,
        message: str = "Event payload failed strict schema validation.",
    ) -> None:
        super().__init__(code="SCHEMA_VALIDATION_ERROR", message=message)


class BackdatedNormalEventError(ValidationError):
    """Raised when a NORMAL event's decision_time exceeds backdating window (HTTP 422)."""

    def __init__(
        self,
        message: str = "NORMAL submission decision_time exceeds backdating window.",
    ) -> None:
        super().__init__(code="BACKDATED_NORMAL_EVENT", message=message)


class InvalidFutureTimestampError(ValidationError):
    """Raised when decision_time is too far ahead of server accepted_at (HTTP 422)."""

    def __init__(
        self,
        message: str = "Event decision_time exceeds allowed future clock skew.",
    ) -> None:
        super().__init__(code="INVALID_FUTURE_TIMESTAMP", message=message)


class InvalidSignaturesError(ValidationError):
    """Raised when required signatures are missing, duplicated, or invalid (HTTP 422)."""

    def __init__(
        self,
        message: str = "Event failed required Ed25519 signature policy checks.",
    ) -> None:
        super().__init__(code="INVALID_SIGNATURES", message=message)


class CompromiseWindowInvalidError(ValidationError):
    """Raised when compromise_start_index is outside ``[0, revoked_log_index]`` (HTTP 422)."""

    def __init__(
        self,
        message: str = "compromise_start_index must satisfy 0 <= index <= revoked_log_index.",
    ) -> None:
        super().__init__(code="COMPROMISE_WINDOW_INVALID", message=message)


class RateLimitedError(BtlCoreError):
    """Raised when a caller exceeds the configured token-bucket limit (HTTP 429)."""

    def __init__(
        self,
        message: str = "Rate limit exceeded; retry later.",
    ) -> None:
        super().__init__(code="RATE_LIMITED", message=message, http_status=429)


class LogIntegrityError(BtlCoreError):
    """Fail-closed error raised when persisted Merkle log or checkpoints are corrupted."""

    def __init__(
        self,
        code: str = "LOG_INTEGRITY_VIOLATION",
        message: str = "Persisted log failed startup integrity verification.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=500)
