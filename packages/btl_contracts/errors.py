"""Typed, redacted error hierarchy for BTL contract parsing and validation.

Error messages are intentionally static/generic and never echo raw attacker
payload values, nonces, private keys, or PII (NF05).
"""

from typing import Final


class ContractError(ValueError):
    """Base error for contract parsing, schema, and signer-policy violations."""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code: Final[str] = code
        self.message: Final[str] = message
        self.http_status: Final[int] = http_status

    def to_error_body(self) -> dict[str, str]:
        """Return a redacted deterministic JSON error payload."""
        return {"code": self.code, "message": self.message}


class PayloadTooLargeError(ContractError):
    """Raised when raw UTF-8 request bytes exceed MAX_PAYLOAD_BYTES (HTTP 413)."""

    def __init__(self, message: str = "Payload exceeds maximum allowed byte size.") -> None:
        super().__init__(code="PAYLOAD_TOO_LARGE", message=message, http_status=413)


class InvalidUtf8Error(ContractError):
    """Raised when raw bytes are not valid UTF-8 (HTTP 400)."""

    def __init__(self, message: str = "Payload is not valid UTF-8.") -> None:
        super().__init__(code="INVALID_UTF8", message=message, http_status=400)


class InvalidUnicodeError(ContractError):
    """Raised on lone UTF-16 surrogates or disallowed NUL bytes (HTTP 400)."""

    def __init__(
        self,
        code: str = "INVALID_UNICODE",
        message: str = "Payload contains disallowed Unicode characters.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=400)


class MalformedJsonError(ContractError):
    """Raised on syntactically invalid JSON or unsupported root type (HTTP 400)."""

    def __init__(self, message: str = "Payload is not valid JSON.") -> None:
        super().__init__(code="MALFORMED_JSON", message=message, http_status=400)


class DuplicateJsonKeyError(ContractError):
    """Raised when a JSON object contains duplicate keys (HTTP 400)."""

    def __init__(self, message: str = "Duplicate JSON object key rejected.") -> None:
        super().__init__(code="DUPLICATE_JSON_KEY", message=message, http_status=400)


class FloatNotAllowedError(ContractError):
    """Raised when a JSON payload contains floating-point numbers (HTTP 400)."""

    def __init__(self, message: str = "Floating-point numbers are not allowed.") -> None:
        super().__init__(code="FLOAT_NOT_ALLOWED", message=message, http_status=400)


class NonFiniteNumberError(ContractError):
    """Raised when a JSON payload contains NaN, Infinity, or -Infinity (HTTP 400)."""

    def __init__(self, message: str = "Non-finite numeric constants are not allowed.") -> None:
        super().__init__(code="NON_FINITE_NUMBER", message=message, http_status=400)


class IntegerOutOfRangeError(ContractError):
    """Raised when a JSON integer exceeds IEEE-754 safe integer bounds (HTTP 400)."""

    def __init__(
        self,
        message: str = "Integer exceeds allowed safe precision range.",
    ) -> None:
        super().__init__(code="INTEGER_OUT_OF_RANGE", message=message, http_status=400)


class MaxDepthExceededError(ContractError):
    """Raised when JSON container nesting depth exceeds MAX_JSON_DEPTH (HTTP 400)."""

    def __init__(self, message: str = "JSON nesting depth exceeds maximum allowed.") -> None:
        super().__init__(code="MAX_DEPTH_EXCEEDED", message=message, http_status=400)


class StringTooLongError(ContractError):
    """Raised when any JSON key or string value exceeds MAX_STRING_LEN (HTTP 400)."""

    def __init__(self, message: str = "JSON string exceeds maximum allowed length.") -> None:
        super().__init__(code="STRING_TOO_LONG", message=message, http_status=400)


class ProhibitedFieldError(ContractError):
    """Raised when a prohibited PII or secret field name is detected (HTTP 422)."""

    def __init__(self, message: str = "Prohibited sensitive field rejected.") -> None:
        super().__init__(code="PROHIBITED_FIELD", message=message, http_status=422)


class SchemaValidationError(ContractError):
    """Raised when a parsed object fails strict CloudEvents/data validation (HTTP 422)."""

    def __init__(self, message: str = "Event failed strict schema validation.") -> None:
        super().__init__(code="SCHEMA_VALIDATION_FAILED", message=message, http_status=422)


class SignerPolicyError(ContractError):
    """Raised when signatures violate EVENT_SIGNER_POLICY (HTTP 422)."""

    def __init__(
        self,
        code: str = "SIGNER_POLICY_VIOLATION",
        message: str = "Event signatures violate signer policy.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)
