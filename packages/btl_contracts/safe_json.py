"""Hostile-input JSON parser executed strictly BEFORE Pydantic deserialization.

Enforces BTL input-hardening rules (P3-D03, NF07, T12, TEST-12, TEST-32):
- Raw UTF-8 byte length <= MAX_PAYLOAD_BYTES (16384) -> HTTP 413
- Valid UTF-8 with no NUL bytes and no lone UTF-16 surrogates -> HTTP 400
- No duplicate object keys (prevents JCS/parser differentials) -> HTTP 400
- No floating-point numbers, NaN, Infinity, or -Infinity -> HTTP 400
- Iterative nesting depth <= MAX_JSON_DEPTH (6) -> HTTP 400 (no RecursionError DoS)
- Iterative string length (keys & values) <= MAX_STRING_LEN (256) -> HTTP 400
- IEEE-754 safe integer bounds (±(2^53 - 1)) -> HTTP 400 (cross-JS verifier parity)
- Zero echoing of raw attacker payload values in error messages (NF05)
"""

from __future__ import annotations

import json
from typing import Any, Final

from packages.btl_common.constants import (
    MAX_JSON_DEPTH,
    MAX_PAYLOAD_BYTES,
    MAX_STRING_LEN,
)
from packages.btl_contracts.errors import (
    DuplicateJsonKeyError,
    FloatNotAllowedError,
    IntegerOutOfRangeError,
    InvalidUnicodeError,
    InvalidUtf8Error,
    MalformedJsonError,
    MaxDepthExceededError,
    NonFiniteNumberError,
    PayloadTooLargeError,
    StringTooLongError,
)

# IEEE-754 double exact integer range for RFC 8785 JCS / browser verifier parity
MAX_SAFE_JSON_INT: Final[int] = (1 << 53) - 1
MIN_SAFE_JSON_INT: Final[int] = -MAX_SAFE_JSON_INT


def _has_disallowed_unicode(value: str) -> tuple[bool, str]:
    """Return (is_invalid, code) if string contains NUL or lone UTF-16 surrogate."""
    for ch in value:
        code_point = ord(ch)
        if code_point == 0:
            return True, "NULL_BYTE_NOT_ALLOWED"
        if 0xD800 <= code_point <= 0xDFFF:
            return True, "INVALID_UNICODE"
    return False, ""


def _prescan_nesting_depth(text: str, max_depth: int) -> None:
    """Linear single-pass bracket/brace depth check prior to json.loads.

    Prevents CPython RecursionError DoS from payloads like ``'[' * 5000``.
    Strings and backslash escapes are skipped faithfully.
    """
    depth = 0
    in_string = False
    escaped = False

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise MaxDepthExceededError()
        elif ch in ("}", "]") and depth > 0:
            depth -= 1


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Custom object_pairs_hook rejecting duplicate JSON object keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKeyError()
        result[key] = value
    return result


def _reject_float(_raw: str) -> Any:
    """Custom parse_float hook rejecting all floating-point literals."""
    raise FloatNotAllowedError()


def _reject_constant(_raw: str) -> Any:
    """Custom parse_constant hook rejecting NaN, Infinity, and -Infinity."""
    raise NonFiniteNumberError()


def _parse_safe_int(raw: str) -> int:
    """Custom parse_int hook enforcing safe integer range without huge-int DoS."""
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise IntegerOutOfRangeError() from exc
    if value < MIN_SAFE_JSON_INT or value > MAX_SAFE_JSON_INT:
        raise IntegerOutOfRangeError()
    return value


def _validate_structure_iteratively(
    root: Any,
    *,
    max_depth: int,
    max_string_len: int,
) -> None:
    """Validate depth, string length, unicode safety, and allowed types iteratively."""
    stack: list[tuple[Any, int]] = [(root, 0)]

    while stack:
        current, parent_depth = stack.pop()

        if isinstance(current, dict):
            depth = parent_depth + 1
            if depth > max_depth:
                raise MaxDepthExceededError()
            for key, value in current.items():
                if not isinstance(key, str):
                    raise MalformedJsonError("JSON object keys must be strings.")
                if len(key) > max_string_len:
                    raise StringTooLongError()
                bad, err_code = _has_disallowed_unicode(key)
                if bad:
                    raise InvalidUnicodeError(
                        code=err_code,
                        message="JSON key contains disallowed character.",
                    )
                stack.append((value, depth))
        elif isinstance(current, list):
            depth = parent_depth + 1
            if depth > max_depth:
                raise MaxDepthExceededError()
            for item in current:
                stack.append((item, depth))
        elif isinstance(current, str):
            if len(current) > max_string_len:
                raise StringTooLongError()
            bad, err_code = _has_disallowed_unicode(current)
            if bad:
                raise InvalidUnicodeError(
                    code=err_code,
                    message="JSON string contains disallowed character.",
                )
        elif current is None or isinstance(current, bool):
            continue
        elif isinstance(current, int):
            if current < MIN_SAFE_JSON_INT or current > MAX_SAFE_JSON_INT:
                raise IntegerOutOfRangeError()
        else:
            raise MalformedJsonError("Payload contains unsupported JSON value type.")


def parse_safe_json(
    raw: bytes | bytearray | memoryview,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_string_len: int = MAX_STRING_LEN,
) -> Any:
    """Safely decode and validate raw UTF-8 JSON bytes into Python primitives.

    Raises typed ``ContractError`` subclasses mapped to HTTP 400 or 413.
    Never echoes raw attacker input in error messages.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise MalformedJsonError("Input payload must be raw UTF-8 bytes.")

    # Check length before copying buffer to prevent large-allocation DoS.
    byte_len = len(raw)
    if byte_len > max_bytes:
        raise PayloadTooLargeError()
    if byte_len == 0:
        raise MalformedJsonError("Payload body must not be empty.")

    raw_bytes = bytes(raw)
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InvalidUtf8Error() from exc

    bad_raw, err_code = _has_disallowed_unicode(text)
    if bad_raw:
        raise InvalidUnicodeError(
            code=err_code,
            message="Payload contains disallowed character.",
        )

    _prescan_nesting_depth(text, max_depth=max_depth)

    try:
        parsed: Any = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_float,
            parse_int=_parse_safe_int,
            parse_constant=_reject_constant,
        )
    except (
        DuplicateJsonKeyError,
        FloatNotAllowedError,
        IntegerOutOfRangeError,
        NonFiniteNumberError,
    ):
        raise
    except RecursionError as exc:
        raise MaxDepthExceededError() from exc
    except json.JSONDecodeError as exc:
        raise MalformedJsonError() from exc

    _validate_structure_iteratively(
        parsed,
        max_depth=max_depth,
        max_string_len=max_string_len,
    )
    return parsed


def parse_safe_json_object(
    raw: bytes | bytearray | memoryview,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_string_len: int = MAX_STRING_LEN,
) -> dict[str, Any]:
    """Safely parse raw UTF-8 JSON bytes and require the root value to be an object."""
    parsed = parse_safe_json(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_string_len=max_string_len,
    )
    if not isinstance(parsed, dict):
        raise MalformedJsonError("JSON root value must be an object.")
    return parsed
