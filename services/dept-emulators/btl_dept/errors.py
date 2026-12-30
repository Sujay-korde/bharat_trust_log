"""Typed, redacted error hierarchy for TB-1 department emulators."""

from __future__ import annotations

from typing import Final


class DeptError(Exception):
    """Base redacted HTTP/domain error for TB-1 mock departments."""

    def __init__(self, code: str, message: str, http_status: int = 500) -> None:
        super().__init__(message)
        self.code: Final[str] = code
        self.message: Final[str] = message
        self.http_status: Final[int] = http_status
