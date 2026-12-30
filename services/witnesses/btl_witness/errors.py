"""Typed, redacted error hierarchy for C2SP witness services (TB-3).

All messages are static/generic and never echo bearer tokens, keys, or attacker payloads (NF05).
"""

from __future__ import annotations

from typing import Final


class WitnessError(Exception):
    """Base redacted HTTP error for COMP-08 witness services."""

    def __init__(self, code: str, message: str, http_status: int = 500) -> None:
        super().__init__(message)
        self.code: Final[str] = code
        self.message: Final[str] = message
        self.http_status: Final[int] = http_status
