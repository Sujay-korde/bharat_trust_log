"""Redacted error hierarchy for TB-3 monitor services (NF05)."""

from __future__ import annotations


class MonitorError(Exception):
    """Structured error carrying only redacted code, safe message, and HTTP status."""

    def __init__(self, code: str, message: str, http_status: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
