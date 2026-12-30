"""In-memory short-lived demo session token store for TB-1 synthetic walkthroughs.

Security properties:
- Stores ONLY SHA-256 digests of opaque CSPRNG tokens (zero plaintext token retention).
- Constant-time digest comparison via ``hmac.compare_digest``.
- Short TTL (15 minutes) with automatic expiry pruning.
- Rate-limited session minting per client IP (20 requests / 60s).
- Zero logging of tokens, nonces, or PII.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Final, Literal

DemoRole = Literal["officer", "auditor"]

DEMO_SESSION_TTL_SEC: Final[int] = 900
DEMO_SESSION_RATE_LIMIT: Final[int] = 20
DEMO_SESSION_RATE_WINDOW_SEC: Final[float] = 60.0
DEMO_SESSION_NOTICE: Final[str] = (
    "Demo role session for synthetic walkthrough — production enforces "
    "mTLS, OIDC RBAC, and HSM-backed dual signing."
)


@dataclass(frozen=True)
class _SessionRecord:
    role: DemoRole
    expires_at: float


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class DemoSessionStore:
    """Thread-safe in-memory hashed session store scoped to one TB-1 app instance."""

    def __init__(
        self,
        *,
        ttl_sec: int = DEMO_SESSION_TTL_SEC,
        rate_limit: int = DEMO_SESSION_RATE_LIMIT,
        rate_window_sec: float = DEMO_SESSION_RATE_WINDOW_SEC,
    ) -> None:
        self._ttl_sec = ttl_sec
        self._rate_limit = rate_limit
        self._rate_window_sec = rate_window_sec
        self._lock = threading.Lock()
        self._sessions: dict[str, _SessionRecord] = {}
        self._hits: dict[str, deque[float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if v.expires_at <= now]
        for k in expired:
            self._sessions.pop(k, None)

    def check_rate_limit(self, client_key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._hits.setdefault(client_key, deque())
            cutoff = now - self._rate_window_sec
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._rate_limit:
                return False
            dq.append(now)
            return True

    def issue(self, role: DemoRole) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        digest = _digest(token)
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._sessions[digest] = _SessionRecord(
                role=role,
                expires_at=now + self._ttl_sec,
            )
        return token, self._ttl_sec

    def verify(self, token: str) -> DemoRole | None:
        candidate = _digest(token)
        now = time.monotonic()
        matched_role: DemoRole | None = None
        with self._lock:
            self._prune_locked(now)
            for stored_digest, rec in self._sessions.items():
                if hmac.compare_digest(candidate, stored_digest):
                    matched_role = rec.role
        return matched_role
