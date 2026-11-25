"""Rate limiting backends.

CP5.5 replaces process-local limiters at request call sites with PostgreSQL
fixed-window counters exposed through the narrow ``consume_rate_limit``
SECURITY DEFINER function. The legacy in-memory limiter remains only for unit
tests and the AI analyst call site, which is integrated with PR #6.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections import deque
from dataclasses import dataclass
from threading import Lock

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

RATE_LIMIT_SECRET_ENV = "PROTEUS_RATE_LIMIT_SECRET"


@dataclass(frozen=True)
class RateLimitDecision:
    admitted: bool
    remaining: int
    retry_after_seconds: int | None


class SlidingWindowLimiter:
    """Legacy process-local limiter (not shared across workers)."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        self._limit = limit
        self._window = float(window_seconds)
        self._hits: dict[str, deque[float]] = {}
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        """Record a hit for key; return False when the window is exhausted."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            cutoff = now - self._window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                return False
            bucket.append(now)
            if len(self._hits) > 2048:
                for stale_key in [k for k, v in self._hits.items() if not v]:
                    self._hits.pop(stale_key, None)
            return True


class SharedRateLimiter:
    """PostgreSQL fixed-window limiter using the CP5.5 definer.

    Keys are HMAC-SHA256 hashed with a server-side secret; raw IPs, emails and
    user identifiers never leave the application. Missing secret, invalid
    window, or database failure fails closed (raises) rather than admitting.
    """

    ALLOWED_SCOPES = frozenset({"ip", "user", "organization", "operation"})

    def __init__(self, scope: str, limit: int, window_seconds: int) -> None:
        if scope not in self.ALLOWED_SCOPES:
            raise ValueError(f"unsupported rate-limit scope: {scope}")
        if limit <= 0:
            raise ValueError("limit must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.scope = scope
        self.limit = limit
        self.window_seconds = window_seconds

    def _hash_key(self, key: str) -> str:
        secret = os.environ.get(RATE_LIMIT_SECRET_ENV, "").strip()
        if not secret:
            raise RuntimeError("rate limit secret is not configured")
        return hmac.new(secret.encode("utf-8"), key.encode("utf-8"), hashlib.sha256).hexdigest()

    async def check(self, db: AsyncSession, key: str) -> RateLimitDecision:
        digest = self._hash_key(key)
        result = await db.execute(
            text(
                "SELECT admitted, valid_window, remaining, retry_after_seconds "
                "FROM public.consume_rate_limit(:scope, :hash, :window, :limit)"
            ),
            {
                "scope": self.scope,
                "hash": digest,
                "window": self.window_seconds,
                "limit": self.limit,
            },
        )
        row = result.mappings().one()
        if not row["valid_window"]:
            raise RuntimeError("invalid rate-limit window configuration")
        return RateLimitDecision(
            admitted=bool(row["admitted"]),
            remaining=int(row["remaining"] or 0),
            retry_after_seconds=row["retry_after_seconds"],
        )

    async def allow(self, db: AsyncSession, key: str) -> bool:
        return (await self.check(db, key)).admitted
