"""Process-local sliding-window rate limiting.

Deliberately simple: Stage 2 has not introduced a shared counter store yet, and
both the URL evaluator and the AI endpoints are single-worker MVP surfaces.
The limiter is per key (client IP) and fails closed under burst.

If the app is ever run with multiple workers, replace this with a shared store;
the call sites do not need to change beyond construction.
"""
from __future__ import annotations

import time
from collections import deque
from threading import Lock


class SlidingWindowLimiter:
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
            # Opportunistic cleanup so idle keys do not accumulate forever.
            if len(self._hits) > 2048:
                for stale_key in [k for k, v in self._hits.items() if not v]:
                    self._hits.pop(stale_key, None)
            return True
