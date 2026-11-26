"""Bounded in-memory enrichment cache and provider retry delays."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from math import ceil
from threading import Lock
from time import monotonic
from typing import TypeVar, cast

from .models import LookupResult, LookupStatus


T = TypeVar("T")
CacheKey = tuple[str, str, str]


@dataclass(frozen=True)
class _RetryDelay:
    until: float
    source: str
    http_status: int


class EnrichmentCache:
    """Share one instance across lookups in the same application process."""

    def __init__(
        self,
        *,
        max_entries: int = 512,
        found_ttl: float = 300,
        empty_ttl: float = 60,
        default_retry_delay: float = 60,
        clock: Callable[[], float] = monotonic,
        source_ttl_overrides: Mapping[str, float] | None = None,
    ) -> None:
        if max_entries < 1 or min(found_ttl, empty_ttl, default_retry_delay) < 0:
            raise ValueError("Cache capacity must be positive and durations nonnegative")
        self._ttl_overrides = dict(source_ttl_overrides or {})
        self._hits = 0
        self._misses = 0
        self._expiries = 0
        self._max_entries = max_entries
        self._found_ttl = found_ttl
        self._empty_ttl = empty_ttl
        self._default_retry_delay = default_retry_delay
        self._clock = clock
        self._entries: OrderedDict[CacheKey, tuple[float, LookupResult[object]]] = OrderedDict()
        self._delays: dict[str, _RetryDelay] = {}
        self._provider_locks: dict[str, Lock] = {}
        self._lock = Lock()

    def lookup(
        self, source: str, query: str, subject: str, fetch: Callable[[], LookupResult[T]]
    ) -> LookupResult[T]:
        """Reuse recent results and serialize requests to the same provider."""
        key = (source, query, subject)
        with self._lock:
            provider_lock = self._provider_locks.get(source)
            if provider_lock is None:
                provider_lock = self._provider_locks[source] = Lock()

        with provider_lock:
            with self._lock:
                now = self._clock()
                entry = self._entries.get(key)
                if entry is not None:
                    expires, result = entry
                    if expires > now:
                        self._entries.move_to_end(key)
                        self._hits += 1
                        # Each collector owns the result type for its source and query.
                        return cast(LookupResult[T], result)
                    self._expiries += 1
                    del self._entries[key]
                self._misses += 1

                delay = self._delays.get(source)
                if delay is not None:
                    remaining = delay.until - now
                    if remaining > 0:
                        reason = "Provider rate limit" if delay.http_status == 429 else "Provider retry delay"
                        return LookupResult(
                            LookupStatus.SOURCE_UNAVAILABLE,
                            source=delay.source,
                            detail=reason,
                            http_status=delay.http_status,
                            retry_after_seconds=ceil(remaining),
                        )
                    del self._delays[source]

            fresh = fetch()
            with self._lock:
                self._remember(key, fresh)
            return fresh

    def stats(self) -> dict[str, int]:
        """Observability counters; cache hits are never reported as fresh lookups."""
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "expiries": self._expiries,
                "entries": len(self._entries),
            }

    def _remember(self, key: CacheKey, result: LookupResult[object]) -> None:
        now = self._clock()
        if result.http_status == 429 or (
            result.http_status == 503 and result.retry_after_seconds is not None
        ):
            delay = result.retry_after_seconds
            if delay is None:
                delay = self._default_retry_delay
            source = key[0]
            self._delays[source] = _RetryDelay(
                now + delay, result.source or source, result.http_status
            )
            return

        override = self._ttl_overrides.get(key[0])
        if result.status == LookupStatus.FOUND:
            ttl = self._found_ttl if override is None else override
        elif result.status == LookupStatus.NO_RECORDS:
            ttl = self._empty_ttl if override is None else min(override, self._empty_ttl)
        else:
            return
        self._entries[key] = (now + ttl, result)
        if len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)


def cached_lookup(
    cache: EnrichmentCache | None,
    source: str,
    query: str,
    subject: str,
    fetch: Callable[[], LookupResult[T]],
) -> LookupResult[T]:
    if cache is None:
        return fetch()
    return cache.lookup(source, query, subject, fetch)
