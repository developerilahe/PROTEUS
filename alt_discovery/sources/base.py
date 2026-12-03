"""Shared source interface, rate limiting and safe extraction helpers."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

from ..http import FetchError, Response, fetch as default_fetch
from ..models import Observation, SourceResult, utc_now

FetchFn = Callable[..., Response]


class SourceError(RuntimeError):
    """Classified source failure safe to display without raw provider data."""


@dataclass
class RateLimiter:
    """Small in-process limiter; one process, one request at a time per source."""

    min_interval_seconds: float
    _last: float = field(default=0.0, init=False)

    def wait(self) -> None:
        if self.min_interval_seconds <= 0:
            return
        elapsed = time.monotonic() - self._last
        remaining = self.min_interval_seconds - elapsed
        if remaining > 0:
            time.sleep(remaining)
        self._last = time.monotonic()


@dataclass
class SourceContext:
    timeout: float = 30.0
    max_bytes: int = 12_000_000
    limit: int = 500
    fetcher: FetchFn = default_fetch
    rate_limiter: RateLimiter | None = None
    user_agent: str = ""
    now: str = ""

    def get(self, url: str, *, allowed_hosts: tuple[str, ...], retries: int = 0) -> Response:
        if self.rate_limiter is not None:
            self.rate_limiter.wait()
        kwargs = {
            "allowed_hosts": allowed_hosts,
            "timeout": self.timeout,
            "max_bytes": self.max_bytes,
            "retries": retries,
        }
        if self.user_agent:
            kwargs["user_agent"] = self.user_agent
        return self.fetcher(url, **kwargs)


class DiscoverySource(Protocol):
    source_id: str
    source_kind: str
    description: str
    terms_url: str
    rate_limit: str
    requires_domain: bool
    discovery_capability: str

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        ...


def record_id(*parts: str) -> str:
    """Stable, non-reversible provenance identifier for a provider record."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()
    return digest[:24]


def safe_error(exc: BaseException) -> str:
    """Classify failures by type; never echo provider/proxy text."""
    if isinstance(exc, FetchError):
        text = str(exc)
        # FetchError messages are authored locally, but bound them anyway.
        return (text or type(exc).__name__)[:160]
    return type(exc).__name__


def status_for_http(status: int) -> str:
    if status == 200:
        return "ok"
    if status == 429:
        return "rate_limited"
    if status in (401, 403):
        return "unavailable"
    if status in (500, 502, 503, 504):
        return "unavailable"
    return f"http_{status}"


def result_from_error(
    source: "DiscoverySource",
    exc: BaseException,
    *,
    started_at: str,
    request_count: int = 1,
) -> SourceResult:
    status = "rate_limited" if "429" in str(exc) else "error"
    if isinstance(exc, (TimeoutError,)):
        status = "timeout"
    return SourceResult(
        source_id=source.source_id,
        status=status,
        request_count=request_count,
        started_at=started_at,
        completed_at=utc_now(),
        error=safe_error(exc),
    )


def make_observation(
    *,
    domain: str,
    source_id: str,
    source_kind: str,
    source_record_id: str,
    collected_at: str,
    observed_at: str | None = None,
    certificate_id: str | None = None,
    certificate_ids: tuple[str, ...] = (),
    cert_not_before: str | None = None,
    cert_not_after: str | None = None,
    registration_age_days: int | None = None,
    registration_source: str | None = None,
    observed_url: str | None = None,
    metadata: dict[str, str] | None = None,
) -> Observation:
    return Observation(
        domain=domain,
        source_id=source_id,
        source_kind=source_kind,
        source_record_id=source_record_id,
        collected_at=collected_at,
        observed_at=observed_at,
        certificate_id=certificate_id,
        certificate_ids=tuple(sorted(set(certificate_ids))),
        cert_not_before=cert_not_before,
        cert_not_after=cert_not_after,
        registration_age_days=registration_age_days,
        registration_source=registration_source,
        observed_url=observed_url,
        metadata=tuple(sorted((metadata or {}).items())),
    )
