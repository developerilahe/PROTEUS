"""Task 3 alternative domain discovery: data contracts and temporal rules.

This package is intentionally separate from ``core/`` so the research PoC can
add discovery sources without changing the production detection path. It reuses
PROTEUS normalization, confusable skeleton, lexical similarity and permutation
generation so candidate handling stays consistent with the existing baseline.

Security boundary: discovered domains are *never* resolved, visited or fetched.
Only fixed, allowlisted provider endpoints are queried.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Mapping

TOOL_NAME = "PROTEUS Task 3 Alternative Domain Discovery"
TOOL_VERSION = "0.1.0"

SOURCE_KIND_CT = "certificate_transparency"
SOURCE_KIND_BRAND_CLUSTER = "brand_cluster"
SOURCE_KIND_WEB_SCAN = "historical_web_scan"
SOURCE_KIND_PHISHING_FEED = "phishing_feed"
SOURCE_KIND_PASSIVE_DNS = "passive_dns"
SOURCE_KIND_HISTORICAL = "historical_web_index"

# A discovery source is never a validation source in the same run. This is the
# acceptance criterion, enforced in the data model rather than left to prose.
VALIDATION_SOURCES: frozenset[str] = frozenset()

STRENGTH_ORDER = {"STRONG": 3, "MODERATE": 2, "WEAK": 1, "NONE": 0}
CERT_NEW_DAYS = 30
CERT_RECENT_DAYS = 180
REGISTRATION_NEW_DAYS = 30
REGISTRATION_RECENT_DAYS = 180


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp with an explicit offset."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO timestamp; return None when absent or malformed.

    Date-only values are interpreted as midnight UTC and retain date precision
    only at the call site (age calculations remain bounded by whole days).
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.combine(date.fromisoformat(text), datetime.min.time())
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def age_days(value: str | None, *, now: str | None = None) -> int | None:
    """Whole days between ``value`` and ``now``; negative ages are clamped."""
    observed = parse_timestamp(value)
    current = parse_timestamp(now or utc_now())
    if observed is None or current is None:
        return None
    return max(0, (current - observed).days)


def classify_certificate(
    not_before: str | None,
    *,
    collected_at: str | None = None,
    new_days: int = CERT_NEW_DAYS,
    recent_days: int = CERT_RECENT_DAYS,
) -> dict[str, Any]:
    """Classify *certificate observation age*.

    This is deliberately named ``certificate_state``. A newly logged
    certificate is not evidence that the domain was newly registered, and it is
    not evidence that PROTEUS first saw the domain at that moment.
    """
    age = age_days(not_before, now=collected_at)
    if age is None:
        state = "UNKNOWN_CERTIFICATE_AGE"
    elif age <= new_days:
        state = "NEWLY_OBSERVED_CERTIFICATE"
    elif age <= recent_days:
        state = "RECENT_CERTIFICATE"
    else:
        state = "HISTORICAL_CERTIFICATE"
    return {
        "not_before": not_before,
        "age_days": age,
        "state": state,
        "basis": "certificate notBefore date (issuance time, not discovery time)",
    }


def classify_registration(
    age: int | None,
    *,
    source: str | None = None,
    new_days: int = REGISTRATION_NEW_DAYS,
    recent_days: int = REGISTRATION_RECENT_DAYS,
) -> dict[str, Any]:
    """Classify *domain registration age* independently of certificate age."""
    if age is None:
        state = "UNKNOWN_REGISTRATION_AGE"
    elif age <= new_days:
        state = "NEWLY_REGISTERED_DOMAIN"
    elif age <= recent_days:
        state = "RECENTLY_REGISTERED_DOMAIN"
    else:
        state = "ESTABLISHED_DOMAIN"
    return {
        "age_days": age,
        "state": state,
        "source": source,
        "basis": "registrar/RDAP registration date or provider-derived domain age",
    }


@dataclass(frozen=True)
class Query:
    """Normalized discovery request for a brand keyword or legitimate domain."""

    input_value: str
    official_domain: str | None
    official_registrable: str | None
    brand_label: str
    brand_tokens: tuple[str, ...]
    owned_domains: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()

    @property
    def is_domain_query(self) -> bool:
        return self.official_domain is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "input": self.input_value,
            "official_domain": self.official_domain,
            "official_registrable": self.official_registrable,
            "brand_label": self.brand_label,
            "brand_tokens": list(self.brand_tokens),
            "owned_domains": list(self.owned_domains),
            "aliases": list(self.aliases),
        }


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    final_url: str = ""


@dataclass(frozen=True)
class Observation:
    """One normalized external observation of one hostname."""

    domain: str
    source_id: str
    source_kind: str
    source_record_id: str
    collected_at: str
    observed_at: str | None = None
    certificate_id: str | None = None
    certificate_ids: tuple[str, ...] = ()
    cert_not_before: str | None = None
    cert_not_after: str | None = None
    registration_age_days: int | None = None
    registration_source: str | None = None
    observed_url: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    @property
    def metadata_dict(self) -> dict[str, str]:
        return dict(self.metadata)

    def as_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "source_id": self.source_id,
            "source_kind": self.source_kind,
            "source_record_id": self.source_record_id,
            "collected_at": self.collected_at,
            "observed_at": self.observed_at,
            "certificate_id": self.certificate_id,
            "certificate_ids": list(self.certificate_ids),
            "cert_not_before": self.cert_not_before,
            "cert_not_after": self.cert_not_after,
            "registration_age_days": self.registration_age_days,
            "registration_source": self.registration_source,
            "observed_url": self.observed_url,
            "metadata": dict(self.metadata),
        }


@dataclass
class SourceResult:
    """Provider-level result plus extraction counters (never raw response data)."""

    source_id: str
    status: str = "ok"  # ok | empty | error | timeout | rate_limited | skipped | unavailable
    raw_records: int = 0
    raw_names: int = 0
    unique_names: int = 0
    observations: tuple[Observation, ...] = ()
    request_count: int = 0
    started_at: str = ""
    completed_at: str = ""
    error: str | None = None
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "status": self.status,
            "raw_records": self.raw_records,
            "raw_names": self.raw_names,
            "unique_names": self.unique_names,
            "request_count": self.request_count,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class MatchResult:
    matched: bool
    strength: str
    matched_token: str | None
    reason: str
    similarity: float
    flags: tuple[str, ...] = ()
    brand_in_subdomain: bool = False
    shared_hosting: bool = False
    reserved_name: bool = False
    sibling_of_official: bool = False
    requires_content_review: bool = False

    @property
    def rank(self) -> int:
        return STRENGTH_ORDER.get(self.strength, 0)


@dataclass
class SourceStats:
    source_id: str
    status: str
    raw_records: int = 0
    raw_names: int = 0
    unique_names: int = 0
    brand_matched: int = 0
    kept: int = 0
    excluded_owned: int = 0
    excluded_reserved: int = 0
    excluded_no_match: int = 0
    matched_domains: int = 0
    merged_candidates: int = 0
    exclusive_candidates: int = 0
    first_seen_candidates: int = 0
    error: str | None = None
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "status": self.status,
            "raw_records": self.raw_records,
            "raw_names": self.raw_names,
            "unique_names": self.unique_names,
            "brand_matched": self.brand_matched,
            "kept": self.kept,
            "excluded_owned": self.excluded_owned,
            "excluded_reserved": self.excluded_reserved,
            "excluded_no_match": self.excluded_no_match,
            "matched_domains": self.matched_domains,
            "merged_candidates": self.merged_candidates,
            "exclusive_candidates": self.exclusive_candidates,
            "first_seen_candidates": self.first_seen_candidates,
            "contributes_after_dedup": self.merged_candidates > 0,
            "error": self.error,
            "notes": list(self.notes),
        }


@dataclass
class CandidateRecord:
    domain: str
    registrable: str
    match: MatchResult
    observations: tuple[Observation, ...]
    registration: dict[str, Any] = field(default_factory=dict)
    certificate: dict[str, Any] = field(default_factory=dict)
    first_observed_at: str | None = None
    last_observed_at: str | None = None
    exclusive_source: str | None = None

    @property
    def observed_hosts(self) -> tuple[str, ...]:
        return tuple(sorted({item.domain for item in self.observations}))

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(sorted({item.source_id for item in self.observations}))

    @property
    def source_count(self) -> int:
        return len(self.sources)

    @property
    def certificate_ids(self) -> tuple[str, ...]:
        values: set[str] = set()
        for item in self.observations:
            if item.certificate_id:
                values.add(item.certificate_id)
            values.update(item.certificate_ids)
        return tuple(sorted(values))

    @property
    def provenance_fingerprint(self) -> str:
        import hashlib

        material = "\x1f".join(sorted({
            f"{item.source_id}:{item.source_record_id}" for item in self.observations
        }))
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:32]

    @property
    def provenance(self) -> tuple[dict[str, Any], ...]:
        # Bound provenance to two records per source; the full provider record
        # is not retained and no raw response is written to disk.
        per_source: dict[str, int] = {}
        out: list[dict[str, Any]] = []
        for item in sorted(
            self.observations,
            key=lambda entry: (entry.source_id, entry.observed_at or "", entry.source_record_id),
        ):
            used = per_source.get(item.source_id, 0)
            if used >= 2:
                continue
            per_source[item.source_id] = used + 1
            out.append({
                "source": item.source_id,
                "source_kind": item.source_kind,
                "record_id": item.source_record_id,
                "observed_at": item.observed_at,
                "collected_at": item.collected_at,
                "certificate_id": item.certificate_id,
                "certificate_ids": list(item.certificate_ids),
                "cert_not_before": item.cert_not_before,
                "registration_age_days": item.registration_age_days,
                "registration_source": item.registration_source,
                "observed_url": item.observed_url,
            })
        return tuple(out)

    def as_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "registrable": self.registrable,
            "observed_hosts": list(self.observed_hosts),
            "observed_host_count": len(self.observed_hosts),
            "match_strength": self.match.strength,
            "matched_token": self.match.matched_token,
            "match_reason": self.match.reason,
            "similarity": round(self.match.similarity, 4),
            "flags": list(self.match.flags),
            "sources": list(self.sources),
            "source_count": self.source_count,
            "observation_count": len(self.observations),
            "provenance_fingerprint": self.provenance_fingerprint,
            "certificate_ids": list(self.certificate_ids),
            "first_observed_at": self.first_observed_at,
            "last_observed_at": self.last_observed_at,
            "certificate": self.certificate,
            "registration": self.registration,
            "shared_infrastructure": self.match.shared_hosting,
            "requires_content_review": self.match.requires_content_review,
            "exclusive_source": self.exclusive_source,
            "ownership_state": "UNKNOWN",
            "discovery_only": True,
            "validation_eligible": False,
            "provenance": list(self.provenance),
        }


@dataclass
class RunResult:
    query: Query
    records: tuple[CandidateRecord, ...]
    sources: tuple[SourceStats, ...]
    baseline: dict[str, Any]
    temporal: dict[str, Any]
    safeguards: dict[str, Any]
    generated_at: str
    run_metadata: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "task": "Task 3 - Alternative Domain Discovery and Intelligence Correlation",
            "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
            "generated_at": self.generated_at,
            "query": self.query.as_dict(),
            "run_metadata": self.run_metadata,
            "sources": [item.as_dict() for item in self.sources],
            "totals": {
                "candidates": len(self.records),
                "observed_hosts": sum(len(r.observed_hosts) for r in self.records),
                "registrable_domains": len({r.registrable for r in self.records}),
                "multi_source_candidates": sum(1 for r in self.records if r.source_count > 1),
                "exclusive_candidates": sum(1 for r in self.records if r.source_count == 1),
                "shared_infrastructure_flagged": sum(
                    1 for r in self.records if r.match.shared_hosting
                ),
                "brand_in_subdomain_flagged": sum(
                    1 for r in self.records if r.match.brand_in_subdomain
                ),
                "sibling_of_official_flagged": sum(
                    1 for r in self.records if r.match.sibling_of_official
                ),
            },
            "deduplication": {
                "key": "registrable domain by default; full hostname for shared-host tenants and brand-in-subdomain cases",
                "provenance_retained_per_source": 2,
                "note": "One candidate row per registrable domain, with all observed hostnames, discovery sources and record IDs retained as provenance.",
            },
            "temporal": self.temporal,
            "safeguards": self.safeguards,
            "baseline_comparison": self.baseline,
            "validation_policy": {
                "discovery_sources_are_not_validation_sources": True,
                "validation_sources": sorted(VALIDATION_SOURCES),
                "note": "No candidate in this run is validated. OpenPhish/urlscan/CT observations are discovery provenance only and must not be reused as independent validation for the same finding.",
            },
            "candidates": [item.as_dict() for item in self.records],
        }
