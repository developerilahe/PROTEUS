"""Single versioned freshness policy for normalized evidence (CP9.1F / DIE-03).

Freshness is derived from observation metadata — never from a cache hit or an
adapter-supplied flag. Source validity/TTLs, explicit expiry, future timestamps
(clock skew), missing timestamps and historical CT records are handled
deterministically by one policy. The evaluation clock is injectable in UTC.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Iterable

from .evidence import EvidenceType, ObservationFreshness

FRESHNESS_POLICY_VERSION = "die03-freshness-1"


class FreshnessState(str, Enum):
    CURRENT = "CURRENT"
    STALE = "STALE"
    EXPIRED = "EXPIRED"
    HISTORICAL = "HISTORICAL"
    FUTURE = "FUTURE"
    UNKNOWN = "UNKNOWN"


class ValidityKind(str, Enum):
    """What an expiry timestamp actually limits."""

    CERTIFICATE = "CERTIFICATE"
    REGISTRATION = "REGISTRATION"
    OWNERSHIP_VERIFICATION = "OWNERSHIP_VERIFICATION"
    CACHE_ENTRY = "CACHE_ENTRY"
    PROVIDER_TTL = "PROVIDER_TTL"


class FreshnessReason(str, Enum):
    CURRENT_OBSERVATION = "CURRENT_OBSERVATION"
    STALE_OBSERVATION = "STALE_OBSERVATION"
    HISTORICAL_CERTIFICATE = "HISTORICAL_CERTIFICATE"
    HISTORICAL_OBSERVATION = "HISTORICAL_OBSERVATION"
    EXPIRED_CERTIFICATE = "EXPIRED_CERTIFICATE"
    EXPIRED_REGISTRATION = "EXPIRED_REGISTRATION"
    EXPIRED_OWNERSHIP_VERIFICATION = "EXPIRED_OWNERSHIP_VERIFICATION"
    CACHE_EXPIRY = "CACHE_EXPIRY"
    EXPIRED_PROVIDER_VALIDITY = "EXPIRED_PROVIDER_VALIDITY"
    FUTURE_TIMESTAMP = "FUTURE_TIMESTAMP"
    UNKNOWN_TIMESTAMP = "UNKNOWN_TIMESTAMP"


# Default TTLs by evidence type; adapters may override via EVIDENCE_TTL_SECONDS.
DEFAULT_TTL_SECONDS: dict[EvidenceType, int] = {
    EvidenceType.DNS_A: 300,
    EvidenceType.DNS_AAAA: 300,
    EvidenceType.DNS_MX: 300,
    EvidenceType.DNS_NS: 300,
    EvidenceType.RDAP_REGISTRATION: 86_400,
    EvidenceType.CERTIFICATE_OBSERVATION: 604_800,
    EvidenceType.THREAT_REPORT: 3_600,
    EvidenceType.HTTP_RESPONSE: 300,
    EvidenceType.WEBSITE_INSPECTION: 300,
    EvidenceType.IP_INFRASTRUCTURE: 3_600,
    EvidenceType.OWNERSHIP_VERIFICATION: 86_400,
}

FUTURE_TOLERANCE_SECONDS = 300

Clock = Callable[[], datetime]
_clock: Clock = lambda: datetime.now(timezone.utc)


def set_clock(clock: Clock | None) -> None:
    """Inject a UTC clock for deterministic evaluations; None restores real UTC."""
    global _clock
    _clock = clock if clock is not None else (lambda: datetime.now(timezone.utc))


def get_clock() -> Clock:
    return _clock


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return _utc(parsed)


@dataclass(frozen=True)
class FreshnessDecision:
    """Complete, explainable result of the central freshness policy."""

    state: FreshnessState
    reason: FreshnessReason
    policy_version: str
    evaluated_at: str
    observed_at: str | None
    collected_at: str | None
    age_seconds: int | None
    ttl_seconds: int | None
    validity_kind: ValidityKind | None
    cache_hit: bool
    credit_current: bool
    note: str | None = None

    @property
    def observation_freshness(self) -> ObservationFreshness:
        return to_observation_freshness(self.state)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "reason": self.reason.value,
            "policy_version": self.policy_version,
            "evaluated_at": self.evaluated_at,
            "observed_at": self.observed_at,
            "collected_at": self.collected_at,
            "age_seconds": self.age_seconds,
            "ttl_seconds": self.ttl_seconds,
            "validity_kind": self.validity_kind.value if self.validity_kind else None,
            "cache_hit": self.cache_hit,
            "credit_current": self.credit_current,
            "observation_freshness": self.observation_freshness.value,
            "note": self.note,
        }


def to_observation_freshness(
    state: FreshnessState | ObservationFreshness | str,
) -> ObservationFreshness:
    """Reduce fine-grained states to the public contract dimension."""
    if isinstance(state, ObservationFreshness):
        return state
    value = state.value if isinstance(state, FreshnessState) else str(state)
    return {
        "CURRENT": ObservationFreshness.CURRENT,
        "STALE": ObservationFreshness.STALE,
        "EXPIRED": ObservationFreshness.STALE,
        "HISTORICAL": ObservationFreshness.HISTORICAL,
        "FUTURE": ObservationFreshness.UNKNOWN,
        "UNKNOWN": ObservationFreshness.UNKNOWN,
        "NOT_APPLICABLE": ObservationFreshness.NOT_APPLICABLE,
    }.get(value, ObservationFreshness.UNKNOWN)


def validity_kind_for(
    evidence_type: EvidenceType | None = None,
    validity_kind: ValidityKind | None = None,
    *,
    from_cache: bool = False,
) -> ValidityKind | None:
    if validity_kind is not None:
        return validity_kind
    if evidence_type is EvidenceType.CERTIFICATE_OBSERVATION:
        return ValidityKind.CERTIFICATE
    if evidence_type is EvidenceType.RDAP_REGISTRATION:
        return ValidityKind.REGISTRATION
    if evidence_type is EvidenceType.OWNERSHIP_VERIFICATION:
        return ValidityKind.OWNERSHIP_VERIFICATION
    return ValidityKind.CACHE_ENTRY if from_cache else None


def _expiry_reason(kind: ValidityKind | None) -> FreshnessReason:
    return {
        ValidityKind.CERTIFICATE: FreshnessReason.EXPIRED_CERTIFICATE,
        ValidityKind.REGISTRATION: FreshnessReason.EXPIRED_REGISTRATION,
        ValidityKind.OWNERSHIP_VERIFICATION: FreshnessReason.EXPIRED_OWNERSHIP_VERIFICATION,
        ValidityKind.CACHE_ENTRY: FreshnessReason.CACHE_EXPIRY,
        ValidityKind.PROVIDER_TTL: FreshnessReason.EXPIRED_PROVIDER_VALIDITY,
    }.get(kind, FreshnessReason.EXPIRED_PROVIDER_VALIDITY)


def evaluate_freshness(
    *,
    observed_at: str | None,
    collected_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int | None = None,
    historical: bool | None = None,
    evidence_type: EvidenceType | None = None,
    validity_kind: ValidityKind | None = None,
    from_cache: bool = False,
    now: str | None = None,
    clock: Clock | None = None,
) -> FreshnessDecision:
    """Evaluate the versioned policy. ``collected_at`` is never used to age data."""
    moment = _parse(now) or _utc((clock or get_clock())())
    observed = _parse(observed_at)
    kind = validity_kind_for(evidence_type, validity_kind, from_cache=from_cache)
    if ttl_seconds is None and evidence_type is not None:
        ttl_seconds = DEFAULT_TTL_SECONDS.get(evidence_type)
    note = (
        "cache hit preserved the original observation age"
        if from_cache else None
    )
    if observed is None:
        return FreshnessDecision(
            state=FreshnessState.UNKNOWN, reason=FreshnessReason.UNKNOWN_TIMESTAMP,
            policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
            observed_at=observed_at, collected_at=collected_at, age_seconds=None,
            ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
            credit_current=False, note=note,
        )
    age = max(0, int((moment - observed).total_seconds()))
    if observed > moment + timedelta(seconds=FUTURE_TOLERANCE_SECONDS):
        return FreshnessDecision(
            state=FreshnessState.FUTURE, reason=FreshnessReason.FUTURE_TIMESTAMP,
            policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
            observed_at=observed_at, collected_at=collected_at, age_seconds=0,
            ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
            credit_current=False, note=note,
        )
    expires = _parse(expires_at)
    if expires is not None and expires < moment:
        return FreshnessDecision(
            state=FreshnessState.EXPIRED, reason=_expiry_reason(kind),
            policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
            observed_at=observed_at, collected_at=collected_at, age_seconds=age,
            ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
            credit_current=False, note=note,
        )
    is_historical = (
        historical if historical is not None
        else evidence_type is EvidenceType.CERTIFICATE_OBSERVATION
    )
    if is_historical:
        reason = (
            FreshnessReason.HISTORICAL_CERTIFICATE
            if evidence_type is EvidenceType.CERTIFICATE_OBSERVATION
            else FreshnessReason.HISTORICAL_OBSERVATION
        )
        return FreshnessDecision(
            state=FreshnessState.HISTORICAL, reason=reason,
            policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
            observed_at=observed_at, collected_at=collected_at, age_seconds=age,
            ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
            credit_current=False, note=note,
        )
    if ttl_seconds is not None and age > ttl_seconds:
        return FreshnessDecision(
            state=FreshnessState.STALE, reason=FreshnessReason.STALE_OBSERVATION,
            policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
            observed_at=observed_at, collected_at=collected_at, age_seconds=age,
            ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
            credit_current=False, note=note,
        )
    return FreshnessDecision(
        state=FreshnessState.CURRENT, reason=FreshnessReason.CURRENT_OBSERVATION,
        policy_version=FRESHNESS_POLICY_VERSION, evaluated_at=moment.isoformat(),
        observed_at=observed_at, collected_at=collected_at, age_seconds=age,
        ttl_seconds=ttl_seconds, validity_kind=kind, cache_hit=from_cache,
        credit_current=True, note=note,
    )


def classify_freshness(
    *,
    observed_at: str | None,
    collected_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int | None = None,
    historical: bool = False,
    now: str | None = None,
    clock: Clock | None = None,
) -> FreshnessState:
    """Backward-compatible classifier; delegates to the single versioned policy."""
    return evaluate_freshness(
        observed_at=observed_at, collected_at=collected_at, expires_at=expires_at,
        ttl_seconds=ttl_seconds, historical=historical, now=now, clock=clock,
    ).state


def freshness_for_evidence(
    evidence_type: EvidenceType,
    *,
    observed_at: str | None,
    expires_at: str | None = None,
    ttl_seconds: int | None = None,
    now: str | None = None,
    clock: Clock | None = None,
) -> FreshnessState:
    return evaluate_freshness(
        evidence_type=evidence_type, observed_at=observed_at, expires_at=expires_at,
        ttl_seconds=(
            ttl_seconds if ttl_seconds is not None
            else DEFAULT_TTL_SECONDS.get(evidence_type)
        ),
        now=now, clock=clock,
    ).state


def decision_for_observation(
    observation: Any,
    *,
    now: str | None = None,
    clock: Clock | None = None,
) -> FreshnessDecision:
    """Re-evaluate an observation's freshness from its own timestamps only."""
    return evaluate_freshness(
        evidence_type=getattr(observation, "evidence_type", None),
        observed_at=getattr(observation, "observed_at", None),
        collected_at=getattr(observation, "collected_at", None),
        expires_at=getattr(observation, "expires_at", None),
        ttl_seconds=DEFAULT_TTL_SECONDS.get(getattr(observation, "evidence_type", None)),
        historical=getattr(observation, "evidence_type", None)
        is EvidenceType.CERTIFICATE_OBSERVATION,
        from_cache=getattr(observation, "reason_code", None) == "CACHE_HIT",
        now=now, clock=clock,
    )


def _value_of(value: Any) -> str:
    return str(value.value if hasattr(value, "value") else value)


def grants_current_observation_credit(observation: Any) -> bool:
    """A historical/stale/failed observation never grants current credit."""
    if getattr(observation, "current_observation_credit", None) is False:
        return False
    if getattr(observation, "evidence_type", None) is EvidenceType.CERTIFICATE_OBSERVATION:
        return False
    if getattr(observation, "negative_kind", None) is not None:
        return False
    if _value_of(getattr(observation, "observation_freshness", "UNKNOWN")) != "CURRENT":
        return False
    return _value_of(getattr(observation, "collection_outcome", "")) == "SUCCESS_WITH_VALUE"


def current_observation_ids(observations: Iterable[Any]) -> tuple[str, ...]:
    """IDs that may legitimately be described as current observations."""
    return tuple(
        str(obs.observation_id)
        for obs in observations
        if grants_current_observation_credit(obs)
    )
