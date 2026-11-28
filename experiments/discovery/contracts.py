"""Typed discovery observation and origin contracts (DIE-05A).

These are experimental types. They reuse DIE-03 canonical identity concepts
without importing production discovery or activating providers.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

POLICY_VERSION = "die05a-discovery-v1"

# Discovery never emits a threat verdict. ``is_malicious`` below is retained
# only as a boolean compatibility alias for older experimental readers.
THREAT_VERDICT = "NO_THREAT_VERDICT"

EXPERIMENTAL_MODE = "experimental"
REAL_MODE = "real"
AUTHORIZED_LICENSE_STATUSES = frozenset({"AUTHORIZED", "APPROVED", "LICENSED", "GRANTED"})
VALID_IDENTITY_STATUSES = frozenset({"VALID", "VALID_FALLBACK"})


def _timestamp(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed


class DiscoveryOrigin(str, Enum):
    GENERATED_HYPOTHESIS = "GENERATED_HYPOTHESIS"
    INDEPENDENT_OBSERVATION = "INDEPENDENT_OBSERVATION"
    HISTORICAL_INDEPENDENT_OBSERVATION = "HISTORICAL_INDEPENDENT_OBSERVATION"
    EXTERNAL_THREAT_REPORT = "EXTERNAL_THREAT_REPORT"
    KNOWN_ENTITY_ENRICHMENT = "KNOWN_ENTITY_ENRICHMENT"
    USER_SUPPLIED = "USER_SUPPLIED"
    GROUND_TRUTH_SUPPLIED = "GROUND_TRUTH_SUPPLIED"
    UNKNOWN_ORIGIN = "UNKNOWN_ORIGIN"
    FIXTURE = "FIXTURE"


class ObservationType(str, Enum):
    CERTIFICATE = "CERTIFICATE"
    ZONE_PRESENCE = "ZONE_PRESENCE"
    THREAT_REPORT = "THREAT_REPORT"
    PASSIVE_DNS = "PASSIVE_DNS"
    WEB_OBSERVATION = "WEB_OBSERVATION"
    EXPLICIT_NEGATIVE = "EXPLICIT_NEGATIVE"
    FAILURE = "FAILURE"


class CollectionOutcome(str, Enum):
    SUCCESS_WITH_VALUE = "SUCCESS_WITH_VALUE"
    SUCCESS_WITHOUT_VALUE = "SUCCESS_WITHOUT_VALUE"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    UNSUPPORTED = "UNSUPPORTED"


class Freshness(str, Enum):
    CURRENT = "CURRENT"
    HISTORICAL = "HISTORICAL"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Provenance(str, Enum):
    DIRECT_OBSERVATION = "DIRECT_OBSERVATION"
    PROVIDER_REPORTED = "PROVIDER_REPORTED"
    DERIVED = "DERIVED"
    INFERRED = "INFERRED"
    GENERATED_HYPOTHESIS = "GENERATED_HYPOTHESIS"
    FIXTURE = "FIXTURE"
    SYNTHETIC_DISPLAY = "SYNTHETIC_DISPLAY"
    LEGACY_UNKNOWN = "LEGACY_UNKNOWN"


POSITIVE_ORIGINS = frozenset({
    DiscoveryOrigin.INDEPENDENT_OBSERVATION,
    DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION,
    DiscoveryOrigin.EXTERNAL_THREAT_REPORT,
})
NON_DISCOVERY_ORIGINS = frozenset({
    DiscoveryOrigin.GENERATED_HYPOTHESIS,
    DiscoveryOrigin.USER_SUPPLIED,
    DiscoveryOrigin.GROUND_TRUTH_SUPPLIED,
    DiscoveryOrigin.UNKNOWN_ORIGIN,
    DiscoveryOrigin.KNOWN_ENTITY_ENRICHMENT,
})
POSITIVE_PROVENANCES = frozenset({
    Provenance.DIRECT_OBSERVATION,
    Provenance.PROVIDER_REPORTED,
})


def observation_eligibility_reasons(
    observation: Any, *, mode: str = EXPERIMENTAL_MODE
) -> tuple[str, ...]:
    """Fail-closed reasons why an observation cannot introduce discovery.

    An empty tuple means the observation is eligible. Legacy observations that
    predate explicit identity/licence metadata remain usable in experimental
    mode, but a *present* conflicting field is always a rejection. ``real``
    mode additionally requires an authorized licence reference.
    """
    reasons: list[str] = []
    if observation.origin not in POSITIVE_ORIGINS:
        reasons.append("NON_INDEPENDENT_ORIGIN")
    if observation.outcome is not CollectionOutcome.SUCCESS_WITH_VALUE:
        reasons.append("NON_SUCCESS_OUTCOME")
    if observation.observation_type in (
        ObservationType.EXPLICIT_NEGATIVE, ObservationType.FAILURE
    ):
        reasons.append("NON_POSITIVE_OBSERVATION")
    if observation.provenance not in POSITIVE_PROVENANCES | {Provenance.LEGACY_UNKNOWN}:
        reasons.append("NON_POSITIVE_PROVENANCE")
    if observation.origin is DiscoveryOrigin.GROUND_TRUTH_SUPPLIED:
        reasons.append("GROUND_TRUTH_SEED_COUNTED")

    metadata: Mapping[str, Any] = dict(observation.source_metadata or {})
    validation = str(metadata.get("identity_validation", "")).upper()
    if validation and validation not in VALID_IDENTITY_STATUSES:
        reasons.append("IDENTITY_VALIDATION_FAILED")
    canonical_hostname = str(observation.canonical_hostname or "").lower().rstrip(".")
    canonical_entity = str(observation.canonical_entity or "").lower().rstrip(".")
    if canonical_hostname and canonical_entity and canonical_hostname != canonical_entity:
        reasons.append("IDENTITY_FIELD_CONFLICT")
    scope = str(metadata.get("entity_scope", "")).upper()
    if scope in {"URL", "WILDCARD"} or "*" in canonical_entity:
        reasons.append("SCOPE_NOT_DOMAIN")

    observed = _timestamp(observation.observed_at)
    cutoff = _timestamp(metadata.get("snapshot_cutoff"))
    if observed is not None and cutoff is not None and observed > cutoff:
        reasons.append("FUTURE_OBSERVATION")
    if observation.freshness is Freshness.STALE:
        reasons.append("STALE_OBSERVATION")
    if not str(observation.source_id or ""):
        reasons.append("NO_TRACEABLE_SOURCE")
    if not str(observation.source_record_id or ""):
        reasons.append("NO_TRACEABLE_SOURCE_RECORD")
    if mode == REAL_MODE:
        license_status = str(metadata.get("license_status", "")).upper()
        if not observation.license_ref or license_status not in AUTHORIZED_LICENSE_STATUSES:
            reasons.append("LICENSE_NOT_AUTHORIZED")
    return tuple(reasons)


@dataclass(frozen=True, slots=True)
class DiscoveryObservation:
    """One source-shaped observation of an entity."""

    source_id: str
    observation_type: ObservationType
    original_entity: str
    canonical_entity: str
    canonical_hostname: str = ""
    registrable_domain: str = ""
    entity_type: str = "domain"
    origin: DiscoveryOrigin = DiscoveryOrigin.UNKNOWN_ORIGIN
    upstream_source_id: str | None = None
    source_record_id: str | None = None
    observed_at: str | None = None
    availability_at: str | None = None
    collected_at: str | None = None
    freshness: Freshness = Freshness.UNKNOWN
    provenance: Provenance = Provenance.LEGACY_UNKNOWN
    outcome: CollectionOutcome = CollectionOutcome.SUCCESS_WITH_VALUE
    snapshot_id: str | None = None
    content_fingerprint: str | None = None
    license_ref: str | None = None
    transformation_version: str = POLICY_VERSION
    source_metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_positive_observation(self) -> bool:
        return (
            self.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
            and self.observation_type not in (
                ObservationType.EXPLICIT_NEGATIVE, ObservationType.FAILURE,
            )
            and self.origin in POSITIVE_ORIGINS
        )

    @property
    def can_introduce_discovery(self) -> bool:
        return self.is_positive_observation

    def eligibility_reasons(self, *, mode: str = EXPERIMENTAL_MODE) -> tuple[str, ...]:
        """Reasons this observation cannot introduce discovery in ``mode``."""
        return observation_eligibility_reasons(self, mode=mode)

    @property
    def is_validated_positive_observation(self) -> bool:
        """A positive observation with no fail-closed eligibility reason."""
        return not self.eligibility_reasons()

    @property
    def is_historical(self) -> bool:
        """Historical provenance qualifies as historical, never as current."""
        return (
            self.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
            or self.freshness is Freshness.HISTORICAL
        )

    @property
    def is_reported(self) -> bool:
        """A third-party report, not a direct observation by this pipeline."""
        return (
            self.origin is DiscoveryOrigin.EXTERNAL_THREAT_REPORT
            or self.provenance is Provenance.PROVIDER_REPORTED
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "observation_type": self.observation_type.value,
            "original_entity": self.original_entity,
            "canonical_entity": self.canonical_entity,
            "canonical_hostname": self.canonical_hostname,
            "registrable_domain": self.registrable_domain,
            "entity_type": self.entity_type,
            "origin": self.origin.value,
            "upstream_source_id": self.upstream_source_id,
            "source_record_id": self.source_record_id,
            "observed_at": self.observed_at,
            "availability_at": self.availability_at,
            "collected_at": self.collected_at,
            "freshness": self.freshness.value,
            "provenance": self.provenance.value,
            "outcome": self.outcome.value,
            "snapshot_id": self.snapshot_id,
            "content_fingerprint": self.content_fingerprint,
            "license_ref": self.license_ref,
            "transformation_version": self.transformation_version,
            "source_metadata": dict(self.source_metadata),
        }


@dataclass(frozen=True, slots=True)
class BrandProfile:
    brand_id: str
    primary_name: str
    primary_domain: str
    aliases: tuple[str, ...] = ()
    approved_assets: tuple[str, ...] = ()
    known_exclusions: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DiscoveryCandidate:
    canonical_entity: str
    registrable_domain: str
    origins: frozenset[DiscoveryOrigin]
    source_ids: frozenset[str]
    source_record_ids: frozenset[str]
    brand_ids: frozenset[str]
    relevance_scores: Mapping[str, float] = field(default_factory=dict)
    observations: tuple[DiscoveryObservation, ...] = ()
    ownership_state: str = "UNKNOWN"
    status: str = "OBSERVED_CANDIDATE"
    mode: str = EXPERIMENTAL_MODE
    prior_sighting_entities: frozenset[str] = frozenset()

    def independently_observed_in(self, mode: str) -> bool:
        """Observation-level eligibility; an origin union is never a vote."""
        return any(
            not observation.eligibility_reasons(mode=mode)
            for observation in self.observations
        )

    @property
    def independently_observed(self) -> bool:
        return self.independently_observed_in(self.mode)

    @property
    def reported(self) -> bool:
        return any(observation.is_reported for observation in self.observations)

    @property
    def historical(self) -> bool:
        return any(observation.is_historical for observation in self.observations)

    @property
    def threat_verdict(self) -> str:
        return THREAT_VERDICT

    @property
    def is_malicious(self) -> bool:
        """Compatibility alias only; use ``threat_verdict`` (NO_THREAT_VERDICT).

        Discovery has no threat-classification capability, so this never
        becomes True. It is kept for older experimental readers; new code must
        not treat the boolean as a verdict.
        """
        return False

    def discovery_classification(
        self,
        *,
        generated_entities: frozenset[str] | set[str] = frozenset(),
        prior_entities: frozenset[str] | set[str] | None = None,
        mode: str | None = None,
    ) -> dict[str, Any]:
        """Separate observation, reporting and population-relative novelty.

        ``previously_unseen`` is relative only to the supplied prior set; it is
        not a claim of global novelty.
        """
        active_mode = self.mode if mode is None else mode
        prior = self.prior_sighting_entities if prior_entities is None else frozenset(prior_entities)
        observed = self.independently_observed_in(active_mode)
        absent_from_generation = (
            self.canonical_entity not in set(generated_entities)
            and DiscoveryOrigin.GENERATED_HYPOTHESIS not in self.origins
        )
        return {
            "canonical_entity": self.canonical_entity,
            "observed": observed,
            "reported": self.reported,
            "historical": self.historical,
            "absent_from_generation": absent_from_generation,
            "newly_introduced": bool(observed and absent_from_generation),
            "previously_unseen": bool(
                observed and self.canonical_entity not in prior and absent_from_generation
            ),
            "novelty_scope": "supplied-prior-set-only; no global novelty claim",
            "mode": active_mode,
            "threat_verdict": THREAT_VERDICT,
        }
