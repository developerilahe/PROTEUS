"""Typed discovery observation and origin contracts (DIE-05A).

These are experimental types. They reuse DIE-03 canonical identity concepts
without importing production discovery or activating providers.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

POLICY_VERSION = "die05a-discovery-v1"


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

    @property
    def independently_observed(self) -> bool:
        return bool(
            self.origins & {
                DiscoveryOrigin.INDEPENDENT_OBSERVATION,
                DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION,
                DiscoveryOrigin.EXTERNAL_THREAT_REPORT,
            }
        )

    @property
    def is_malicious(self) -> bool:
        return False  # discovery never establishes maliciousness
