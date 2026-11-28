"""Canonical, versioned evaluation record and label contracts (DIE-02).

These are evaluation-only types. They deliberately do not reuse production
enums, so DIE-02 cannot accidentally change production behaviour.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

NORMALIZER_VERSION = "die02-normalizer-v1"

# DIE-03 additive version markers. Defaults keep every DIE-02 record at v1;
# no existing field or validation rule is changed.
CONTRACT_VERSION_V1 = "die02-contract-v1"
CONTRACT_VERSION_V2 = "die03-contract-v2"
METRIC_VERSION_V1 = "die02-metrics-v1"
METRIC_VERSION_V2 = "die03-metrics-v2"
TEMPORAL_POLICY_VERSION = "die03-temporal-policy-v1"
LEAKAGE_POLICY_VERSION = "die03-leakage-policy-v1"

# DIE-04 additive provenance markers. These are evaluation labels only; they
# do not change any DIE-02/03 record validation rule or production behaviour.
DIE04_CHECKPOINT = "die04-ownership-safety"
DIE04_ARTIFACT_SCHEMA = "die04-benchmark-results-v1"
IDENTITY_VERSION = "die03-identity-v1"  # mirrors core.identity.POLICY_VERSION
EVIDENCE_SCHEMA_VERSION = "die03-evidence-contract-v1"

BRAND_ASSOCIATION = {
    "ASSOCIATED", "NOT_ASSOCIATED", "AMBIGUOUS", "UNKNOWN"
}
THREAT_LABELS = {
    "BENIGN", "PHISHING", "BRAND_IMPERSONATION", "MALWARE",
    "OTHER_ABUSE", "SUSPICIOUS_UNCONFIRMED", "UNKNOWN",
}
OWNERSHIP_STATES = {
    "VERIFIED_OWNED", "VERIFIED_AUTHORIZED", "VERIFIED_NOT_OWNED",
    "CONFLICTED", "UNKNOWN",
}
OBSERVATION_STATES = {
    "OBSERVED", "GENERATED_ONLY", "HISTORICAL_OBSERVATION",
    "EXPLICIT_NEGATIVE", "UNAVAILABLE", "FAILED", "NOT_ATTEMPTED", "UNKNOWN",
}
ENTITY_TYPES = {"brand", "domain", "registrable_domain", "hostname", "url"}
LABEL_SCOPES = {"url", "hostname", "registrable_domain", "brand", "unknown"}
PARTITIONS = {"development", "validation", "heldout", "historical"}


@dataclass(frozen=True)
class EvaluationRecord:
    """One evaluation entity with explicit, nullable provenance fields."""

    record_id: str
    dataset_id: str
    entity_type: str
    entity: str
    canonical_entity: str
    source_id: str
    source_record_id: str | None = None
    brand_id: str | None = None
    brand_association: str = "UNKNOWN"
    threat_labels: tuple[str, ...] = ()
    label_scope: str = "unknown"
    label_confidence: str | None = None
    label_source: str | None = None
    label_observation_ts: str | None = None
    label_available_ts: str | None = None
    observation_ts: str | None = None
    observation_available_ts: str | None = None
    campaign_id: str | None = None
    ownership_state: str = "UNKNOWN"
    observation_status: str = "UNKNOWN"
    association_decision: str = "UNKNOWN"
    threat_decision: str = "UNKNOWN"
    ownership_decision: str = "UNKNOWN"
    partition: str = "development"
    exclusion_reason: str | None = None
    license: str = "UNKNOWN"
    content_hash: str | None = None
    version: str = "1.0"
    normalizer_version: str = NORMALIZER_VERSION
    contract_version: str = CONTRACT_VERSION_V1
    metric_version: str = METRIC_VERSION_V1
    temporal_policy_version: str = TEMPORAL_POLICY_VERSION

    def __post_init__(self) -> None:
        if self.entity_type not in ENTITY_TYPES:
            raise ValueError(f"unknown entity_type: {self.entity_type}")
        if self.brand_association not in BRAND_ASSOCIATION:
            raise ValueError(f"unknown brand association: {self.brand_association}")
        if self.ownership_state not in OWNERSHIP_STATES:
            raise ValueError(f"unknown ownership state: {self.ownership_state}")
        if self.observation_status not in OBSERVATION_STATES:
            raise ValueError(f"unknown observation status: {self.observation_status}")
        if self.label_scope not in LABEL_SCOPES:
            raise ValueError(f"unknown label scope: {self.label_scope}")
        if self.partition not in PARTITIONS:
            raise ValueError(f"unknown partition: {self.partition}")
        unknown = set(self.threat_labels) - THREAT_LABELS
        if unknown:
            raise ValueError(f"unknown threat labels: {sorted(unknown)}")

    @property
    def is_positive(self) -> bool:
        return bool(
            {"PHISHING", "BRAND_IMPERSONATION", "MALWARE", "OTHER_ABUSE"}
            & set(self.threat_labels)
        )

    @property
    def is_benign(self) -> bool:
        return "BENIGN" in self.threat_labels and not self.is_positive

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["threat_labels"] = list(self.threat_labels)
        return data


@dataclass(frozen=True)
class DatasetManifest:
    """Frozen manifest; hashes are mandatory."""

    dataset_id: str
    version: str
    license: str
    license_evidence: str
    publisher: str
    observation_period: str
    source_files: tuple[tuple[str, str], ...]  # (relative path, sha256)
    partitions: dict[str, list[str]] = field(default_factory=dict)
    exclusion_rules: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["source_files"] = [list(item) for item in self.source_files]
        return data


@dataclass(frozen=True)
class TraceEvent:
    """One funnel stage outcome for one evaluated entity."""

    stage: str
    status: str  # reached|passed|rejected|skipped|failed|not_applicable|not_observable
    reason_code: str = "UNKNOWN_REASON"
    detail: str = ""


@dataclass(frozen=True)
class EntityTrace:
    entity_id: str
    events: tuple[TraceEvent, ...] = ()

    @property
    def terminal_loss(self) -> str | None:
        for event in reversed(self.events):
            if event.status in {"rejected", "failed", "skipped"}:
                return event.reason_code
        return None
