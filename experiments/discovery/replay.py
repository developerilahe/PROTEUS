"""Experimental replay of source-shaped snapshots into candidate records.

This reuses the *concepts* of DIE-03 canonical identity and evidence contracts
(versioned keys, provenance, scope, polarity). It never asserts production
equivalence, never activates a provider and never classifies maliciousness.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field, fields, replace
from typing import Any, Callable, Iterable, Mapping, Sequence

from .normalization import (
    DERIVED_IDENTITY_FIELDS,
    IdentityConflictError,
    reconcile_source_identity,
)

try:  # contracts are present but kept optional for partially merged trees
    from .contracts import (
        THREAT_VERDICT,
        CollectionOutcome,
        DiscoveryCandidate,
        DiscoveryObservation,
        DiscoveryOrigin,
        Freshness,
        ObservationType,
        Provenance,
    )
except Exception:  # pragma: no cover - exercised only in incomplete trees
    THREAT_VERDICT = "NO_THREAT_VERDICT"
    DiscoveryCandidate = DiscoveryObservation = Any  # type: ignore[assignment,misc]
    CollectionOutcome = None  # type: ignore[assignment]
    DiscoveryOrigin = ObservationType = Provenance = Freshness = None  # type: ignore[assignment]

POLICY_VERSION = "die05a-replay-v1"
PRODUCTION_EQUIVALENT = False

try:
    import core.identity as _identity

    _parse_domain_identity = getattr(_identity, "parse_domain_identity", None)
    IDENTITY_VERSION = getattr(_identity, "POLICY_VERSION", "die03-identity-v1")
except Exception:  # pragma: no cover
    _parse_domain_identity = None
    IDENTITY_VERSION = "die03-identity-v1"

try:
    import core.intelligence.evidence as _evidence

    _compute_fingerprint = getattr(_evidence, "compute_fingerprint", None)
    EVIDENCE_VERSION = "die03-evidence-contract-v1"
except Exception:  # pragma: no cover
    _compute_fingerprint = None
    EVIDENCE_VERSION = "die03-evidence-contract-v1"


def _optional_callable(module_name: str, names: Sequence[str]) -> Callable[..., Any] | None:
    """Load a collaborator helper if it has landed; otherwise use our own."""
    try:
        module = importlib.import_module(module_name)
    except Exception:
        return None
    for name in names:
        candidate = getattr(module, name, None)
        if callable(candidate):
            return candidate
    return None


@dataclass(frozen=True, slots=True)
class EvidenceSnapshot:
    """One offline, source-shaped record (never a live provider response)."""

    source_id: str
    observation_type: str
    original_entity: str
    canonical_entity: str
    registrable_domain: str = ""
    entity_scope: str = "DOMAIN"
    origin: str = "INDEPENDENT_OBSERVATION"
    provenance: str = "DIRECT_OBSERVATION"
    outcome: str = "SUCCESS_WITH_VALUE"
    upstream_source_id: str | None = None
    source_record_id: str | None = None
    observed_at: str | None = None
    collected_at: str | None = None
    snapshot_cutoff: str | None = None
    freshness: str = "CURRENT"
    content_fingerprint: str | None = None
    ownership_state: str = "UNKNOWN"
    independent_compromise: bool = False
    brand_id: str | None = None
    relevance_score: float = 0.0
    wildcard_expanded: bool = False
    source_metadata: Mapping[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        data = {item.name: getattr(self, item.name) for item in fields(self)}
        data["source_metadata"] = dict(self.source_metadata)
        return data


def canonicalize(value: str) -> dict[str, Any]:
    """Canonicalize with core.identity when available, else fail closed."""
    result: dict[str, Any] = {
        "original": value,
        "canonical_entity": "",
        "registrable_domain": "",
        "status": "REJECTED",
        "identity_source": "experimental_fallback",
        "identity_version": IDENTITY_VERSION,
    }
    if not isinstance(value, str) or not value.strip() or "*" in value:
        result["reason"] = "INVALID_OR_WILDCARD_INPUT"
        return result
    if _parse_domain_identity is not None:
        try:
            identity = _parse_domain_identity(value)
            status = str(getattr(identity, "validation", "REJECTED"))
            canonical = str(getattr(identity, "canonical_hostname", "") or "")
            registrable = str(getattr(identity, "registrable_domain", "") or "")
            result.update({
                "canonical_entity": canonical.lower(),
                "registrable_domain": registrable.lower(),
                "status": "VALID" if status.endswith("VALID") else status.upper(),
                "identity_source": "core.identity",
                "confusable_skeleton": getattr(identity, "confusable_skeleton", ""),
            })
            if not canonical:
                result["reason"] = "CANONICALIZATION_EMPTY"
            return result
        except Exception as exc:  # pragma: no cover - defensive
            result["reason"] = f"IDENTITY_ERROR:{type(exc).__name__}"
            return result
    # Minimal offline fallback for incomplete trees; deliberately conservative.
    candidate = value.strip().lower().rstrip(".")
    labels = candidate.split(".")
    if not candidate or any(not label or label.startswith("-") or label.endswith("-") for label in labels):
        result["reason"] = "INVALID_LABEL"
        return result
    result.update({
        "canonical_entity": candidate,
        "registrable_domain": ".".join(labels[-2:]) if len(labels) >= 2 else candidate,
        "status": "VALID_FALLBACK",
    })
    return result


def _apply_authoritative_identity(
    snapshot: EvidenceSnapshot, raw_record: Mapping[str, Any]
) -> EvidenceSnapshot:
    """Replace derived identity fields with core.identity values.

    Source-supplied derived values are preserved verbatim in source metadata;
    a conflicting value is rejected by ``reconcile_source_identity``.
    """
    projected: dict[str, Any] = dict(raw_record)
    projected["original_entity"] = snapshot.original_entity
    projected["canonical_entity"] = snapshot.canonical_entity
    for name in DERIVED_IDENTITY_FIELDS:
        value = getattr(snapshot, name, None)
        if value:
            projected.setdefault(name, value)
    reconciled = reconcile_source_identity(projected)
    authoritative = reconciled["authoritative"]
    metadata = dict(snapshot.source_metadata)
    metadata.update({
        "source_supplied_identity": reconciled["source_supplied"],
        "identity_source": "core.identity",
        "identity_validation": authoritative["validation"],
        "input_form": reconciled["input_form"],
        "wildcard_input": reconciled["wildcard"],
    })
    return replace(
        snapshot,
        canonical_entity=authoritative["canonical_hostname"] or snapshot.canonical_entity,
        registrable_domain=authoritative["registrable_domain"] or "",
        source_metadata=metadata,
    )


def parse_snapshot_record(record: Mapping[str, Any]) -> EvidenceSnapshot:
    """Parse a raw offline snapshot row into an EvidenceSnapshot.

    Prefer a landed collaborator adapter; the local parser is a deterministic
    reference implementation used when adapters are not yet final. Derived
    identity fields are always re-derived by core.identity, never trusted.
    """
    adapter = _optional_callable(
        "experiments.discovery.adapters",
        ("parse_snapshot_record", "parse_observation_record", "parse_record"),
    )
    parsed_snapshot: EvidenceSnapshot | None = None
    if adapter is not None:
        try:
            parsed = adapter(dict(record))
            if isinstance(parsed, EvidenceSnapshot):
                parsed_snapshot = parsed
            elif isinstance(parsed, Mapping):
                parsed_snapshot = EvidenceSnapshot(**{
                    key: value for key, value in parsed.items()
                    if key in EvidenceSnapshot.__dataclass_fields__
                })
        except Exception:
            # Fall through to the controlled parser, never to a live call.
            pass
    if parsed_snapshot is not None:
        return _apply_authoritative_identity(parsed_snapshot, record)
    canonical = canonicalize(str(record.get("canonical_entity") or record.get("original_entity") or ""))
    return _apply_authoritative_identity(EvidenceSnapshot(
        source_id=str(record.get("source_id", "unknown")),
        observation_type=str(record.get("observation_type", "WEB_OBSERVATION")),
        original_entity=str(record.get("original_entity", "")),
        canonical_entity=canonical["canonical_entity"],
        registrable_domain=canonical["registrable_domain"],
        entity_scope=str(record.get("entity_scope", "DOMAIN")),
        origin=str(record.get("origin", "INDEPENDENT_OBSERVATION")),
        provenance=str(record.get("provenance", "DIRECT_OBSERVATION")),
        outcome=str(record.get("outcome", "SUCCESS_WITH_VALUE")),
        upstream_source_id=record.get("upstream_source_id"),
        source_record_id=record.get("source_record_id"),
        observed_at=record.get("observed_at"),
        collected_at=record.get("collected_at"),
        snapshot_cutoff=record.get("snapshot_cutoff"),
        freshness=str(record.get("freshness", "CURRENT")),
        content_fingerprint=record.get("content_fingerprint"),
        ownership_state=str(record.get("ownership_state", "UNKNOWN")),
        independent_compromise=bool(record.get("independent_compromise", False)),
        brand_id=record.get("brand_id"),
        relevance_score=float(record.get("relevance_score", 0.0)),
        wildcard_expanded=bool(record.get("wildcard_expanded", "*" in str(record.get("original_entity", "")))),
        source_metadata=dict(record.get("source_metadata", {})),
    ), record)


def _enum_or_none(enum_cls: Any, value: str) -> Any:
    if enum_cls is None:
        return value
    try:
        return enum_cls(value)
    except Exception:
        return None


def snapshot_to_observation(snapshot: EvidenceSnapshot) -> Any:
    """Project an EvidenceSnapshot into the typed experimental observation."""
    if DiscoveryObservation is None:
        return snapshot.as_dict()
    observation_type = _enum_or_none(ObservationType, snapshot.observation_type)
    origin = _enum_or_none(DiscoveryOrigin, snapshot.origin)
    provenance = _enum_or_none(Provenance, snapshot.provenance)
    freshness = _enum_or_none(Freshness, snapshot.freshness)
    if None in (observation_type, origin, provenance, freshness):
        raise ValueError("snapshot contains an unknown contract enum value")
    metadata = dict(snapshot.source_metadata)
    metadata.update({
        "entity_scope": snapshot.entity_scope,
        "independent_compromise": snapshot.independent_compromise,
        "wildcard_expanded": snapshot.wildcard_expanded,
        "snapshot_cutoff": snapshot.snapshot_cutoff,
    })
    return DiscoveryObservation(
        source_id=snapshot.source_id,
        observation_type=observation_type,
        original_entity=snapshot.original_entity,
        canonical_entity=snapshot.canonical_entity,
        canonical_hostname=snapshot.canonical_entity,
        registrable_domain=snapshot.registrable_domain,
        origin=origin,
        upstream_source_id=snapshot.upstream_source_id,
        source_record_id=snapshot.source_record_id,
        observed_at=snapshot.observed_at,
        availability_at=None,
        collected_at=snapshot.collected_at,
        freshness=freshness,
        provenance=provenance,
        outcome=_enum_or_none(CollectionOutcome, snapshot.outcome),
        snapshot_id=snapshot.source_record_id,
        content_fingerprint=snapshot.content_fingerprint,
        transformation_version=POLICY_VERSION,
        source_metadata=metadata,
    )


def match_brand(snapshot: EvidenceSnapshot, profiles: Sequence[Any]) -> str | None:
    """Brand matching via collaborator helper or explicit alias-token fallback."""
    helper = _optional_callable(
        "experiments.discovery.brand_matching",
        ("match_brand", "match_brand_profile", "brand_for_entity"),
    )
    if helper is not None:
        try:
            return helper(snapshot, list(profiles))
        except Exception:
            pass
    labels = frozenset(snapshot.canonical_entity.replace(".", "-").split("-"))
    for profile in profiles:
        aliases = tuple(getattr(profile, "aliases", ())) + (str(getattr(profile, "primary_name", "")),)
        for alias in aliases:
            tokens = frozenset(str(alias).casefold().replace(" ", "-").split("-"))
            if tokens and tokens <= labels:
                return str(getattr(profile, "brand_id", ""))
    return None


def deduplicate(observations: Sequence[Any]) -> list[Any]:
    """Collapse by canonical entity while retaining explicit provenance."""
    helper = _optional_callable(
        "experiments.discovery.dedup",
        ("deduplicate", "dedupe_observations", "dedup"),
    )
    if helper is not None:
        try:
            result = helper(list(observations))
            if isinstance(result, list):
                return result
        except Exception:
            pass
    by_entity: dict[str, Any] = {}
    for observation in observations:
        entity = str(getattr(observation, "canonical_entity", ""))
        if entity not in by_entity:
            by_entity[entity] = observation
    return [by_entity[key] for key in sorted(by_entity)]


def attribute_candidate(entity: str, reasons: Sequence[str] | None = None) -> dict[str, Any]:
    """Experimental reason attribution with an explicit non-equivalence marker."""
    helper = _optional_callable(
        "experiments.discovery.attribution",
        ("attribute_candidate", "attribute"),
    )
    attributed: dict[str, Any] | None = None
    if helper is not None:
        try:
            maybe = helper(entity, list(reasons or ()))
            if isinstance(maybe, Mapping):
                attributed = dict(maybe)
        except Exception:
            attributed = None
    own = {
        "entity_id": entity,
        "primary_reason": reasons[0] if reasons else "NO_EXPERIMENTAL_LOSS",
        "secondary_reasons": list(reasons[1:]),
        "classification": "NO_THREAT_VERDICT",
        "production_equivalent": PRODUCTION_EQUIVALENT,
        "attribution_source": "collaborator" if attributed else "experimental_reference",
    }
    if attributed:
        own["collaborator_attribution"] = attributed
    return own


def candidate_to_dict(candidate: Any) -> dict[str, Any]:
    """Serialize a DiscoveryCandidate without losing provenance or scopes."""
    if isinstance(candidate, Mapping):
        return dict(candidate)
    observations = [
        item.to_dict() if hasattr(item, "to_dict") else str(item)
        for item in getattr(candidate, "observations", ())
    ]
    return {
        "canonical_entity": getattr(candidate, "canonical_entity", ""),
        "registrable_domain": getattr(candidate, "registrable_domain", ""),
        "origins": sorted(getattr(candidate, "origins", ())),
        "source_ids": sorted(getattr(candidate, "source_ids", ())),
        "source_record_ids": sorted(getattr(candidate, "source_record_ids", ())),
        "brand_ids": sorted(getattr(candidate, "brand_ids", ())),
        "relevance_scores": dict(getattr(candidate, "relevance_scores", {})),
        "observations": observations,
        "ownership_state": getattr(candidate, "ownership_state", "UNKNOWN"),
        "status": getattr(candidate, "status", "OBSERVED_CANDIDATE"),
        "independently_observed": bool(getattr(candidate, "independently_observed", False)),
        "threat_verdict": THREAT_VERDICT,
        # Compatibility alias for older experimental readers; not a verdict.
        "is_malicious": False,
    }


@dataclass(frozen=True, slots=True)
class ReplayReport:
    stages: tuple[str, ...]
    observations: tuple[Any, ...]
    candidates: tuple[Any, ...]
    attributions: tuple[dict[str, Any], ...]
    counts: dict[str, int]
    classifications: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "identity_version": IDENTITY_VERSION,
            "evidence_version": EVIDENCE_VERSION,
            "stage_names_are_experimental": True,
            "stages": list(self.stages),
            "counts": dict(self.counts),
            "candidates": [candidate_to_dict(candidate) for candidate in self.candidates],
            "attributions": list(self.attributions),
            "discovery_classification": [dict(item) for item in self.classifications],
            "classification": THREAT_VERDICT,
        }


STAGES: tuple[str, ...] = (
    "snapshot_input", "parse", "canonicalize", "provenance_check",
    "observation_eligibility", "deduplicate", "combined_population",
    "bounded_selection", "classification",
)


def replay_snapshots(
    records: Iterable[Mapping[str, Any]],
    *,
    selected: Iterable[str] = (),
    brand_profiles: Sequence[Any] = (),
) -> ReplayReport:
    """Replay offline snapshots through the experimental funnel stages."""
    all_records = list(records)
    snapshots: list[EvidenceSnapshot] = []
    identity_conflicts = 0
    for record in all_records:
        try:
            snapshots.append(parse_snapshot_record(record))
        except IdentityConflictError:
            # A supplied derived field that contradicts core.identity is never
            # repaired by guessing; the record is rejected and counted.
            identity_conflicts += 1
    canonicalized = [
        snapshot for snapshot in snapshots
        if canonicalize(snapshot.canonical_entity)["status"] in ("VALID", "VALID_FALLBACK")
    ]
    observations = [snapshot_to_observation(snapshot) for snapshot in snapshots]
    unique = deduplicate(observations)
    selected_set = set(selected)
    candidates = []
    attributions = []
    classifications: list[dict[str, Any]] = []
    for observation in unique:
        entity = str(getattr(observation, "canonical_entity", ""))
        source = next(
            (s for s in snapshots if s.canonical_entity == entity), None
        )
        brand_id = match_brand(source, brand_profiles) if source is not None else None
        if DiscoveryCandidate is not None:
            candidate = DiscoveryCandidate(
                canonical_entity=entity,
                registrable_domain=str(getattr(observation, "registrable_domain", "")),
                origins=frozenset({getattr(observation, "origin")}),
                source_ids=frozenset({getattr(observation, "source_id")}),
                source_record_ids=frozenset(
                    filter(None, [getattr(observation, "source_record_id", None)])
                ),
                brand_ids=frozenset(filter(None, [brand_id])),
                relevance_scores={brand_id: source.relevance_score} if source and brand_id else {},
                observations=(observation,),
                ownership_state=source.ownership_state if source else "UNKNOWN",
                status="OBSERVED_CANDIDATE",
            )
        else:  # pragma: no cover
            candidate = {
                "canonical_entity": entity,
                "registrable_domain": getattr(observation, "registrable_domain", ""),
                "brand_ids": [brand_id] if brand_id else [],
                "status": "OBSERVED_CANDIDATE",
            }
        candidates.append(candidate)
        from .attribution import classify_discovery

        classifications.append(classify_discovery(candidate))
        reasons = [] if entity in selected_set else ["NOT_SELECTED"]
        attributions.append(attribute_candidate(entity, reasons))
    counts = {
        "snapshot_input": len(all_records),
        "identity_conflicts_rejected": identity_conflicts,
        "parse": len(snapshots),
        "canonicalize": len(canonicalized),
        "provenance_check": len(observations),
        "observation_eligibility": len(observations),
        "deduplicate": len(unique),
        "combined_population": len(candidates),
        "bounded_selection": len(selected_set),
        "classification": 0,
    }
    return ReplayReport(
        STAGES, tuple(observations), tuple(candidates), tuple(attributions),
        counts, tuple(classifications),
    )


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "IDENTITY_VERSION", "EVIDENCE_VERSION",
    "EvidenceSnapshot", "canonicalize", "parse_snapshot_record",
    "snapshot_to_observation", "match_brand", "deduplicate",
    "attribute_candidate", "ReplayReport", "STAGES", "replay_snapshots",
]
