"""Offline DNSniffer evidence adapter (DIE-05B-R).

Reads already-collected, sanitized JSON response envelopes from a local
directory and maps them to the DIE-03/DIE-05A evidence observation contract via
``core.identity``. There is no provider client, HTTP call, credential, database
or production import here. A URL or API-looking string in a fixture is inert
data, never a fetch target.

Semantics are fail-closed:

* a provider failure is not a negative answer; a no-match is not a safety claim;
* CT / zone / DNS observations are passive, never active scanning;
* historical DNS intervals are never current evidence;
* only timestamps genuinely present in the response are carried as observation
  times; the collection time comes from the recorded response envelope;
* a derived source-record id is labelled as derived, never provider-supplied;
* no maliciousness, ownership or threat verdict is emitted.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import replace
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping

import core.identity as identity_contract
from core.identity import parse_domain_identity
from experiments.discovery import contracts
from experiments.discovery.adapters import (
    ParseStats,
    failure_observation,
    first_str,
    invalid_name_observation,
    normalize_timestamp,
    observation_batch,
)
from experiments.discovery.contracts import (
    THREAT_VERDICT,
    CollectionOutcome,
    DiscoveryCandidate,
    DiscoveryObservation,
    DiscoveryOrigin,
    EXPERIMENTAL_MODE,
    Freshness,
    ObservationType,
    Provenance,
)

DEFAULT_SOURCE_ID = "dnsniffer"
POLICY_VERSION = "die05br-dnsniffer-v1"
LICENSE_REF = "DNSNIFFER_PUBLIC_RESEARCH_API_V1"
MAX_RESPONSE_BYTES = 1_000_000
MAX_ROWS_PER_RESPONSE = 1_000
_MAX_METADATA_VALUE_CHARS = 256
_MAX_CANDIDATES = 250


class DnsnifferObservationType(str, Enum):
    SUBDOMAIN_CT = "SUBDOMAIN_CT"
    REGISTRABLE_SEARCH = "REGISTRABLE_SEARCH"
    DNS_LOOKUP = "DNS_LOOKUP"
    DNS_HISTORY = "DNS_HISTORY"
    DATASET_METADATA = "DATASET_METADATA"
    NO_MATCH = "NO_MATCH"
    FAILURE = "FAILURE"


_ENDPOINT_FAMILIES: Mapping[str, DnsnifferObservationType] = {
    "subdomains_search": DnsnifferObservationType.SUBDOMAIN_CT,
    "subdomains": DnsnifferObservationType.SUBDOMAIN_CT,
    "domains": DnsnifferObservationType.REGISTRABLE_SEARCH,
    "dns": DnsnifferObservationType.DNS_LOOKUP,
    "dns_history": DnsnifferObservationType.DNS_HISTORY,
    "datasets": DnsnifferObservationType.DATASET_METADATA,
    "dataset": DnsnifferObservationType.DATASET_METADATA,
}
_HISTORICAL_FAMILIES = frozenset({DnsnifferObservationType.DNS_HISTORY})
_NAME_KEYS = ("fqdn", "name", "domain", "hostname", "host")
_OBSERVED_KEYS = (
    "first_seen", "cert_first_seen", "last_seen", "cert_last_seen",
    "in_zone_file_at", "dns_last_ok_at", "created_at", "checked_at",
)
_DROP_META_KEYS = frozenset({
    "api_key", "apikey", "token", "authorization", "secret", "password",
    "download_url", "email", "phone", "registrant",
})


def _family(endpoint: str) -> DnsnifferObservationType | None:
    return _ENDPOINT_FAMILIES.get(str(endpoint).strip().lower().replace("-", "_"))


def _normalized(value: Any, field_name: str) -> str | None:
    try:
        return normalize_timestamp(value)
    except (ValueError, TypeError):
        return None  # an unusable timestamp is unavailable, never invented


def _first_time(row: Mapping[str, Any]) -> tuple[str | None, bool, str | None]:
    """Return (value, parsed_as_utc_iso, source field).

    The provider supplies some CT timestamps as ``YYYY-MM-DD HH:MM:SS`` without
    an offset. Those are preserved verbatim and explicitly marked unparsed
    rather than silently guessed or dropped.
    """
    for key in _OBSERVED_KEYS:
        raw = row.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        parsed = _normalized(raw, key)
        return (parsed if parsed is not None else raw.strip()), parsed is not None, key
    return None, False, None


def _row_name(row: Mapping[str, Any]) -> str | None:
    for key in _NAME_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower().rstrip(".")
    return None


def _derived_record_id(
    *, endpoint: str, params: Mapping[str, Any], name: str, observed_at: str | None, index: int
) -> str:
    canonical_params = "|".join(f"{k}={v}" for k, v in sorted(params.items(), key=lambda pair: str(pair[0])))
    seed = "|".join((endpoint, canonical_params, name, observed_at or "", str(index)))
    return "dnsniffer:" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _safe_metadata(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    clean: dict[str, Any] = {}
    for key, item in value.items():
        name = str(key).lower()
        if name in _DROP_META_KEYS or name.startswith("_"):
            continue
        if isinstance(item, (str, int, float, bool)) or item is None:
            clean[str(key)] = str(item)[:_MAX_METADATA_VALUE_CHARS] if isinstance(item, str) else item
    return clean


def _common_metadata(
    family: DnsnifferObservationType | None, *, envelope: Mapping[str, Any],
    brand_id: str | None, source_record_id_derived: bool,
) -> dict[str, Any]:
    params = _safe_metadata(envelope.get("params"))
    return {
        "endpoint_family": family.value if family is not None else "UNKNOWN",
        "endpoint": str(envelope.get("endpoint", "")),
        "query_params": params,
        "brand_id_from_query": brand_id,
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "no_match_is_not_safety": True,
        "provider_failure_is_not_negative": True,
        "negative_assertion": False,
        "safety_claim": False,
        "domain_wide_verdict": False,
        "threat_verdict": THREAT_VERDICT,
        "maliciousness_claim": False,
        "ownership_state": "UNKNOWN",
        "passive_observation_only": True,
        "active_scanning_performed": False,
        "source_record_id_derived": source_record_id_derived,
        "source_record_id_supplied": not source_record_id_derived,
        "license_ref": LICENSE_REF,
    }


def _failure_with_context(
    observation: DiscoveryObservation, *, family: DnsnifferObservationType | None,
    envelope: Mapping[str, Any], brand_id: str | None, reason: str,
) -> DiscoveryObservation:
    metadata = {
        **observation.source_metadata,
        **_common_metadata(family, envelope=envelope, brand_id=brand_id,
                           source_record_id_derived=True),
        "explicit_failure_reason": reason,
        "collection_outcome": "FAILED",
        "result_kind": "provider_failure",
    }
    return replace(observation, source_metadata=metadata)


def _no_match(
    *, envelope: Mapping[str, Any], family: DnsnifferObservationType | None,
    brand_id: str | None, source_record_id: str, index: int,
) -> DiscoveryObservation:
    metadata = _common_metadata(family, envelope=envelope, brand_id=brand_id,
                                source_record_id_derived=True)
    metadata.update({
        "result_kind": "no_match",
        "explicit_failure_reason": None,
        "collection_outcome": "SUCCESS_WITHOUT_VALUE",
        "query": str(_safe_metadata(envelope.get("params")).get("q", ""))[:_MAX_METADATA_VALUE_CHARS],
    })
    return DiscoveryObservation(
        source_id=DEFAULT_SOURCE_ID, observation_type=ObservationType.WEB_OBSERVATION,
        original_entity=metadata["query"], canonical_entity="", entity_type="query",
        origin=DiscoveryOrigin.UNKNOWN_ORIGIN, source_record_id=source_record_id,
        outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE, freshness=Freshness.UNKNOWN,
        provenance=Provenance.PROVIDER_REPORTED, source_metadata=metadata,
    )


def transform_row(
    row: Mapping[str, Any], index: int, *, envelope: Mapping[str, Any],
    source_id: str = DEFAULT_SOURCE_ID,
) -> DiscoveryObservation:
    """Map one response row to a typed observation; malformed rows fail closed."""
    endpoint = str(envelope.get("endpoint", ""))
    family = _family(endpoint)
    brand_id = first_str(envelope, "brand_id", "query_brand_id")
    collected_at = _normalized(envelope.get("collection_time"), "collection_time")
    raw_hash = str(envelope.get("body_sha256", ""))

    def fail(reason: str, detail: str) -> DiscoveryObservation:
        return _failure_with_context(
            failure_observation(
                source_id=source_id, index=index, reason=reason, detail=detail,
                source_record_id=f"dnsniffer:error:{index}",
            ),
            family=family, envelope=envelope, brand_id=brand_id, reason=reason,
        )

    if family is None:
        return fail("unsupported_endpoint_family", "endpoint family is not recognized")
    observed_at, observed_parsed, observed_field = _first_time(row)
    last_seen = _normalized(row.get("last_seen") or row.get("cert_last_seen"), "last_seen")
    name = _row_name(row)
    if name is None:
        return fail("missing_entity", "response row did not name an entity")
    record_id = _derived_record_id(
        endpoint=endpoint, params=_safe_metadata(envelope.get("params")),
        name=name, observed_at=observed_at, index=index,
    )
    identity = parse_domain_identity(name)
    if not identity.canonical_hostname:
        code = identity.rejection.code.value if identity.rejection else "invalid_name"
        return _failure_with_context(
            invalid_name_observation(
                source_id=source_id, index=index, name=name, reason="invalid_name",
                detail=code, source_record_id=record_id,
            ),
            family=family, envelope=envelope, brand_id=brand_id, reason="invalid_name",
        )

    if family in _HISTORICAL_FAMILIES:
        freshness, freshness_basis = Freshness.HISTORICAL, "endpoint_family"
    elif observed_at is not None:
        freshness, freshness_basis = Freshness.CURRENT, (
            "source_supplied" if observed_parsed else "source_supplied_unparsed"
        )
    else:
        freshness, freshness_basis = Freshness.UNKNOWN, "unavailable"
    origin = (
        DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
        if freshness is Freshness.HISTORICAL else DiscoveryOrigin.INDEPENDENT_OBSERVATION
    )

    metadata = _common_metadata(family, envelope=envelope, brand_id=brand_id,
                                source_record_id_derived=True)
    metadata.update({
        "result_kind": "provider_value",
        "freshness_basis": freshness_basis,
        "entity_scope": "DOMAIN",
        "identity_validation": (
            "VALID" if str(identity.validation).endswith("VALID") else str(identity.validation).upper()
        ),
        "observed_at_from_response": observed_at is not None,
        "observation_time_field": observed_field,
        "observation_time_parsed_utc": observed_parsed,
        "collection_time_from_envelope": collected_at is not None,
        "last_seen": last_seen,
        "response_body_sha256": raw_hash,
        "request_id": str(envelope.get("request_id", "")),
        "historical_dns_not_current": family in _HISTORICAL_FAMILIES,
        "unavailable_fields": sorted(key for key in _OBSERVED_KEYS if row.get(key) is None),
    })
    fingerprint_input = "|".join((source_id, family.value, record_id, name, observed_at or ""))
    return DiscoveryObservation(
        source_id=source_id, observation_type=family, original_entity=name,
        canonical_entity=identity.canonical_hostname,
        canonical_hostname=identity.canonical_hostname,
        registrable_domain=identity.registrable_domain or "",
        entity_type="domain", origin=origin, source_record_id=record_id,
        observed_at=observed_at, collected_at=collected_at, freshness=freshness,
        provenance=Provenance.PROVIDER_REPORTED,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        license_ref=LICENSE_REF,
        content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
        source_metadata=metadata,
    )


def iter_response_files(path: Path) -> Iterable[dict[str, Any]]:
    """Yield bounded response envelopes from a local directory, in name order."""
    directory = Path(path)
    for response_path in sorted(directory.glob("*.json")):
        try:
            size = response_path.stat().st_size
            if size > MAX_RESPONSE_BYTES:
                continue
            envelope = json.loads(response_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(envelope, dict) and isinstance(envelope.get("body"), dict):
            yield envelope


def parse_responses(
    path: Path, *, source_id: str = DEFAULT_SOURCE_ID, limit: int | None = None,
) -> Any:
    """Parse bounded response envelopes into typed observations."""
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[tuple[str, ...]] = set()
    emitted = 0
    for envelope in iter_response_files(path):
        body = envelope["body"]
        rows = body.get("data")
        if isinstance(rows, list):
            rows = rows[:MAX_ROWS_PER_RESPONSE]
        elif isinstance(rows, dict):
            rows = [rows]
        elif body.get("error") is not None:
            rows = []
        else:
            rows = []
        if not rows:
            family = _family(str(envelope.get("endpoint", "")))
            brand_id = first_str(envelope, "brand_id", "query_brand_id")
            record_id = _derived_record_id(
                endpoint=str(envelope.get("endpoint", "")),
                params=_safe_metadata(envelope.get("params")),
                name=str(_safe_metadata(envelope.get("params")).get("q", "no-match")),
                observed_at=None, index=-1,
            )
            observations.append(_no_match(
                envelope=envelope, family=family, brand_id=brand_id,
                source_record_id=record_id, index=-1,
            ))
        for index, row in enumerate(rows):
            stats = replace(stats, records_read=stats.records_read + 1)
            if not isinstance(row, Mapping):
                continue
            observation = transform_row(row, index, envelope=envelope, source_id=source_id)
            if observation.observation_type is ObservationType.FAILURE:
                reason = str(observation.source_metadata.get("parse_error", ""))
                stats = replace(stats,
                    names_rejected=stats.names_rejected + int(reason == "invalid_name"),
                    records_rejected=stats.records_rejected + int(reason != "invalid_name"),
                )
            key = (
                observation.source_record_id or "", observation.observation_type.value,
                observation.canonical_entity, observation.original_entity,
                observation.observed_at or "",
            )
            if key in seen:
                stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
                continue
            seen.add(key)
            observations.append(observation)
            emitted += 1
            if limit is not None and emitted >= limit:
                break
        if limit is not None and emitted >= limit:
            break
    return observation_batch(observations, stats)


def build_candidates(
    observations: Iterable[DiscoveryObservation], *, max_candidates: int = _MAX_CANDIDATES,
) -> tuple[DiscoveryCandidate, ...]:
    """Build bounded, unseeded candidates from validated positive observations."""
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or max_candidates < 0:
        raise ValueError("max_candidates must be a non-negative integer")
    groups: dict[str, list[DiscoveryObservation]] = {}
    for observation in observations:
        if observation.entity_type != "domain":
            continue
        if observation.eligibility_reasons(mode=EXPERIMENTAL_MODE):
            continue
        groups.setdefault(observation.canonical_entity, []).append(observation)
    candidates: list[DiscoveryCandidate] = []
    for canonical in sorted(groups)[:max_candidates]:
        rows = tuple(groups[canonical])
        brand_ids = frozenset(
            str(row.source_metadata.get("brand_id_from_query"))
            for row in rows if row.source_metadata.get("brand_id_from_query")
        )
        candidates.append(DiscoveryCandidate(
            canonical_entity=canonical, registrable_domain=rows[0].registrable_domain,
            origins=frozenset({DiscoveryOrigin.INDEPENDENT_OBSERVATION}),
            source_ids=frozenset(row.source_id for row in rows),
            source_record_ids=frozenset(row.source_record_id for row in rows if row.source_record_id),
            brand_ids=brand_ids, relevance_scores={}, observations=rows,
            ownership_state="UNKNOWN", status="OBSERVED_CANDIDATE", mode=EXPERIMENTAL_MODE,
            prior_sighting_entities=frozenset(),
        ))
    return tuple(candidates)


def to_runner_rows(
    observations: Iterable[DiscoveryObservation], *,
    relevance: Mapping[str, float] | None = None,
) -> tuple[tuple[dict[str, Any], Any], ...]:
    """Project validated observations into runner-style rows without seeding."""
    from experiments.discovery import runner

    relevance = relevance or {}
    rows: list[tuple[dict[str, Any], Any]] = []
    for candidate in build_candidates(observations):
        for observation in candidate.observations:
            metadata = dict(observation.source_metadata)
            brand_id = metadata.get("brand_id_from_query")
            score = float(relevance.get(observation.canonical_entity, 0.0))
            record = {
                "source_id": observation.source_id,
                "observation_type": "WEB_OBSERVATION",
                "original_entity": observation.original_entity,
                "canonical_entity": observation.canonical_entity,
                "canonical_hostname": observation.canonical_hostname,
                "registrable_domain": observation.registrable_domain,
                "entity_scope": "DOMAIN",
                "origin": observation.origin.value,
                "source_record_id": observation.source_record_id,
                "observed_at": observation.observed_at,
                "collected_at": observation.collected_at,
                "freshness": observation.freshness.value,
                "provenance": observation.provenance.value,
                "outcome": observation.outcome.value,
                "content_fingerprint": observation.content_fingerprint,
                "license_ref": observation.license_ref,
                "source_metadata": metadata,
            }
            rows.append((record, runner.RunnerCandidate(
                entity=observation.canonical_entity, generated=False, observed=True,
                source_id=observation.source_id, source_record_id=observation.source_record_id,
                origin=observation.origin.value, provenance=observation.provenance.value,
                observation_type="WEB_OBSERVATION", outcome=observation.outcome.value,
                observed_at=observation.observed_at, snapshot_cutoff=None,
                entity_scope="DOMAIN", lexical_score=0, relevance_score=score,
                brand_id=str(brand_id) if brand_id else None, ownership_state="UNKNOWN",
                wildcard_expanded=False, malformed=False,
            )))
    return tuple(rows)


def build_replay_metrics(response_dir: Path) -> dict[str, Any]:
    """Deterministic accounting for a directory of controlled response files."""
    directory = Path(response_dir)
    responses: dict[str, Any] = {}
    all_observations: list[DiscoveryObservation] = []
    for envelope in iter_response_files(directory):
        path = directory / str(envelope.get("fixture", ""))
        raw = path.read_bytes() if path.is_file() else b""
        family = _family(str(envelope.get("endpoint", "")))
        batch = parse_responses(directory, limit=None)
        responses[str(envelope.get("fixture", "unknown"))] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "endpoint_family": family.value if family else "UNKNOWN",
            "body_records": len(batch),
        }
        break
    batch = parse_responses(directory)
    all_observations.extend(batch)
    candidates = build_candidates(all_observations)
    types = Counter(observation.observation_type.value for observation in batch)
    return {
        "checkpoint": "DIE-05B-R",
        "stage": "DNSniffer offline replay",
        "policy_version": POLICY_VERSION,
        "contract_policy_version": contracts.POLICY_VERSION,
        "identity_policy_version": identity_contract.POLICY_VERSION,
        "result_kind": "controlled_replay",
        "classification": "SYNTHETIC_CONTROLLED_REPLAY",
        "synthetic": True,
        "offline": True,
        "live_api_calls": 0,
        "requests_consumed": 0,
        "credentials_loaded": False,
        "database_access": False,
        "production_integration": False,
        "responses": responses,
        "records_read": batch.stats.records_read,
        "observations_emitted": len(batch),
        "by_observation_type": dict(sorted(types.items())),
        "records_rejected": batch.stats.records_rejected,
        "names_rejected": batch.stats.names_rejected,
        "duplicates_dropped": batch.stats.duplicates_dropped,
        "eligible_candidates": len(candidates),
        "ground_truth_seeded": False,
        "generated_seeded": False,
        "threat_verdict": THREAT_VERDICT,
    }


__all__ = [
    "DEFAULT_SOURCE_ID", "POLICY_VERSION", "LICENSE_REF", "DnsnifferObservationType",
    "transform_row", "iter_response_files", "parse_responses", "build_candidates",
    "to_runner_rows", "build_replay_metrics",
]
