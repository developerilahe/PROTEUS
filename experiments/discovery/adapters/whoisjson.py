"""Offline WhoisJSON-shaped evidence adapter (DIE-05B-R replay/evaluation only).

Maps already-validated, sanitized provider observations from disk to the
DIE-03/DIE-05A evidence observation contract. There is no provider client,
HTTP call, credential resolution, database or production import here. A URL or
API-looking string inside a record is inert data, never a target.

Fail-closed semantics:

* a provider failure is not a negative answer; a no-match is not a safety
  assertion. Neither can introduce discovery.
* historical/expired certificates never become current evidence.
* registration/registrar changes are not ownership or maliciousness claims.
* only timestamps genuinely present are carried; collection time is never
  promoted to registration or first-seen time.
* personal registrant fields are discarded, never copied into an observation.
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
from core.identity import parse_domain_identity, utc_time
from experiments.discovery import contracts
from experiments.discovery.adapters import (
    ParseStats,
    failure_observation,
    first_str,
    invalid_name_observation,
    iter_indexed_records,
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

DEFAULT_SOURCE_ID = "whoisjson"
POLICY_VERSION = "die05br-whoisjson-v1"
REPLAY_MODE = "offline_replay"
SAMPLE_LICENSE_REF = "SYNTHETIC_FIXTURE"

_ENDPOINT_TYPES: Mapping[str, str] = {
    "whois": "WHOIS_LOOKUP",
    "nslookup": "DNS_LOOKUP",
    "ssl_cert_check": "SSL_CERTIFICATE",
}
_DIE_TYPES: Mapping[str, ObservationType] = {
    "WHOIS_LOOKUP": ObservationType.WEB_OBSERVATION,
    "DNS_LOOKUP": ObservationType.WEB_OBSERVATION,
    "SSL_CERTIFICATE": ObservationType.CERTIFICATE,
}
_PERSONAL_KEYS = frozenset({
    "contacts", "registrant", "registrant_name", "registrant_email", "admin",
    "tech", "billing", "person", "organization", "email", "phone", "fax",
    "address", "street", "city", "postal_code", "country", "created_by",
    "updated_by", "hostmaster",
})
_CREDENTIAL_KEYS = frozenset({
    "api_key", "apikey", "token", "access_token", "authorization", "secret",
    "password", "key",
})
_MAX_METADATA_KEYS = 32
_MAX_VALUE_CHARS = 512
_MAX_CANDIDATES = 250


class WhoisJsonObservationType(str, Enum):
    WHOIS_LOOKUP = "WHOIS_LOOKUP"
    DNS_LOOKUP = "DNS_LOOKUP"
    SSL_CERTIFICATE = "SSL_CERTIFICATE"
    NO_MATCH = "NO_MATCH"
    FAILURE = "FAILURE"


def _ts(value: Any, field: str) -> str | None:
    if value is None or value == "":
        return None
    try:
        return normalize_timestamp(value)
    except (ValueError, TypeError):
        return None


def _filter_metadata(raw: Any) -> tuple[dict[str, Any], int, int]:
    if not isinstance(raw, Mapping):
        return {}, 0, 0
    filtered: dict[str, Any] = {}
    personal = credentials = 0
    for key in sorted(str(k) for k in raw):
        lowered = key.lower()
        if lowered in _PERSONAL_KEYS:
            personal += 1
            continue
        if lowered in _CREDENTIAL_KEYS:
            credentials += 1
            continue
        if len(filtered) >= _MAX_METADATA_KEYS:
            personal += 1
            continue
        value = raw[key]  # type: ignore[index]
        if value is None or isinstance(value, bool):
            filtered[key] = value
        elif isinstance(value, (int, float)):
            filtered[key] = value
        elif isinstance(value, str) and len(value) <= _MAX_VALUE_CHARS:
            filtered[key] = value
        elif isinstance(value, (list, dict)) and len(json.dumps(value, sort_keys=True, default=str)) <= 4096:
            filtered[key] = value
        else:
            personal += 1
    return filtered, personal, credentials


def _common_metadata(family: str | None) -> dict[str, Any]:
    return {
        "endpoint_family": family or "UNKNOWN",
        "provider": "whoisjson",
        "no_match_is_not_safety": True,
        "provider_failure_is_not_negative": True,
        "negative_assertion": False,
        "safety_claim": False,
        "domain_wide_verdict": False,
        "threat_verdict": THREAT_VERDICT,
        "maliciousness_claim": False,
        "license_status": "SYNTHETIC_FIXTURE",
        "registration_change_not_ownership": True,
        "shared_infrastructure_not_common_control": True,
    }


def _identity(name: str) -> tuple[str, str, str, str, str, str]:
    """Return (entity, host, registrable, entity_type, scope, validation)."""
    parsed = parse_domain_identity(name)  # canonicalization preserves redaction
    if not parsed.canonical_hostname:
        code = parsed.rejection.code.value if parsed.rejection else "invalid_name"
        return "", "", "", "", "", code
    validation = str(parsed.validation.value).upper()
    return (
        parsed.canonical_hostname, parsed.canonical_hostname,
        parsed.registrable_domain or "", "domain", "DOMAIN", validation,
    )


def transform_record(
    record: Mapping[str, Any], index: int, *, source_id: str = DEFAULT_SOURCE_ID
) -> DiscoveryObservation:
    """Map one validated provider envelope; malformed records become FAILURE."""
    validated = record.get("validated")
    if not isinstance(validated, Mapping):
        validated = record  # tolerate a bare validated payload
    endpoint = str(
        record.get("endpoint") or validated.get("endpoint") or ""
    )
    family = _ENDPOINT_TYPES.get(endpoint)
    metadata_info = record.get("provenance") or record.get("metadata") or {}
    if not isinstance(metadata_info, Mapping):
        metadata_info = {}
    request_id = first_str(metadata_info, "request_id", "content_fingerprint") or f"record-{index}"
    provider_record_id = request_id

    def fail(reason: str, detail: str) -> DiscoveryObservation:
        metadata = {**_common_metadata(family), "explicit_failure_reason": reason,
                    "result_kind": "provider_failure"}
        return replace(
            failure_observation(
                source_id=source_id, index=index, reason=reason, detail=detail,
                source_record_id=provider_record_id,
            ),
            source_metadata=metadata,
        )

    if family is None:
        return fail("unsupported_endpoint_family", "endpoint family is not recognized")
    if str(validated.get("result_kind", "")).upper() == "PROVIDER_FAILURE":
        return fail("provider_failure", "provider request failed")
    fields = validated.get("fields")
    if not isinstance(fields, Mapping):
        return fail("invalid_fields", "validated fields must be an object")
    collection_time = _ts(validated.get("collection_time") or metadata_info.get("collection_time"), "collection_time")
    if collection_time is None:
        return fail("no_collection_time", "collection time is required")
    entity = str(validated.get("entity") or fields.get("name") or fields.get("domain") or "").strip()
    if not entity:
        return fail("missing_entity", "response did not name an entity")
    result_kind = str(validated.get("result_kind") or "VALUE").upper()
    filtered, personal_discarded, credentials_discarded = _filter_metadata(fields)
    observation_time = _ts(validated.get("observation_time"), "observation_time")

    common = _common_metadata(family)
    common.update({
        "result_kind": result_kind,
        "collection_time_source": "provider_response_collection",
        "registration_time_source": "source_supplied" if endpoint == "whois" and observation_time else "not_supplied",
        "registration_at": observation_time if endpoint == "whois" else None,
        "registration_from_download": False,
        "activation_inferred_from_registration": False,
        "first_seen_claim": None,
        "global_first_seen_claim": False,
        "certificate_not_before": _ts(fields.get("valid_from") or fields.get("not_before"), "valid_from"),
        "certificate_not_after": _ts(fields.get("valid_to") or fields.get("not_after"), "valid_to"),
        "certificate_serial": fields.get("serialNumber"),
        "certificate_valid": fields.get("valid"),
        "issuer": fields.get("issuer"),
        "san": fields.get("san"),
        "timestamp_assumptions": validated.get("timestamp_assumptions", []),
        "dns_status": validated.get("dns_status"),
        "source_metadata": filtered,
        "personal_whois_fields_discarded": personal_discarded,
        "credentials_ignored": credentials_discarded,
    })

    # No-match and provider error outcomes are explicit non-discovery results.
    if result_kind in {"NO_MATCH", "NXDOMAIN", "NODATA", "SERVFAIL", "REFUSED"}:
        common["result_kind"] = "no_match" if result_kind == "NO_MATCH" else result_kind.lower()
        common["explicit_failure_reason"] = None
        return DiscoveryObservation(
            source_id=source_id,
            observation_type=WhoisJsonObservationType.NO_MATCH,
            original_entity=entity,
            canonical_entity="",
            entity_type="query",
            origin=DiscoveryOrigin.UNKNOWN_ORIGIN,
            source_record_id=provider_record_id,
            outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
            freshness=Freshness.UNKNOWN,
            provenance=Provenance.PROVIDER_REPORTED,
            source_metadata=common,
        )

    canonical, host, registrable, entity_type, scope, validation = _identity(entity)
    if validation and validation not in contracts.VALID_IDENTITY_STATUSES:
        obs = invalid_name_observation(
            source_id=source_id, index=index, name=entity,
            reason="invalid_name", detail=validation, source_record_id=provider_record_id,
        )
        return replace(obs, source_metadata={**common, "explicit_failure_reason": "invalid_name"})

    if endpoint == "ssl_cert_check":
        not_after = common["certificate_not_after"]
        if not_after and utc_time(not_after) < utc_time(collection_time):
            freshness, basis = Freshness.HISTORICAL, "expired_certificate"
        else:
            freshness, basis = Freshness.CURRENT, "collection_time"
    elif collection_time:
        freshness, basis = Freshness.CURRENT, "collection_time"
    else:  # pragma: no cover - collection_time is required above
        freshness, basis = Freshness.UNKNOWN, "unavailable"
    common["freshness_basis"] = basis
    common["historical_certificate_not_current"] = freshness is Freshness.HISTORICAL

    fingerprint_input = "|".join((source_id, family, provider_record_id, entity, collection_time))
    return DiscoveryObservation(
        source_id=source_id,
        observation_type=_DIE_TYPES[family],
        original_entity=entity,
        canonical_entity=canonical,
        canonical_hostname=host,
        registrable_domain=registrable,
        entity_type=entity_type,
        origin=(
            DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
            if freshness is Freshness.HISTORICAL else DiscoveryOrigin.INDEPENDENT_OBSERVATION
        ),
        source_record_id=provider_record_id,
        observed_at=collection_time,
        collected_at=collection_time,
        freshness=freshness,
        provenance=Provenance.PROVIDER_REPORTED,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
        license_ref=SAMPLE_LICENSE_REF,
        source_metadata=common,
    )


def parse_records(
    records: Iterable[Mapping[str, Any]], *, source_id: str = DEFAULT_SOURCE_ID, limit: int | None = None
) -> Any:
    """Parse a bounded iterable of envelopes into a typed observation batch."""
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[tuple[str, ...]] = set()
    for index, record in enumerate(records):
        if limit is not None and index >= limit:
            break
        stats = replace(stats, records_read=stats.records_read + 1)
        observation = transform_record(record, index, source_id=source_id)
        if observation.observation_type is ObservationType.FAILURE:
            reason = str(observation.source_metadata.get("parse_error", "records_rejected"))
            stats = replace(
                stats,
                names_rejected=stats.names_rejected + (reason == "invalid_name"),
                records_rejected=stats.records_rejected + (reason != "invalid_name"),
            )
        key = (
            observation.source_record_id or "",
            observation.observation_type.value,
            observation.canonical_entity,
            observation.original_entity,
        )
        if key in seen:
            stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
            continue
        seen.add(key)
        observations.append(observation)
    return observation_batch(observations, stats)


def parse_snapshot(
    path: Path, *, source_id: str = DEFAULT_SOURCE_ID, limit: int | None = None
) -> Any:
    """Parse a bounded offline replay snapshot (JSON array) from disk."""
    return parse_records(
        (record for _, record in iter_indexed_records(Path(path), limit=limit)),
        source_id=source_id, limit=limit,
    )


def build_candidates(
    observations: Iterable[DiscoveryObservation], *, max_candidates: int = _MAX_CANDIDATES
) -> tuple[DiscoveryCandidate, ...]:
    """Build bounded candidates from eligible, domain-scoped positives only."""
    groups: dict[str, list[DiscoveryObservation]] = {}
    for observation in observations:
        if observation.entity_type != "domain":
            continue
        if observation.is_historical:  # historical certs are never current evidence
            continue
        if observation.eligibility_reasons(mode=EXPERIMENTAL_MODE):
            continue
        groups.setdefault(observation.canonical_entity, []).append(observation)
    candidates: list[DiscoveryCandidate] = []
    for canonical in sorted(groups)[:max_candidates]:
        rows = tuple(groups[canonical])
        candidates.append(DiscoveryCandidate(
            canonical_entity=canonical,
            registrable_domain=rows[0].registrable_domain,
            origins=frozenset({DiscoveryOrigin.INDEPENDENT_OBSERVATION}),
            source_ids=frozenset(row.source_id for row in rows),
            source_record_ids=frozenset(row.source_record_id for row in rows if row.source_record_id),
            brand_ids=frozenset(),
            relevance_scores={},
            observations=rows,
            ownership_state="UNKNOWN",
            status="OBSERVED_CANDIDATE",
            mode=EXPERIMENTAL_MODE,
            prior_sighting_entities=frozenset(),
        ))
    return tuple(candidates)


def build_adapter_metrics(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Deterministic accounting for one batch of sanitized envelopes."""
    batch = parse_records(records)
    types = Counter(observation.observation_type.value for observation in batch)
    positives = [o for o in batch if o.is_positive_observation]
    failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
    return {
        "checkpoint": "DIE-05B-R",
        "stage": "WhoisJSON evidence adapter",
        "policy_version": POLICY_VERSION,
        "contract_policy_version": contracts.POLICY_VERSION,
        "identity_policy_version": identity_contract.POLICY_VERSION,
        "result_kind": "provider_shaped_sanitized",
        "classification": "REAL_PROVIDER_EVALUATION",
        "threat_verdict": THREAT_VERDICT,
        "records_read": batch.stats.records_read,
        "observations_emitted": len(batch),
        "positive_observations": len(positives),
        "eligible_positives": sum(not o.eligibility_reasons() for o in positives),
        "failures": len(failures),
        "no_match_or_error_results": sum(
            o.observation_type is WhoisJsonObservationType.NO_MATCH for o in batch
        ),
        "historical_observations": sum(o.is_historical for o in batch),
        "by_observation_type": dict(sorted(types.items())),
        "candidates_emitted": len(build_candidates(batch)),
        "duplicate_canonical_entities": len(batch) - len({o.canonical_entity for o in batch}),
        "production_integration": False,
    }


__all__ = [
    "DEFAULT_SOURCE_ID", "POLICY_VERSION", "REPLAY_MODE", "SAMPLE_LICENSE_REF",
    "WhoisJsonObservationType", "transform_record", "parse_records",
    "parse_snapshot", "build_candidates", "build_adapter_metrics",
]
