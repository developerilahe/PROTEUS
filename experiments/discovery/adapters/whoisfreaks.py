"""Offline WhoisFreaks-shaped evidence adapter (DIE-05B replay only).

Reads controlled, sanitized JSON snapshots from disk and maps them to the
DIE-03/DIE-05A evidence observation contract. There is no provider client, HTTP
call, credential resolution, database, download or production import here. A
URL or an API-looking string inside a fixture is inert data, never a target.

Semantics are deliberately fail-closed:

* A provider failure is not a negative answer; a no-match is not a safety
  assertion. Neither can introduce discovery.
* Historical WHOIS/DNS and expired certificates never become current evidence.
* Registration or registrar changes are not ownership or maliciousness claims.
* Only timestamps genuinely present in the snapshot are carried; download or
  snapshot time is never promoted to registration or first-seen time.
* Redaction from a canonical URL identity is preserved and never reversed.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import replace
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping

import core.identity as identity_contract
from core.identity import parse_domain_identity, parse_url_identity, utc_time
from experiments.discovery import contracts
from experiments.discovery.adapters import (
    ParseStats,
    RecordRejected,
    failure_observation,
    first_str,
    invalid_name_observation,
    iter_indexed_records,
    iter_source_records,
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

DEFAULT_SOURCE_ID = "whoisfreaks"
POLICY_VERSION = "die05b-whoisfreaks-v1"
REPLAY_MODE = "offline_replay"
SAMPLE_LICENSE_REF = "SYNTHETIC_FIXTURE"


class WhoisFreaksObservationType(str, Enum):
    """Local endpoint-family types; DIE-05A has no NRD/no-match members."""

    NEW_REGISTRATION = "NEW_REGISTRATION"
    WHOIS_LOOKUP = "WHOIS_LOOKUP"
    HISTORICAL_WHOIS = "HISTORICAL_WHOIS"
    HISTORICAL_DNS = "HISTORICAL_DNS"
    REVERSE_WHOIS = "REVERSE_WHOIS"
    REVERSE_DNS = "REVERSE_DNS"
    SUBDOMAIN = "SUBDOMAIN"
    SSL_CERTIFICATE = "SSL_CERTIFICATE"
    NO_MATCH = "NO_MATCH"
    FAILURE = "FAILURE"


_ENDPOINT_FAMILIES: Mapping[str, WhoisFreaksObservationType] = {
    "nrd": WhoisFreaksObservationType.NEW_REGISTRATION,
    "nrd_sample": WhoisFreaksObservationType.NEW_REGISTRATION,
    "new_registration": WhoisFreaksObservationType.NEW_REGISTRATION,
    "whois": WhoisFreaksObservationType.WHOIS_LOOKUP,
    "live_whois": WhoisFreaksObservationType.WHOIS_LOOKUP,
    "whois_lookup": WhoisFreaksObservationType.WHOIS_LOOKUP,
    "historical_whois": WhoisFreaksObservationType.HISTORICAL_WHOIS,
    "historical_dns": WhoisFreaksObservationType.HISTORICAL_DNS,
    "reverse_whois": WhoisFreaksObservationType.REVERSE_WHOIS,
    "reverse_dns": WhoisFreaksObservationType.REVERSE_DNS,
    "subdomain": WhoisFreaksObservationType.SUBDOMAIN,
    "subdomains": WhoisFreaksObservationType.SUBDOMAIN,
    "ssl": WhoisFreaksObservationType.SSL_CERTIFICATE,
    "ssl_certificate": WhoisFreaksObservationType.SSL_CERTIFICATE,
}
_HISTORICAL_FAMILIES = frozenset({
    WhoisFreaksObservationType.HISTORICAL_WHOIS,
    WhoisFreaksObservationType.HISTORICAL_DNS,
})
_REGISTRATION_FAMILIES = frozenset({
    WhoisFreaksObservationType.NEW_REGISTRATION,
    WhoisFreaksObservationType.WHOIS_LOOKUP,
    WhoisFreaksObservationType.HISTORICAL_WHOIS,
})
_CURRENT_CAPABLE_FAMILIES = frozenset({
    WhoisFreaksObservationType.NEW_REGISTRATION,
    WhoisFreaksObservationType.WHOIS_LOOKUP,
})

_ENVELOPE_FIELDS = (
    "endpoint", "provider_record_id", "status", "result", "results",
    "observed_at", "collected_at", "availability_at", "snapshot_cutoff",
    "no_match", "error", "failure_reason", "query", "historical",
)
_OPTIONAL_FIELDS = (
    "collected_at", "availability_at", "registration_date", "first_seen",
    "last_seen", "fingerprint_sha256", "not_after", "snapshot_cutoff",
)
_LIST_KEYS = ("domains", "hostnames", "subdomains", "results", "records", "items", "matches")
_NAME_KEYS = ("domain", "domain_name", "hostname", "host", "rrname", "name", "url")

# Personal WHOIS values and credentials are discarded, never copied into an
# observation or its metadata. Only their absence is counted.
_PERSONAL_WHOIS_KEYS = frozenset({
    "registrant", "registrant_name", "registrant_organization", "registrant_org",
    "registrant_email", "registrant_phone", "registrant_fax", "registrant_address",
    "admin", "admin_name", "admin_email", "admin_phone", "tech", "tech_name",
    "tech_email", "tech_phone", "billing", "billing_email", "billing_phone",
    "person", "organization", "email", "phone", "fax", "address", "street",
    "city", "postal_code", "country", "created_by", "updated_by",
})
_CREDENTIAL_KEYS = frozenset({
    "api_key", "apikey", "token", "access_token", "refresh_token", "secret",
    "client_secret", "authorization", "auth", "password", "passwd", "session",
    "sessionid", "private_key",
})
_MAX_METADATA_KEYS = 32
_MAX_METADATA_VALUE_CHARS = 512
_MAX_CANDIDATES = 250


def _family(record: Mapping[str, Any]) -> WhoisFreaksObservationType | None:
    raw = first_str(record, "endpoint", "endpoint_family", "family")
    if raw is None:
        return None
    return _ENDPOINT_FAMILIES.get(raw.strip().lower().replace("-", "_"))


def _normalized(value: Any, field_name: str) -> str | None:
    try:
        return normalize_timestamp(value)
    except (ValueError, TypeError):
        raise RecordRejected("invalid_timestamp", f"{field_name} must be an ISO-8601 timestamp") from None


def _validation(status: Any) -> str:
    value = getattr(status, "value", str(status))
    return "VALID" if str(value).lower() == "valid" else "UNKNOWN_SUFFIX"


def _filtered_source_metadata(
    raw: Any,
) -> tuple[dict[str, Any], int, int]:
    if raw is None:
        return {}, 0, 0
    if not isinstance(raw, dict):
        raise RecordRejected("invalid_source_metadata", "source_metadata must be an object")
    filtered: dict[str, Any] = {}
    personal_discarded = 0
    credentials_discarded = 0
    for key in sorted(raw):
        lowered = key.lower() if isinstance(key, str) else ""
        if lowered in _PERSONAL_WHOIS_KEYS:
            personal_discarded += 1
            continue
        if lowered in _CREDENTIAL_KEYS:
            credentials_discarded += 1
            continue
        if not isinstance(key, str) or len(filtered) >= _MAX_METADATA_KEYS:
            personal_discarded += 1
            continue
        value = raw[key]
        if value is None or isinstance(value, bool):
            filtered[key] = value
        elif isinstance(value, (int, float)):
            filtered[key] = value
        elif isinstance(value, str):
            if len(value) > _MAX_METADATA_VALUE_CHARS:
                personal_discarded += 1
                continue
            filtered[key] = value
        else:
            personal_discarded += 1
    return filtered, personal_discarded, credentials_discarded


def _flatten_items(result: Any) -> list[Any]:
    if result is None:
        return []
    if isinstance(result, str):
        return [result]
    if isinstance(result, list):
        return list(result)
    if isinstance(result, dict):
        for key in _LIST_KEYS:
            value = result.get(key)
            if isinstance(value, list):
                return list(value)
        return [result]
    return []


def _entity_names(result: Any) -> list[str]:
    names: list[str] = []
    for item in _flatten_items(result):
        if isinstance(item, str):
            if item.strip():
                names.append(item)
        elif isinstance(item, dict):
            name = first_str(item, *_NAME_KEYS)
            if name is not None:
                names.append(name)
    return names


def _result_fields(result: Any) -> Mapping[str, Any]:
    for item in _flatten_items(result):
        if isinstance(item, dict):
            return item
    return {}


def _identity_for(name: Any) -> tuple[str, str, str, str, str, str, str]:
    """Return (entity, host, registrable, entity_type, scope, validation, rejection)."""
    if not isinstance(name, str) or not name.strip():
        return "", "", "", "", "", "", "invalid_name"
    if name.startswith("*."):
        base = parse_domain_identity(name[2:])
        if not base.canonical_hostname:
            code = base.rejection.code.value if base.rejection else "invalid_wildcard_base"
            return "", "", "", "", "", "", code
        return (
            "*." + base.canonical_hostname, "", base.registrable_domain or "",
            "wildcard", "WILDCARD", _validation(base.validation), "",
        )
    if "://" in name:
        url = parse_url_identity(name)
        if not url.canonical_hostname:
            code = url.rejection.code.value if url.rejection else "invalid_url"
            return "", "", "", "", "", "", code
        registrable = url.domain_identity.registrable_domain if url.domain_identity else None
        return (
            url.display_url, url.canonical_hostname, registrable or "",
            "url", "URL", _validation(url.validation), "",
        )
    domain = parse_domain_identity(name)
    if not domain.canonical_hostname:
        code = domain.rejection.code.value if domain.rejection else "invalid_name"
        return "", "", "", "", "", "", code
    return (
        domain.canonical_hostname, domain.canonical_hostname,
        domain.registrable_domain or "", "domain", "DOMAIN",
        _validation(domain.validation), "",
    )


def _common_metadata(
    family: WhoisFreaksObservationType | None,
    *,
    provider: str | None,
    feed: str | None,
) -> dict[str, Any]:
    return {
        "endpoint_family": family.value if family is not None else "UNKNOWN",
        "provider": provider,
        "feed": feed,
        "no_match_is_not_safety": True,
        "provider_failure_is_not_negative": True,
        "negative_assertion": False,
        "safety_claim": False,
        "domain_wide_verdict": False,
        "threat_verdict": THREAT_VERDICT,
        "maliciousness_claim": False,
        "license_status": "SYNTHETIC_FIXTURE",
    }


def _failure_with_context(
    observation: DiscoveryObservation,
    *,
    family: WhoisFreaksObservationType | None,
    provider: str | None,
    feed: str | None,
    reason: str,
) -> DiscoveryObservation:
    metadata = {**observation.source_metadata, **_common_metadata(family, provider=provider, feed=feed)}
    metadata["explicit_failure_reason"] = reason
    metadata["result_kind"] = "provider_failure"
    return replace(observation, source_metadata=metadata)


def _invalid_name_with_context(
    observation: DiscoveryObservation,
    *,
    family: WhoisFreaksObservationType | None,
    provider: str | None,
    feed: str | None,
    name: str,
    detail: str,
) -> DiscoveryObservation:
    metadata = {**observation.source_metadata, **_common_metadata(family, provider=provider, feed=feed)}
    metadata["explicit_failure_reason"] = "invalid_name"
    metadata["rejected_name"] = name[:_MAX_METADATA_VALUE_CHARS]
    metadata["rejection_detail"] = detail
    metadata["result_kind"] = "invalid_name"
    return replace(observation, source_metadata=metadata)


def _no_match(
    record: Mapping[str, Any],
    index: int,
    *,
    sid: str,
    family: WhoisFreaksObservationType | None,
    provider: str | None,
    feed: str | None,
    provider_record_id: str,
) -> DiscoveryObservation:
    metadata = _common_metadata(family, provider=provider, feed=feed)
    metadata.update({
        "result_kind": "no_match",
        "explicit_failure_reason": None,
        "query": (first_str(record, "query", "domain", "hostname", "url") or "")[:_MAX_METADATA_VALUE_CHARS],
        "no_match_is_not_safety": True,
        "negative_assertion": False,
        "safety_claim": False,
    })
    return DiscoveryObservation(
        source_id=sid,
        observation_type=WhoisFreaksObservationType.NO_MATCH,
        original_entity=metadata["query"],
        canonical_entity="",
        entity_type="query",
        origin=DiscoveryOrigin.UNKNOWN_ORIGIN,
        source_record_id=provider_record_id,
        outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        freshness=Freshness.UNKNOWN,
        provenance=Provenance.PROVIDER_REPORTED,
        source_metadata=metadata,
    )


def transform_record(
    record: dict[str, Any],
    index: int,
    *,
    source_id: str = DEFAULT_SOURCE_ID,
) -> DiscoveryObservation:
    """Map one source-shaped envelope; malformed records become FAILURE observations."""
    family = _family(record)
    raw_meta = record.get("source_metadata", record.get("metadata"))
    meta_dict = raw_meta if isinstance(raw_meta, dict) else {}
    provider = first_str(meta_dict, "provider", "account") if raw_meta is not None else None
    feed = first_str(meta_dict, "feed", "dataset") if raw_meta is not None else None
    provider_record_id = first_str(
        record, "provider_record_id", "record_id", "source_record_id", "id"
    )

    def fail(reason: str, detail: str) -> DiscoveryObservation:
        return _failure_with_context(
            failure_observation(
                source_id=source_id, index=index, reason=reason, detail=detail,
                source_record_id=provider_record_id,
            ),
            family=family, provider=provider, feed=feed, reason=reason,
        )

    if provider_record_id is None:
        return fail("missing_provider_record_id", "stable provider record id is required")

    status = (first_str(record, "status", "result_status") or "ok").strip().lower()
    error = record.get("error", record.get("failure_reason"))
    result = record.get("result", record.get("results"))
    if error is not None or status in {"failed", "failure", "error"}:
        if isinstance(error, dict):
            reason = first_str(error, "code", "reason", "type") or "provider_failure"
            detail = first_str(error, "message", "detail") or "provider reported a failure"
        elif error is not None:
            reason, detail = "provider_failure", str(error)[:_MAX_METADATA_VALUE_CHARS]
        else:
            reason, detail = status, "provider reported a failure"
        return fail(reason, detail)
    if family is None:
        return fail("unsupported_endpoint_family", "endpoint family is not recognized")

    try:
        observed_at = _normalized(record.get("observed_at"), "observed_at")
        collected_at = _normalized(record.get("collected_at"), "collected_at")
        availability_at = _normalized(record.get("availability_at"), "availability_at")
        snapshot_cutoff = _normalized(record.get("snapshot_cutoff"), "snapshot_cutoff")
        filtered, personal_discarded, credentials_discarded = _filtered_source_metadata(raw_meta)
        fields = _result_fields(result)
        not_after = _normalized(fields.get("not_after"), "not_after")
        first_seen = _normalized(fields.get("first_seen"), "first_seen")
        last_seen = _normalized(fields.get("last_seen"), "last_seen")
        registration_at = _normalized(
            fields.get("registration_date", fields.get("creation_date", fields.get("registered_at"))),
            "registration_date",
        )
    except RecordRejected as exc:
        return fail(exc.reason, exc.detail)

    no_match = (
        record.get("no_match") is True
        or status in {"no_match", "not_found", "empty"}
        or (result is None and status == "ok" and first_str(record, "query") is not None)
        or (isinstance(result, list) and not result)
    )
    if no_match:
        return _no_match(
            record, index, sid=source_id, family=family,
            provider=provider, feed=feed, provider_record_id=provider_record_id,
        )

    names = _entity_names(result)
    if not names:
        return fail("missing_entity", "endpoint response did not name an entity")

    explicit_historical = (
        record.get("historical") is True
        or fields.get("historical") is True
        or str(fields.get("freshness", "")).upper() in {"HISTORICAL", "STALE"}
    )
    if family in _HISTORICAL_FAMILIES:
        freshness, freshness_basis = Freshness.HISTORICAL, "endpoint_family"
    elif explicit_historical:
        freshness, freshness_basis = Freshness.HISTORICAL, "source_supplied"
    elif family is WhoisFreaksObservationType.SSL_CERTIFICATE:
        if not_after and observed_at and utc_time(not_after) < utc_time(observed_at):
            freshness, freshness_basis = Freshness.HISTORICAL, "expired_certificate"
        elif observed_at:
            freshness, freshness_basis = Freshness.CURRENT, "observed_at"
        else:
            freshness, freshness_basis = Freshness.UNKNOWN, "unavailable"
    elif family in _CURRENT_CAPABLE_FAMILIES and observed_at:
        freshness, freshness_basis = Freshness.CURRENT, "observed_at"
    else:
        freshness, freshness_basis = Freshness.UNKNOWN, "unavailable"

    origin = (
        DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
        if freshness is Freshness.HISTORICAL else DiscoveryOrigin.INDEPENDENT_OBSERVATION
    )
    upstream = (
        first_str(record, "upstream_record_id", "provider_query_id")
        or first_str(fields, "upstream_record_id", "provider_query_id")
    )
    fingerprint_input = "|".join(
        (source_id, family.value, provider_record_id, str(names[0]), observed_at or "")
    )

    observations: list[DiscoveryObservation] = []
    for name in names:
        entity, host, registrable, entity_type, scope, validation, rejection = _identity_for(name)
        if rejection:
            observations.append(_invalid_name_with_context(
                invalid_name_observation(
                    source_id=source_id, index=index, name=name,
                    reason="invalid_name", detail=rejection,
                    source_record_id=provider_record_id,
                ),
                family=family, provider=provider, feed=feed, name=name, detail=rejection,
            ))
            continue
        metadata = _common_metadata(family, provider=provider, feed=feed)
        metadata.update({
            "result_kind": "provider_value",
            "entity_scope": scope,
            "identity_validation": validation,
            "freshness_basis": freshness_basis,
            "snapshot_cutoff": snapshot_cutoff,
            "cutoff_source": "fixture_replay_control" if snapshot_cutoff else None,
            "registration_at": registration_at,
            "registration_time_source": "source_supplied" if registration_at else "not_supplied",
            "registration_from_download": False,
            "registration_from_snapshot": False,
            "activation_inferred_from_registration": False,
            "nod_noh_label": False,
            "first_seen_claim": None,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "first_seen_scope": "source_local",
            "global_first_seen_claim": False,
            "historical_dns_not_current": family in _HISTORICAL_FAMILIES
            or freshness is Freshness.HISTORICAL,
            "registration_change_not_malicious_ownership": family in _REGISTRATION_FAMILIES,
            "shared_infrastructure_not_common_control": True,
            "redaction_preserved": scope == "URL",
            "certificate_not_before": _normalized(fields.get("not_before"), "not_before"),
            "certificate_not_after": not_after,
            "fingerprint_supplied": fields.get("fingerprint_sha256") is not None,
            "shared_upstream_group": upstream,
            "shared_upstream_not_independent": False,
            "source_metadata": filtered,
            "personal_whois_fields_discarded": personal_discarded,
            "credentials_ignored": credentials_discarded,
            "unavailable_fields": sorted(
                key for key in _OPTIONAL_FIELDS
                if fields.get(key) is None and record.get(key) is None
            ),
        })
        observations.append(DiscoveryObservation(
            source_id=source_id,
            observation_type=family,
            original_entity=name,
            canonical_entity=entity,
            canonical_hostname=host,
            registrable_domain=registrable,
            entity_type=entity_type,
            origin=origin,
            upstream_source_id=upstream,
            source_record_id=provider_record_id,
            observed_at=observed_at or last_seen,
            availability_at=availability_at,
            collected_at=collected_at,
            freshness=freshness,
            provenance=Provenance.PROVIDER_REPORTED,
            outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
            snapshot_id=first_str(record, "snapshot_id"),
            content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
            license_ref=SAMPLE_LICENSE_REF,
            source_metadata=metadata,
        ))
    return observations[0] if len(observations) == 1 else _ObservationGroup(observations)


class _ObservationGroup(list):
    """Internal multi-result envelope; :func:`parse_snapshot` flattens it."""


def iter_records(path: Path, *, limit: int | None = None) -> Iterable[dict[str, Any]]:
    """Stream raw envelopes in file order from a local JSON array only."""
    yield from iter_source_records(path, limit=limit)


def _count_parse_error(stats: ParseStats, observation: DiscoveryObservation) -> ParseStats:
    reason = str(observation.source_metadata.get("parse_error", ""))
    if reason == "invalid_name":
        return replace(stats, names_rejected=stats.names_rejected + 1)
    return replace(stats, records_rejected=stats.records_rejected + 1)


def parse_snapshot(
    path: Path, *, source_id: str = DEFAULT_SOURCE_ID, limit: int | None = None
) -> Any:
    """Parse a bounded offline replay snapshot into typed observations."""
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[tuple[str, ...]] = set()
    upstream_first: dict[str, int] = {}

    for index, record in iter_indexed_records(path, limit=limit):
        stats = replace(stats, records_read=stats.records_read + 1)
        transformed = transform_record(record, index, source_id=source_id)
        batch = transformed if isinstance(transformed, _ObservationGroup) else [transformed]
        for observation in batch:
            if observation.observation_type is ObservationType.FAILURE:
                stats = _count_parse_error(stats, observation)
            key = (
                observation.source_record_id or "",
                observation.observation_type.value,
                observation.canonical_entity,
                observation.original_entity,
                observation.observed_at or "",
            )
            if key in seen:
                stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
                continue
            seen.add(key)
            upstream = observation.source_metadata.get("shared_upstream_group")
            if upstream:
                if upstream in upstream_first:
                    previous_index = upstream_first[upstream]
                    previous = observations[previous_index]
                    observations[previous_index] = replace(
                        previous,
                        source_metadata={
                            **previous.source_metadata,
                            "shared_upstream_not_independent": True,
                        },
                    )
                    observation = replace(
                        observation,
                        source_metadata={
                            **observation.source_metadata,
                            "shared_upstream_not_independent": True,
                        },
                    )
                else:
                    upstream_first[upstream] = len(observations)
            observations.append(observation)

    return observation_batch(observations, stats)


def build_nrd_candidates(
    observations: Iterable[DiscoveryObservation],
    *,
    max_candidates: int = _MAX_CANDIDATES,
) -> tuple[DiscoveryCandidate, ...]:
    """Build bounded NRD candidates with no ground-truth or generated seeding.

    Only domain-scoped, validated-positive NRD observations qualify. An origin
    union is never a vote, shared upstream is never independent corroboration,
    and the candidate carries no threat verdict or ownership claim.
    """
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or max_candidates < 0:
        raise ValueError("max_candidates must be a non-negative integer")
    groups: dict[str, list[DiscoveryObservation]] = {}
    for observation in observations:
        if observation.observation_type is not WhoisFreaksObservationType.NEW_REGISTRATION:
            continue
        if observation.entity_type != "domain":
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
            source_record_ids=frozenset(
                row.source_record_id for row in rows if row.source_record_id
            ),
            brand_ids=frozenset(),
            relevance_scores={},
            observations=rows,
            ownership_state="UNKNOWN",
            status="OBSERVED_CANDIDATE",
            mode=EXPERIMENTAL_MODE,
            prior_sighting_entities=frozenset(),
        ))
    return tuple(candidates)


def to_runner_rows(
    observations: Iterable[DiscoveryObservation],
) -> tuple[tuple[dict[str, Any], Any], ...]:
    """Project eligible NRD observations into D0/D1/D2 runner-style rows.

    The rows are plain records and ``RunnerCandidate`` values; they carry no
    reference label, relevance score or generated origin, so they can enter the
    experimental comparator without being ground-truth seeded.
    """
    from experiments.discovery import runner

    rows: list[tuple[dict[str, Any], Any]] = []
    for candidate in build_nrd_candidates(observations):
        for observation in candidate.observations:
            metadata = dict(observation.source_metadata)
            record = {
                "source_id": observation.source_id,
                "observation_type": "WEB_OBSERVATION",
                "original_entity": observation.original_entity,
                "canonical_entity": observation.canonical_entity,
                "canonical_hostname": observation.canonical_hostname,
                "registrable_domain": observation.registrable_domain,
                "entity_scope": "DOMAIN",
                "origin": observation.origin.value,
                "upstream_source_id": observation.upstream_source_id,
                "source_record_id": observation.source_record_id,
                "observed_at": observation.observed_at,
                "collected_at": observation.collected_at,
                "availability_at": observation.availability_at,
                "freshness": observation.freshness.value,
                "provenance": observation.provenance.value,
                "outcome": observation.outcome.value,
                "content_fingerprint": observation.content_fingerprint,
                "license_ref": observation.license_ref,
                "source_metadata": metadata,
            }
            rows.append((record, runner.RunnerCandidate(
                entity=observation.canonical_entity,
                generated=False,
                observed=True,
                source_id=observation.source_id,
                upstream_source_id=observation.upstream_source_id,
                source_record_id=observation.source_record_id,
                origin=observation.origin.value,
                provenance=observation.provenance.value,
                observation_type="WEB_OBSERVATION",
                outcome=observation.outcome.value,
                observed_at=observation.observed_at,
                snapshot_cutoff=metadata.get("snapshot_cutoff"),
                entity_scope="DOMAIN",
                lexical_score=0,
                relevance_score=0.0,
                brand_id=None,
                ownership_state="UNKNOWN",
                wildcard_expanded=False,
                malformed=False,
            )))
    return tuple(rows)


def build_replay_metrics(fixture_dir: Path) -> dict[str, Any]:
    """Deterministic replay accounting for a directory of controlled fixtures."""
    directory = Path(fixture_dir)
    paths = sorted(directory.glob("*.json"))
    fixtures: dict[str, Any] = {}
    all_observations: list[DiscoveryObservation] = []
    eligible_nrd = 0
    for path in paths:
        raw = path.read_bytes()
        batch = parse_snapshot(path)
        records = list(iter_records(path))
        types = Counter(observation.observation_type.value for observation in batch)
        nrd_positive = [
            observation for observation in batch
            if observation.observation_type is WhoisFreaksObservationType.NEW_REGISTRATION
            and observation.is_positive_observation
        ]
        eligible_nrd += sum(
            1 for observation in nrd_positive
            if not observation.eligibility_reasons(mode=EXPERIMENTAL_MODE)
        )
        fixtures[path.name] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "source_records": len(records),
            "source_fields_supplied": sum(
                1 for record in records for key in _ENVELOPE_FIELDS
                if key in record and record[key] not in (None, "", [], {})
            ),
            "observations_emitted": len(batch),
            "observation_fields_emitted": sum(
                sum(value is not None for value in observation.to_dict().values())
                for observation in batch
            ),
            "by_observation_type": dict(sorted(types.items())),
            "records_rejected": batch.stats.records_rejected,
            "names_rejected": batch.stats.names_rejected,
            "duplicates_dropped": batch.stats.duplicates_dropped,
            "nrd_positive_observations": len(nrd_positive),
        }
        all_observations.extend(batch)

    candidates = build_nrd_candidates(all_observations)
    return {
        "checkpoint": "DIE-05B",
        "stage": "WhoisFreaks offline replay",
        "policy_version": POLICY_VERSION,
        "contract_policy_version": contracts.POLICY_VERSION,
        "identity_policy_version": identity_contract.POLICY_VERSION,
        "result_kind": "synthetic_controlled",
        "classification": "SYNTHETIC_CONTROLLED_REPLAY",
        "synthetic": True,
        "empirical_status": "NOT_CLAIMED",
        "offline": True,
        "live_api_calls": 0,
        "credits_used": 0,
        "credentials_loaded": False,
        "database_access": False,
        "production_integration": False,
        "fixture_count": len(fixtures),
        "fixtures": fixtures,
        "candidate_totals": {
            "nrd_eligible_observations": eligible_nrd,
            "candidates_emitted": len(candidates),
            "candidate_cap": _MAX_CANDIDATES,
            "ground_truth_seeded": False,
            "generated_seeded": False,
            "threat_verdict": THREAT_VERDICT,
        },
        "notes": [
            "All fixture values are synthetic, sanitized and reserved-domain shaped.",
            "Provider failure is not a negative; no-match is not a safety assertion.",
            "Historical records and expired certificates are never current evidence.",
            "Unknown source fields are reported as unavailable, never inferred.",
            "No network, credit, credential, database or production path was exercised.",
        ],
    }


__all__ = [
    "DEFAULT_SOURCE_ID", "POLICY_VERSION", "REPLAY_MODE", "SAMPLE_LICENSE_REF",
    "WhoisFreaksObservationType", "transform_record", "iter_records",
    "parse_snapshot", "build_nrd_candidates", "to_runner_rows",
    "build_replay_metrics",
]
