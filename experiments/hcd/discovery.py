"""Source-assisted discovery: ingestion, matching, learning and generation.

All provider observations carry their own timestamps. Certificate validity,
certificate sighting, zone-file presence, DNS sighting and registration date
are kept distinct; an absent registration date stays UNKNOWN.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from core.identity import parse_domain_identity
from core.permutations import generate
from experiments.discovery.brand_matching import M4, explain, match
from experiments.discovery.contracts import (
    BrandProfile, CollectionOutcome, DiscoveryObservation, DiscoveryOrigin,
    Freshness, ObservationType, Provenance,
)
from experiments.hcd.registry import (
    OBSERVED_DOMAIN, PREDICTIVE_GENERATION, RELATED_DOMAIN, THREAT_INDICATOR,
    Attribution, Registry,
)
from experiments.hcd.transport import Ledger, TransportFailure, fetch_json
from experiments.hcd.retention import retained_json, RetentionStore, RetentionExpired

POLICY_VERSION = "hcd-discovery-v1"
DNSNIFFER_URL = "https://dnsniffer.com/api/v1/domains"
ACQUISITION_DATE = "2026-12-02T00:00:00Z"
DNSNIFFER_SOURCE_ID = "dnsniffer_public_keyword"
WHOISDS_SOURCE_ID = "whoisds_free_nrd_retained"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_brand_profiles(path: str | Path) -> list[BrandProfile]:
    """Build matcher profiles only from frozen, independently sourced records."""
    raw = json.loads(Path(path).read_text())
    result: list[BrandProfile] = []
    for item in raw["profiles"]:
        aliases: list[str] = []
        for value in list(item.get("dns_representations", [])) + list(item.get("alternate_representations", [])):
            text = str(value).strip().lower()
            if text and text not in aliases and len(text) >= 3 and " " not in text:
                aliases.append(text)
        official = str(item["official_primary_domain"]).lower().rstrip(".")
        exclusions = tuple(sorted({official} | {
            str(d).lower().rstrip(".") for d in item.get("official_regional_domains", [])
        }))
        result.append(BrandProfile(
            brand_id=item["id"],
            primary_name=str(item["official_name"]),
            primary_domain=official,
            aliases=tuple(aliases),
            approved_assets=(),
            known_exclusions=exclusions,
            metadata={
                "alias_ambiguity": item.get("alias_ambiguity"),
                "source_policy": raw.get("source_policy"),
            },
        ))
    return result


def eligible_terms(profiles: Sequence[BrandProfile], minimum_length: int = 4) -> dict[str, str]:
    """One bounded, independently evidenced keyword per protected brand."""
    terms: dict[str, str] = {}
    for profile in profiles:
        candidates = [a for a in profile.aliases if len(a) >= minimum_length and a != "www"]
        if not candidates:
            continue
        term = min(candidates, key=lambda a: (-len(a), a))
        terms[profile.brand_id] = term
    return terms


def _freshness(timestamps: Sequence[str]) -> str:
    parsed = []
    for value in timestamps:
        if not value:
            continue
        try:
            moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        parsed.append(moment)
    if not parsed:
        return "UNKNOWN"
    newest = max(parsed)
    reference = datetime.fromisoformat(ACQUISITION_DATE.replace("Z", "+00:00"))
    days = (reference - newest).days
    if days <= 30:
        return "CURRENT"
    if days <= 365:
        return "HISTORICAL"
    return "STALE"


def _dnsniffer_observation(record: Mapping[str, Any], brand_term: str, page: int) -> DiscoveryObservation | None:
    hostname = str(record.get("name", "")).strip().lower().rstrip(".")
    identity = parse_domain_identity(hostname)
    if not identity.registrable_domain:
        return None
    zone_at = record.get("in_zone_file_at")
    cert_seen = record.get("cert_last_seen")
    dns_ok = record.get("dns_last_ok_at")
    cert_valid = record.get("cert_valid_from")
    observed_at = zone_at or cert_seen or dns_ok or cert_valid
    metadata = {
        "identity_validation": "VALID",
        "entity_scope": "DOMAIN",
        "certificate_valid_from": cert_valid,
        "certificate_expires_at": record.get("cert_expires_at"),
        "certificate_last_seen": cert_seen,
        "zone_file_at": zone_at,
        "dns_last_ok_at": dns_ok,
        "registration_date": "UNKNOWN",
        "registration_date_note": "provider does not expose registration date",
        "keyword": brand_term,
        "page": page,
        "source_observation_type": "provider_index",
        "entity_type": "DOMAIN",
    }
    return DiscoveryObservation(
        source_id=DNSNIFFER_SOURCE_ID,
        observation_type=ObservationType.ZONE_PRESENCE,
        original_entity=hostname,
        canonical_entity=identity.canonical_hostname,
        canonical_hostname=identity.canonical_hostname,
        registrable_domain=identity.icann_registrable_domain,
        origin=DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        source_record_id=hashlib.sha256(
            f"{DNSNIFFER_SOURCE_ID}:{brand_term}:{hostname}".encode()).hexdigest()[:20],
        observed_at=observed_at,
        collected_at=ACQUISITION_DATE,
        freshness=Freshness(_freshness([zone_at, cert_seen, dns_ok])),
        provenance=Provenance.DIRECT_OBSERVATION,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        license_ref="DNSNIFFER_PUBLIC_READ_ONLY_API",
        source_metadata=metadata,
    )


def collect_dnsniffer_live(
    profiles: Sequence[BrandProfile], ledger: Ledger, raw_dir: Path,
    *, pages_per_brand: int = 1, max_brands: int = 30,
) -> tuple[list[DiscoveryObservation], dict[str, Any]]:
    """Bounded keyword retrieval. No key, no redirect, no retry, no active scan."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    terms = eligible_terms(profiles)
    observations: list[DiscoveryObservation] = []
    per_brand: dict[str, int] = {}
    failures = 0
    for brand_id, term in list(terms.items())[:max_brands]:
        cursor = ""
        for page in range(pages_per_brand):
            params: dict[str, str] = {"q": term}
            if cursor:
                params["cursor"] = cursor
            try:
                payload = fetch_json(
                    DNSNIFFER_URL, ledger, params=params,
                    max_bytes=2_000_000, keep_response=raw_dir / f"{brand_id}-p{page+1}.json",
                )
            except (TransportFailure, Exception) as exc:  # ledger records the failure
                failures += 1
                break
            rows = payload.get("data")
            if not isinstance(rows, list):
                failures += 1
                break
            count = 0
            for row in rows:
                if not isinstance(row, dict):
                    continue
                observation = _dnsniffer_observation(row, term, page + 1)
                if observation is not None:
                    observations.append(observation)
                    count += 1
            meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
            per_brand[brand_id] = per_brand.get(brand_id, 0) + count
            if not meta.get("has_more") or not meta.get("next_cursor"):
                break
            cursor = str(meta["next_cursor"])
    return observations, {
        "mode": "LIVE", "provider": DNSNIFFER_SOURCE_ID, "brands": len(per_brand),
        "per_brand_rows": per_brand, "raw_observations": len(observations),
        "failed_pages": failures, "collected_at": now_utc(),
    }


def collect_dnsniffer_replay(raw_dir: Path, profiles: Sequence[BrandProfile]) -> tuple[list[DiscoveryObservation], dict[str, Any]]:
    """Replay lawfully retained provider responses; never presented as live."""
    terms = {v: k for k, v in eligible_terms(profiles).items()}
    observations: list[DiscoveryObservation] = []
    per_brand: Counter[str] = Counter()
    responses = 0
    for path in sorted(Path(raw_dir).glob("resp_*.json")):
        try:
            envelope = retained_json(path)
        except RetentionExpired:
            continue
        if envelope.get("status_code") != 200 or not isinstance(envelope.get("body"), dict):
            continue
        responses += 1
        rows = envelope["body"].get("data", [])
        brand_id = str(envelope.get("brand_id", ""))
        term = eligible_terms(profiles).get(brand_id, brand_id)
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                observation = _dnsniffer_observation(
                    {"name": row.get("fqdn"), "in_zone_file_at": None,
                     "cert_last_seen": row.get("last_seen"), "cert_valid_from": None,
                     "dns_last_ok_at": None, "cert_expires_at": None},
                    term, int(envelope.get("page") or 1),
                )
                if observation is not None:
                    observation = DiscoveryObservation(
                        **{**asdict(observation),
                           "source_record_id": hashlib.sha256(
                               f"replay:{path.name}:{observation.canonical_hostname}".encode()).hexdigest()[:20],
                           "source_metadata": {**observation.source_metadata,
                                               "replay": True,
                                               "retained_response_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}},
                    )
                    observations.append(observation)
                    per_brand[brand_id] += 1
    return observations, {
        "mode": "REPLAY", "provider": DNSNIFFER_SOURCE_ID,
        "retained_responses": responses, "brands": len(per_brand),
        "per_brand_rows": dict(per_brand), "raw_observations": len(observations),
        "collected_at": now_utc(), "live_request_count": 0,
    }


def collect_whoisds_retained(
    snapshot: Path, profiles: Sequence[BrandProfile], *, max_lines: int = 100_000,
) -> tuple[list[DiscoveryObservation], dict[str, Any]]:
    """Stream one retained domain-only NRD snapshot, once, across all brands."""
    path = Path(snapshot)
    if not path.exists():
        return [], {"mode": "REPLAY", "provider": WHOISDS_SOURCE_ID, "available": False}
    store = RetentionStore(path.parent)
    try:
        if path.name not in store.entries:
            store.register(path.name, expires=path.stat().st_mtime + 7 * 86400)
        store.purge()
        store.deadline(path.name)
    except RetentionExpired:
        return [], {"mode": "REPLAY", "provider": WHOISDS_SOURCE_ID, "available": False,
                    "reason": "retention_expired_physically_deleted"}
    observations: list[DiscoveryObservation] = []
    stats = Counter()
    reference = "2026-11-28T00:00:00Z"  # retained list creation date, not registration time
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            stats["lines_read"] += 1
            if index >= max_lines:
                stats["line_ceiling_reached"] += 1
                break
            hostname = line.strip().lower().rstrip(".")
            if not hostname or any(ch in hostname for ch in " \t/@:*)"):
                stats["lines_rejected"] += 1
                continue
            identity = parse_domain_identity(hostname)
            if not identity.registrable_domain:
                stats["invalid_identity"] += 1
                continue
            observations.append(DiscoveryObservation(
                source_id=WHOISDS_SOURCE_ID,
                observation_type=ObservationType.ZONE_PRESENCE,
                original_entity=hostname,
                canonical_entity=identity.canonical_hostname,
                canonical_hostname=identity.canonical_hostname,
                registrable_domain=identity.icann_registrable_domain,
                origin=DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION,
                source_record_id=hashlib.sha256(f"{WHOISDS_SOURCE_ID}:{hostname}".encode()).hexdigest()[:20],
                observed_at=reference,
                collected_at="2026-11-29T00:00:00Z",
                freshness=Freshness.HISTORICAL,
                provenance=Provenance.DIRECT_OBSERVATION,
                outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
                license_ref="WHOISDS_FREE_NRD_DOMAIN_ONLY",
                source_metadata={
                    "identity_validation": "VALID", "entity_scope": "DOMAIN",
                    "list_creation_date": reference,
                    "registration_date": "UNKNOWN",
                    "replay": True,
                },
            ))
            stats["observations_emitted"] += 1
    return observations, {
        "mode": "REPLAY", "provider": WHOISDS_SOURCE_ID,
        "snapshot": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "stats": dict(stats), "retention_days": 7, "new_downloads": 0,
    }


def match_observations(
    observations: Sequence[DiscoveryObservation], profiles: Sequence[BrandProfile],
    *, contextual: bool = False,
) -> dict[str, list[tuple[str, DiscoveryObservation, str]]]:
    """Brand-relevant subset with transparent match explanations.

    Relevance is not ownership, maliciousness, or a threat verdict.
    """
    matched: dict[str, list[tuple[str, DiscoveryObservation, str]]] = defaultdict(list)
    for observation in observations:
        if contextual and observation.eligibility_reasons():
            continue
        scores = match(observation.canonical_hostname, profiles, M4)
        contextual_brands = set()
        if contextual:
            # Experimental extension only: exact hyphen-bounded verified alias
            # plus a small explicit account/workflow vocabulary. No substring
            # admission, generic alias relaxation, or ownership inference.
            context_tokens = {"login", "account", "secure", "support", "verify",
                              "payment", "billing", "update", "delivery", "tracking"}
            tokens = observation.registrable_domain.split(".", 1)[0].split("-")
            for profile in profiles:
                if profile.metadata.get("alias_ambiguity") == "short_or_generic_review_required":
                    continue
                if any(observation.canonical_hostname == d or
                       observation.canonical_hostname.endswith("." + d)
                       for d in profile.known_exclusions):
                    continue
                aliases = {a for a in profile.aliases if len(a) >= 4}
                if (2 <= len(tokens) <= 3 and len(set(tokens) & aliases) == 1
                        and all(t in aliases or t in context_tokens for t in tokens)):
                    if profile.brand_id not in scores:
                        scores[profile.brand_id] = 0.85
                        contextual_brands.add(profile.brand_id)
        for brand_id, score in scores.items():
            explanation = explain(observation.canonical_hostname, profiles, M4)
            detail = explanation.get("brands", {}).get(brand_id, {})
            reason = str(detail.get("reason", "unknown"))
            if brand_id in contextual_brands:
                reason = "verified_alias_boundary_with_context_uncertain"
            matched[brand_id].append((f"score={score:.2f} reason={reason}", observation, reason))
    return dict(matched)


def observation_attributions(
    matched: Mapping[str, list[tuple[str, DiscoveryObservation, str]]],
    source_category: str, source_permissions: str,
) -> list[tuple[str, str, Attribution]]:
    result = []
    for brand_id, items in matched.items():
        for explanation, observation, reason in items:
            result.append((brand_id, observation.canonical_hostname, Attribution(
                source_id=observation.source_id,
                source_category=source_category,
                source_record_id=observation.source_record_id or "",
                observed_at=observation.observed_at,
                acquired_at=observation.collected_at or ACQUISITION_DATE,
                match_method=M4,
                match_explanation=explanation,
                evidence_ref=f"{observation.source_id}:{observation.source_record_id}",
                source_permissions=source_permissions,
                freshness=observation.freshness.value,
                registration_evidence="UNKNOWN",
                existence_evidence=observation.source_metadata.get("source_observation_type", "provider_index"),
                known_threat_status="NOT_ASSESSED",
                replay=bool(observation.source_metadata.get("replay", False)),
                threat_category=str(observation.source_metadata.get("provider_threat_category", "UNKNOWN")),
                display_allowed=bool(observation.source_metadata.get("display_allowed", True)),
                retention_days=int(observation.source_metadata.get("retention_days", 30)),
            )))
    return result


def learn_observation_patterns(
    matched: Mapping[str, list[tuple[str, DiscoveryObservation, str]]],
    profiles: Sequence[BrandProfile], *, minimum_brands: int = 2,
) -> dict[str, Any]:
    """Bounded aggregate naming statistics; no known identity is copied."""
    contexts: dict[str, set[str]] = defaultdict(set)
    suffixes: dict[str, set[str]] = defaultdict(set)
    families: Counter[str] = Counter()
    for brand_id, items in matched.items():
        profile = next((p for p in profiles if p.brand_id == brand_id), None)
        if profile is None:
            continue
        for _, observation, reason in items:
            label = observation.registrable_domain.split(".", 1)[0]
            public_suffix = str(observation.source_metadata.get("public_suffix") or
                                observation.registrable_domain.split(".")[-1])
            families[reason] += 1
            for alias in profile.aliases:
                if alias in label:
                    left, right = label.split(alias, 1)
                    for token in (left.rstrip("-_"), right.lstrip("-_")):
                        if 2 <= len(token) <= 16 and token.isalnum():
                            contexts[token].add(brand_id)
            suffixes[public_suffix].add(brand_id)
    supported_contexts = {k: len(v) for k, v in contexts.items() if len(v) >= minimum_brands}
    supported_suffixes = {k: len(v) for k, v in suffixes.items() if len(v) >= minimum_brands}
    return {
        "schema": "hcd-observation-patterns-v1",
        "minimum_brands": minimum_brands,
        "contexts": dict(sorted(supported_contexts.items())),
        "suffixes": dict(sorted(supported_suffixes.items())),
        "family_counts": dict(families),
        "policy": "aggregate tokens only; no complete observed hostname retained",
        "fitting_partition": "provider observations only; no benchmark labels used",
    }


def generate_assisted(
    brand: BrandProfile, patterns: Mapping[str, Any], budget: int,
) -> list[str]:
    """Predictive generation steered by aggregate observation statistics."""
    aliases = [a for a in brand.aliases if len(a) >= 3] or [brand.primary_domain.split(".")[0]]
    suffixes = ["com", "net", "org"] + sorted(k for k in patterns.get("suffixes", {}) if k.isalpha())
    contexts = sorted(patterns.get("contexts", {}), key=lambda t: (-len(t), t))[:16]
    results: list[str] = []
    seen: set[str] = set()
    for alias in aliases:
        for suffix in dict.fromkeys(suffixes):
            candidate = f"{alias}.{suffix}".lower()
            if candidate not in seen and candidate != brand.primary_domain:
                seen.add(candidate)
                results.append(candidate)
        for token in contexts:
            for pattern in (f"{token}-{alias}", f"{alias}-{token}", f"{token}{alias}", f"{alias}{token}"):
                for suffix in list(dict.fromkeys(suffixes))[:4]:
                    candidate = f"{pattern}.{suffix}".lower()
                    if candidate not in seen and candidate != brand.primary_domain:
                        seen.add(candidate)
                        results.append(candidate)
            if len(results) >= budget:
                break
        if len(results) >= budget:
            break
    return results[:budget]


def related_expansion(
    observations: Sequence[DiscoveryObservation], *, per_seed: int = 3, max_total: int = 500,
) -> list[DiscoveryObservation]:
    """One-hop expansion only where the provider record directly names a relation."""
    expanded: list[DiscoveryObservation] = []
    seen: set[str] = set()
    for observation in observations:
        direct = observation.source_metadata.get("related_domains", [])
        if not isinstance(direct, list):
            continue
        for value in direct[:per_seed]:
            hostname = str(value).strip().lower().rstrip(".")
            identity = parse_domain_identity(hostname)
            if not identity.registrable_domain or hostname in seen:
                continue
            seen.add(hostname)
            expanded.append(DiscoveryObservation(
                **{**asdict(observation),
                   "source_id": "hcd_related_domain",
                   "observation_type": ObservationType.PASSIVE_DNS,
                   "original_entity": hostname,
                   "canonical_entity": identity.canonical_hostname,
                   "canonical_hostname": identity.canonical_hostname,
                   "registrable_domain": identity.icann_registrable_domain,
                   "source_record_id": hashlib.sha256(
                       f"related:{observation.source_record_id}:{hostname}".encode()).hexdigest()[:20],
                   "source_metadata": {**observation.source_metadata, "relation": "provider_named_related_domain"},
                   }))
            if len(expanded) >= max_total:
                return expanded
    return expanded
