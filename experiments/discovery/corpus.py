"""DIE-05B Stage 1 frozen synthetic corpus (no live data, no provider).

The corpus is deliberately larger and more adversarial than the DIE-05A five
candidate fixture: several protected brands with aliases, a frozen reference
label map, generated/observed overlap, independently observed brand-relevant
names, legitimate unrelated names, authorized assets, ambiguous brands,
duplicate and shared-upstream records, historical/future/unlabelled records and
negative observations. Every entity uses an RFC 2606/6761 reserved suffix.

Nothing here is empirical. The SHA-256 below freezes the exact corpus payload
used by the benchmark; it is recomputed from the module data at import time so
a silent edit cannot go unnoticed.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from typing import Any, Mapping

from .contracts import BrandProfile

POLICY_VERSION = "die05b-corpus-v1"
RESULT_KIND = "synthetic"

WINDOW_START = "2026-11-01T00:00:00Z"
SNAPSHOT_CUTOFF = "2026-11-30T00:00:00Z"
FUTURE_TIMESTAMP = "2026-12-15T00:00:00Z"
RESERVED_TLDS: tuple[str, ...] = ("test", "invalid", "example")

RELEVANT_PER_BRAND_TLD = 60
UNRELATED_PER_BRAND = 60
HISTORICAL_PER_BRAND = 10
OVERLAP_PER_BRAND = 3
DUPLICATE_GROUPS_PER_BRAND = 10
FUTURE_PER_BRAND = 3
UNLABELLED_PER_BRAND = 5
NEGATIVE_PER_BRAND = 2

LABEL_RELEVANT = "RELEVANT"
LABEL_NOT_RELEVANT = "NOT_RELEVANT"
LABEL_UNKNOWN = "UNKNOWN"

CATEGORY_GENERATED_OVERLAP = "GENERATED_OVERLAP"
CATEGORY_INDEPENDENT_RELEVANT = "INDEPENDENT_RELEVANT"
CATEGORY_UNRELATED = "LEGITIMATE_UNRELATED"
CATEGORY_AUTHORIZED = "AUTHORIZED_ASSET"
CATEGORY_AMBIGUOUS = "AMBIGUOUS_BRAND"
CATEGORY_DUPLICATE = "DUPLICATE_UPSTREAM"
CATEGORY_HISTORICAL = "HISTORICAL"
CATEGORY_FUTURE = "FUTURE"
CATEGORY_UNLABELLED = "UNLABELLED"
CATEGORY_NEGATIVE = "NEGATIVE_NOT_DISCOVERY"
CATEGORY_GENERIC = "GENERIC_FORM"


def _profile(
    brand_id: str,
    primary_name: str,
    core: str,
    aliases: tuple[str, ...] = (),
) -> BrandProfile:
    return BrandProfile(
        brand_id=brand_id,
        primary_name=primary_name,
        primary_domain=f"{core}.example",
        aliases=aliases,
        approved_assets=(f"{core}-official.example",),
        known_exclusions=(f"{core}-excluded.example",),
    )


BRANDS: tuple[BrandProfile, ...] = (
    _profile("northstar", "Northstar Bank", "northstar", ("north-star", "northstar bank")),
    _profile("lumenpay", "Lumen Pay", "lumenpay", ("lumen-pay", "lumenpay")),
    _profile("vertexpay", "Vertex Pay", "vertexpay", ("vertex-pay",)),
    _profile("vortexpay", "Vortex Pay", "vortexpay", ("vortex-pay",)),
    _profile("solara_pay", "Solara Pay", "solara-pay", ("Solara", "solara pay")),
    _profile("solara_labs", "Solara Labs", "solara-labs", ("Solara", "solara labs")),
)

BRAND_CORES: Mapping[str, str] = {
    brand.brand_id: brand.primary_domain.split(".", 1)[0] for brand in BRANDS
}
SOURCE_IDS: tuple[str, ...] = (
    "ct_observation", "zone_observation", "threat_report", "passive_dns",
)


@lru_cache(maxsize=16)
def generated_domains(primary_domain: str) -> tuple[str, ...]:
    """Call the frozen production generator; cached only to avoid duplicate work."""
    from core.permutations import generate

    return tuple(
        candidate.domain
        for candidate in generate(primary_domain, max_candidates=2_000)
    )


def _overlap_entities(brand: BrandProfile) -> tuple[str, ...]:
    ascii_domains = sorted(
        domain for domain in generated_domains(brand.primary_domain) if domain.isascii()
    )
    if not ascii_domains:
        return ()
    picks = (0, len(ascii_domains) // 2, len(ascii_domains) - 1)
    return tuple(dict.fromkeys(ascii_domains[index] for index in picks))[:OVERLAP_PER_BRAND]


def _record(
    index: int,
    entity: str,
    brand_id: str,
    category: str,
    *,
    origin: str = "INDEPENDENT_OBSERVATION",
    provenance: str = "DIRECT_OBSERVATION",
    observation_type: str = "CERTIFICATE",
    outcome: str = "SUCCESS_WITH_VALUE",
    freshness: str = "CURRENT",
    observed_at: str = "2026-11-15T12:00:00Z",
    upstream_source_id: str | None = None,
    source_record_id: str | None = None,
    source_id: str | None = None,
    license_ref: str = "SYNTHETIC_FIXTURE",
    source_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    source = source_id or SOURCE_IDS[index % len(SOURCE_IDS)]
    digest = hashlib.sha256(f"{index}|{entity}".encode("utf-8")).hexdigest()
    return {
        "source_id": source,
        "observation_type": observation_type,
        "original_entity": entity,
        "canonical_entity": entity,
        "registrable_domain": "",
        "entity_scope": "DOMAIN",
        "origin": origin,
        "provenance": provenance,
        "outcome": outcome,
        "upstream_source_id": upstream_source_id or f"root:{digest[:12]}",
        "source_record_id": source_record_id or f"sr-{index:06d}",
        "observed_at": observed_at,
        "collected_at": "2026-11-16T12:00:00Z",
        "snapshot_cutoff": SNAPSHOT_CUTOFF,
        "freshness": freshness,
        "content_fingerprint": digest[:32],
        "brand_id": brand_id,
        "relevance_score": 0.8,
        "license_ref": license_ref,
        "source_metadata": dict(source_metadata or {}),
    }


def _build() -> tuple[
    tuple[dict[str, Any], ...],
    dict[str, dict[str, str]],
    dict[str, str],
]:
    records: list[dict[str, Any]] = []
    labels: dict[str, dict[str, str]] = {brand.brand_id: {} for brand in BRANDS}
    categories: dict[str, str] = {}
    index = 0

    def add(record: dict[str, Any], label: str | None, brand_id: str, category: str) -> None:
        nonlocal index
        records.append(record)
        categories[record["canonical_entity"]] = category
        if label is not None:
            labels[brand_id][record["canonical_entity"]] = label
        index += 1

    for brand in BRANDS:
        core = BRAND_CORES[brand.brand_id]
        brand_id = brand.brand_id

        # Brand-relevant names observed independently in three reserved TLDs.
        for tld_index, tld in enumerate(RESERVED_TLDS):
            for number in range(1, RELEVANT_PER_BRAND_TLD + 1):
                entity = f"{core}{number}.{tld}"
                add(
                    _record(
                        index, entity, brand_id, CATEGORY_INDEPENDENT_RELEVANT,
                        upstream_source_id=f"independent:{brand_id}:{tld_index}:{number}",
                        observed_at=f"2026-11-{10 + number % 18:02d}T08:00:00Z",
                    ),
                    LABEL_RELEVANT, brand_id, CATEGORY_INDEPENDENT_RELEVANT,
                )

        # Overlap with the frozen generated population: never a new discovery.
        for entity in _overlap_entities(brand):
            add(
                _record(index, entity, brand_id, CATEGORY_GENERATED_OVERLAP),
                LABEL_RELEVANT, brand_id, CATEGORY_GENERATED_OVERLAP,
            )

        # Legitimate, unrelated names at the same reserved-suffix shape.
        for number in range(UNRELATED_PER_BRAND):
            entity = f"unrelated-{core}-{number}.example"
            add(
                _record(index, entity, brand_id, CATEGORY_UNRELATED),
                LABEL_NOT_RELEVANT, brand_id, CATEGORY_UNRELATED,
            )

        # Authorized/owned context must never become an incremental candidate.
        add(
            _record(
                index, f"{core}-official.example", brand_id, CATEGORY_AUTHORIZED,
                source_metadata={"authorized_context": True, "ownership_state": "VERIFIED_OWNED"},
            ),
            LABEL_NOT_RELEVANT, brand_id, CATEGORY_AUTHORIZED,
        )

        # Same entity repeated with distinct record ids and a shared upstream.
        for group in range(DUPLICATE_GROUPS_PER_BRAND):
            entity = f"{core}{group + 1}.test"
            upstream = f"shared:{brand_id}:{group}"
            for copy in range(2):
                add(
                    _record(
                        index, entity, brand_id, CATEGORY_DUPLICATE,
                        source_id=SOURCE_IDS[(group + copy) % len(SOURCE_IDS)],
                        upstream_source_id=upstream,
                    ),
                    None, brand_id, CATEGORY_DUPLICATE,
                )

        # In-window historical observations remain eligible; future ones do not.
        for number in range(HISTORICAL_PER_BRAND):
            entity = f"historic-{core}-{number}.test"
            add(
                _record(
                    index, entity, brand_id, CATEGORY_HISTORICAL,
                    origin="HISTORICAL_INDEPENDENT_OBSERVATION",
                    freshness="HISTORICAL",
                    observed_at=f"2026-10-{10 + number:02d}T08:00:00Z",
                ),
                LABEL_RELEVANT, brand_id, CATEGORY_HISTORICAL,
            )
        for number in range(FUTURE_PER_BRAND):
            entity = f"future-{core}-{number}.test"
            add(
                _record(
                    index, entity, brand_id, CATEGORY_FUTURE,
                    observed_at=FUTURE_TIMESTAMP,
                ),
                LABEL_RELEVANT, brand_id, CATEGORY_FUTURE,
            )

        # Explicitly unlabelled: never FP, never TN, never a reference hit.
        for number in range(UNLABELLED_PER_BRAND):
            entity = f"unlabelled-{core}-{number}.test"
            add(
                _record(index, entity, brand_id, CATEGORY_UNLABELLED),
                LABEL_UNKNOWN, brand_id, CATEGORY_UNLABELLED,
            )

        # A negative answer and a provider failure cannot introduce discovery.
        for number, (kind, observation_type, outcome) in enumerate((
            ("EXPLICIT_NEGATIVE", "EXPLICIT_NEGATIVE", "SUCCESS_WITH_VALUE"),
            ("FAILURE", "FAILURE", "FAILED"),
        )):
            entity = f"{kind.split('_')[0].lower()}-{core}-{number}.test"
            add(
                _record(
                    index, entity, brand_id, CATEGORY_NEGATIVE,
                    observation_type=observation_type, outcome=outcome,
                ),
                LABEL_NOT_RELEVANT, brand_id, CATEGORY_NEGATIVE,
            )

    # Two brands share the "Solara" alias: a lexical match must abstain.
    for brand_id in ("solara_pay", "solara_labs"):
        add(
            _record(index, "solara.test", brand_id, CATEGORY_AMBIGUOUS),
            LABEL_NOT_RELEVANT, brand_id, CATEGORY_AMBIGUOUS,
        )

    # Generic-looking forms are not evidence of a protected brand or abuse.
    add(
        _record(index, "bank.test", "northstar", CATEGORY_GENERIC),
        LABEL_NOT_RELEVANT, "northstar", CATEGORY_GENERIC,
    )
    add(
        _record(index, "secure.test", "lumenpay", CATEGORY_GENERIC),
        LABEL_NOT_RELEVANT, "lumenpay", CATEGORY_GENERIC,
    )

    return tuple(records), labels, categories


OBSERVATION_RECORDS, REFERENCE_LABELS, CATEGORY_BY_ENTITY = _build()
FROZEN_REFERENCE: frozenset[str] = frozenset(
    entity
    for labels in REFERENCE_LABELS.values()
    for entity, label in labels.items()
    if label == LABEL_RELEVANT
)


def _frozen_payload() -> dict[str, Any]:
    return {
        "policy_version": POLICY_VERSION,
        "window_start": WINDOW_START,
        "snapshot_cutoff": SNAPSHOT_CUTOFF,
        "reserved_tlds": list(RESERVED_TLDS),
        "brands": [
            {
                "brand_id": brand.brand_id,
                "primary_name": brand.primary_name,
                "primary_domain": brand.primary_domain,
                "aliases": list(brand.aliases),
                "approved_assets": list(brand.approved_assets),
                "known_exclusions": list(brand.known_exclusions),
            }
            for brand in BRANDS
        ],
        "labels": {
            brand_id: dict(sorted(labels.items()))
            for brand_id, labels in sorted(REFERENCE_LABELS.items())
        },
        "categories": dict(sorted(CATEGORY_BY_ENTITY.items())),
        "records": list(OBSERVATION_RECORDS),
    }


CORPUS_SHA256: str = hashlib.sha256(
    json.dumps(_frozen_payload(), sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
).hexdigest()


def corpus_summary() -> dict[str, Any]:
    """Freeze-facing counts; all deterministic from the module constants."""
    categories: dict[str, int] = {}
    for category in CATEGORY_BY_ENTITY.values():
        categories[category] = categories.get(category, 0) + 1
    sources: dict[str, int] = {}
    for record in OBSERVATION_RECORDS:
        sources[record["source_id"]] = sources.get(record["source_id"], 0) + 1
    return {
        "policy_version": POLICY_VERSION,
        "result_kind": RESULT_KIND,
        "corpus_sha256": CORPUS_SHA256,
        "empirical_status": "NOT_CLAIMED",
        "reserved_suffixes": list(RESERVED_TLDS),
        "window_start": WINDOW_START,
        "snapshot_cutoff": SNAPSHOT_CUTOFF,
        "brand_count": len(BRANDS),
        "brand_ids": [brand.brand_id for brand in BRANDS],
        "observation_records": len(OBSERVATION_RECORDS),
        "unique_observed_entities": len(CATEGORY_BY_ENTITY),
        "frozen_reference_entities": len(FROZEN_REFERENCE),
        "categories": dict(sorted(categories.items())),
        "sources": dict(sorted(sources.items())),
        "duplicate_records": len(OBSERVATION_RECORDS) - len(CATEGORY_BY_ENTITY),
    }


__all__ = [
    "POLICY_VERSION", "RESULT_KIND", "WINDOW_START", "SNAPSHOT_CUTOFF",
    "FUTURE_TIMESTAMP", "RESERVED_TLDS", "BRANDS", "BRAND_CORES", "SOURCE_IDS",
    "LABEL_RELEVANT", "LABEL_NOT_RELEVANT", "LABEL_UNKNOWN",
    "CATEGORY_GENERATED_OVERLAP", "CATEGORY_INDEPENDENT_RELEVANT",
    "CATEGORY_UNRELATED", "CATEGORY_AUTHORIZED", "CATEGORY_AMBIGUOUS",
    "CATEGORY_DUPLICATE", "CATEGORY_HISTORICAL", "CATEGORY_FUTURE",
    "CATEGORY_UNLABELLED", "CATEGORY_NEGATIVE", "CATEGORY_GENERIC",
    "OBSERVATION_RECORDS", "REFERENCE_LABELS", "CATEGORY_BY_ENTITY",
    "FROZEN_REFERENCE", "CORPUS_SHA256", "generated_domains", "corpus_summary",
]
