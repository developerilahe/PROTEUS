"""Offline historical brand-conditioned evaluation runner (DDI-02B.4).

Loads a registered historical manifest, resolves its upstream partition id to
the approved local record file, verifies checksums, adapts inert research
records through the existing historical adapter, and invokes only existing
offline PROTEUS components. No network, provider, database or HTML activity.

Ground truth is never passed to a component and no detection claim is made.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .datasets import (
    DatasetValidationError,
    _read_payloads,
    _safe_source,
    load_manifest,
    validate_manifest,
)
from .offline import assert_no_live_collection, offline_boundary
from .phreshphish_adapter import (
    INFRASTRUCTURE,
    UNAVAILABLE,
    HistoricalAdapterError,
    HistoricalAssessmentInput,
    adapt_record,
)

RESULT_SCHEMA = "ddi02b4-historical-result-v1"
HISTORICAL_TYPE = "historical_brand_conditioned"
ADAPTER_ID = "evaluation.phreshphish_adapter:adapt_record"

INVOKED_COMPONENTS = (
    "core.identity.parse_url_identity",
    "core.identity.extract_domain_identity",
    "core.identity.scripts_in",
    "core.normalize.normalize",
    "core.normalize.is_valid_domain",
    "core.normalize.has_mixed_script",
    "core.verification.assess_verification",
    "core.verification.should_emit_finding",
)

UNSUPPORTED_COMPONENTS: tuple[dict[str, str], ...] = (
    {
        "component": "core.scoring.analyze_candidate",
        "reason": "requires a brand-permutation Candidate and current evidence; "
                  "lexical similarity alone is not a phishing verdict",
    },
    {
        "component": "core.discovery.similarity.rank_candidates",
        "reason": "ranks generated candidates for a monitored brand; supplied "
                  "historical URLs are not generated candidates",
    },
    {
        "component": "core.url_risk.evaluate_url_risk",
        "reason": "requires async enrichment and live website inspection",
    },
    {
        "component": "dns/ip/rdap/tls/reputation/website/html_visual",
        "reason": "not_available_in_offline_historical_record",
    },
    {
        "component": "binary_precision_recall_f1",
        "reason": "eligible population has no benign comparison records and no "
                  "binary assessment output exists",
    },
    {
        "component": "prospective_discovery_effectiveness",
        "reason": "historical supplied URLs do not measure prospective discovery",
    },
    {
        "component": "independent_brand_attribution_accuracy",
        "reason": "independent-attribution inputs must not expose the target label; "
                  "no attribution prediction component exists",
    },
)


class HistoricalRunnerError(ValueError):
    """Raised when the historical evaluation path cannot be used safely."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_raw(manifest: str | Path) -> tuple[Any, dict[str, Any], Path]:
    path = Path(manifest)
    parsed = load_manifest(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if str(raw.get("dataset_type", "")) != HISTORICAL_TYPE:
        raise HistoricalRunnerError(
            f"unsupported dataset_type for historical runner: "
            f"{raw.get('dataset_type', 'scenario')!r}"
        )
    if str(raw.get("adapter", "")) != ADAPTER_ID:
        raise HistoricalRunnerError(f"unsupported adapter: {raw.get('adapter')!r}")
    return parsed, raw, path.parent


def resolve_partition(
    parsed: Any,
    raw: Mapping[str, Any],
    root: str | Path,
    partition: str,
) -> dict[str, Any]:
    """Map an upstream partition id to verified local record files."""
    upstream_ids = parsed.partitions.get(partition)
    if not isinstance(upstream_ids, list) or not upstream_ids:
        raise HistoricalRunnerError(f"partition not declared in manifest: {partition!r}")
    mapping = raw.get("partition_files")
    if not isinstance(mapping, dict) or not isinstance(mapping.get(partition), list):
        raise HistoricalRunnerError(
            f"manifest has no local record files for partition {partition!r}"
        )
    declared = {rel for rel, _ in parsed.source_files}
    local_files: list[str] = []
    resolved: list[str] = []
    for rel in mapping[partition]:
        if not isinstance(rel, str) or rel not in declared:
            raise HistoricalRunnerError(
                f"partition file {rel!r} is not a declared source file"
            )
        path = _safe_source(Path(root), rel)
        if not path.is_file():
            raise HistoricalRunnerError(f"partition record file not found: {rel}")
        local_files.append(rel)
        resolved.append(str(path))
    return {
        "partition": partition,
        "upstream_ids": list(upstream_ids),
        "upstream_id_kind": str(raw.get("partition_id_kind", "upstream_shard")),
        "local_files": local_files,
        "resolved_paths": resolved,
    }


def _verification_report(
    parsed: Any, raw: Mapping[str, Any], root: Path
) -> dict[str, Any]:
    report = validate_manifest(parsed, root=root)
    if not report["ok"]:
        raise DatasetValidationError("manifest verification failed: " + "; ".join(report["errors"]))
    checks = {
        "source_files": report["files"],
        "credentials_free": bool(report["credentials_free"]),
    }
    parquet_sha = raw.get("source_parquet_sha256")
    if isinstance(parquet_sha, str):
        candidates = sorted(root.glob("*.parquet"))
        if len(candidates) == 1:
            actual = _sha256(candidates[0])
            checks["original_parquet"] = {
                "path": candidates[0].name,
                "expected_sha256": parquet_sha.lower(),
                "actual_sha256": actual,
                "verified": actual == parquet_sha.lower(),
            }
            if actual != parquet_sha.lower():
                raise DatasetValidationError("original Parquet checksum mismatch")
    return checks


def _component_result(
    source: Any, assessment: HistoricalAssessmentInput
) -> dict[str, Any]:
    """Invoke existing offline components; never derive a phishing verdict."""
    from core.identity import extract_domain_identity, parse_url_identity, scripts_in
    from core.models import Candidate
    from core.normalize import (
        has_mixed_script,
        is_valid_domain,
        normalize,
        registrable_domain,
    )
    from core.verification import assess_verification, should_emit_finding

    calls: list[dict[str, Any]] = []

    identity = parse_url_identity(assessment.normalized_url)
    calls.append({
        "component": "core.identity.parse_url_identity",
        "status": "executed",
        "result": {
            "validation": str(getattr(identity.validation, "value", identity.validation)),
            "canonical_hostname": identity.canonical_hostname,
            "host_is_ip": bool(identity.host_is_ip),
            "rejection": str(identity.rejection) if identity.rejection is not None else None,
        },
    })
    domain_identity = extract_domain_identity(identity)
    calls.append({
        "component": "core.identity.extract_domain_identity",
        "status": "executed",
        "result": {
            "registrable_domain": (
                domain_identity.registrable_domain if domain_identity is not None else None
            ),
            "public_suffix": (
                str(getattr(domain_identity.public_suffix, "value", domain_identity.public_suffix))
                if domain_identity is not None and domain_identity.public_suffix is not None
                else None
            ),
        },
    })
    calls.append({
        "component": "core.identity.scripts_in",
        "status": "executed",
        "result": {"scripts": sorted(scripts_in(assessment.host))},
    })
    calls.append({
        "component": "core.normalize.is_valid_domain",
        "status": "executed",
        "result": {"valid": bool(is_valid_domain(assessment.host))},
    })
    calls.append({
        "component": "core.normalize.has_mixed_script",
        "status": "executed",
        "result": {"mixed_script": bool(has_mixed_script(assessment.host))},
    })
    calls.append({
        "component": "core.normalize.normalize",
        "status": "executed" if assessment.monitored_brand else "not_applicable",
        "result": {
            "canonical_brand": (
                normalize(assessment.monitored_brand)
                if assessment.monitored_brand else None
            )
        },
    })

    verification = None
    emitted = False
    if assessment.brand_conditioned and assessment.monitored_brand:
        candidate = Candidate(
            domain=assessment.host,
            ascii_form=assessment.host,
            registrable=assessment.registrable_domain or registrable_domain(assessment.host),
            family="historical_offline",
            rule="historical_offline",
            technique="historical_offline",
            provenance=(
                ("source", source.dataset_id),
                ("observation", "historical"),
            ),
        )
        # Every evidence argument is None by design: no DNS, RDAP, TLS,
        # reputation or website observation exists in this dataset.
        verification = assess_verification(
            normalize(assessment.monitored_brand), candidate, None, None, None, None
        )
        observation = str(getattr(verification.observation, "value", verification.observation))
        calls.append({
            "component": "core.verification.assess_verification",
            "status": "executed",
            "result": {
                "observation": observation,
                "eligible": bool(verification.eligible),
                "reason": verification.reason,
                "polarity": str(getattr(verification.polarity, "value", verification.polarity)),
                "evidence_sources": list(verification.evidence_sources),
                "historical_representation_valid": False,
                "note": "No-evidence input maps to GENERATED_ONLY; it cannot be "
                        "presented as a historical or current observation.",
            },
        })
        emitted = should_emit_finding(False, verification)
    else:
        calls.append({
            "component": "core.verification.assess_verification",
            "status": "not_applicable",
            "result": {"reason": assessment.abstention_reason or "no_monitored_brand_context"},
        })
        calls.append({
            "component": "core.verification.should_emit_finding",
            "status": "not_applicable",
            "result": {"reason": "no_verification_assessment"},
        })

    if verification is not None:
        calls.append({
            "component": "core.verification.should_emit_finding",
            "status": "executed",
            "result": {"emitted": bool(emitted), "heuristic_finding": False},
        })

    return {
        "sample_id": source.sample_id,
        "observed_at": source.observed_at,
        "dataset_id": source.dataset_id,
        "partition": source.partition,
        "eligible": bool(assessment.eligible),
        "abstention_reason": assessment.abstention_reason,
        "brand_context_available": assessment.monitored_brand is not None,
        "evidence": assessment.evidence,
        "ground_truth_included": False,
        "component_calls": calls,
        "finding_emitted": bool(emitted),
    }


def synthetic_records() -> list[dict[str, Any]]:
    """Seven controlled records for implementation smoke execution only."""
    def row(**overrides):
        record = {
            "sha256": "c" * 64,
            "url": "https://accounts.example.test/login",
            "label": "phish",
            "target": "example",
            "date": "2024-05-06",
            "lang": "en",
            "lang_score": 0.98,
        }
        record.update(overrides)
        return record

    return [
        row(sha256="1" * 64),
        row(sha256="2" * 64, label="benign", target=""),
        row(sha256="3" * 64, target="ledger"),
        row(sha256="4" * 64, target="google", date="2023-01-02"),
        row(sha256="5" * 64, label="benign", target="legit-brand",
            url="https://www.legit-brand.test/help"),
        row(sha256="6" * 64, label="malware"),
        row(sha256="7" * 64, target="trezor", url=""),
    ]


def run(
    manifest: str | Path,
    *,
    partition: str = "test",
    root: str | Path | None = None,
    synthetic_records: Sequence[Mapping[str, Any]] | None = None,
    resolve_only: bool = False,
) -> dict[str, Any]:
    """Execute the offline historical runner and return a reproducible result."""
    started = time.perf_counter()
    parsed, raw, manifest_dir = _load_raw(manifest)
    base = Path(root) if root is not None else manifest_dir
    checksums = _verification_report(parsed, raw, base)
    resolution = resolve_partition(parsed, raw, base, partition)

    payload: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "dataset_id": parsed.dataset_id,
        "dataset_type": HISTORICAL_TYPE,
        "adapter": ADAPTER_ID,
        "offline": True,
        "partition": partition,
        "partition_resolution": resolution,
        "checksums": checksums,
        "data_kind": "synthetic" if synthetic_records is not None else "historical-research",
        "ground_truth": {
            "isolated_from_assessment_inputs": True,
            "comparison_performed": False,
            "reason": "test-partition labels are not used for tuning or detection",
        },
        "unsupported_capabilities": [dict(item) for item in UNSUPPORTED_COMPONENTS],
        "component_calls": {name: 0 for name in INVOKED_COMPONENTS},
    }
    if resolve_only:
        payload["resolve_only"] = True
        payload["runtime_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return payload

    if synthetic_records is not None:
        records: list[Mapping[str, Any]] = list(synthetic_records)
    else:
        records = [
            payload_item
            for rel in resolution["local_files"]
            for payload_item in _read_payloads(_safe_source(base, rel), rel)
        ]

    invocation_results: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []
    processed = 0
    with offline_boundary():
        assert_no_live_collection()
        for index, record in enumerate(records, 1):
            if not isinstance(record, Mapping):
                excluded.append({"index": str(index), "reason": "record_not_object"})
                continue
            try:
                source, assessment, _truth = adapt_record(
                    dict(record), partition=partition, brand_conditioned=True
                )
            except HistoricalAdapterError as exc:
                excluded.append({"index": str(index), "reason": str(exc)})
                continue
            processed += 1
            item = _component_result(source, assessment)
            invocation_results.append(item)
            for call in item["component_calls"]:
                if call["status"] == "executed" and call["component"] in payload["component_calls"]:
                    payload["component_calls"][call["component"]] += 1

    unavailable_cells = sum(
        1
        for item in invocation_results
        for value in item["evidence"].values()
        if value.get("state") == UNAVAILABLE
    )
    eligible = sum(1 for item in invocation_results if item["eligible"])
    payload.update({
        "records": {
            "input": len(records),
            "adapted": processed,
            "excluded": len(excluded),
            "exclusion_details": excluded,
            "eligible_brand_conditioned": eligible,
            "abstained": processed - eligible,
        },
        "evidence": {
            "dimensions": list(INFRASTRUCTURE),
            "unavailable_cells": unavailable_cells,
            "all_unavailable": bool(
                unavailable_cells == processed * len(INFRASTRUCTURE) and processed > 0
            ),
        },
        "brand_context": {
            "available": sum(1 for item in invocation_results if item["brand_context_available"]),
            "missing": sum(1 for item in invocation_results if not item["brand_context_available"]),
        },
        "findings": {
            "emitted": sum(1 for item in invocation_results if item["finding_emitted"]),
            "detection_claim": False,
            "reason": "no current infrastructure evidence and no binary classifier",
        },
        "invocations": invocation_results,
        "processing_errors": 0,
    })
    payload["runtime_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return payload


__all__ = [
    "RESULT_SCHEMA", "HISTORICAL_TYPE", "ADAPTER_ID", "INVOKED_COMPONENTS",
    "UNSUPPORTED_COMPONENTS", "HistoricalRunnerError", "resolve_partition",
    "synthetic_records", "run",
]
