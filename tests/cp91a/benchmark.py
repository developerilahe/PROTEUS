"""Offline, deterministic CP9.1A detection-quality benchmark.

Run from the repository root:

    python -m tests.cp91a.benchmark --out tests/cp91a/data/baseline_results.json

Only local fixture data is read. No network, credential, database or paid API
is used. The JSON output is a machine-readable characterization of CURRENT
behavior and makes no claim about real-world precision or recall.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from core.scoring import analyze_candidate
from core.verification import assess_verification

from . import fixtures

SCHEMA_VERSION = "cp91a-benchmark-1"
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "baseline_results.json"


def _is_generated_only(case: fixtures.FixtureCase) -> bool:
    return (
        case.registration == "not_collected"
        and case.dns == "not_collected"
        and case.ct == "not_collected"
        and case.http == "not_checked"
        and case.threat == "not_collected"
    )


def _has_existence_evidence(case: fixtures.FixtureCase) -> bool:
    return (
        case.registration == "observed"
        or case.dns == "resolved"
        or case.ct == "historical"
    )


def _has_current_activity(case: fixtures.FixtureCase) -> bool:
    return case.dns == "resolved" or case.http == "active"


def run() -> dict:
    started = time.perf_counter()
    per_case = []
    for case in fixtures.CASES:
        evidence = fixtures.build(case)
        inspection = None
        if case.http == "active":
            inspection = {"final_url": f"https://{case.domain}/", "stub": True}
        elif case.http == "timeout":
            inspection = {"errors": [{"kind": "timeout"}], "stub": True}
        finding = analyze_candidate(
            fixtures.BRAND,
            evidence.candidate,
            evidence.facts,
            allowlist=evidence.allowlist,
            threat_intel=evidence.threat_intel,
        )
        verification = assess_verification(
            fixtures.BRAND,
            evidence.candidate,
            evidence.facts,
            enrichment=evidence.enrichment,
            threat_intel=evidence.threat_intel,
            inspection=inspection,
        )
        per_case.append(
            {
                "verification_observation": verification.observation.value,
                "verification_eligible": verification.eligible,
                "verification_label": verification.label,
                "id": case.id,
                "generated_only": _is_generated_only(case),
                "existence_evidence": _has_existence_evidence(case),
                "current_activity_evidence": _has_current_activity(case),
                "historical_only": case.ct == "historical" and not _has_current_activity(case),
                "finding_emitted": finding is not None,
                "score": finding.score if finding else 0,
                "tier": finding.tier if finding else None,
                "signal_keys": [s.key for s in finding.signals] if finding else [],
                "signal_provenance": sorted(
                    {s.provenance for s in finding.signals}
                ) if finding else [],
                "rdap_status": evidence.enrichment.rdap.status.value,
                "dns_status": evidence.facts.dns_status if evidence.facts else "not_collected",
                "ct_status": evidence.enrichment.certificates.status.value,
                "reputation_status": evidence.enrichment.reputation.status.value,
            }
        )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    findings = [row for row in per_case if row["finding_emitted"]]
    eligible_findings = [
        row for row in findings if row["verification_eligible"]
    ]
    discovery_candidates = [
        row for row in per_case if not row["verification_eligible"]
    ]
    generated_only = [row for row in per_case if row["generated_only"]]
    unresolved = [
        row for row in per_case
        if row["rdap_status"] == "not_collected"
        and row["dns_status"] == "not_collected"
        and row["ct_status"] == "not_collected"
    ]
    tiers: dict[str, int] = {}
    for row in eligible_findings:
        tiers[row["tier"]] = tiers.get(row["tier"], 0) + 1

    metrics = {
        "total_candidates": len(per_case),
        "generated_only_candidates": len(generated_only),
        "candidates_with_existence_evidence": sum(
            1 for row in per_case if row["existence_evidence"]
        ),
        "candidates_with_current_activity_evidence": sum(
            1 for row in per_case if row["current_activity_evidence"]
        ),
        "candidates_with_historical_only_evidence": sum(
            1 for row in per_case if row["historical_only"]
        ),
        "unresolved_candidates": len(unresolved),
        "risk_scored_generated_only_candidates": sum(
            1 for row in generated_only if row["finding_emitted"] and row["score"] > 0
        ),
        # CP9.1B: raw heuristic findings (baseline comparability) versus the
        # evidence-backed findings actually exposed to analysts.
        "findings_emitted": len(findings),
        "evidence_backed_findings": len(eligible_findings),
        "discovery_candidates": len(discovery_candidates),
        "generated_only_discovery_candidates": sum(
            1 for row in discovery_candidates
            if row["verification_observation"] == "GENERATED_ONLY"
        ),
        "inconclusive_discovery_candidates": sum(
            1 for row in discovery_candidates
            if row["verification_observation"] == "INCONCLUSIVE"
        ),
        "tier_counts": tiers,
        "score_min": min((row["score"] for row in findings), default=0),
        "score_max": max((row["score"] for row in findings), default=0),
        "evidence_source_coverage": {
            "rdap_observed": sum(1 for row in per_case if row["rdap_status"] == "found"),
            "rdap_negative": sum(1 for row in per_case if row["rdap_status"] == "no_records"),
            "rdap_unknown_or_failed": sum(
                1 for row in per_case
                if row["rdap_status"] in {"lookup_failed", "source_unavailable"}
            ),
            "dns_resolved": sum(1 for row in per_case if row["dns_status"] == "resolved"),
            "dns_negative": sum(1 for row in per_case if row["dns_status"] == "nxdomain"),
            "dns_unknown_or_failed": sum(
                1 for row in per_case
                if row["dns_status"] in {"timeout", "lookup_failed", "unknown"}
            ),
            "ct_observed": sum(1 for row in per_case if row["ct_status"] == "found"),
            "reputation_positive": sum(
                1 for row in per_case if row["reputation_status"] == "found"
            ),
        },
        "duplicate_observations": sum(
            1 for case in fixtures.CASES if case.threat == "duplicate"
        ),
        "provider_failure_cases": sum(
            1 for case in fixtures.CASES
            if case.registration in {"unavailable", "rate_limited"}
            or case.dns == "timeout"
            or case.threat == "error"
        ),
        "fixture_processing_time_ms": elapsed_ms,
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.1A",
        "brand": fixtures.BRAND,
        "mode": "offline-fixtures-only",
        "claims": {
            "real_world_precision": "not measured",
            "real_world_recall": "not measured",
            "production_latency": "not measured",
        },
        "metrics": metrics,
        "cases": per_case,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(payload["metrics"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
