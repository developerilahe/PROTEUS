"""Offline multi-source intelligence benchmark (CP9.1C-2).

Run from the repository root:

    python -m tests.cp91c2.benchmark --out tests/cp91c2/data/benchmark_results.json

Everything is synthetic; no provider is contacted. Figures are counts over
deterministic fixtures, not real-world precision or recall.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    VerificationDimension,
    correlate,
    make_observation,
)
from core.intelligence.orchestrator import VerificationScheduler
from core.permutations import generate
from core.verification import EvidencePolarity, assess_verification
from tests.cp91a import fixtures

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
CHECKED = "2026-01-15T12:00:00+00:00"
OLD = "2026-01-01T12:00:00+00:00"

# EvidenceType is imported from evidence; keep a local alias for readability.
ET = EvidenceType
VD = VerificationDimension
EP = EvidencePolarity
CS = CollectionStatus


def _obs(**kwargs):
    defaults = dict(
        domain="acmecorp.example", observed_at=CHECKED, collected_at=CHECKED,
        dimension=VD.DNS, polarity=EP.POSITIVE, status=CS.OBSERVED,
        value="observation",
    )
    defaults.update(kwargs)
    return make_observation(**defaults)


def _cases() -> dict[str, list]:
    return {
        "two_independent_positive": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A),
            _obs(provider_id="rdap", upstream_source="registry", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, value="registrar"),
        ],
        "shared_upstream": [
            _obs(provider_id="vt", upstream_source="shared-feed", evidence_type=ET.THREAT_REPORT,
                 dimension=VD.INTELLIGENCE, observation_identity="r1", value="abuse"),
            _obs(provider_id="urlhaus", upstream_source="shared-feed", evidence_type=ET.THREAT_REPORT,
                 dimension=VD.INTELLIGENCE, observation_identity="r1", value="abuse"),
        ],
        "duplicate_dns": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A),
            _obs(provider_id="dns2", upstream_source="System DNS", evidence_type=ET.DNS_A),
        ],
        "conflicting_rdap": [
            _obs(provider_id="rdap-a", upstream_source="registry-a", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, value="registered"),
            _obs(provider_id="rdap-b", upstream_source="registry-b", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, value="not registered", polarity=EP.NEGATIVE),
        ],
        "stale_positive": [
            _obs(provider_id="vt", upstream_source="feed", evidence_type=ET.THREAT_REPORT,
                 dimension=VD.INTELLIGENCE, observed_at=OLD, value="abuse"),
        ],
        "newer_negative": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 observed_at=OLD, value="203.0.113.10"),
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 observed_at=CHECKED, value="nxdomain", polarity=EP.NEGATIVE),
        ],
        "ct_historical_only": [
            _obs(provider_id="ct", upstream_source="crt.sh", evidence_type=ET.CERTIFICATE_OBSERVATION,
                 dimension=VD.CERTIFICATE, value="historical certificate"),
        ],
        "threat_no_infra": [
            _obs(provider_id="vt", upstream_source="feed", evidence_type=ET.THREAT_REPORT,
                 dimension=VD.INTELLIGENCE, value="abuse"),
        ],
        "provider_outage": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 status=CS.ERROR, polarity=EP.INCONCLUSIVE, value=None, error_class="timeout"),
        ],
        "provider_rate_limit": [
            _obs(provider_id="rdap", upstream_source="registry", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, status=CS.RATE_LIMITED,
                 polarity=EP.INCONCLUSIVE, value=None, error_class="rate limited"),
        ],
        "partial_enrichment": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A),
        ],
        "cache_hit": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 status=CS.CACHE_HIT),
        ],
        "cache_expiry": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 expires_at=OLD),
        ],
        "mixed_positive_negative": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A),
            _obs(provider_id="rdap", upstream_source="registry", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, value="not registered", polarity=EP.NEGATIVE),
        ],
        "unverified_after_failures": [
            _obs(provider_id="dns", upstream_source="System DNS", evidence_type=ET.DNS_A,
                 status=CS.TIMEOUT, polarity=EP.INCONCLUSIVE, value=None, error_class="timeout"),
            _obs(provider_id="rdap", upstream_source="registry", evidence_type=ET.RDAP_REGISTRATION,
                 dimension=VD.REGISTRATION, status=CS.ERROR, polarity=EP.INCONCLUSIVE,
                 value=None, error_class="outage"),
        ],
    }


def run() -> dict:
    started = time.perf_counter()
    cases = {}
    totals = {
        "provider_requests": 0, "cache_hits": 0, "successful_observations": 0,
        "positive_observations": 0, "negative_observations": 0,
        "inconclusive_observations": 0, "duplicated_observations": 0,
        "independent_observations": 0, "contradictions": 0,
        "provider_failures": 0,
    }
    for name, observations in _cases().items():
        result = correlate(observations)
        counts = {
            "input_observations": len(observations),
            "canonical_observations": len(result.observations),
            "duplicates_collapsed": result.duplicates_collapsed,
            "independence_counts": result.independence_counts,
            "status_counts": result.status_counts,
            "contradictions": len(result.contradictions),
            "temporal_evolutions": len(result.temporal_evolutions),
            "coverage_by_dimension": result.coverage_by_dimension,
        }
        cases[name] = counts
        totals["duplicated_observations"] += result.duplicates_collapsed
        totals["independent_observations"] += result.independence_counts.get("INDEPENDENT", 0)
        totals["contradictions"] += len(result.contradictions)
        for obs in result.observations:
            if obs.status is CS.CACHE_HIT:
                totals["cache_hits"] += 1
            if obs.status in {CS.OBSERVED, CS.CACHE_HIT}:
                totals["successful_observations"] += 1
            if obs.polarity is EP.POSITIVE:
                totals["positive_observations"] += 1
            elif obs.polarity is EP.NEGATIVE:
                totals["negative_observations"] += 1
            else:
                totals["inconclusive_observations"] += 1
            if obs.error_class:
                totals["provider_failures"] += 1

    candidates = generate("acmecorp.com", max_candidates=5000, rank_by_similarity=True)
    plan = VerificationScheduler(max_requests=8).plan(candidates + candidates[:3])
    totals["provider_requests"] = plan.counters.requests
    totals["candidates_selected_for_verification"] = sum(
        1 for d in plan.decisions if d.action in {"verify", "inspect"}
    )
    totals["candidates_skipped_by_budget"] = plan.counters.budget_exhausted
    totals["candidate_duplicates_collapsed"] = plan.counters.duplicate_candidates_collapsed
    totals["retries"] = plan.counters.retries

    # CP9.1B eligibility over the existing 21 verification fixtures.
    eligible = 0
    generated_only = 0
    negative_only = 0
    for case in fixtures.CASES:
        evidence = fixtures.build(case)
        assessment = assess_verification(
            fixtures.BRAND, evidence.candidate, evidence.facts,
            enrichment=evidence.enrichment, threat_intel=evidence.threat_intel,
        )
        eligible += int(assessment.eligible)
        generated_only += int(assessment.observation.value == "GENERATED_ONLY")
        negative_only += int(assessment.polarity is EP.NEGATIVE)
    totals["evidence_backed_findings"] = eligible
    totals["generated_only_hypotheses"] = generated_only
    totals["negative_only_observations"] = negative_only
    totals["verification_cost_per_eligible_finding"] = round(
        totals["provider_requests"] / max(eligible, 1), 3
    )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "schema_version": "cp91c2-benchmark-1",
        "checkpoint": "CP9.1C-2",
        "mode": "offline-synthetic-only",
        "scenario_count": len(cases),
        "scenarios": cases,
        "metrics": totals,
        "performance": {
            "processing_ms": elapsed_ms,
            "note": "local measurement on synthetic fixtures; not production latency",
        },
        "claims": {
            "real_world_precision": "not measured (no approved labeled dataset)",
            "real_world_recall": "not measured (no approved labeled dataset)",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload["metrics"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
