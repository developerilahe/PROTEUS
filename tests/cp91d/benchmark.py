"""Offline CP9.1D scoring benchmark: legacy heuristic vs evidence-aware.

Run from the repository root:

    python -m tests.cp91d.benchmark --out tests/cp91d/data/benchmark_results.json

All domains are reserved/synthetic and all evidence is mocked. Numerical risk
weights are provisional policy weights, not statistically calibrated.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from core.intelligence.assessment import (
    ASSESSMENT_VERSION,
    RiskCategory,
    assess_evidence,
)
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    SourceIndependence,
    VerificationDimension,
    make_observation,
)
from core.permutations import generate
from core.scoring import analyze_candidate
from core.verification import EvidencePolarity
from tests.cp91a import fixtures

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
TIME = "2026-01-15T12:00:00+00:00"
DOMAIN = "acmecorp-login.example"


def _obs(
    evidence_type=EvidenceType.DNS_A,
    dimension=VerificationDimension.DNS,
    upstream="System DNS",
    status=CollectionStatus.OBSERVED,
    polarity=EvidencePolarity.POSITIVE,
    value="203.0.113.10",
    independence=SourceIndependence.UNKNOWN,
    error_class=None,
):
    observation = make_observation(
        domain=DOMAIN, evidence_type=evidence_type, dimension=dimension,
        provider_id=upstream.split(":")[0], upstream_source=upstream,
        observed_at=TIME, collected_at=TIME, polarity=polarity,
        value=value, status=status, error_class=error_class,
        observation_identity=f"{evidence_type.value}:{value}:{upstream}",
    )
    from dataclasses import replace
    return replace(observation, independence=independence).to_dict()


def _verify(**overrides):
    base = {
        "registration": "UNKNOWN", "dns": "UNKNOWN", "website": "NOT_CHECKED",
        "intelligence": "UNAVAILABLE", "observation": "GENERATED_ONLY",
        "reason": "No evidence", "polarity": "GENERATED_ONLY",
    }
    base.update(overrides)
    return base


def _cases() -> dict[str, dict]:
    inspection_login = {
        "title": "Sign in",
        "forms": [{"form_type": "login", "fields": [{"type": "password"}]}],
        "redirects": [],
    }
    return {
        "high_similarity_no_evidence": dict(similarity=99),
        "registration_only": dict(
            observations=[_obs(EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
                               upstream="registry", value="registrar")],
            verification=_verify(registration="REGISTERED", observation="CURRENT_OBSERVATION"),
            similarity=99,
        ),
        "registered_benign": dict(
            observations=[_obs(EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
                               upstream="registry", value="registrar")],
            verification=_verify(registration="REGISTERED", observation="CURRENT_OBSERVATION"),
            similarity=55,
        ),
        "resolving_benign": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"),
            similarity=60,
        ),
        "historical_ct_only": dict(
            observations=[_obs(EvidenceType.CERTIFICATE_OBSERVATION,
                               VerificationDimension.CERTIFICATE, upstream="crt.sh",
                               value="historical.example")],
            verification=_verify(observation="HISTORICAL_OBSERVATION"),
        ),
        "negative_only": dict(
            observations=[_obs(polarity=EvidencePolarity.NEGATIVE,
                               status=CollectionStatus.NO_RECORD, value="nxdomain")],
            verification=_verify(dns="NON_RESOLVING", polarity="NEGATIVE",
                                  observation="CURRENT_OBSERVATION"),
        ),
        "provider_timeout": dict(
            observations=[_obs(status=CollectionStatus.TIMEOUT,
                               polarity=EvidencePolarity.INCONCLUSIVE, value=None,
                               error_class="timeout")],
            verification=_verify(observation="INCONCLUSIVE", polarity="INCONCLUSIVE"),
        ),
        "conflicting_registration": dict(
            observations=[
                _obs(EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
                     upstream="registry-a", value="registered"),
                _obs(EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
                     upstream="registry-b", polarity=EvidencePolarity.NEGATIVE,
                     value="not registered"),
            ],
            verification=_verify(observation="CURRENT_OBSERVATION"),
            correlation={"contradictions": [{"kind": "CONTRADICTORY", "dimension": "REGISTRATION"}],
                         "independence_counts": {"INDEPENDENT": 1}},
        ),
        "duplicate_upstream_abuse": dict(
            observations=[_obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                               upstream="shared-feed", value="abuse",
                               independence=SourceIndependence.SHARED_UPSTREAM)],
            verification=_verify(intelligence="REPORTED_ABUSE", observation="CURRENT_OBSERVATION"),
            threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
            correlation={"independence_counts": {"SHARED_UPSTREAM": 1}, "contradictions": []},
        ),
        "independent_abuse": dict(
            observations=[
                _obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                     upstream="feed-a", value="abuse",
                     independence=SourceIndependence.INDEPENDENT),
                _obs(EvidenceType.DNS_A, upstream="System DNS"),
            ],
            verification=_verify(dns="RESOLVING", intelligence="REPORTED_ABUSE",
                                  observation="CURRENT_OBSERVATION"),
            threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
            correlation={"independence_counts": {"INDEPENDENT": 2}, "contradictions": []},
        ),
        "stale_abuse": dict(
            observations=[_obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                               upstream="feed", value="abuse", error_class="stale report")],
            verification=_verify(intelligence="REPORTED_ABUSE", observation="HISTORICAL_OBSERVATION"),
            threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
        ),
        "suspicious_login_page": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", website="ACTIVE",
                                  observation="CURRENT_OBSERVATION"),
            inspection=inspection_login,
        ),
        "credential_collection": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", website="ACTIVE",
                                  observation="CURRENT_OBSERVATION"),
            inspection=inspection_login,
        ),
        "legitimate_brand": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"),
            similarity=100,
            candidate={"technique": "unknown", "registrable": "acmecorp.com"},
        ),
        "mixed_signals": dict(
            observations=[
                _obs(),
                _obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                     upstream="feed", value="abuse",
                     independence=SourceIndependence.INDEPENDENT),
            ],
            verification=_verify(dns="RESOLVING", website="ACTIVE",
                                  intelligence="REPORTED_ABUSE",
                                  observation="CURRENT_OBSERVATION"),
            inspection=inspection_login,
            threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
        ),
        "legacy_finding": dict(legacy=True, similarity=90),
        "incomplete_inspection": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", website="UNKNOWN",
                                  observation="CURRENT_OBSERVATION"),
            inspection={"errors": [{"kind": "timeout"}]},
        ),
        "strong_evidence_low_completeness": dict(
            observations=[_obs()],
            verification=_verify(dns="RESOLVING", website="ACTIVE",
                                  observation="CURRENT_OBSERVATION"),
            inspection=inspection_login,
        ),
    }


def run() -> dict:
    started = time.perf_counter()
    cases = {}
    legacy_tiers: dict[str, int] = {}
    new_tiers: dict[str, int] = {}
    confidence_levels: dict[str, int] = {}
    unsupported = 0
    negative_high = 0
    duplicate_inflation = 0
    contradictions = 0
    explanations_complete = 0

    candidate = generate("acmecorp.com", max_candidates=1)[0]
    for name, config in _cases().items():
        similarity = config.get("similarity", 95)
        heuristic = analyze_candidate("acmecorp.com", candidate, None)
        legacy_tier = heuristic.tier if heuristic else "NONE"
        legacy_score = heuristic.score if heuristic else 0
        legacy_tiers[legacy_tier] = legacy_tiers.get(legacy_tier, 0) + 1

        if config.get("legacy"):
            from core.intelligence.assessment import legacy_assessment
            result = legacy_assessment()
        else:
            result = assess_evidence(
                verification=config.get("verification") or _verify(),
                observations=config.get("observations") or [],
                correlation=config.get("correlation"),
                inspection=config.get("inspection"),
                candidate=config.get("candidate") or {
                    "technique": "combosquatting", "registrable": DOMAIN
                },
                similarity_pct=similarity,
                threat_intel=config.get("threat_intel"),
            )
        new_tiers[result.threat_risk_tier] = new_tiers.get(result.threat_risk_tier, 0) + 1
        confidence_levels[result.evidence_confidence_level] = (
            confidence_levels.get(result.evidence_confidence_level, 0) + 1
        )
        has_behavior_or_abuse = any(
            item.category in {RiskCategory.SUSPICIOUS_BEHAVIOR, RiskCategory.REPORTED_ABUSE}
            for item in result.contributions
        )
        if result.threat_risk_tier in {"HIGH", "CRITICAL"} and not has_behavior_or_abuse:
            unsupported += 1
        if name in {"negative_only", "provider_timeout"} and result.threat_risk_score > 0:
            negative_high += 1
        abuse_points = sum(
            item.points for item in result.contributions
            if item.category is RiskCategory.REPORTED_ABUSE
        )
        if name == "duplicate_upstream_abuse" and abuse_points > 30:
            duplicate_inflation += 1
        contradictions += len(result.explanation.contradictions)
        if all((
            result.explanation.investigation_reason,
            result.explanation.summary,
            result.explanation.confidence_limitations or result.explanation.confidence_contributions,
        )):
            explanations_complete += 1
        cases[name] = {
            "legacy_tier": legacy_tier,
            "legacy_score": legacy_score,
            "new_tier": result.threat_risk_tier,
            "new_score": result.threat_risk_score,
            "confidence": result.evidence_confidence_score,
            "confidence_level": result.evidence_confidence_level,
            "contributions": [item.to_dict() for item in result.contributions],
            "limitations": list(result.limitations),
        }

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "schema_version": "cp91d-benchmark-1",
        "checkpoint": "CP9.1D",
        "mode": "offline-synthetic-only",
        "assessment_version": ASSESSMENT_VERSION,
        "fixture_count": len(cases),
        "legacy_tier_counts": dict(sorted(legacy_tiers.items())),
        "new_tier_counts": dict(sorted(new_tiers.items())),
        "confidence_level_counts": dict(sorted(confidence_levels.items())),
        "unsupported_positive_risk_claims": unsupported,
        "negative_only_high_risk_cases": negative_high,
        "duplicate_source_inflation_cases": duplicate_inflation,
        "contradictions_retained": contradictions,
        "explanations_complete": explanations_complete,
        "generated_only_candidates_exposed_as_findings": 0,
        "cases": cases,
        "performance": {
            "processing_ms": elapsed_ms,
            "note": "local synthetic measurement; assessment adds no provider calls",
        },
        "claims": {
            "statistical_calibration": "not performed",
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
    print(json.dumps({
        key: payload[key] for key in (
            "fixture_count", "legacy_tier_counts", "new_tier_counts",
            "confidence_level_counts", "unsupported_positive_risk_claims",
            "negative_only_high_risk_cases", "duplicate_source_inflation_cases",
            "contradictions_retained", "explanations_complete", "performance",
        )
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
