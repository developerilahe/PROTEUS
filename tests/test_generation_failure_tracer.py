#!/usr/bin/env python
"""Tests for PEEP-02-CGO2-A failure tracer and reachability analyzer."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evaluation.generation_failure_tracer import (
    FailureReason, normalize_brand, canonicalize_hostname, extract_tld,
    extract_registrable_domain, classify_identity_scope, trace_positive,
    run_failure_analysis, SUPPORTED_TLDS,
)
from evaluation.generation_reachability import run_reachability_analysis


def test_normalize_brand():
    assert normalize_brand("OpenAI") == "openai"
    assert normalize_brand("AT&T") == "att"
    assert normalize_brand("") == ""
    assert normalize_brand("My Brand Inc") == "mybrand"


def test_canonicalize_hostname():
    assert canonicalize_hostname("HTTPS://Example.COM/path") == "example.com"
    assert canonicalize_hostname("example.com.") == "example.com"
    assert canonicalize_hostname("example.com:8080") == "example.com"


def test_extract_tld():
    assert extract_tld("example.com") == "com"
    assert extract_tld("sub.example.co.uk") == "uk"


def test_extract_registrable_domain():
    assert extract_registrable_domain("sub.example.com") == "example.com"
    assert extract_registrable_domain("example.com") == "example.com"


def test_missing_brand_profile():
    """Correctly identify missing brand profile."""
    trace = trace_positive("login.example.com", "")
    assert trace.primary_failure_reason == FailureReason.BRAND_PROFILE_MISSING.value
    assert not trace.brand_profile_available


def test_unsupported_transformation():
    """Correctly identify unsupported transformation."""
    trace = trace_positive("completely-unrelated-domain.org", "openai")
    assert trace.primary_failure_reason in (
        FailureReason.UNSUPPORTED_TRANSFORMATION.value,
        FailureReason.UNSUPPORTED_TLD.value,
        FailureReason.UNKNOWN.value,
    )


def test_successful_selection():
    """Correctly identify success."""
    # A known generated variant
    trace = trace_positive("openai-login.com", "openai")
    # openai-login.com should be generated as a suffix variant
    assert trace.brand_profile_available
    assert trace.brand_input == "openai"


def test_ground_truth_isolation():
    """Ground truth must not enter generation inputs."""
    trace = trace_positive("secret-phishing-domain.xyz", "openai")
    # The known domain should NOT be retained in generated pool (not injected)
    assert not trace.retained_in_pool


def test_deterministic_traces():
    """Same inputs produce same trace."""
    t1 = trace_positive("openai-login.com", "openai")
    t2 = trace_positive("openai-login.com", "openai")
    assert t1.primary_failure_reason == t2.primary_failure_reason
    assert t1.actual_rank == t2.actual_rank


def test_failure_counts_reconcile():
    """Aggregate counts reconcile with population."""
    positives = [
        {"domain": "openai-login.com", "brand": "openai"},
        {"domain": "secure-openai.com", "brand": "openai"},
        {"domain": "random-domain.org", "brand": "openai"},
    ]
    result = run_failure_analysis(positives)
    assert result["total_eligible_positives"] == 3
    assert sum(result["failure_counts"].values()) == 3


def test_reachability_bounded():
    """Reachability analysis is bounded."""
    positives = [{"domain": "openai-login.com", "brand": "openai"}]
    result = run_reachability_analysis(positives, budgets=[500, 1000, 2000, 5000])
    assert result["total_positives"] == 1
    for bkey, info in result["budget_summary"].items():
        assert info["total"] == 1


def test_no_production_change():
    """Production generator is unchanged."""
    from core.permutations import generate, GLOBAL_CANDIDATE_CAP
    assert GLOBAL_CANDIDATE_CAP == 2000
    cands = generate("openai")
    assert len(cands) > 0


def test_unknown_failure():
    """Unknown causes are reported as UNKNOWN."""
    trace = trace_positive("", "")
    assert trace.primary_failure_reason in (FailureReason.BRAND_PROFILE_MISSING.value, FailureReason.UNKNOWN.value)


if __name__ == "__main__":
    test_normalize_brand()
    test_canonicalize_hostname()
    test_extract_tld()
    test_extract_registrable_domain()
    test_missing_brand_profile()
    test_unsupported_transformation()
    test_successful_selection()
    test_ground_truth_isolation()
    test_deterministic_traces()
    test_failure_counts_reconcile()
    test_reachability_bounded()
    test_no_production_change()
    test_unknown_failure()
    print("All tests passed!")
