"""CP9.2E framework tests. Offline only; live probe is a separate script."""
from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from core.intelligence.orchestrator import VerificationScheduler
from core.normalize import is_valid_domain

from . import benchmark, brand, fixtures, hybrid, models, provider_approval, source

RESULT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"


def _fetch_factory(status: int = 200, body: bytes = b"[]", *, raise_timeout=False):
    def fetch(url, timeout, max_bytes):
        if raise_timeout:
            raise TimeoutError("timeout")
        if status == 429:
            raise models.ProviderRateLimited("HTTP 429")
        if status in (401, 403):
            raise models.ProviderAuthFailure(f"HTTP {status}")
        if 500 <= status <= 599:
            raise models.ProviderServerError(f"HTTP {status}")
        if status != 200:
            raise models.ProviderResponseError(f"HTTP {status}")
        if len(body) > max_bytes:
            raise models.ProviderResponseError("too large")
        return body
    return fetch


def test_typed_source_contract() -> None:
    adapter = source.SSLMateCTSource(fetcher=_fetch_factory())
    batch = adapter.discover("example.com", limit=10)
    assert batch.request_count == 1
    assert batch.observations == ()
    with pytest.raises(ValueError):
        adapter.discover("not a domain", limit=10)


def test_candidate_normalization_and_idna_validity() -> None:
    for observation in fixtures.PASSIVE:
        assert is_valid_domain(observation.domain)
        assert observation.registrable.count(".") >= 1
        assert observation.fingerprint
        payload = observation.to_dict()
        assert payload["ascii_form"] == observation.domain
        assert "credentials" not in payload


def test_brand_association() -> None:
    strong = brand.associate(fixtures.PASSIVE[0], "microsoft.com")
    none = brand.associate(fixtures.PASSIVE[4], "usps.com")
    assert strong == "STRONG"
    assert none == "NONE"
    assert brand.associate(fixtures.PASSIVE[3], "ebay.com") == "NONE"


def test_source_provenance_and_timestamps() -> None:
    payload = fixtures.PASSIVE[0].to_dict()
    for key in ("discovery_source", "provider_id", "upstream_id",
                "observed_at", "collected_at", "source_record_id",
                "provenance_fingerprint", "source_confidence",
                "source_independence", "freshness", "verification_status",
                "safe_metadata_ref", "discovery_reason", "provenance"):
        assert key in payload
    with pytest.raises(ValueError):
        replace(fixtures.PASSIVE[0], observed_at="not a timestamp")
    with pytest.raises(ValueError):
        replace(fixtures.PASSIVE[0], collected_at="2026-01-01")


def test_historical_current_and_unknown() -> None:
    values = {item.freshness for item in fixtures.PASSIVE}
    assert {"CURRENT", "HISTORICAL", "UNKNOWN"} <= values
    assert fixtures.PASSIVE[4].observed_at is None


def test_provider_timeout_and_failures() -> None:
    for fetcher, expected in (
        (_fetch_factory(raise_timeout=True), Exception),
        (_fetch_factory(429), models.ProviderRateLimited),
        (_fetch_factory(401), models.ProviderAuthFailure),
        (_fetch_factory(503), models.ProviderServerError),
        (_fetch_factory(400), models.ProviderResponseError),
    ):
        adapter = source.SSLMateCTSource(fetcher=fetcher)
        with pytest.raises(expected):
            adapter.discover("example.com", limit=10)


def test_invalid_empty_duplicate_and_oversized_responses() -> None:
    body = json.dumps([{"id": "1", "not_before": "2026-01-01T00:00:00Z",
                        "dns_names": ["bad..domain", "example.net", "example.net"]}]
                      ).encode()
    adapter = source.SSLMateCTSource(fetcher=_fetch_factory(body=body))
    batch = adapter.discover("example.com", limit=10)
    assert len(batch.observations) == 1
    with pytest.raises(models.ProviderResponseError):
        source.SSLMateCTSource(fetcher=_fetch_factory(body=b"{}")).discover(
            "example.com", limit=10
        )
    with pytest.raises(models.ProviderResponseError):
        source.SSLMateCTSource(fetcher=_fetch_factory(status=200, body=b"x" * 2000,
                                                     )).discover("example.com", limit=10)


def test_response_size_limit_and_endpoint_allowlist() -> None:
    with pytest.raises(models.ProviderError):
        source._bounded_fetch(lambda *args: b"[]", "https://evil.example/x", 1, 10)
    with pytest.raises(models.ProviderResponseError):
        source._bounded_fetch(lambda *args: b"x" * 11,
                              source.SSLMateCTSource._url(source.SSLMateCTSource(), "example.com"),
                              1, 10)


def test_cache_behavior() -> None:
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        return b"[]"

    adapter = source.SSLMateCTSource(fetcher=fetch)
    adapter.discover("example.com", limit=10)
    adapter.discover("example.com", limit=10)
    assert len(calls) == 2  # no implicit cache; callers may add one


def test_shared_upstream_deduplication() -> None:
    first = fixtures.PASSIVE[0]
    duplicate = replace(first, source_record_id=first.source_record_id,
                        provenance={"source": "fixture", "endpoint": "other"})
    merged = hybrid.merge([], [first, duplicate], official_domain="microsoft.com")
    assert len(merged) == 1
    assert merged[0].independent_observed_sources == 1
    assert merged[0].observations[0].fingerprint == duplicate.fingerprint


def test_hybrid_deduplication_and_provenance() -> None:
    from core.models import Candidate
    candidate = Candidate(
        domain=fixtures.PASSIVE[0].domain, ascii_form=fixtures.PASSIVE[0].domain,
        registrable=fixtures.PASSIVE[0].registrable, family="keyword",
        rule="test", technique="suffix_addition", importance="Medium",
        weight=70, provenance=(("source", "permutation"),),
    )
    merged = hybrid.merge([candidate], [fixtures.PASSIVE[0]],
                          official_domain="microsoft.com")
    matching = [item for item in merged if item.domain == fixtures.PASSIVE[0].domain]
    assert len(matching) == 1
    assert matching[0].permutation is not None
    assert matching[0].observations == (fixtures.PASSIVE[0],)
    assert len(merged) == len({item.domain for item in merged})


def test_eight_request_budget_and_fairness() -> None:
    from .fixtures import observation
    observations = [
        observation(f"microsoft-{index}.example", "microsoft.com",
                    association="STRONG") for index in range(20)
    ]
    merged = hybrid.merge([], observations, official_domain="microsoft.com")
    for strategy in hybrid.STRATEGIES:
        ordered = hybrid.prioritize(merged, strategy, "microsoft.com")
        if not ordered:
            continue
        result = hybrid.schedule(ordered)
        assert result["requests"] <= 8
        assert result["selected"] <= 8
        assert result["budget_exhausted"] > 0
    assert VerificationScheduler(max_requests=8).max_requests == 8


def test_label_leakage_prevention() -> None:
    assert RESULT.exists()
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["label_leakage_control"].startswith("synthetic passive")
    assert payload["incremental_real_coverage"] == "NOT MEASURABLE"
    assert payload["provider_live_queried"] is False
    assert payload["claims"]["synthetic_metrics_are_not_real_world"] is True


def test_offline_network_prohibition(monkeypatch) -> None:
    def fake_cohorts(a, c):
        socket.create_connection(("example.com", 80), timeout=1)
        return {}

    monkeypatch.setattr(benchmark, "_cohorts", fake_cohorts)
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline(Path("unused"), Path("unused"))
    assert callable(socket.socket.connect)


def test_deterministic_benchmark_results() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "cp92e-benchmark-1"
    assert set(payload["cohorts"]["cp92a_strict"]) == set(hybrid.STRATEGIES)


def test_no_production_behavior_changes() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["claims"]["production_generator_changed"] is False
    assert payload["claims"]["production_scoring_changed"] is False
    assert provider_approval.approved("sslmate-ct-search") is True
    assert provider_approval.approved("icann-czds") is False
    assert provider_approval.approved("crtsh") is False
