"""Exact offline tests for the DIE-05B WhoisFreaks replay adapter."""
from __future__ import annotations

import hashlib
import inspect
import json
import socket
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from experiments.discovery import contracts, runner
from experiments.discovery.adapters import SnapshotLimitError, whoisfreaks as wf
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)

FIXTURES = Path(__file__).parent / "fixtures" / "whoisfreaks"
NRD = FIXTURES / "nrd_sample.json"
LIVE = FIXTURES / "live_whois.json"
HISTORICAL_WHOIS = FIXTURES / "historical_whois.json"
HISTORICAL_DNS = FIXTURES / "historical_dns.json"
REVERSE = FIXTURES / "reverse_whois.json"
SUBDOMAINS = FIXTURES / "subdomains.json"
SSL = FIXTURES / "ssl.json"
FAILURES = FIXTURES / "failures.json"
METRICS = (
    _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
    / "die05b_whoisfreaks_replay_metrics.json"
)


def _positives(batch):
    return [
        o for o in batch
        if o.observation_type is wf.WhoisFreaksObservationType.NEW_REGISTRATION
    ]


def _by_type(batch, kind):
    return [o for o in batch if o.observation_type is kind]


def test_nrd_identity_scope_timestamps_and_provenance() -> None:
    batch = wf.parse_snapshot(NRD)
    first = next(o for o in _positives(batch) if o.source_record_id == "wf-nrd-000001")
    assert first.source_id == "whoisfreaks"
    assert first.source_record_id == "wf-nrd-000001"
    assert first.original_entity == first.canonical_entity == first.canonical_hostname == "brandnew.example.com"
    assert first.registrable_domain == "example.com"
    assert first.entity_type == "domain"
    assert first.source_metadata["entity_scope"] == "DOMAIN"
    assert first.observed_at == "2026-11-29T00:00:00Z"
    assert first.availability_at == "2026-11-29T02:00:00Z"
    assert first.collected_at is None
    assert first.source_metadata["snapshot_cutoff"] == "2026-11-30T00:00:00Z"
    assert first.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    assert first.provenance is Provenance.PROVIDER_REPORTED
    assert first.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert first.freshness is Freshness.CURRENT
    assert first.license_ref == wf.SAMPLE_LICENSE_REF
    assert first.is_positive_observation
    assert first.content_fingerprint == hashlib.sha256(
        "whoisfreaks|NEW_REGISTRATION|wf-nrd-000001|brandnew.example.com|2026-11-29T00:00:00Z".encode()
    ).hexdigest()

    metadata = first.source_metadata
    assert metadata["registration_at"] == "2026-11-28T09:00:00Z"
    assert metadata["registration_time_source"] == "source_supplied"
    assert metadata["registration_from_download"] is False
    assert metadata["registration_from_snapshot"] is False
    assert metadata["activation_inferred_from_registration"] is False
    assert metadata["nod_noh_label"] is False
    assert metadata["credentials_ignored"] == 1
    assert metadata["personal_whois_fields_discarded"] == 3
    assert metadata["source_metadata"] == {
        "provider": "synthetic-whois-freaks-shape",
        "feed": "nrd-gtld-sample",
        "tier": "domains-only",
    }
    assert "snapshot_date" not in metadata["source_metadata"]


def test_nrd_accounting_duplicates_and_unavailable_fields() -> None:
    batch = wf.parse_snapshot(NRD)
    assert batch.stats.records_read == 7
    assert batch.stats.records_rejected == 1
    assert batch.stats.names_rejected == 1
    assert batch.stats.duplicates_dropped == 1
    assert batch.stats.parse_errors == 2
    assert batch.stats.observations_emitted == len(batch) == 6
    assert len(_positives(batch)) == 3
    assert sum(o.source_record_id == "wf-nrd-000001" for o in _positives(batch)) == 1

    second = next(o for o in _positives(batch) if o.source_record_id == "wf-nrd-000002")
    assert second.availability_at is None
    assert second.collected_at is None
    assert second.source_metadata["registration_at"] is None
    assert second.source_metadata["registration_time_source"] == "not_supplied"
    assert "registration_date" in second.source_metadata["unavailable_fields"]
    assert "collected_at" in second.source_metadata["unavailable_fields"]
    assert second.source_metadata["first_seen_claim"] is None


def test_provider_failure_is_not_negative_and_no_match_is_not_safety() -> None:
    batch = wf.parse_snapshot(NRD)
    failure = next(o for o in batch if o.observation_type is ObservationType.FAILURE)
    assert failure.outcome is CollectionOutcome.FAILED
    assert failure.origin is DiscoveryOrigin.UNKNOWN_ORIGIN
    assert failure.canonical_entity == ""
    assert failure.source_metadata["parse_error"] == "UPSTREAM_TIMEOUT"
    assert failure.source_metadata["explicit_failure_reason"] == "UPSTREAM_TIMEOUT"
    assert failure.source_metadata["provider_failure_is_not_negative"] is True
    assert failure.source_metadata["negative_assertion"] is False
    assert not failure.is_positive_observation
    assert not failure.can_introduce_discovery
    assert failure.eligibility_reasons()

    no_match = _by_type(batch, wf.WhoisFreaksObservationType.NO_MATCH)
    assert len(no_match) == 1
    assert no_match[0].outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE
    assert no_match[0].source_record_id == "wf-nrd-000004"
    assert no_match[0].source_metadata["no_match_is_not_safety"] is True
    assert no_match[0].source_metadata["negative_assertion"] is False
    assert no_match[0].source_metadata["safety_claim"] is False
    assert no_match[0].source_metadata["query"] == "nomatch.example.com"
    assert not no_match[0].is_positive_observation
    assert not no_match[0].can_introduce_discovery
    assert "NON_SUCCESS_OUTCOME" in no_match[0].eligibility_reasons()

    future = next(o for o in _positives(batch) if o.source_record_id == "wf-nrd-000006")
    assert "FUTURE_OBSERVATION" in future.eligibility_reasons()
    assert not future.is_validated_positive_observation


def test_historical_families_are_never_current() -> None:
    whois = wf.parse_snapshot(HISTORICAL_WHOIS)[0]
    assert whois.observation_type is wf.WhoisFreaksObservationType.HISTORICAL_WHOIS
    assert whois.freshness is Freshness.HISTORICAL
    assert whois.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
    assert whois.source_metadata["freshness_basis"] == "endpoint_family"
    assert whois.source_metadata["registration_at"] == "2019-05-01T00:00:00Z"

    dns = wf.parse_snapshot(HISTORICAL_DNS)
    assert len(dns) == 2
    assert all(o.freshness is Freshness.HISTORICAL for o in dns)
    assert all(o.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION for o in dns)
    assert all(o.source_metadata["historical_dns_not_current"] is True for o in dns)
    assert all(o.source_metadata["first_seen_scope"] == "source_local" for o in dns)
    assert all(o.source_metadata["global_first_seen_claim"] is False for o in dns)
    assert dns[0].source_metadata["first_seen"] == "2024-01-01T00:00:00Z"

    certs = wf.parse_snapshot(SSL)
    expired = next(o for o in certs if o.source_record_id == "wf-ssl-000001")
    active = next(o for o in certs if o.source_record_id == "wf-ssl-000002")
    assert expired.freshness is Freshness.HISTORICAL
    assert expired.source_metadata["freshness_basis"] == "expired_certificate"
    assert active.freshness is Freshness.CURRENT


def test_registration_change_and_discovery_never_claim_maliciousness() -> None:
    whois = wf.parse_snapshot(HISTORICAL_WHOIS)[0]
    assert whois.source_metadata["registration_change_not_malicious_ownership"] is True
    assert whois.source_metadata["domain_wide_verdict"] is False
    assert whois.source_metadata["maliciousness_claim"] is False
    assert whois.source_metadata["threat_verdict"] == contracts.THREAT_VERDICT

    candidates = wf.build_nrd_candidates(wf.parse_snapshot(NRD))
    assert candidates
    assert all(candidate.threat_verdict == "NO_THREAT_VERDICT" for candidate in candidates)
    assert all(candidate.is_malicious is False for candidate in candidates)
    assert all(candidate.ownership_state == "UNKNOWN" for candidate in candidates)


def test_scope_domain_hostname_url_and_wildcard() -> None:
    live = wf.parse_snapshot(LIVE)
    domain = next(o for o in live if o.entity_type == "domain")
    url = next(o for o in live if o.entity_type == "url")
    assert domain.canonical_entity == "live.example.com"
    assert domain.source_metadata["entity_scope"] == "DOMAIN"
    assert url.canonical_entity == "https://live.example.com/login?token=REDACTED"
    assert url.canonical_hostname == "live.example.com"
    assert url.registrable_domain == "example.com"
    assert url.source_metadata["entity_scope"] == "URL"
    assert url.source_metadata["redaction_preserved"] is True
    assert "secret-value" not in url.canonical_entity
    assert "user:pass" not in url.canonical_entity
    assert not wf.build_nrd_candidates(live)

    subdomains = wf.parse_snapshot(SUBDOMAINS)
    concrete = next(o for o in subdomains if o.entity_type == "domain")
    wildcard = next(o for o in subdomains if o.entity_type == "wildcard")
    assert concrete.canonical_entity == "www.example.com"
    assert concrete.source_metadata["entity_scope"] == "DOMAIN"
    assert wildcard.canonical_entity == "*.example.com"
    assert wildcard.canonical_hostname == ""
    assert wildcard.source_metadata["entity_scope"] == "WILDCARD"
    assert "SCOPE_NOT_DOMAIN" in wildcard.eligibility_reasons()
    emitted = " ".join(o.canonical_entity for o in subdomains)
    assert "api.example.com" not in emitted
    assert not wf.build_nrd_candidates(subdomains)

    cert_url = next(o for o in wf.parse_snapshot(SSL) if o.entity_type == "url")
    assert cert_url.canonical_entity == "https://secure.example.net/checkout?session=REDACTED"
    assert "secret-value" not in cert_url.canonical_entity


def test_duplicate_and_shared_upstream_are_not_independent_corroboration() -> None:
    batch = wf.parse_snapshot(REVERSE)
    assert batch.stats.records_read == 1
    assert batch.stats.duplicates_dropped == 1
    assert len(batch) == 2
    assert {o.canonical_entity for o in batch} == {
        "reverse-one.example.com", "reverse-two.example.com"
    }
    assert all(o.source_metadata["shared_upstream_not_independent"] is True for o in batch)
    assert all(o.source_metadata["shared_infrastructure_not_common_control"] is True for o in batch)
    assert all(o.source_metadata["shared_upstream_group"] == "shared-reverse-query-1" for o in batch)
    assert wf.build_nrd_candidates(batch) == ()

    dns = wf.parse_snapshot(HISTORICAL_DNS)
    assert all(o.source_metadata["shared_upstream_not_independent"] is True for o in dns)
    assert len({o.source_record_id for o in dns}) == 2


def test_nrd_candidates_are_bounded_and_not_ground_truth_seeded() -> None:
    batch = wf.parse_snapshot(NRD)
    candidates = wf.build_nrd_candidates(batch)
    assert [c.canonical_entity for c in candidates] == [
        "brandnew.example.com", "secondnew.example.net"
    ]
    assert all(c.registrable_domain for c in candidates)
    assert all(canonical.observations for canonical in candidates)
    assert all(
        DiscoveryOrigin.INDEPENDENT_OBSERVATION in c.origins
        and DiscoveryOrigin.GROUND_TRUTH_SUPPLIED not in c.origins
        and DiscoveryOrigin.GENERATED_HYPOTHESIS not in c.origins
        for c in candidates
    )
    assert all(c.prior_sighting_entities == frozenset() for c in candidates)
    assert all(c.brand_ids == frozenset() and c.relevance_scores == {} for c in candidates)
    assert all(c.independently_observed for c in candidates)
    assert wf.build_nrd_candidates(batch, max_candidates=1)[0].canonical_entity == "brandnew.example.com"
    assert wf.build_nrd_candidates(batch, max_candidates=0) == ()
    with pytest.raises(ValueError):
        wf.build_nrd_candidates(batch, max_candidates=-1)


def test_candidates_enter_d0_d1_d2_comparison_without_seeding() -> None:
    rows = wf.to_runner_rows(wf.parse_snapshot(NRD))
    assert len(rows) == 2
    for record, candidate in rows:
        assert candidate.generated is False
        assert candidate.observed is True
        assert candidate.origin == "INDEPENDENT_OBSERVATION"
        assert candidate.provenance == "PROVIDER_REPORTED"
        assert candidate.entity_scope == "DOMAIN"
        assert candidate.brand_id is None
        assert candidate.relevance_score == 0.0
        assert runner.observation_eligible(candidate) == (True, "OBSERVATION_INTRODUCED")
        assert runner.observation_gate(candidate, record) == (True, "OBSERVATION_INTRODUCED")

    entities = [candidate.entity for _, candidate in rows]
    d0, _ = runner._mode_pool(runner.ExperimentMode.D0_GENERATION_ONLY, [c for _, c in rows])
    d1, _ = runner._mode_pool(runner.ExperimentMode.D1_OBSERVATION_ONLY, [c for _, c in rows])
    d2, _ = runner._mode_pool(runner.ExperimentMode.D2_COMBINED, [c for _, c in rows])
    assert [c.entity for c in d0] == []
    assert [c.entity for c in d1] == entities
    assert [c.entity for c in d2] == entities


def test_failure_families_have_explicit_reasons() -> None:
    batch = wf.parse_snapshot(FAILURES)
    assert len(batch) == 4
    assert all(o.observation_type is ObservationType.FAILURE for o in batch)
    reasons = {o.source_metadata["parse_error"] for o in batch}
    assert reasons == {
        "unsupported_endpoint_family", "missing_entity", "invalid_timestamp", "provider_failure"
    }
    assert all(not o.can_introduce_discovery for o in batch)
    assert all(o.source_metadata["result_kind"] == "provider_failure" for o in batch)

    invalid_name = next(
        o for o in wf.parse_snapshot(NRD)
        if o.observation_type is ObservationType.FAILURE
        and o.source_record_id == "wf-nrd-000007"
    )
    assert invalid_name.source_metadata["parse_error"] == "invalid_name"
    assert invalid_name.source_metadata["rejection_detail"] == "whitespace"
    assert not invalid_name.can_introduce_discovery


def test_no_network_or_credential_use(monkeypatch) -> None:
    source = inspect.getsource(wf)
    for forbidden in (
        "urllib.request", "requests.", "urlopen", "httpx", "os.environ",
        "getenv", "sqlite3", "boto3",
    ):
        assert forbidden not in source

    def no_socket(*args, **kwargs):
        raise AssertionError("network socket was created")

    monkeypatch.setattr(socket, "socket", no_socket)
    batch = wf.parse_snapshot(NRD)
    assert batch
    blob = json.dumps([o.to_dict() for o in batch], sort_keys=True)
    for secret in (
        "DO-NOT-RETAIN-credential-abc123",
        "Personal Name Must Not Be Retained",
        "personal-data-must-be-discarded@example.invalid",
        "+1-555-0100",
    ):
        assert secret not in blob


def test_iter_records_and_deterministic_bounded_parsing() -> None:
    expected = json.loads(NRD.read_text(encoding="utf-8"))
    assert list(wf.iter_records(NRD)) == expected
    assert len(list(wf.iter_records(NRD, limit=2))) == 2
    assert list(wf.iter_records(NRD, limit=0)) == []
    with pytest.raises(ValueError):
        list(wf.iter_records(NRD, limit=-1))
    first = [o.to_dict() for o in wf.parse_snapshot(NRD)]
    assert first == [o.to_dict() for o in wf.parse_snapshot(NRD)]

    oversized = FIXTURES / "oversized_whoisfreaks.json"
    try:
        oversized.write_bytes(b" " * (4 * 1024 * 1024 + 1))
        with pytest.raises(SnapshotLimitError):
            wf.parse_snapshot(oversized)
    finally:
        oversized.unlink(missing_ok=True)


def test_replay_metrics_artifact_is_measured_and_explicit() -> None:
    artifact = json.loads(METRICS.read_text(encoding="utf-8"))
    assert artifact == wf.build_replay_metrics(FIXTURES)
    assert artifact["checkpoint"] == "DIE-05B"
    assert artifact["result_kind"] == "synthetic_controlled"
    assert artifact["classification"] == "SYNTHETIC_CONTROLLED_REPLAY"
    assert artifact["synthetic"] is True
    assert artifact["empirical_status"] == "NOT_CLAIMED"
    assert artifact["offline"] is True
    assert artifact["live_api_calls"] == 0
    assert artifact["credits_used"] == 0
    assert artifact["credentials_loaded"] is False
    assert artifact["database_access"] is False
    assert artifact["production_integration"] is False
    assert artifact["contract_policy_version"] == contracts.POLICY_VERSION
    assert artifact["fixture_count"] == 8
    assert set(artifact["fixtures"]) == {path.name for path in FIXTURES.glob("*.json")}
    for fixture in artifact["fixtures"].values():
        assert len(fixture["sha256"]) == 64
        assert fixture["source_records"] > 0
        assert fixture["source_fields_supplied"] > 0
        assert fixture["observation_fields_emitted"] > 0
    assert artifact["candidate_totals"]["candidates_emitted"] == 2
    assert artifact["candidate_totals"]["nrd_eligible_observations"] == 2
    assert artifact["candidate_totals"]["ground_truth_seeded"] is False
