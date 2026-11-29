"""Offline tests for the DIE-05B-R WhoisJSON -> DIE-03 evidence adapter."""
from __future__ import annotations

import json

from experiments.discovery.adapters import whoisjson as adapter
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)
from experiments.providers.whoisjson.replay import run_replay


def envelopes():
    """Sanitized provider envelopes in the shape the adapter consumes."""
    return [result.as_dict() for result in run_replay().results]


def test_transform_maps_whois_to_provider_reported_web_observation():
    envelope = envelopes()[0]
    obs = adapter.transform_record(envelope, 0)
    assert obs.source_id == "whoisjson"
    assert obs.observation_type is ObservationType.WEB_OBSERVATION
    assert obs.canonical_entity == "example.com"
    assert obs.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    assert obs.provenance is Provenance.PROVIDER_REPORTED
    assert obs.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert obs.freshness is Freshness.CURRENT
    assert obs.source_metadata["registration_at"] == "1995-08-14T04:00:00Z"
    assert obs.source_metadata["registration_time_source"] == "source_supplied"
    assert not obs.eligibility_reasons()
    assert "contacts" not in json.dumps(obs.source_metadata)


def test_no_match_and_dns_error_are_not_safety_assertions():
    records = envelopes()
    no_match = adapter.transform_record(records[1], 1)
    nxdomain = adapter.transform_record(records[3], 3)
    for obs in (no_match, nxdomain):
        assert obs.observation_type is adapter.WhoisJsonObservationType.NO_MATCH
        assert obs.outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE
        assert obs.origin is DiscoveryOrigin.UNKNOWN_ORIGIN
        assert obs.freshness is Freshness.UNKNOWN
        assert not obs.can_introduce_discovery
        assert obs.source_metadata["no_match_is_not_safety"] is True
        assert obs.source_metadata["negative_assertion"] is False
        assert obs.source_metadata["safety_claim"] is False
    assert nxdomain.source_metadata["dns_status"] == "NXDOMAIN"


def test_dns_lookup_preserves_record_types_and_does_not_supply_registration_time():
    dns = adapter.transform_record(envelopes()[2], 2)
    assert dns.observation_type is ObservationType.WEB_OBSERVATION
    meta = dns.source_metadata
    assert meta["registration_time_source"] == "not_supplied"
    assert meta["registration_at"] is None
    assert meta["dns_status"] is None
    fields = meta["source_metadata"]
    assert fields["A"] == ["93.184.215.14"]
    assert fields["SOA"]["serial"] == 2024081401
    assert fields["ttl"] == {"A": 3600}


def test_expired_certificate_is_historical_not_current():
    ssl = adapter.transform_record(envelopes()[5], 5)
    assert ssl.observation_type is ObservationType.CERTIFICATE
    assert ssl.freshness is Freshness.HISTORICAL
    assert ssl.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
    assert ssl.source_metadata["historical_certificate_not_current"] is True
    assert ssl.source_metadata["certificate_not_after"] == "2021-01-01T00:00:00Z"
    assert ssl.source_metadata["certificate_valid"] is False
    assert ssl.source_metadata["certificate_serial"] == "deadbeef"
    assert ssl.is_historical is True
    assert adapter.build_candidates([ssl]) == ()  # never a current-evidence candidate


def test_current_certificate_carries_chain_fingerprint_and_san():
    ssl = adapter.transform_record(envelopes()[4], 4)
    assert ssl.freshness is Freshness.CURRENT
    assert ssl.source_metadata["certificate_valid"] is True
    assert ssl.source_metadata["san"] == ["www.example.com", "example.com"]
    assert ssl.source_metadata["result_kind"] == "VALUE"


def test_failure_is_not_a_negative_and_cannot_introduce_discovery():
    broken = {"endpoint": "whois", "validated": None}
    obs = adapter.transform_record(broken, 0)
    assert obs.observation_type is ObservationType.FAILURE
    assert obs.outcome is CollectionOutcome.FAILED
    assert not obs.can_introduce_discovery
    assert obs.source_metadata["provider_failure_is_not_negative"] is True


def test_personal_fields_and_credentials_are_discarded_before_mapping():
    envelope = dict(envelopes()[0])
    validated = dict(envelope["validated"])
    fields = dict(validated["fields"])
    fields["contacts"] = {"owner": [{"email": "private@example.invalid"}]}
    fields["api_key"] = "SHOULD-NOT-BE-STORED"
    validated["fields"] = fields
    envelope["validated"] = validated
    obs = adapter.transform_record(envelope, 0)
    blob = json.dumps(obs.to_dict())
    assert "private@example.invalid" not in blob
    assert "SHOULD-NOT-BE-STORED" not in blob
    assert obs.source_metadata["personal_whois_fields_discarded"] >= 1
    assert obs.source_metadata["credentials_ignored"] >= 1


def test_parse_records_dedups_and_accounts_and_builds_eligible_candidates():
    batch = adapter.parse_records(envelopes())
    assert batch.stats.records_read == len(envelopes())
    assert batch.stats.duplicates_dropped == 1  # cache/dedup repeat in the replay
    positives = [o for o in batch if o.is_positive_observation]
    assert all(not o.eligibility_reasons() for o in positives)
    candidates = adapter.build_candidates(batch)
    assert {c.canonical_entity for c in candidates} == {"example.com"}
    assert all(c.threat_verdict == "NO_THREAT_VERDICT" for c in candidates)
    assert all(not c.is_malicious for c in candidates)


def test_adapter_metrics_are_sanitized_and_experimental():
    metrics = adapter.build_adapter_metrics(envelopes())
    assert metrics["classification"] == "REAL_PROVIDER_EVALUATION"
    assert metrics["threat_verdict"] == "NO_THREAT_VERDICT"
    assert metrics["production_integration"] is False
    assert metrics["records_read"] == len(envelopes())
    assert metrics["no_match_or_error_results"] == 2
    assert metrics["historical_observations"] == 1
    assert metrics["positive_observations"] >= 3
