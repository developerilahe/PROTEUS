"""Exact offline tests for the DIE-05B-R DNSniffer replay adapter."""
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
from experiments.discovery.adapters import dnsniffer as dn
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)


def ct_row(name, **overrides):
    row = {
        "fqdn": name, "common_name": name.split(".", 1)[-1],
        "domain": name.split(".", 1)[-1], "tld": name.rsplit(".", 1)[-1],
        "depth": 1, "cert_issuer": "Test CA",
        "first_seen": "2026-11-20T00:00:00Z", "last_seen": "2026-11-28T00:00:00Z",
    }
    row.update(overrides)
    return row


def write_response(directory, name, endpoint, data, *, params=None, brand_id="b1", error=None,
                   collection_time="2026-11-29T00:00:00Z"):
    body = {"data": data, "meta": {"count": len(data), "has_more": False, "next_cursor": None}}
    if error is not None:
        body["error"] = error
    envelope = {
        "fixture": name, "endpoint": endpoint, "params": params or {"q": "brand"},
        "page": 1, "status_code": 200, "collection_time": collection_time,
        "request_id": "dns-0001", "brand_id": brand_id,
        "body_sha256": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest(),
        "body": body,
    }
    path = directory / name
    path.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")
    return path


@pytest.fixture()
def responses(tmp_path):
    write_response(tmp_path, "01_ct.json", "subdomains_search", [
        ct_row("login.brand-example.com"), ct_row("secure.brand-example.com"),
        ct_row("bad host.example.com"), ct_row("*.brand-example.com"),
    ], params={"q": "brand-example"})
    write_response(tmp_path, "02_domains.json", "domains", [
        {"name": "brand-example.com", "tld": "com",
         "cert_last_seen": "2026-11-27T00:00:00Z"},
    ], params={"q": "brand-example"}, brand_id="b2")
    write_response(tmp_path, "03_empty.json", "subdomains_search", [],
                   params={"q": "nomatchbrand"})
    write_response(tmp_path, "04_history.json", "dns_history", {
        "domain": "brand-example.com",
        "intervals": [
            {"type": "A", "value": "192.0.2.1", "first_seen": "2024-01-01T00:00:00Z",
             "last_seen": "2024-06-01T00:00:00Z", "current": False},
        ],
    }, params={"domain": "brand-example.com"})
    return tmp_path


def test_identity_scope_timestamps_and_provenance(responses):
    batch = dn.parse_responses(responses)
    first = next(o for o in batch if o.canonical_entity == "login.brand-example.com")
    assert first.source_id == "dnsniffer"
    assert first.original_entity == first.canonical_entity == first.canonical_hostname == "login.brand-example.com"
    assert first.registrable_domain == "brand-example.com"
    assert first.entity_type == "domain"
    assert first.source_record_id.startswith("dnsniffer:")
    assert first.observed_at == "2026-11-20T00:00:00Z"
    assert first.collected_at == "2026-11-29T00:00:00Z"
    assert first.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    assert first.provenance is Provenance.PROVIDER_REPORTED
    assert first.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert first.freshness is Freshness.CURRENT
    assert first.license_ref == dn.LICENSE_REF
    assert first.is_positive_observation
    metadata = first.source_metadata
    assert metadata["endpoint_family"] == "SUBDOMAIN_CT"
    assert metadata["brand_id_from_query"] == "b1"
    assert metadata["source_record_id_derived"] is True
    assert metadata["source_record_id_supplied"] is False
    assert metadata["identity_validation"] == "VALID"
    assert metadata["threat_verdict"] == contracts.THREAT_VERDICT
    assert metadata["maliciousness_claim"] is False
    assert metadata["ownership_state"] == "UNKNOWN"
    assert metadata["active_scanning_performed"] is False
    assert metadata["observed_at_from_response"] is True
    assert "api_key" not in json.dumps(metadata)


def test_no_match_is_not_safety_and_failure_is_not_negative(responses):
    batch = dn.parse_responses(responses)
    no_match = [o for o in batch if o.canonical_entity == ""
                and o.outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE]
    assert no_match
    assert no_match[0].source_metadata["no_match_is_not_safety"] is True
    assert no_match[0].source_metadata["negative_assertion"] is False
    assert not no_match[0].can_introduce_discovery

    failures = [o for o in batch if o.observation_type is ObservationType.FAILURE]
    reasons = {o.source_metadata["parse_error"] for o in failures}
    assert "invalid_name" in reasons
    assert all(o.outcome is CollectionOutcome.FAILED for o in failures)
    assert all(o.source_metadata["provider_failure_is_not_negative"] is True for o in failures)
    assert all(not o.can_introduce_discovery for o in failures)


def test_historical_dns_is_never_current(responses):
    batch = dn.parse_responses(responses)
    history = [o for o in batch if o.observation_type is dn.DnsnifferObservationType.DNS_HISTORY]
    assert history
    assert all(o.freshness is Freshness.HISTORICAL for o in history)
    assert all(o.origin is DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION for o in history)
    assert all(o.source_metadata["historical_dns_not_current"] is True for o in history)


def test_candidates_are_bounded_and_unseeded(responses):
    batch = dn.parse_responses(responses)
    candidates = dn.build_candidates(batch)
    assert candidates
    assert all(canonical.threat_verdict == "NO_THREAT_VERDICT" for canonical in candidates)
    assert all(canonical.is_malicious is False for canonical in candidates)
    assert all(canonical.ownership_state == "UNKNOWN" for canonical in candidates)
    assert all(DiscoveryOrigin.GROUND_TRUTH_SUPPLIED not in canonical.origins for canonical in candidates)
    assert all(DiscoveryOrigin.GENERATED_HYPOTHESIS not in canonical.origins for canonical in candidates)
    assert all(canonical.prior_sighting_entities == frozenset() for canonical in candidates)
    assert dn.build_candidates(batch, max_candidates=0) == ()
    with pytest.raises(ValueError):
        dn.build_candidates(batch, max_candidates=-1)


def test_runner_rows_are_eligible_without_seeding(responses):
    batch = dn.parse_responses(responses)
    rows = dn.to_runner_rows(batch, relevance={"login.brand-example.com": 0.9})
    assert rows
    for record, candidate in rows:
        assert candidate.generated is False and candidate.observed is True
        assert candidate.origin in ("INDEPENDENT_OBSERVATION", "HISTORICAL_INDEPENDENT_OBSERVATION")
        assert candidate.provenance == "PROVIDER_REPORTED"
        assert candidate.entity_scope == "DOMAIN"
        assert candidate.ownership_state == "UNKNOWN"
        assert runner.observation_eligible(candidate) == (True, "OBSERVATION_INTRODUCED")
        assert runner.observation_gate(candidate, record) == (True, "OBSERVATION_INTRODUCED")
    scored = [candidate for _, candidate in rows if candidate.entity == "login.brand-example.com"]
    assert scored and scored[0].relevance_score == 0.9


def test_deterministic_bounded_parsing_and_replay_metrics(responses):
    first = [o.to_dict() for o in dn.parse_responses(responses)]
    assert first == [o.to_dict() for o in dn.parse_responses(responses)]
    assert list(dn.iter_response_files(responses))
    metrics = dn.build_replay_metrics(responses)
    assert metrics["checkpoint"] == "DIE-05B-R"
    assert metrics["classification"] == "SYNTHETIC_CONTROLLED_REPLAY"
    assert metrics["live_api_calls"] == 0 and metrics["requests_consumed"] == 0
    assert metrics["credentials_loaded"] is False and metrics["production_integration"] is False
    assert metrics["ground_truth_seeded"] is False and metrics["generated_seeded"] is False
    assert metrics["records_read"] > 0 and metrics["observations_emitted"] > 0


def test_oversized_response_file_is_skipped(tmp_path):
    write_response(tmp_path, "01_ok.json", "domains", [
        {"name": "ok.example.com", "cert_last_seen": "2026-11-28T00:00:00Z"},
    ])
    (tmp_path / "02_big.json").write_bytes(b" " * (dn.MAX_RESPONSE_BYTES + 1))
    names = [e.get("fixture") for e in dn.iter_response_files(tmp_path)]
    assert names == ["01_ok.json"]


def test_no_network_or_credential_use(monkeypatch, responses):
    source = inspect.getsource(dn)
    for forbidden in ("urllib.request", "requests.", "urlopen", "httpx", "os.environ",
                      "getenv", "sqlite3", "boto3", "urlretrieve"):
        assert forbidden not in source

    def no_socket(*args, **kwargs):
        raise AssertionError("network socket was created")

    monkeypatch.setattr(socket, "socket", no_socket)
    batch = dn.parse_responses(responses)
    blob = json.dumps([o.to_dict() for o in batch], sort_keys=True)
    for secret in ("DO-NOT-RETAIN-credential", "dnsniffer-test-secret"):
        assert secret not in blob
