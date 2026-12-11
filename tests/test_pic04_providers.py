"""PIC-04 provider-contract regression tests (offline fixtures only)."""
from __future__ import annotations

import socket

import pytest

from core.providers.ipinfo import MalformedResponse, validate_lite_payload
from core.providers.whoisjson import (
    AdapterCapability, SchemaValidationError, evidence_from_observation,
    merge_registration, validate_response,
)
from evaluation.pic04_providers import failure_isolation, integration_flow, probes

COLLECTED = "2026-12-01T00:00:00Z"


def test_all_pic04_probes_pass():
    result = probes()
    failed = {k: v for k, v in result["probes"].items() if not v["invariant_holds"]}
    assert failed == {}, failed


def test_subject_mismatch_is_rejected():
    with pytest.raises(SchemaValidationError) as exc:
        validate_response("whois", {"name": "victim.com", "registered": True},
                          collection_time=COLLECTED, query_domain="attacker.com")
    assert "SUBJECT_MISMATCH" in exc.value.reasons


def test_subject_match_variants_accepted():
    for name, query in [("EXAMPLE.com.", "example.com"), ("example.com", "Example.COM")]:
        obs = validate_response("whois", {"name": name, "registered": True},
                                collection_time=COLLECTED, query_domain=query)
        assert obs.entity == "example.com"
    # No explicit entity in payload: query identity is used (no mismatch possible).
    obs = validate_response("whois", {"registered": True},
                            collection_time=COLLECTED, query_domain="q.example.com")
    assert obs.entity == "q.example.com"


def test_timestamp_fields_stored_normalized():
    obs = validate_response(
        "whois", {"name": "a.com", "created": "2019-04-02 00:00:00",
                  "expires": "2030-01-01T05:00:00+05:00"},
        collection_time=COLLECTED, query_domain="a.com")
    assert obs.fields["created"] == "2019-04-02T00:00:00Z"
    assert obs.fields["expires"] == "2030-01-01T00:00:00Z"


def test_merge_same_instant_no_false_conflict():
    ev = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois",
        validate_response("whois", {"name": "a.com", "created": "2019-04-02 00:00:00",
                                    "registrar": {"name": "R"}},
                          collection_time=COLLECTED, query_domain="a.com"))
    merged = merge_registration({"registration_date": "2019-04-02T00:00:00Z"}, ev)
    assert merged.conflicts == ()
    assert merged.provider_only["registrar"] == "R"


def test_merge_real_conflict_preserved_native_wins():
    ev = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois",
        validate_response("whois", {"name": "a.com", "created": "2021-06-15T00:00:00Z"},
                          collection_time=COLLECTED, query_domain="a.com"))
    merged = merge_registration({"registration_date": "2019-04-02T00:00:00Z"}, ev)
    assert len(merged.conflicts) == 1
    assert merged.provider_only.get("registration_date") is None


def test_ipinfo_mismatch_and_empty_rejected():
    with pytest.raises(MalformedResponse):
        validate_lite_payload({"ip": "198.51.100.9"}, expected_ip="203.0.113.9",
                              collected_at=COLLECTED)
    with pytest.raises(MalformedResponse):
        validate_lite_payload({}, expected_ip="203.0.113.9", collected_at=COLLECTED)


def test_failure_isolation_and_integration_flow():
    iso = failure_isolation()
    assert iso["dns_observation_retained"] is True
    assert iso["rdap_observation_retained"] is True
    assert iso["certificate_failure_distinct"] is True
    assert iso["assessment_eligible_despite_cert_failure"] is True
    assert iso["schema_preserves_provider_and_timestamps"] is True
    assert integration_flow()["passed"] is True


def test_pic04_probes_make_no_network_calls(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network attempted in PIC-04 probes")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    assert probes()["passed"] == probes()["total"]
