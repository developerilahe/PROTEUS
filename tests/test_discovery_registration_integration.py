"""Offline tests for opt-in RDAP verification in the discovery pipeline."""

import csv
import io
import json
from dataclasses import replace

import pytest

from core.discovery import pipeline
from core.discovery.registration import RegistrationResult
from core.discovery.verification import VerificationResult


def _registered(domain, *, online, timeout):
    assert online is True
    assert timeout > 0
    return RegistrationResult(
        domain=domain,
        registered=True,
        source="AUTHORITATIVE RDAP",
        reason="Domain object returned",
    )


def _dns(domain, *, online, check_website, timeout):
    assert online is True
    return VerificationResult(
        domain=domain,
        dns_active=True,
        website_reachable=False if check_website else None,
        ip_addresses=("93.184.215.14",),
        source="LIVE PUBLIC CHECK",
    )


def test_default_offline_never_calls_rdap(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("RDAP called without explicit opt-in")

    monkeypatch.setattr(pipeline, "verify_registration", forbidden)
    records = pipeline.run_discovery("pashabank.az", max_candidates=3)
    assert records
    assert all(r.status.registered is None for r in records)


def test_rdap_only_updates_registration(monkeypatch):
    monkeypatch.setattr(pipeline, "verify_registration", _registered)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=4,
        verify_registration_online=True, max_verify_results=2,
    )
    assert len(records) == 4
    for item in records[:2]:
        assert item.status.registered is True
        assert item.status.active_dns is None
        assert item.status.website_reachable is None
        assert "REGISTERED" in item.status.labels
        assert item.status.evidence_source == "AUTHORITATIVE RDAP"
    for item in records[2:]:
        assert item.status.registered is None


def test_combines_rdap_and_dns_without_erasing_evidence(monkeypatch):
    monkeypatch.setattr(pipeline, "verify_registration", _registered)
    monkeypatch.setattr(pipeline, "verify_domain", _dns)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=2,
        verify_online=True, verify_registration_online=True,
    )
    assert records
    assert all(r.status.registered is True for r in records)
    assert all(r.status.active_dns is True for r in records)
    assert all(r.status.website_reachable is False for r in records)
    assert all("LIVE PUBLIC CHECK" in r.status.evidence_source for r in records)
    assert all("AUTHORITATIVE RDAP" in r.status.evidence_source for r in records)


def test_rdap_unknown_remains_unknown(monkeypatch):
    def unknown(domain, *, online, timeout):
        return RegistrationResult(domain, None, "IANA RDAP BOOTSTRAP", "Unsupported TLD")

    monkeypatch.setattr(pipeline, "verify_registration", unknown)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=2,
        verify_registration_online=True,
    )
    assert all(r.status.registered is None for r in records)
    assert all("UNREGISTERED" not in r.status.labels for r in records)


def test_rdap_is_capped_to_eight_domains(monkeypatch):
    calls = []

    def counting(domain, *, online, timeout):
        calls.append(domain)
        return _registered(domain, online=online, timeout=timeout)

    monkeypatch.setattr(pipeline, "verify_registration", counting)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=30,
        verify_registration_online=True, max_verify_results=1000,
    )
    assert len(records) >= 9
    assert len(calls) <= 8
    assert all(r.status.registered is None for r in records[8:])


def test_rdap_uses_cache_for_shared_registrable_domain(monkeypatch):
    calls = []

    def counting(domain, *, online, timeout):
        calls.append(domain)
        return _registered(domain, online=online, timeout=timeout)

    monkeypatch.setattr(pipeline, "verify_registration", counting)
    # A controlled candidate stream with two different hostnames under one parent.
    original_generate = pipeline.generate

    def fake_generate(*args, **kwargs):
        base = original_generate(*args, **kwargs)
        a = replace(base[0], domain="login.example-login.xyz", ascii_form="login.example-login.xyz", registrable="example-login.xyz")
        b = replace(base[0], domain="verify.example-login.xyz", ascii_form="verify.example-login.xyz", registrable="example-login.xyz")
        return [a, b]

    monkeypatch.setattr(pipeline, "generate", fake_generate)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=2,
        verify_registration_online=True,
    )
    assert len(records) == 2
    assert calls == ["example-login.xyz"]
    assert all(r.status.registered is True for r in records)


def test_rdap_results_preserved_in_csv_and_json(monkeypatch):
    monkeypatch.setattr(pipeline, "verify_registration", _registered)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=2,
        verify_registration_online=True,
    )
    rows = list(csv.DictReader(io.StringIO(pipeline.export_discovery_csv(records))))
    assert all(row["registered"] == "True" for row in rows)
    data = json.loads(pipeline.export_discovery_json(records, official_domain="pashabank.az"))
    assert all(item["status"]["registered"] is True for item in data["records"])


def test_invalid_verification_cap_still_rejected():
    with pytest.raises(ValueError):
        pipeline.run_discovery("pashabank.az", max_verify_results=-1)
