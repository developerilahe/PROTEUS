"""Offline tests for opt-in verification inside discovery pipeline."""

import csv
import io
import json

import pytest

from core.discovery import pipeline
from core.discovery.verification import VerificationResult


def _fake_verification(domain, *, online, check_website, timeout):
    assert online is True
    assert timeout > 0
    return VerificationResult(
        domain=domain,
        dns_active=True,
        website_reachable=False if check_website else None,
        ip_addresses=("93.184.215.14",),
        source="LIVE PUBLIC CHECK",
    )


def test_offline_default_never_calls_verifier(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Live verifier must not run in offline mode")

    monkeypatch.setattr(pipeline, "verify_domain", forbidden)
    records = pipeline.run_discovery("pashabank.az", max_candidates=5)
    assert records
    assert all(r.status.website_reachable is None for r in records)


def test_opt_in_verification_updates_status(monkeypatch):
    monkeypatch.setattr(pipeline, "verify_domain", _fake_verification)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=5,
        verify_online=True, max_verify_results=2,
    )
    assert len(records) == 5
    for record in records[:2]:
        assert record.status.active_dns is True
        assert record.status.website_reachable is False
        assert "DNS_ACTIVE" in record.status.labels
        assert "WEBSITE_UNREACHABLE" in record.status.labels
        assert record.status.evidence_source == "LIVE PUBLIC CHECK"
        assert record.status.registered is None
    for record in records[2:]:
        assert record.status.website_reachable is None


def test_verification_has_hard_cap_of_eight(monkeypatch):
    calls = []

    def counting(domain, **kwargs):
        calls.append(domain)
        return _fake_verification(domain, **kwargs)

    monkeypatch.setattr(pipeline, "verify_domain", counting)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=20,
        verify_online=True, max_verify_results=1000,
    )
    assert len(records) >= 8
    assert len(calls) == 8
    assert calls == [r.domain for r in records[:8]]


def test_disable_website_verification(monkeypatch):
    monkeypatch.setattr(pipeline, "verify_domain", _fake_verification)
    records = pipeline.run_discovery(
        "pashabank.az", max_candidates=2,
        verify_online=True, verify_website=False,
    )
    assert all(r.status.active_dns is True for r in records)
    assert all(r.status.website_reachable is None for r in records)


def test_verification_keeps_history_and_exports(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "verify_domain", _fake_verification)
    path = tmp_path / "history.json"
    first = pipeline.run_discovery(
        "pashabank.az", max_candidates=3,
        verify_online=True, max_verify_results=1, history_path=path,
    )
    assert path.exists()
    assert all(r.history_state == "NEW" for r in first)
    second = pipeline.run_discovery(
        "pashabank.az", max_candidates=3,
        verify_online=True, max_verify_results=1, history_path=path,
    )
    assert all(r.history_state == "PREVIOUSLY_SEEN" for r in second)
    payload = json.loads(pipeline.export_discovery_json(second, official_domain="pashabank.az"))
    assert any(r["status"]["evidence_source"] == "LIVE PUBLIC CHECK" for r in payload["records"])
    rows = list(csv.DictReader(io.StringIO(pipeline.export_discovery_csv(second))))
    assert any(r["website_reachable"] == "False" for r in rows)


def test_invalid_verification_configuration():
    with pytest.raises(ValueError):
        pipeline.run_discovery("pashabank.az", max_verify_results=-1)
    with pytest.raises(ValueError):
        pipeline.run_discovery("pashabank.az", verification_timeout=0)
