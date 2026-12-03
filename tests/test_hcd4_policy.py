from unittest.mock import Mock
import urllib.error
import pytest

from experiments.hcd.hcd4 import HCD4Acquisition, LIMITS
from experiments.hcd.authenticated import AuthLedger, ProviderBlocked, ProviderFailure, fetch


def test_hcd4_failure_consumes_durable_provider_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("DNSNIFFER_API_KEY","offline-test")
    opener = Mock()
    opener.open.side_effect = urllib.error.URLError("offline")
    monkeypatch.setattr("urllib.request.build_opener",lambda *_:opener)
    a = HCD4Acquisition(tmp_path / "data", tmp_path / "public.json")
    a.ledger.provider_limits["DNSniffer"] = 1
    with pytest.raises(ProviderFailure):
        a.request("dnsniffer.domains",params={"q":"example","limit":"1000"})
    assert a.ledger.attempted == 1
    with pytest.raises(ProviderBlocked):
        a.request("dnsniffer.domains",params={"q":"other","limit":"1000"})
    opener.open.assert_called_once()
    restored = HCD4Acquisition(tmp_path / "data", tmp_path / "public.json")
    assert restored.ledger.attempted == 1


def test_hcd4_credit_cap_does_not_change_hcd3_default():
    assert AuthLedger().whoisfreaks_credit_limit == 50
    assert LIMITS["WhoisFreaks"] == 50


def test_passive_dns_endpoint_rejects_path_injection(monkeypatch):
    monkeypatch.setenv("DNSNIFFER_API_KEY","offline-test")
    opener=Mock()
    monkeypatch.setattr("urllib.request.build_opener",lambda *_:opener)
    with pytest.raises(ProviderBlocked):
        fetch("dnsniffer.dns",AuthLedger(),path_suffix="../scan?url=example.com")
    opener.open.assert_not_called()


def test_prioritized_funnel_does_not_promote_provider_to_independent():
    from experiments.hcd.registry import HCDBrandCandidate, Attribution
    from experiments.hcd.mail import funnel
    a=Attribution("OTX","THREAT_INDICATOR","ref",None,"2026-12-02","M4",
                  "score=0.8","ref","RESEARCH_ONLY","UNKNOWN")
    r=funnel(HCDBrandCandidate("example","example.test","example.test",[a]))
    assert r["states"]["provider_threat_association"]
    assert not r["states"]["independent_corroboration"]
    assert not r["states"]["human_reviewed"]
