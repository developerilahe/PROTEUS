"""Offline regression tests for bounded provider recovery; no real credentials."""
import io
import json
import socket
import urllib.error
from unittest.mock import Mock

import pytest

from experiments.hcd.authenticated import AuthLedger, ProviderBlocked, ProviderFailure, fetch


@pytest.fixture
def opener(monkeypatch):
    value = Mock()
    monkeypatch.setattr("urllib.request.build_opener", lambda *_: value)
    monkeypatch.setenv("PULSEDIVE_API_KEY", "test-private-value")
    monkeypatch.setenv("WHOISJSON_API_KEY", "test-private-value")
    return value


def test_429_records_sanitized_evidence_and_blocks_retry(opener):
    opener.open.side_effect = urllib.error.HTTPError(
        "https://pulsedive.com", 429, "limited", {"Retry-After": "120"},
        io.BytesIO(b'{"error":"quota for test-private-value"}'),
    )
    ledger = AuthLedger()
    with pytest.raises(ProviderFailure, match="http_429"):
        fetch("pulsedive.explore", ledger)
    assert ledger.attempted == 1
    assert ledger.bytes_transferred > 0
    assert ledger.entries[0].response_headers["retry-after"] == "120"
    assert "test-private-value" not in json.dumps(ledger.as_dict())
    assert "test-private-value" not in ledger.entries[0].url
    with pytest.raises(ProviderBlocked, match="circuit"):
        fetch("pulsedive.explore", ledger)
    assert opener.open.call_count == 1


def test_dns_failure_is_not_entitlement_failure(opener):
    opener.open.side_effect = urllib.error.URLError(socket.gaierror("unknown host"))
    ledger = AuthLedger()
    with pytest.raises(ProviderFailure, match="dns_resolution_failed"):
        fetch("whoisjson.whois", ledger)
    assert ledger.attempted == 1
    assert not ledger.blocked_until


def test_provider_cap_prevents_network(opener):
    ledger = AuthLedger(provider_limits={"WhoisJSON": 0})
    with pytest.raises(ProviderBlocked, match="provider request ceiling"):
        fetch("whoisjson.whois", ledger)
    opener.open.assert_not_called()


def test_invalid_json_is_failure_in_ledger(opener):
    from unittest.mock import MagicMock
    response = MagicMock()
    response.__enter__.return_value = response
    response.status = 200
    response.headers = {"Remaining-Requests": "999"}
    response.read.return_value = b"not json"
    opener.open.return_value = response
    ledger = AuthLedger()
    with pytest.raises(ProviderFailure, match="invalid_json"):
        fetch("whoisjson.whois", ledger)
    assert ledger.successful == 0
    assert ledger.entries[0].response_headers == {"remaining-requests": "999"}


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failure_is_counted_once(opener, status):
    opener.open.side_effect = urllib.error.HTTPError(
        "https://whoisjson.com", status, "denied", {},
        io.BytesIO(b'{"message":"access denied"}'),
    )
    ledger = AuthLedger()
    with pytest.raises(ProviderFailure):
        fetch("whoisjson.whois", ledger)
    assert ledger.entries[0].error_message == "access denied"
    with pytest.raises(ProviderBlocked):
        fetch("whoisjson.whois", ledger)
    assert ledger.attempted == 1


def test_whoisfreaks_preserves_half_verified_free_balance(opener, monkeypatch):
    monkeypatch.setenv("WHOISFREAKS_API_KEY", "test-private-value")
    ledger = AuthLedger(verified_free_credits={"WhoisFreaks": 9})
    with pytest.raises(ProviderBlocked, match="reserve"):
        fetch("whoisfreaks.reverse", ledger)
    opener.open.assert_not_called()
