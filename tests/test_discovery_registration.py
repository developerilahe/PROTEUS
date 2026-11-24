"""Offline tests of opt-in authoritative RDAP registration lookup."""
import json

import pytest

from core.discovery.registration import BOOTSTRAP_URL, verify_registration


def _response(domain="example.az", rdap_status=200, payload=None):
    bootstrap = {"services": [[ ["az"], ["https://rdap.registry.example/rdap/"] ]]}
    result = payload if payload is not None else {
        "objectClassName": "domain", "ldhName": domain,
    }
    calls = []

    def fetcher(url, timeout):
        calls.append(url)
        if url == BOOTSTRAP_URL:
            return 200, json.dumps(bootstrap).encode()
        assert url == f"https://rdap.registry.example/rdap/domain/{domain}"
        return rdap_status, json.dumps(result).encode()
    return fetcher, calls


def test_offline_never_calls_fetcher():
    def forbidden(*args):
        raise AssertionError("Network should be disabled")
    result = verify_registration("example.az", fetcher=forbidden)
    assert result.registered is None
    assert result.source == "NOT CHECKED"


def test_registered_domain():
    fetcher, calls = _response()
    result = verify_registration("example.az", online=True, fetcher=fetcher)
    assert result.registered is True
    assert len(calls) == 2


def test_authoritative_404_is_unregistered():
    fetcher, _ = _response(rdap_status=404)
    result = verify_registration("example.az", online=True, fetcher=fetcher)
    assert result.registered is False


def test_unsupported_tld_remains_unknown():
    fetcher, calls = _response()
    result = verify_registration("example.unknown", online=True, fetcher=fetcher)
    assert result.registered is None
    assert len(calls) == 1


def test_malformed_domain_object_is_unknown():
    fetcher, _ = _response(payload={"objectClassName": "entity", "ldhName": "example.az"})
    assert verify_registration("example.az", online=True, fetcher=fetcher).registered is None


def test_domain_mismatch_is_unknown():
    fetcher, _ = _response(payload={"objectClassName": "domain", "ldhName": "other.az"})
    assert verify_registration("example.az", online=True, fetcher=fetcher).registered is None


def test_network_error_is_unknown():
    def failed(*args):
        raise OSError("timed out")
    result = verify_registration("example.az", online=True, fetcher=failed)
    assert result.registered is None


def test_subdomain_looks_up_registrable():
    fetcher, calls = _response()
    result = verify_registration("login.example.az", online=True, fetcher=fetcher)
    assert result.domain == "example.az"
    assert calls[-1].endswith("/domain/example.az")


def test_invalid_domain_and_timeout():
    with pytest.raises(ValueError):
        verify_registration("")
    with pytest.raises(ValueError):
        verify_registration("example.az", timeout=0)


def test_unicode_domain_is_normalized():
    fetcher, _ = _response(domain="xn--e1afmkfd.xn--p1ai")
    # The fixture bootstrap supports only az; a Russian IDN TLD is unknown.
    result = verify_registration("пример.рф", online=True, fetcher=fetcher)
    assert result.registered is None
