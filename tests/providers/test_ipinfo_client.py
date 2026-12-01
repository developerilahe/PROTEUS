"""Offline-only tests for the bounded experimental IPinfo Lite client.

No test may open a socket, consume a credential, read DB credentials or send a
request to api.ipinfo.io. Live network is actively forbidden with monkeypatch.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from experiments.providers.ipinfo import ATTRIBUTION_NOTE, LICENSE_REF
from experiments.providers.ipinfo.client import (
    BudgetExceeded,
    CredentialError,
    HttpTransport,
    InvalidAddress,
    IpinfoClient,
    LiveTransportDisabled,
    MalformedResponse,
    Secret,
    TransportResponse,
    load_api_key,
    sanitize_text,
    validate_lite_payload,
    validate_public_ip,
)
from experiments.providers.ipinfo.replay import (
    ReplayTransport,
    run_replay,
    sanitize_replay_payload,
)

KEY = "ipinfo-test-secret-DO-NOT-PRINT-1234"
OWNER = "owner-approved-test"
FROZEN_CLOCK = 1_000_000.0
LITE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
}


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("live urlopen was called")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)


def response(payload, *, status: int = 200) -> TransportResponse:
    return TransportResponse(status, json.dumps(payload, sort_keys=True).encode("utf-8"), {})


class FakeTransport:
    def __init__(self, *responses: TransportResponse, exc: BaseException | None = None) -> None:
        self._responses = list(responses)
        self._exc = exc
        self.calls: list[dict] = []

    def request(self, request) -> TransportResponse:
        self.calls.append(request.safe_dict())
        if self._exc is not None:
            raise self._exc
        if not self._responses:
            raise AssertionError("unexpected transport call")
        return self._responses.pop(0)


def make_client(*responses, exc=None, token=KEY, max_requests=30, transport=None):
    transport = transport or FakeTransport(*responses, exc=exc)
    client = IpinfoClient(
        token=Secret(token), transport=transport, clock=lambda: FROZEN_CLOCK,
        owner_authorization=OWNER, max_requests=max_requests,
    )
    return client, transport


# --- credential loading and redaction ---------------------------------------

def test_credential_loading_reads_only_ipinfo_token(monkeypatch, tmp_path):
    monkeypatch.setenv("IPINFO_TOKEN", KEY)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:dbpass@db.internal/prod")
    monkeypatch.setenv("IPINFO_TOKEN_EXTRA", "not-this-one")
    key = load_api_key()
    assert key.reveal() == KEY
    assert repr(key) == "Secret('***REDACTED***')"
    assert str(key) == "***REDACTED***"
    assert "dbpass" not in repr(key) and "not-this-one" not in repr(key)

    path = tmp_path / "creds.env"
    path.write_text(
        "DATABASE_URL=postgres://user:dbpass@db.internal/prod\n"
        f"IPINFO_TOKEN={KEY}\nOTHER_TOKEN=should-not-be-read\n",
        encoding="utf-8",
    )
    from_path = load_api_key(credential_path=path)
    assert from_path.reveal() == KEY
    assert "dbpass" not in repr(from_path) and "should-not-be-read" not in repr(from_path)

    with pytest.raises(CredentialError):
        load_api_key(environ={})
    with pytest.raises(CredentialError):
        load_api_key(credential_path=tmp_path / "missing.env")


def test_secret_never_appears_in_reports_metadata_or_errors():
    client, transport = make_client(response(LITE))
    assert KEY not in repr(client)
    report = json.dumps(client.safe_report())
    assert KEY not in report and "token" in report and "REDACTED" in report

    result = client.fetch("8.8.8.8")
    blob = json.dumps(result.as_dict())
    assert KEY not in blob
    assert result.metadata.as_dict()["contains_secret"] is False
    assert result.metadata.as_dict()["cost_usd"] == 0.0
    assert "url" not in result.metadata.as_dict()
    assert transport.calls[0]["contains_secret"] is False
    assert "token" not in transport.calls[0]["path"]

    limited = response({"error": f"token {KEY} rejected"}, status=401)
    bad_client, _ = make_client(limited)
    failed = bad_client.fetch("8.8.8.8")
    assert failed.metadata.error_kind == "AUTH"
    assert KEY not in json.dumps(failed.as_dict())
    assert sanitize_text(f"GET /lite/8.8.8.8?token={KEY}", Secret(KEY)) == (
        "GET /lite/8.8.8.8?token=[REDACTED]"
    )


# --- public-address validation ----------------------------------------------

@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.1.1",
    "100.64.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.9", "0.0.0.0",
    "224.0.0.1", "240.0.0.1", "::1", "fd00::1", "169.254.169.254",
])
def test_prohibited_addresses_are_blocked_before_transport(address):
    with pytest.raises(InvalidAddress):
        validate_public_ip(address)
    client, transport = make_client(response(LITE))
    with pytest.raises(InvalidAddress):
        client.fetch(address)
    assert transport.calls == []


def test_public_address_is_canonicalized_and_accepted():
    assert validate_public_ip(" 8.8.8.8 ") == "8.8.8.8"


# --- no live transport by default -------------------------------------------

def test_default_client_and_transport_never_use_live_network():
    client = IpinfoClient(token=Secret(KEY))
    with pytest.raises(LiveTransportDisabled):
        client.fetch("8.8.8.8")
    with pytest.raises(LiveTransportDisabled):
        HttpTransport(token=Secret(KEY), enable_live=False)
    with pytest.raises(ValueError):
        HttpTransport(token=Secret(KEY), enable_live=True, verify_tls=False)
    with pytest.raises(LiveTransportDisabled):
        IpinfoClient(token=Secret(KEY), enable_live_transport=True)


# --- schema and provenance ---------------------------------------------------

def test_fetch_normalizes_lite_fields_and_records_provenance():
    payload = dict(LITE, city="Mountain View", vpn=False, proxy=False, longitude=-122)
    client, transport = make_client(response(payload))
    result = client.fetch("8.8.8.8")
    record = result.record
    assert record.asn == "AS15169" and record.country_code == "US"
    assert record.continent == "North America"
    assert record.discarded_fields == 4
    assert record.as_dict()["city"] is None
    assert record.as_dict()["vpn"] is None
    assert record.as_dict()["proxy"] is None
    assert record.license_ref == LICENSE_REF
    assert record.attribution == ATTRIBUTION_NOTE
    assert result.provenance.observation_time is None
    assert result.provenance.failure_reasons == ("NO_OBSERVATION_TIME",)
    assert result.provenance.is_current_observation is False
    assert result.provenance.collection_time == "1970-01-12T13:46:40+00:00"
    assert len(transport.calls) == 1


def test_schema_rejects_ip_mismatch_and_echoed_secret():
    with pytest.raises(MalformedResponse):
        validate_lite_payload(dict(LITE, ip="1.1.1.1"), expected_ip="8.8.8.8", collected_at="t")
    with pytest.raises(MalformedResponse):
        validate_lite_payload(
            dict(LITE, as_name=f"leak {KEY}"), expected_ip="8.8.8.8",
            collected_at="t", secret=Secret(KEY),
        )
    with pytest.raises(MalformedResponse):
        validate_lite_payload({"ip": "8.8.8.8", "asn": []}, expected_ip="8.8.8.8", collected_at="t")


# --- errors, budget and dedup ------------------------------------------------

@pytest.mark.parametrize("status,kind", [
    (401, "AUTH"),
    (429, "RATE_LIMIT"),
    (400, "INVALID_REQUEST"),
    (500, "PROVIDER_ERROR"),
])
def test_error_classification_is_single_attempt_and_zero_cost(status, kind):
    client, transport = make_client(response({"error": "x"}, status=status))
    result = client.fetch("8.8.8.8")
    assert result.record is None
    assert result.metadata.error_kind == kind
    assert len(transport.calls) == 1  # no retries
    report = client.safe_report()
    assert report["requests_used"] == 1
    assert report["error_counts"] == {kind: 1}


def test_timeout_malformed_and_oversize():
    _, transport = make_client(exc=TimeoutError("GET x"))
    client = IpinfoClient(
        token=Secret(KEY), transport=transport, clock=lambda: FROZEN_CLOCK,
        owner_authorization=OWNER,
    )
    result = client.fetch("8.8.8.8")
    assert result.metadata.error_kind == "TIMEOUT"

    malformed, _ = make_client(TransportResponse(200, b"not json", {}))
    assert malformed.fetch("8.8.8.8").metadata.error_kind == "MALFORMED"

    _, oversized = make_client(TransportResponse(200, b"x" * 200, {}))
    big = IpinfoClient(
        token=Secret(KEY), transport=oversized, clock=lambda: FROZEN_CLOCK,
        owner_authorization=OWNER, max_response_bytes=50,
    )
    assert big.fetch("8.8.8.8").metadata.error_kind == "RESPONSE_TOO_LARGE"


def test_request_cap_and_dedup_before_transport():
    client, transport = make_client(response(LITE), max_requests=1)
    first = client.fetch("8.8.8.8")
    assert first.dedup_hit is False
    again = client.fetch("8.8.8.8")
    assert again.dedup_hit is True
    assert len(transport.calls) == 1
    assert client.safe_report()["requests_used"] == 1
    with pytest.raises(BudgetExceeded):
        client.fetch("1.1.1.1")
    assert len(transport.calls) == 1


# --- offline replay ----------------------------------------------------------

def test_replay_is_deterministic_sanitized_and_attributed():
    responses = {"8.8.8.8": dict(LITE, city="nope", token="leak-me")}
    first = run_replay(responses).as_dict()
    second = run_replay(responses).as_dict()
    assert first == second
    assert first["network"] == "none" and first["credentials_loaded"] is False
    assert first["production_equivalent"] is False
    assert len(first["records"]) == 1
    record = first["records"][0]
    assert record["asn"] == "AS15169"
    assert record["license_ref"] == LICENSE_REF
    assert record["attribution"] == ATTRIBUTION_NOTE
    assert "leak-me" not in json.dumps(first)
    assert first["client"]["token"] == "***REDACTED***"
    assert first["provenance"][0]["failure_reasons"] == ["NO_OBSERVATION_TIME"]


def test_replay_transport_and_sanitizer_drop_credentials():
    transport = ReplayTransport({"8.8.8.8": LITE})
    client = IpinfoClient(
        transport=transport, clock=lambda: FROZEN_CLOCK, owner_authorization=OWNER
    )
    assert client.fetch("8.8.8.8").record.ip == "8.8.8.8"
    assert transport.requests[0]["contains_secret"] is False
    clean = sanitize_replay_payload({
        "ip": "8.8.8.8", "token": "secret", "api_key": "secret", "_replay": {"ip": "x"}
    })
    assert clean == {"ip": "8.8.8.8"}


def test_replay_directory_loader_reads_only_sanitized_values(tmp_path: Path):
    payload = dict(LITE, _replay={"ip": "8.8.8.8", "status_code": 200}, token="leak")
    (tmp_path / "8.8.8.8.json").write_text(json.dumps(payload), encoding="utf-8")
    from experiments.providers.ipinfo.replay import load_replay_responses_from_dir
    loaded = load_replay_responses_from_dir(tmp_path)
    assert loaded == {"8.8.8.8": LITE}
    assert "leak" not in json.dumps(loaded)
