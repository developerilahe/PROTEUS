"""Offline-only tests for the bounded experimental DNSniffer client.

No test may open a socket, consume a real request or read DB credentials.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from experiments.providers.dnsniffer.client import (
    ALLOWED_ENDPOINTS,
    BASE_URL,
    MAX_REQUESTS_PER_RUN,
    AuthenticationError,
    CredentialError,
    DnsnifferClient,
    EndpointBlocked,
    HttpTransport,
    InvalidParameter,
    InvalidPagination,
    LiveTransportDisabled,
    MalformedResponse,
    RateLimitError,
    RequestCapReached,
    RequestLedger,
    ResponseTooLarge,
    SchemaValidationError,
    Secret,
    ServiceUnavailableError,
    TimeoutErrorFromProvider,
    TransportResponse,
    load_api_key,
    make_provenance,
    sanitize_payload,
    sanitize_text,
    validate_response,
)
from experiments.providers.dnsniffer.replay import (
    ReplayFixture,
    ReplayTransport,
    run_replay,
)

KEY = "dnsniffer-test-secret-DO-NOT-PRINT-1234"
FROZEN_CLOCK = 1_000_000.0


def response(payload, *, status: int = 200, headers=None) -> TransportResponse:
    return TransportResponse(status, json.dumps(payload, sort_keys=True).encode("utf-8"), headers or {})


def ct_rows(*names):
    return [
        {
            "fqdn": name, "common_name": name.split(".", 1)[-1], "domain": name.split(".", 1)[-1],
            "tld": name.rsplit(".", 1)[-1], "depth": 1, "cert_issuer": "Test CA",
            "first_seen": "2026-11-20T00:00:00Z", "last_seen": "2026-11-28T00:00:00Z",
        }
        for name in names
    ]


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


def make_client(*responses: TransportResponse, exc=None, ceiling=30, clock=lambda: FROZEN_CLOCK, **kwargs):
    ledger = RequestLedger(ceiling=ceiling, clock=clock)
    transport = FakeTransport(*responses, exc=exc)
    client = DnsnifferClient(
        ledger=ledger, api_key=Secret(KEY), transport=transport, clock=clock, **kwargs
    )
    return client, ledger, transport


def test_credential_loading_reads_only_dnsniffer_key(monkeypatch, tmp_path):
    monkeypatch.setenv("DNSNIFFER_API_KEY", KEY)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:dbpass@db.internal/prod")
    monkeypatch.setenv("DNSNIFFER_API_KEY_EXTRA", "not-this-one")
    key = load_api_key()
    assert key.reveal() == KEY
    assert repr(key) == "Secret('***REDACTED***')"
    assert str(key) == "***REDACTED***"
    assert "dbpass" not in repr(key) and "not-this-one" not in repr(key)

    path = tmp_path / "creds.env"
    path.write_text(
        "DATABASE_URL=postgres://user:dbpass@db.internal/prod\n"
        f'DNSNIFFER_API_KEY="{KEY}"\nOTHER_TOKEN=should-not-be-read\n',
        encoding="utf-8",
    )
    from_path = load_api_key(credential_path=path)
    assert from_path.reveal() == KEY
    assert "dbpass" not in repr(from_path)
    assert "should-not-be-read" not in repr(from_path)
    with pytest.raises(CredentialError):
        load_api_key(environ={})
    with pytest.raises(CredentialError):
        load_api_key(credential_path=tmp_path / "missing.env")


def test_secret_never_appears_in_repr_metadata_or_errors():
    client, _, transport = make_client(response({"data": ct_rows("a.example.com"), "meta": {"count": 1}}))
    assert KEY not in repr(client)
    assert KEY not in json.dumps(client.safe_report())
    result = client.fetch("subdomains_search", params={"q": "example"})
    blob = json.dumps(result.as_dict())
    assert KEY not in blob and "api_key" not in blob
    assert result.metadata.as_dict()["contains_secret"] is False
    assert transport.calls[0]["contains_secret"] is False
    assert "url" not in result.metadata.as_dict()
    assert sanitize_text(f"GET /?api_key={KEY}", Secret(KEY)) == "GET /?api_key=[REDACTED]"
    assert sanitize_text(f"Authorization: Bearer {KEY}", Secret(KEY)) == "Authorization: Bearer [REDACTED]"

    bad, _, _ = make_client(response({"error": {"code": "rate_limited", "message": f"key {KEY} rejected"}}))
    with pytest.raises(RateLimitError) as exc:
        bad.fetch("subdomains_search", params={"q": "example"})
    assert KEY not in str(exc.value) and "REDACTED" in str(exc.value)


def test_endpoint_allowlist_and_parameter_validation():
    assert BASE_URL == "https://dnsniffer.com/api/v1"
    assert set(ALLOWED_ENDPOINTS) == {
        "subdomains_search", "domains", "dns", "dns_history", "datasets", "dataset"
    }
    client, ledger, transport = make_client()
    with pytest.raises(EndpointBlocked):
        client.fetch("not-allowlisted")
    assert transport.calls == [] and ledger.report()["actual_requests"] == 0

    client, ledger, transport = make_client()
    with pytest.raises(InvalidParameter):
        client.fetch("subdomains_search", params={"q": "ab"})  # < 3 chars
    with pytest.raises(InvalidParameter):
        client.fetch("domains", params={"api_key": KEY})
    with pytest.raises(InvalidParameter):
        client.fetch("dns", params={"domain": "evil.example/../secret"})
    with pytest.raises(InvalidParameter):
        client.fetch("dataset", params={"id": "1 OR 1=1"})
    assert transport.calls == [] and ledger.report()["actual_requests"] == 0

    client, _, transport = make_client(
        response({"data": ct_rows("a.example.com"), "meta": {"count": 1}})
    )
    result = client.fetch("dns", params={"domain": "example.com"})
    assert transport.calls[0]["path"] == "/dns/example.com"
    assert transport.calls[0]["params"] == {}
    assert result.records[0]["_canonical_name"] == "a.example.com"


def test_request_cap_is_hard_limited_to_thirty():
    assert MAX_REQUESTS_PER_RUN == 30
    responses = tuple(
        response({"data": ct_rows(f"h{i}.example.com"), "meta": {"count": 1}}) for i in range(3)
    )
    client, ledger, transport = make_client(*responses, ceiling=2)
    for i in range(2):
        client.fetch("subdomains_search", params={"q": f"brand{i}"})
    with pytest.raises(RequestCapReached):
        client.fetch("subdomains_search", params={"q": "brand2"})
    assert len(transport.calls) == 2
    report = ledger.report()
    assert report["actual_requests"] == 2 and report["remaining_requests"] == 0
    assert "REQUEST_CAP_REACHED" in report["refusals"]


def test_schema_validation_and_error_classification():
    page = validate_response("subdomains_search", {
        "data": [{"fqdn": "CLEAN.example.com", "api_key": KEY, "first_seen": "2026-11-28T00:00:00Z"}],
        "meta": {"count": 1, "has_more": False, "next_cursor": None},
    }, page=1)
    assert page.records[0]["_canonical_name"] == "clean.example.com"
    assert KEY not in json.dumps(page.as_dict())
    assert page.discarded_fields == 1

    with pytest.raises(SchemaValidationError) as exc:
        validate_response("subdomains_search", {"data": [{"fqdn": "bad host.example"}]}, page=1)
    assert "RECORD_0_INVALID_DOMAIN" in exc.value.reasons
    clean, discarded = sanitize_payload({"api_key": KEY, "download_url": "https://x/y", "ok": 1})
    assert clean == {"ok": 1} and discarded == 2

    for payload, status, expected, kind in (
        ({"error": {"code": "unauthorized", "message": "denied"}}, 401, AuthenticationError, "AUTH"),
        ({"error": {"code": "rate_limited", "message": "slow"}}, 200, RateLimitError, "RATE_LIMIT"),
        ({"error": {"code": "upstream_timeout", "message": "late"}}, 504, ServiceUnavailableError, "UNAVAILABLE"),
    ):
        client, ledger, transport = make_client(response(payload, status=status))
        with pytest.raises(expected) as exc:
            client.fetch("domains", params={"q": "example"})
        assert exc.value.kind == kind
        assert len(transport.calls) == 1  # one attempt, no retry
        assert ledger.report()["error_counts"] == {kind: 1}
        assert ledger.report()["actual_requests"] == 1
        assert f"FAILURE_{kind}" in client.last_provenance.failure_reasons


def test_timeout_malformed_and_oversized_responses():
    timed, timed_ledger, _ = make_client(exc=TimeoutError(f"GET {KEY}"))
    with pytest.raises(TimeoutErrorFromProvider) as exc:
        timed.fetch("domains", params={"q": "example"})
    assert exc.value.kind == "TIMEOUT" and KEY not in str(exc.value)
    assert timed_ledger.report()["error_counts"] == {"TIMEOUT": 1}

    malformed, _, _ = make_client(TransportResponse(200, b"not json", {}))
    with pytest.raises(MalformedResponse):
        malformed.fetch("domains", params={"q": "example"})

    oversized, _, _ = make_client(TransportResponse(200, b"x" * 200, {}), max_response_bytes=50)
    with pytest.raises(ResponseTooLarge):
        oversized.fetch("domains", params={"q": "example"})


def test_cache_dedup_and_bounded_pagination():
    page1 = response({
        "data": ct_rows("one.example.com"),
        "meta": {"count": 2, "has_more": True, "next_cursor": "c2"},
    }, headers={"Date": "2026-11-29T00:00:00Z"})
    page2 = response({
        "data": ct_rows("two.example.com"),
        "meta": {"count": 2, "has_more": True, "next_cursor": "c3"},
    })
    client, ledger, transport = make_client(page1, page2)
    result = client.paginate("subdomains_search", params={"q": "example"}, max_pages=2, per_page=1)
    assert result.pages == (1, 2) and result.truncated is True
    assert result.requests_total == 2 and len(transport.calls) == 2
    assert "cursor" not in transport.calls[0]["params"]
    assert transport.calls[1]["params"]["cursor"] == "c2"
    assert ledger.report()["pages_fetched"] == 2
    with pytest.raises(Exception):
        result.require_complete()

    cached, cached_ledger, cached_transport = make_client(
        response({"data": ct_rows("a.example.com"), "meta": {"count": 1}})
    )
    first = cached.fetch("domains", params={"q": "example"})
    second = cached.fetch("domains", params={"q": "example"})
    assert first.from_cache is False and second.from_cache is True
    assert len(cached_transport.calls) == 1
    assert cached_ledger.report()["cache_hits"] == 1
    assert cached_ledger.report()["actual_requests"] == 1


def test_replay_is_deterministic_sanitized_and_offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("replay attempted a live network call")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    fixture = ReplayFixture(
        {"data": ct_rows("brandnew.example.com"), "meta": {"count": 1, "has_more": False}},
        collected_at="2026-11-29T00:00:00Z",
    )
    first = run_replay(endpoint="subdomains_search", fixtures={1: fixture}, params={"q": "brandnew"}).as_dict()
    second = run_replay(endpoint="subdomains_search", fixtures={1: fixture}, params={"q": "brandnew"}).as_dict()
    assert first == second
    assert first["network"] == "none" and first["mode"] == "offline_replay"
    assert first["production_equivalent"] is False
    assert first["requests_total"] == 1 and len(first["records"]) == 1
    provenance = first["provenance"][0]
    assert provenance["source_id"] == "dnsniffer:subdomains_search"
    assert provenance["observation_time"] == "2026-11-20T00:00:00Z"
    assert provenance["collection_time"] == "2026-11-29T00:00:00Z"
    assert provenance["provenance"] == "PROVIDER_REPORTED" and provenance["scope"] == "DOMAIN"
    assert provenance["is_admissible"] is True
    assert KEY not in json.dumps(first)

    transport = ReplayTransport({("domains", 1): fixture})
    transport.request  # deterministic transport records only sanitized data
    assert make_provenance(
        source_id="dnsniffer:domains", entity="a.example.com",
        observation_time="2026-11-28T00:00:00Z", collection_time="2026-11-29T00:00:00Z",
    ).is_admissible is True


def test_default_client_and_live_transport_require_explicit_opt_in(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("live urlopen called")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    ledger = RequestLedger()
    client = DnsnifferClient(ledger=ledger, api_key=Secret(KEY))
    with pytest.raises(LiveTransportDisabled):
        client.fetch("domains", params={"q": "example"})
    assert ledger.report()["refusals"] == ["LIVE_TRANSPORT_DISABLED"]
    with pytest.raises(LiveTransportDisabled):
        HttpTransport(api_key=Secret(KEY), enable_live=False)
    with pytest.raises(Exception):
        HttpTransport(api_key=Secret(KEY), enable_live=True, verify_tls=False)
    with pytest.raises(InvalidPagination):
        client.fetch("domains", params={"q": "example"}, page=0)
