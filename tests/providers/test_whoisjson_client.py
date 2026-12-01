"""Offline-only tests for the bounded experimental WhoisJSON client.

No test may open a socket, consume a provider request or read DB credentials.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from experiments.providers.whoisjson.client import (
    ALLOWED_ENDPOINTS,
    BASE_URL,
    AuthenticationError,
    BudgetExceeded,
    CredentialError,
    Endpoint,
    EndpointBlocked,
    HttpTransport,
    InsufficientCreditsError,
    InvalidParameter,
    LiveTransportDisabled,
    MalformedResponse,
    RateLimitError,
    ResponseTooLarge,
    Secret,
    SchemaValidationError,
    TimeoutErrorFromProvider,
    TransportRequest,
    TransportResponse,
    WhoisJsonError,
    WhoisJsonClient,
    load_api_key,
    make_provenance,
    normalize_timestamp,
    resolve_endpoint,
    sanitize_payload,
    sanitize_text,
    validate_response,
)
from experiments.providers.whoisjson.replay import (
    CONTROLLED_FIXTURES,
    ReplayTransport,
    run_replay,
)

KEY = "wj-test-secret-DO-NOT-PRINT-1234"
FROZEN = 1_000_000.0
COLLECTED = "2026-11-29T00:00:00Z"


def response(payload, *, status: int = 200, headers=None) -> TransportResponse:
    return TransportResponse(
        status, json.dumps(payload, sort_keys=True).encode("utf-8"), headers or {}
    )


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


def make_client(*responses: TransportResponse, exc=None, ceiling: int = 60, **kwargs):
    transport = FakeTransport(*responses, exc=exc)
    client = WhoisJsonClient(
        api_key=Secret(KEY), transport=transport, clock=lambda: FROZEN,
        request_ceiling=ceiling, **kwargs,
    )
    return client, transport


# --- credential loading & redaction -----------------------------------------

def test_credential_loading_reads_only_whoisjson_key(monkeypatch, tmp_path):
    monkeypatch.setenv("WHOISJSON_API_KEY", KEY)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:dbpass@db.internal/prod")
    monkeypatch.setenv("WHOISJSON_API_KEY_EXTRA", "not-this-one")
    key = load_api_key()
    assert key.reveal() == KEY
    assert repr(key) == "Secret('***REDACTED***')"
    assert str(key) == "***REDACTED***"
    assert "dbpass" not in repr(key) and "not-this-one" not in repr(key)

    path = tmp_path / "creds.env"
    path.write_text(
        "DATABASE_URL=postgres://user:dbpass@db.internal/prod\n"
        f"WHOISJSON_API_KEY={KEY}\nOTHER_TOKEN=should-not-be-read\n",
        encoding="utf-8",
    )
    from_path = load_api_key(credential_path=path)
    assert from_path.reveal() == KEY
    assert "dbpass" not in repr(from_path) and "should-not-be-read" not in repr(from_path)
    with pytest.raises(CredentialError):
        load_api_key(environ={})
    with pytest.raises(CredentialError):
        load_api_key(credential_path=tmp_path / "missing.env")


def test_secret_never_appears_in_repr_metadata_errors_or_logs():
    client, transport = make_client(response({
        "name": "EXAMPLE.COM", "status": [], "nameserver": [],
        "created": "2020-01-01 00:00:00", "expires": "2030-01-01 00:00:00",
        "registrar": {"id": "1", "name": "Test Registrar"}, "registered": True,
        "contacts": {"owner": [{"email": "private@example.invalid"}]},
    }))
    assert KEY not in repr(client)
    assert KEY not in json.dumps(client.safe_report())
    result = client.fetch("whois", params={"domain": "example.com"})
    blob = json.dumps(result.as_dict())
    assert KEY not in blob and "private@example.invalid" not in blob
    assert result.metadata.as_dict()["contains_secret"] is False
    assert "apiKey" not in blob and "url" not in result.metadata.as_dict()
    assert transport.calls[0]["contains_secret"] is False

    limited, _ = make_client(response({
        "status": "ERROR", "code": "RATE_LIMIT", "message": f"key {KEY} rejected",
    }))
    with pytest.raises(RateLimitError) as exc:
        limited.fetch("whois", params={"domain": "b.example.com"})
    assert KEY not in str(exc.value) and "REDACTED" in str(exc.value)
    assert limited.safe_report()["ledger"]["error_counts"] == {"RATE_LIMIT": 1}

    assert sanitize_text(f"GET /?apiKey={KEY}&x=1", Secret(KEY)) == "GET /?apiKey=[REDACTED]&x=1"
    assert sanitize_text(f"Authorization: TOKEN={KEY}", Secret(KEY)) == "Authorization: [REDACTED]"


# --- endpoint allowlist & parameters ----------------------------------------

def test_endpoint_allowlist_and_blocked_path_before_transport():
    assert resolve_endpoint("whois").cost_requests == 1
    assert set(ALLOWED_ENDPOINTS) == {"whois", "nslookup", "ssl_cert_check"}
    assert BASE_URL == "https://whoisjson.com/api/v1"

    client, transport = make_client()
    with pytest.raises(EndpointBlocked):
        client.fetch("not-allowlisted")
    assert transport.calls == []

    unsafe = {
        "uncosted": Endpoint("uncosted", "/whois", cost_requests=0),  # type: ignore[arg-type]
        "traversal": Endpoint("traversal", "/whois/../secret", cost_requests=1),
        "absolute": Endpoint("absolute", "https://evil.test/whois", cost_requests=1),
    }
    bad, bad_transport = make_client()
    bad._allowlist = unsafe
    for name in unsafe:
        with pytest.raises(EndpointBlocked):
            bad.fetch(name)
    assert bad_transport.calls == []


def test_parameter_allowlist_blocks_credential_shaped_values():
    client, transport = make_client(response({"name": "example.com", "A": ["1.2.3.4"]}))
    with pytest.raises(InvalidParameter):
        client.fetch("whois", params={"apiKey": KEY})
    with pytest.raises(InvalidParameter):
        client.fetch("whois", params={"domain": "https://evil.test/?token=x"})
    with pytest.raises(InvalidParameter):
        client.fetch("whois", params={"domain": "example.com", "_forceRefresh": "1"})
    assert transport.calls == []


# --- budget, errors, no retries ---------------------------------------------

def test_hard_request_ceiling_blocks_before_transport():
    client, transport = make_client(ceiling=1)
    first = response({"name": "example.com", "A": ["1.2.3.4"]})
    transport._responses.append(first)
    client.fetch("nslookup", params={"domain": "example.com"})
    with pytest.raises(BudgetExceeded):
        client.fetch("nslookup", params={"domain": "other.example.com"})
    assert len(transport.calls) == 1
    assert client.safe_report()["ledger"]["refusals"] == ["REQUEST_CEILING"]


@pytest.mark.parametrize(
    "payload,status,expected,kind",
    [
        ({"message": "denied"}, 401, AuthenticationError, "AUTH"),
        ({"message": "slow down"}, 429, RateLimitError, "RATE_LIMIT"),
        ({"message": "empty"}, 402, InsufficientCreditsError, "INSUFFICIENT_CREDITS"),
        ({"message": "upstream down"}, 500, WhoisJsonError, "PROVIDER_ERROR"),
    ],
)
def test_error_classification_is_single_attempt_without_charge(payload, status, expected, kind):
    client, transport = make_client(response(payload, status=status))
    with pytest.raises(expected) as exc:
        client.fetch("whois", params={"domain": "c.example.com"})
    assert exc.value.kind == kind
    assert len(transport.calls) == 1  # no retry
    report = client.safe_report()["ledger"]
    assert report["requests_consumed"] == 0 and report["error_counts"] == {kind: 1}
    assert f"FAILURE_{kind}" in client.last_provenance.failure_reasons


def test_timeout_malformed_and_oversize_responses():
    timed, timed_transport = make_client(exc=TimeoutError(f"GET {KEY}"))
    with pytest.raises(TimeoutErrorFromProvider) as exc:
        timed.fetch("whois", params={"domain": "a.example.com"})
    assert KEY not in str(exc.value) and len(timed_transport.calls) == 1

    malformed, _ = make_client(TransportResponse(200, b"not json", {}))
    with pytest.raises(MalformedResponse):
        malformed.fetch("whois", params={"domain": "a.example.com"})
    oversized, _ = make_client(TransportResponse(200, b"x" * 200, {}), max_response_bytes=50)
    with pytest.raises(ResponseTooLarge):
        oversized.fetch("whois", params={"domain": "a.example.com"})


# --- schema validation & provenance -----------------------------------------

def test_schema_validation_discards_contacts_and_normalizes_timestamps():
    payload = {
        "name": "CLEAN.example.com", "registered": True,
        "created": "2020-01-01 00:00:00", "expires": "2030-01-01 00:00:00",
        "status": ["ok"], "nameserver": ["ns1.example.com"],
        "registrar": {"id": "1", "name": "Test Registrar"},
        "contacts": {"owner": [{"email": "private@example.invalid"}]},
        "apiKey": KEY,
    }
    validated = validate_response("whois", payload, collection_time=COLLECTED)
    assert validated.entity == "clean.example.com"
    assert validated.discarded_fields == 2
    assert "contacts" not in json.dumps(validated.as_dict()) and KEY not in json.dumps(validated.as_dict())
    assert validated.observation_time == "2020-01-01T00:00:00Z"
    assert "created:UTC_UNVERIFIED" in validated.timestamp_assumptions

    with pytest.raises(SchemaValidationError) as exc:
        validate_response("whois", {"name": "bad host.example"}, collection_time=COLLECTED)
    assert "INVALID_ENTITY" in exc.value.reasons

    clean, discarded = sanitize_payload({"api_key": KEY, "email": "x@y.invalid", "ok": 1})
    assert clean == {"ok": 1} and discarded == 2
    assert normalize_timestamp("2030-01-01 00:00:00")[1] == "UTC_UNVERIFIED"


def test_no_match_and_dns_semantics_are_recorded_not_inferred():
    validated = validate_response(
        "nslookup", {"status": "NXDOMAIN"}, collection_time=COLLECTED,
        query_domain="missing.invalid"
    )
    assert validated.result_kind == "NXDOMAIN"
    nodata = validate_response(
        "nslookup", {}, collection_time=COLLECTED, query_domain="empty.example.com"
    )
    assert nodata.result_kind == "NODATA"
    whois_no_match = validate_response(
        "whois", {"name": "free.example.com", "registered": False},
        collection_time=COLLECTED,
    )
    assert whois_no_match.result_kind == "NO_MATCH"


def test_provenance_is_fail_closed_and_experimental():
    good = make_provenance(
        source_id="whoisjson:whois", entity="a.example.com",
        observation_time="2020-01-01T00:00:00Z", collection_time=COLLECTED,
    )
    assert good.is_admissible and not good.production_equivalent
    assert good.threat_verdict == "NO_THREAT_VERDICT"
    bad = make_provenance(
        source_id="", entity="", observation_time=None, collection_time=None,
        scope="WILDCARD", outcome="FAILED",
    )
    assert bad.failure_reasons == (
        "NO_TRACEABLE_SOURCE", "NO_ENTITY", "NO_OBSERVATION_TIME",
        "NO_COLLECTION_TIME", "SCOPE_NOT_DOMAIN", "FAILED_OUTCOME",
    )
    assert not bad.is_admissible


# --- cache/dedup & live transport opt-in ------------------------------------

def test_cache_and_dedup_avoid_second_transport_and_second_charge():
    ok = response({"A": ["1.2.3.4"]})
    client, transport = make_client(ok)
    first = client.fetch("nslookup", params={"domain": "example.com"})
    second = client.fetch("nslookup", params={"domain": "example.com"})
    assert not first.from_cache and second.from_cache
    assert first.cost_charged == 1 and second.cost_charged == 1
    assert len(transport.calls) == 1
    report = client.safe_report()["ledger"]
    assert report["cache_hits"] == 1 and report["requests_consumed"] == 1


def test_default_client_and_replay_never_use_live_transport(monkeypatch):
    import requests

    def forbidden(*args, **kwargs):
        pytest.fail("live HTTP call")

    monkeypatch.setattr(requests, "get", forbidden)
    client = WhoisJsonClient(api_key=Secret(KEY))
    with pytest.raises(LiveTransportDisabled):
        client.fetch("whois", params={"domain": "example.com"})
    assert client.safe_report()["ledger"]["refusals"] == ["LIVE_TRANSPORT_DISABLED"]
    with pytest.raises(LiveTransportDisabled):
        HttpTransport(api_key=Secret(KEY), enable_live=False)


def test_live_transport_sends_key_only_in_header_and_paces_requests(monkeypatch):
    import requests

    seen: dict[str, Any] = {}

    class FakeHttpResponse:
        content = b'{"name":"example.com","A":["1.2.3.4"]}'
        headers = {"Remaining-Requests": "995"}
        status_code = 200

    def fake_get(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return FakeHttpResponse()

    slept: list[float] = []
    monkeypatch.setattr(requests, "get", fake_get)
    transport = HttpTransport(
        api_key=Secret(KEY), enable_live=True, min_interval_seconds=3.1,
        sleeper=slept.append, clock=lambda: 0.0,
    )
    from experiments.providers.whoisjson.client import ClientTimeout

    request = TransportRequest("nslookup", "/nslookup", (("domain", "example.com"),), ClientTimeout())
    transport.request(request)
    assert seen["url"] == BASE_URL + "/nslookup"
    assert KEY not in seen["url"] and KEY not in str(seen["params"])
    assert seen["headers"]["Authorization"] == f"TOKEN={KEY}" and seen["verify"] is True
    transport.request(request)
    assert slept == [3.1]


# --- offline replay ----------------------------------------------------------

def test_offline_replay_is_deterministic_sanitized_and_has_provenance(monkeypatch):
    import requests

    def forbidden(*args, **kwargs):
        pytest.fail("replay attempted a live HTTP call")

    monkeypatch.setattr(requests, "get", forbidden)
    first = run_replay().as_dict()
    second = run_replay().as_dict()
    assert first == second
    assert first["network"] == "none" and first["mode"] == "offline_replay"
    assert first["production_equivalent"] is False
    assert first["client"]["ledger"]["requests_consumed"] == 6
    assert len(first["records"]) == 7  # six fetches + one cache/dedup repeat
    assert all("contacts" not in json.dumps(r) for r in first["records"])
    assert all(p["source_id"].startswith("whoisjson:") for p in first["provenance"])
    assert KEY not in json.dumps(first)
    assert ("whois", "example.com") in CONTROLLED_FIXTURES


def test_replay_error_fixtures_record_failure_reasons_without_spend():
    from experiments.providers.whoisjson.replay import ERROR_FIXTURES

    transport = ReplayTransport({("whois", "rate_limited"): ERROR_FIXTURES["rate_limited"]})
    client = WhoisJsonClient(transport=transport, clock=lambda: 0.0)
    with pytest.raises(RateLimitError):
        client.fetch("whois", params={"domain": "rate_limited"})
    assert "FAILURE_RATE_LIMIT" in client.last_provenance.failure_reasons
    assert client.safe_report()["ledger"]["requests_consumed"] == 0
