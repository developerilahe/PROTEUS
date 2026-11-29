"""DIE-07A production IPinfo Lite adapter tests.

Every test is offline and deterministic: live sockets and ``urlopen`` are
actively forbidden, no credential is read from the environment, and all
provider responses are controlled in memory.
"""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

import pytest

from core.providers import ipinfo as mod

KEY = "ipinfo-production-test-secret-DO-NOT-PRINT-1234"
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
        pytest.fail("a live network call was attempted")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)


def response(payload, *, status: int = 200) -> mod.TransportResponse:
    return mod.TransportResponse(status, json.dumps(payload, sort_keys=True).encode("utf-8"))


class FakeTransport:
    def __init__(self, *responses: mod.TransportResponse, exc: BaseException | None = None) -> None:
        self._responses = list(responses)
        self._exc = exc
        self.calls: list[dict] = []

    def request(self, request: mod.TransportRequest) -> mod.TransportResponse:
        self.calls.append(request.safe_dict())
        if self._exc is not None:
            raise self._exc
        if not self._responses:
            raise AssertionError("unexpected transport call")
        return self._responses.pop(0)


def make_adapter(*responses, exc=None, token=KEY, enabled=True, max_scan=20,
                 max_minute=60, transport=None, **kwargs):
    transport = transport or FakeTransport(*responses, exc=exc)
    adapter = mod.IpinfoLiteAdapter(
        enabled=enabled, token=mod.Secret(token) if token else None,
        owner_authorization=OWNER, transport=transport,
        clock=lambda: FROZEN_CLOCK, max_requests_per_scan=max_scan,
        max_requests_per_minute=max_minute, **kwargs,
    )
    return adapter, transport


# --- 1. valid Lite response: typed, allowed fields only -----------------------

def test_valid_lite_response_is_typed_and_field_limited():
    payload = dict(LITE, city="Mountain View", vpn=False, proxy=True,
                   latitude=37.4, hosting=True, token="must-not-appear")
    adapter, transport = make_adapter(response(payload))
    result = adapter.fetch(" 8.8.8.8 ")
    assert result.status is mod.EnrichmentStatus.COLLECTED
    assert result.record is not None
    assert result.record.ip == "8.8.8.8"
    assert result.record.asn == "AS15169"
    assert result.record.country_code == "US"
    assert result.record.continent == "North America"
    assert result.record.discarded_fields == 6
    assert result.record.as_dict().keys() >= set(mod.ALLOWED_FIELDS)
    assert not ({"city", "vpn", "proxy", "latitude", "hosting", "token"}
                & set(result.record.as_dict()))
    assert result.as_projection_fields() == {
        "ip": "8.8.8.8", "asn": "AS15169", "asn_org": "Google LLC",
        "country_code": "US",
    }
    assert len(transport.calls) == 1
    assert transport.calls[0]["contains_secret"] is False


# --- 2. returned IP must match requested canonical IP -------------------------

def test_wrong_or_invalid_returned_ip_is_rejected():
    with pytest.raises(mod.MalformedResponse):
        mod.validate_lite_payload(
            dict(LITE, ip="1.1.1.1"), expected_ip="8.8.8.8", collected_at="t"
        )
    adapter, _ = make_adapter(response(dict(LITE, ip="1.1.1.1")))
    result = adapter.fetch("8.8.8.8")
    assert result.record is None
    assert result.error_kind == "MALFORMED"
    with pytest.raises(mod.MalformedResponse):
        mod.validate_lite_payload({"ip": "not-an-ip"}, expected_ip="8.8.8.8", collected_at="t")


# --- 3. missing/unsupported ASN ------------------------------------------------

def test_missing_asn_is_none_and_invalid_asn_is_rejected():
    no_asn = {key: value for key, value in LITE.items() if key != "asn"}
    record = mod.validate_lite_payload(no_asn, expected_ip="8.8.8.8", collected_at="t")
    assert record.asn is None
    for bad in ("not-an-asn", [], {"asn": "AS15169"}, "AS" + "9" * 12):
        with pytest.raises(mod.MalformedResponse):
            mod.validate_lite_payload(
                dict(LITE, asn=bad), expected_ip="8.8.8.8", collected_at="t"
            )
    adapter, _ = make_adapter(response(dict(LITE, asn="bogus")))
    assert adapter.fetch("8.8.8.8").error_kind == "MALFORMED"


# --- 4. only permitted canonical public IPs -----------------------------------

@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.1.1",
    "100.64.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.9", "0.0.0.0",
    "224.0.0.1", "::1", "fd00::1", "169.254.169.254", "8.8.8.8/32",
    "example.com", "not-an-ip",
])
def test_private_or_non_canonical_addresses_are_blocked_before_transport(address):
    adapter, transport = make_adapter(response(LITE))
    with pytest.raises(mod.InvalidAddress):
        adapter.fetch(address)
    assert transport.calls == []


def test_endpoint_allowlist_covers_ipv4_and_ipv6_only():
    assert mod.validate_public_ip("8.8.8.8") == "8.8.8.8"
    assert mod.validate_public_ip("2001:4860:4860::8888") == "2001:4860:4860::8888"
    for ip in ("8.8.8.8", "2001:4860:4860::8888"):
        url = mod.build_safe_endpoint(ip)
        assert url == mod.ENDPOINT_PREFIX + ip
        assert mod.is_allowed_endpoint(url)
        assert mod.is_allowed_endpoint(url, ip=ip)
        assert "token" not in url
    assert not mod.is_allowed_endpoint("http://api.ipinfo.io/lite/8.8.8.8")
    assert not mod.is_allowed_endpoint("https://evil.example/lite/8.8.8.8")
    assert not mod.is_allowed_endpoint("https://api.ipinfo.io/lite/10.0.0.1")
    assert not mod.is_allowed_endpoint("https://api.ipinfo.io/lite/8.8.8.8?next=x")
    assert not mod.is_allowed_endpoint("https://api.ipinfo.io/lite/8.8.8.8", ip="1.1.1.1")
    # A token query is recognized for allowlisting but is never logged or stored.
    assert mod.is_allowed_endpoint(f"{mod.ENDPOINT_PREFIX}8.8.8.8?token={KEY}", ip="8.8.8.8") is True


# --- 5. observation time is never fabricated ----------------------------------

def test_observation_time_is_always_unknown_and_collection_time_is_separate():
    adapter, _ = make_adapter(response(LITE))
    result = adapter.fetch("8.8.8.8")
    assert result.observed_at is None
    assert result.provenance.observed_at is None
    assert result.provenance.collection_time == "1970-01-12T13:46:40+00:00"
    assert result.provenance.provenance == "PROVIDER_REPORTED"
    assert result.provenance.failure_reasons == ("NO_OBSERVATION_TIME",)
    assert result.provenance.is_current_observation is False
    assert "UNKNOWN_OBSERVATION_TIME" in result.provenance.freshness_uncertainty
    blob = json.dumps(result.as_dict())
    assert "observation" in blob and KEY not in blob


# --- 6. attribution, license and policy conditions -----------------------------

def test_attribution_license_and_policy_conditions_travel_with_result():
    adapter, _ = make_adapter(response(LITE))
    result = adapter.fetch("8.8.8.8")
    assert result.record.license_ref == mod.LICENSE_REF == "ipinfo-lite-cc-by-sa-4.0"
    assert result.record.attribution == mod.ATTRIBUTION_NOTE
    assert result.provenance.attribution == mod.ATTRIBUTION_NOTE
    decision = mod.evaluate_provider_policy("production")
    assert decision.allowed is True
    assert decision.source == "core.providers.policy"
    assert "ATTRIBUTION_REQUIRED" in decision.conditions
    assert "SHARE_ALIKE" in decision.conditions
    assert set(result.provenance.policy_conditions) == set(decision.conditions)
    assert mod.evaluate_provider_policy("not_an_environment").allowed is False


# --- 7. conservative quotas and single attempt --------------------------------

def test_request_and_rate_caps_are_enforced_before_transport():
    adapter, transport = make_adapter(response(LITE), max_scan=1)
    assert adapter.fetch("8.8.8.8").status is mod.EnrichmentStatus.COLLECTED
    with pytest.raises(mod.BudgetExceeded):
        adapter.fetch("1.1.1.1")
    assert len(transport.calls) == 1

    adapter2, transport2 = make_adapter(response(LITE), max_minute=1)
    assert adapter2.fetch("8.8.8.8").collected
    with pytest.raises(mod.RateBudgetExceeded):
        adapter2.fetch("1.1.1.1")
    assert len(transport2.calls) == 1

    assert mod.MAX_REQUESTS_PER_SCAN == 20
    assert mod.MAX_REQUESTS_PER_MINUTE == 60


@pytest.mark.parametrize("status,kind", [
    (401, "AUTH"), (403, "AUTH"), (429, "RATE_LIMIT"),
    (400, "INVALID_REQUEST"), (500, "SERVER_ERROR"),
])
def test_error_classification_uses_one_attempt_and_no_retry(status, kind):
    adapter, transport = make_adapter(response({"error": "denied"}, status=status))
    result = adapter.fetch("8.8.8.8")
    assert result.record is None
    assert result.error_kind == kind
    assert result.request.attempts == 1
    assert len(transport.calls) == 1
    assert adapter.safe_report()["error_counts"] == {kind: 1}


def test_timeouts_oversize_and_malformed_are_classified():
    _, transport = make_adapter(exc=TimeoutError("GET with secret"))
    timed = mod.IpinfoLiteAdapter(
        enabled=True, token=mod.Secret(KEY), owner_authorization=OWNER,
        transport=transport, clock=lambda: FROZEN_CLOCK,
    )
    assert timed.fetch("8.8.8.8").error_kind == "TIMEOUT"

    malformed, _ = make_adapter(mod.TransportResponse(200, b"not json"))
    assert malformed.fetch("8.8.8.8").error_kind == "MALFORMED"

    adapter = mod.IpinfoLiteAdapter(
        enabled=True, token=mod.Secret(KEY), owner_authorization=OWNER,
        transport=FakeTransport(mod.TransportResponse(200, b"x" * 100)),
        clock=lambda: FROZEN_CLOCK, max_response_bytes=10,
    )
    assert adapter.fetch("8.8.8.8").error_kind == "RESPONSE_TOO_LARGE"


# --- 8. bounded cache and dedup ------------------------------------------------

def test_cache_dedup_has_lineage_and_no_second_request():
    adapter, transport = make_adapter(response(LITE))
    first = adapter.fetch("8.8.8.8")
    second = adapter.fetch("8.8.8.8")
    assert first.status is mod.EnrichmentStatus.COLLECTED
    assert second.status is mod.EnrichmentStatus.CACHE_HIT
    assert second.record == first.record
    assert second.provenance.cache_hit is True
    assert second.provenance.collection_time == first.provenance.collection_time
    assert second.provenance.cache_lineage[0].startswith("collected@")
    assert second.provenance.cache_lineage[-1].startswith("cache_reuse@")
    assert len(transport.calls) == 1
    assert adapter.safe_report()["requests_used"] == 1
    assert adapter.safe_report()["cache_entries"] == 1

    small, _ = make_adapter(response(LITE), max_cache_entries=1)
    small.fetch("8.8.8.8")
    assert small.safe_report()["cache_entries"] == 1


# --- 9. disabled by default: a token alone never activates ---------------------

def test_disabled_by_default_even_with_a_configured_token():
    adapter = mod.IpinfoLiteAdapter(token=mod.Secret(KEY))  # enabled defaults to False
    assert adapter.enabled is False
    with pytest.raises(mod.ProviderDisabled):
        adapter.fetch("8.8.8.8")
    with pytest.raises(mod.LiveTransportDisabled):
        mod.HttpTransport(token=mod.Secret(KEY), enable_live=False)
    with pytest.raises(mod.LiveTransportDisabled):
        mod.IpinfoLiteAdapter(token=mod.Secret(KEY), enable_live_transport=True)
    with pytest.raises(ValueError):
        mod.HttpTransport(token=mod.Secret(KEY), enable_live=True, verify_tls=False)
    no_auth = mod.IpinfoLiteAdapter(
        enabled=True, token=mod.Secret(KEY),
        transport=FakeTransport(response(LITE)), clock=lambda: FROZEN_CLOCK,
    )
    with pytest.raises(mod.ProviderDisabled):
        no_auth.fetch("8.8.8.8")


def test_relevance_and_native_data_are_checked_before_transport():
    adapter, transport = make_adapter(response(LITE))
    with pytest.raises(mod.NotRelevant):
        adapter.fetch("8.8.8.8", relevant=False)
    with pytest.raises(mod.NativeDataPreferred):
        adapter.fetch("8.8.8.8", native_data_present=True)
    assert adapter.fetch("8.8.8.8").collected
    assert len(transport.calls) == 1


def test_cancellation_blocks_before_transport():
    token = mod.CancellationToken()
    adapter, transport = make_adapter(response(LITE), cancellation_token=token)
    token.cancel()
    with pytest.raises(mod.Cancelled):
        adapter.fetch("8.8.8.8")
    assert transport.calls == []
    assert adapter.safe_report()["cancelled"] is True


# --- 10. secrets never appear in URLs, logs, errors or reports -----------------

def test_secret_is_never_recorded_in_header_or_query_mode():
    for placement in ("header", "query"):
        adapter, transport = make_adapter(response(LITE), token_placement=placement)
        result = adapter.fetch("8.8.8.8")
        assert KEY not in json.dumps(result.as_dict())
        assert KEY not in json.dumps(adapter.safe_report())
        assert KEY not in json.dumps(transport.calls)
        assert "url" not in result.request.as_dict()
        assert result.request.as_dict()["token_placement"] == placement
        assert result.request.as_dict()["contains_secret"] is False
        assert adapter.safe_report()["token"] == "***REDACTED***"

    secret = mod.Secret(KEY)
    assert repr(secret) == "Secret('***REDACTED***')"
    assert str(secret) == "***REDACTED***"
    assert mod.sanitize_text(f"GET /lite/8.8.8.8?token={KEY}", secret) == (
        "GET /lite/8.8.8.8?token=[REDACTED]"
    )
    assert mod.sanitize_text("token=abc123 secret:xyz") == (
        "token=[REDACTED] secret:[REDACTED]"
    )


def test_credential_loading_only_reads_ipinfo_token(monkeypatch, tmp_path):
    monkeypatch.setenv(mod.ENV_KEY_NAME, KEY)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:dbpass@db.internal/prod")
    monkeypatch.setenv("IPINFO_TOKEN_EXTRA", "not-this-one")
    secret = mod.load_api_key()
    assert secret.reveal() == KEY
    assert "dbpass" not in repr(secret) and "not-this-one" not in repr(secret)

    path = tmp_path / "creds.env"
    path.write_text(
        "DATABASE_URL=postgres://user:dbpass@db.internal/prod\n"
        f"IPINFO_TOKEN={KEY}\nOTHER_TOKEN=should-not-be-read\n",
        encoding="utf-8",
    )
    assert mod.load_api_key(credential_path=path).reveal() == KEY
    with pytest.raises(mod.CredentialError):
        mod.load_api_key(environ={})
    with pytest.raises(mod.CredentialError):
        mod.load_api_key(environ={mod.ENV_KEY_NAME: "bad key with spaces"})


def test_adapter_does_not_import_experiments():
    assert "experiments.providers.ipinfo" not in str(mod.__file__)
    assert not any(
        str(getattr(value, "__name__", "")).startswith("experiments")
        for value in vars(mod).values()
    )
