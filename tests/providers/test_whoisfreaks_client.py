"""Offline-only tests for the bounded experimental WhoisFreaks client.

No test may open a socket, consume credits or read production/DB credentials.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from experiments.providers.whoisfreaks.client import (
    ALLOWED_ENDPOINTS,
    BASE_URL,
    AuthenticationError,
    CredentialError,
    Endpoint,
    EndpointBlocked,
    HttpTransport,
    InsufficientCreditsError,
    InvalidParameter,
    InvalidPagination,
    LiveTransportDisabled,
    MalformedResponse,
    PaginationNotSupported,
    PaginationTruncated,
    RateLimitError,
    ResponseTooLarge,
    TimeoutErrorFromProvider,
    TransportResponse,
    WhoisFreaksClient,
    WhoisFreaksError,
    load_api_key,
    resolve_endpoint,
)
from experiments.providers.whoisfreaks.ledger import (
    RESERVED_CREDITS,
    BalanceUnverified,
    CreditLedger,
    CreditLimitExceeded,
    OwnerAuthorizationRequired,
)
from experiments.providers.whoisfreaks.replay import (
    FIXTURES_DIR,
    ReplayTransport,
    run_replay,
)
from experiments.providers.whoisfreaks.schema import (
    SchemaValidationError,
    Secret,
    make_provenance,
    sanitize_payload,
    sanitize_text,
    validate_response,
)

KEY = "wf-test-secret-DO-NOT-PRINT-1234"
OWNER = "owner-approved-test"
FROZEN_CLOCK = 1_000_000.0


def response(payload, *, status: int = 200, headers=None) -> TransportResponse:
    return TransportResponse(
        status, json.dumps(payload, sort_keys=True).encode("utf-8"), headers or {}
    )


class FakeTransport:
    """Deterministic in-memory transport; records only sanitized request data."""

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


def make_client(
    *responses: TransportResponse,
    exc: BaseException | None = None,
    balance: int = 200,
    ceiling: int = 100,
    verified: bool = True,
    allowlist=None,
    clock=lambda: FROZEN_CLOCK,
    **kwargs,
):
    ledger = CreditLedger(
        balance,
        experiment_ceiling=ceiling,
        owner_authorization=OWNER if verified else None,
        clock=clock,
    )
    transport = FakeTransport(*responses, exc=exc)
    client = WhoisFreaksClient(
        ledger=ledger,
        api_key=Secret(KEY),
        transport=transport,
        allowlist=allowlist,
        clock=clock,
        **kwargs,
    )
    return client, ledger, transport


# --- credential loading & redaction -----------------------------------------

def test_credential_loading_reads_only_whoisfreaks_key(monkeypatch, tmp_path):
    monkeypatch.setenv("WHOISFREAKS_API_KEY", KEY)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:dbpass@db.internal/prod")
    monkeypatch.setenv("WHOISFREAKS_API_KEY_EXTRA", "not-this-one")
    key = load_api_key()
    assert key.reveal() == KEY
    assert repr(key) == "Secret('***REDACTED***')"
    assert str(key) == "***REDACTED***"
    assert "dbpass" not in repr(key) and "not-this-one" not in repr(key)

    path = tmp_path / "creds.env"
    path.write_text(
        "DATABASE_URL=postgres://user:dbpass@db.internal/prod\n"
        f"WHOISFREAKS_API_KEY={KEY}\nOTHER_TOKEN=should-not-be-read\n",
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


def test_secret_never_appears_in_repr_metadata_errors_or_logs():
    ok = response({"status": "SUCCESS", "data": [{"domain": "a.example.com"}]})
    client, ledger, transport = make_client(ok)
    assert KEY not in repr(client)
    assert KEY not in json.dumps(client.safe_report())

    result = client.fetch("domain_available", params={"domainName": "a.example.com"})
    blob = json.dumps(result.as_dict())
    assert KEY not in blob
    assert result.metadata.as_dict()["contains_secret"] is False
    assert "apiKey" not in blob
    assert transport.calls[0]["contains_secret"] is False
    assert "url" not in result.metadata.as_dict()

    assert sanitize_text(f"GET /?apiKey={KEY}&page=1", Secret(KEY)) == "GET /?apiKey=[REDACTED]&page=1"
    assert sanitize_text(f"Authorization: Bearer {KEY}", Secret(KEY)) == "Authorization: Bearer [REDACTED]"

    limited = response({
        "status": "ERROR", "code": "RATE_LIMIT", "message": f"key {KEY} was rejected",
    })
    bad_client, bad_ledger, _ = make_client(limited)
    with pytest.raises(RateLimitError) as exc:
        bad_client.fetch("domain_whois", params={"domainName": "b.example.com"})
    assert KEY not in str(exc.value)
    assert "REDACTED" in str(exc.value)
    assert bad_ledger.report().error_counts == {"RATE_LIMIT": 1}


# --- endpoint allowlist & blocked cost --------------------------------------

def test_endpoint_allowlist_and_unknown_cost_block_before_transport():
    endpoint = resolve_endpoint("domain_whois")
    assert endpoint.cost_credits == 2
    assert endpoint.path == "/v3.1/domain/whois"
    assert BASE_URL == "https://api.whoisfreaks.com"
    assert set(ALLOWED_ENDPOINTS) == {"nrd_sample", "domain_available", "domain_whois", "domain_bulk"}

    client, ledger, transport = make_client()
    with pytest.raises(EndpointBlocked):
        client.fetch("not-in-allowlist")
    assert transport.calls == []
    assert ledger.report().actual_total == 0
    assert ledger.report().refusals == ("ENDPOINT_BLOCKED",)

    unsafe = {
        "uncosted": Endpoint("uncosted", "/v3.1/x", cost_credits=None),
        "non_https": Endpoint("non_https", "http://evil.example/v3.1", cost_credits=1),
        "traversal": Endpoint("traversal", "/v3.1/../secret", cost_credits=1),
    }
    blocked_client, blocked_ledger, blocked_transport = make_client(allowlist=unsafe)
    for name in ("uncosted", "non_https", "traversal"):
        with pytest.raises(EndpointBlocked):
            blocked_client.fetch(name)
    assert blocked_transport.calls == []
    assert blocked_ledger.report().actual_total == 0


def test_parameter_allowlist_blocks_unlisted_and_credential_shaped_values():
    client, ledger, transport = make_client(
        response({"status": "SUCCESS", "data": [{"domain": "a.example.com"}]})
    )
    with pytest.raises(InvalidParameter):
        client.fetch("domain_available", params={"apiKey": KEY})
    with pytest.raises(InvalidParameter):
        client.fetch("domain_available", params={"domainName": "https://evil.example/?apiKey=x"})
    assert transport.calls == []
    assert ledger.report().actual_total == 0


# --- credit ledger -----------------------------------------------------------

def test_ledger_enforces_reserve_and_experiment_ceiling():
    ledger = CreditLedger(100, experiment_ceiling=20, owner_authorization=OWNER)
    assert ledger.reserved_credits == RESERVED_CREDITS == 50
    assert ledger.report().balance_status == "VERIFIED"
    assert ledger.spendable_credits == 20
    reservation = ledger.reserve(15)
    assert reservation.estimated_cost == 15
    assert ledger.remaining_credits == 5
    with pytest.raises(CreditLimitExceeded):
        ledger.reserve(6)
    assert ledger.report().refusals == ("ESTIMATED_COST_EXCEEDS_LIMIT",)
    assert ledger.commit(reservation, actual_cost=15, success=True) == 15
    report = ledger.report()
    assert report.estimated_total == 15
    assert report.actual_total == 15
    assert report.remaining_credits == 5
    assert report.remaining_balance == 35
    assert report.requests_success == 1 and report.requests_failed == 0

    reserve_bound = CreditLedger(100, experiment_ceiling=80, owner_authorization=OWNER)
    assert reserve_bound.spendable_credits == 50
    held = reserve_bound.reserve(50)
    assert held.estimated_cost == 50
    assert reserve_bound.remaining_credits == 0
    with pytest.raises(CreditLimitExceeded):
        reserve_bound.reserve(1)


def test_unverified_balance_fails_closed_until_owner_authorization():
    ledger = CreditLedger(100)
    assert ledger.report().balance_status == "UNVERIFIED"
    assert ledger.spendable_credits == 0
    assert ledger.remaining_balance == 0
    with pytest.raises(BalanceUnverified):
        ledger.reserve(1)
    assert ledger.reserve(0).estimated_cost == 0
    assert ledger.report().refusals == ("BALANCE_UNVERIFIED",)
    with pytest.raises(OwnerAuthorizationRequired):
        ledger.mark_verified("   ")
    ledger.mark_verified(OWNER)
    assert ledger.report().balance_status == "VERIFIED"
    assert ledger.spendable_credits == 50


def test_actual_cost_overrun_is_recorded_not_silently_absorbed():
    ledger = CreditLedger(100, experiment_ceiling=10, owner_authorization=OWNER)
    reservation = ledger.reserve(10)
    assert ledger.commit(reservation, actual_cost=25, success=False, error_kind="PROVIDER_ERROR") == 10
    report = ledger.report()
    assert report.overruns == ("wf-reservation-0001:25>10",)
    assert report.breached is True
    assert report.requests_failed == 1
    assert report.error_counts == {"PROVIDER_ERROR": 1}


# --- pagination --------------------------------------------------------------

def test_pagination_is_bounded_and_charges_every_page():
    page1 = response({
        "status": "SUCCESS", "total": 6, "next": "cursor-2", "credits_charged": 3,
        "domains": [{"domain": "one.example.com", "source_record_id": "r1"}],
    })
    page2 = response({
        "status": "SUCCESS", "total": 6, "next": "cursor-3", "credits_charged": 3,
        "domains": [{"domain": "two.example.com", "source_record_id": "r2"}],
    })
    client, ledger, transport = make_client(page1, page2)
    result = client.paginate("domain_bulk", max_pages=2, per_page=1)
    assert result.pages == (1, 2)
    assert [item["domain"] for item in result.records] == ["one.example.com", "two.example.com"]
    assert result.cost_total == 6
    assert result.truncated is True
    assert len(transport.calls) == 2
    assert transport.calls[0]["params"] == {"limit": "1"}
    assert ledger.report().pages_fetched == 2
    assert ledger.report().actual_total == 6
    assert "PAGINATION_TRUNCATED" in ledger.report().refusals
    with pytest.raises(PaginationTruncated):
        result.require_complete()


def test_pagination_rejects_unsupported_endpoint_and_out_of_range_pages():
    client, ledger, transport = make_client()
    with pytest.raises(PaginationNotSupported):
        client.paginate("domain_whois", max_pages=2)
    with pytest.raises(InvalidPagination):
        client.paginate("domain_bulk", max_pages=11)
    with pytest.raises(InvalidPagination):
        client.fetch("domain_available", params={"domainName": "a.example.com"}, page=0)
    assert transport.calls == []
    assert ledger.report().actual_total == 0
    assert "INVALID_PAGINATION" in ledger.report().refusals


# --- error classification, no retries --------------------------------------

@pytest.mark.parametrize(
    "payload,status,expected,kind",
    [
        ({"status": "ERROR", "code": "AUTH_FAILED", "message": "denied"}, 401, AuthenticationError, "AUTH"),
        ({"status": "ERROR", "code": "RATE_LIMIT", "message": "slow down"}, 200, RateLimitError, "RATE_LIMIT"),
        ({"status": "ERROR", "code": "INSUFFICIENT_CREDITS", "message": "empty"}, 200, InsufficientCreditsError, "INSUFFICIENT_CREDITS"),
        ({"status": "ERROR", "code": "PROVIDER_FAILURE", "message": "upstream down"}, 500, WhoisFreaksError, "PROVIDER_ERROR"),
    ],
)
def test_error_classification_single_attempt_no_credit_spend(payload, status, expected, kind):
    client, ledger, transport = make_client(response(payload, status=status))
    with pytest.raises(expected) as exc:
        client.fetch("domain_whois", params={"domainName": "c.example.com"})
    assert exc.value.kind == kind
    assert len(transport.calls) == 1  # no retries
    report = ledger.report()
    assert report.requests_failed == 1 and report.requests_success == 0
    assert report.actual_total == 0
    assert report.error_counts == {kind: 1}
    assert f"FAILURE_{kind}" in client.last_provenance.failure_reasons


def test_timeout_and_malformed_and_oversize_responses():
    timed, timed_ledger, timed_transport = make_client(exc=TimeoutError(f"GET {KEY}"))
    with pytest.raises(TimeoutErrorFromProvider) as exc:
        timed.fetch("domain_available", params={"domainName": "a.example.com"})
    assert exc.value.kind == "TIMEOUT"
    assert KEY not in str(exc.value)
    assert len(timed_transport.calls) == 1
    assert timed_ledger.report().actual_total == 0

    malformed, malformed_ledger, _ = make_client(TransportResponse(200, b"not json", {}))
    with pytest.raises(MalformedResponse) as exc:
        malformed.fetch("domain_available", params={"domainName": "a.example.com"})
    assert exc.value.kind == "MALFORMED"
    assert "not valid JSON" in str(exc.value)
    assert malformed_ledger.report().error_counts == {"MALFORMED": 1}

    oversized, _, _ = make_client(
        TransportResponse(200, b"x" * 200, {}), max_response_bytes=50
    )
    with pytest.raises(ResponseTooLarge):
        oversized.fetch("domain_available", params={"domainName": "a.example.com"})


# --- schema validation -------------------------------------------------------

def test_schema_validation_strips_secrets_and_rejects_malformed_records():
    payload = {
        "status": "SUCCESS",
        "domains": [{
            "domain": "CLEAN.example.com",
            "source_record_id": "r1",
            "registrant_email": "personal@example.invalid",
            "apiKey": KEY,
            "collected_at": "2026-11-29T00:00:00Z",
        }],
    }
    page = validate_response("domain_available", payload, page=1)
    assert page.discarded_fields == 2
    assert page.records == ({
        "domain": "clean.example.com",
        "source_record_id": "r1",
        "collected_at": "2026-11-29T00:00:00Z",
    },)
    assert KEY not in json.dumps(page.as_dict())

    with pytest.raises(SchemaValidationError) as exc:
        validate_response("domain_available", {
            "status": "SUCCESS", "domains": [{"domain": "bad host.example"}]
        }, page=1)
    assert "RECORD_0_INVALID_DOMAIN" in exc.value.reasons

    with pytest.raises(SchemaValidationError) as exc:
        validate_response("domain_available", {"status": "SUCCESS", "domains": "nope"}, page=1)
    assert "NO_RECORD_CONTAINER" in exc.value.reasons

    clean, discarded = sanitize_payload({"api_key": KEY, "email": "x@y.invalid", "ok": 1})
    assert clean == {"ok": 1} and discarded == 2


# --- cache and dedup ---------------------------------------------------------

def test_cache_and_dedup_avoid_second_transport_and_second_charge():
    ok = response({"status": "SUCCESS", "data": [{"domain": "a.example.com"}]})
    cached_client, cached_ledger, cached_transport = make_client(ok)
    first = cached_client.fetch("domain_available", params={"domainName": "a.example.com"})
    second = cached_client.fetch("domain_available", params={"domainName": "a.example.com"})
    assert first.from_cache is False and second.from_cache is True
    assert first.cost_charged == 1 and second.cost_charged == 1
    assert len(cached_transport.calls) == 1
    cached_report = cached_ledger.report()
    assert cached_report.cache_hits == 1 and cached_report.dedup_hits == 0
    assert cached_report.actual_total == 1 and cached_report.requests_success == 1

    whois = response({"status": "SUCCESS", "records": [{"domain": "b.example.com"}]})
    dedup_client, dedup_ledger, dedup_transport = make_client(whois)
    dedup_client.fetch("domain_whois", params={"domainName": "b.example.com"})
    again = dedup_client.fetch("domain_whois", params={"domainName": "b.example.com"})
    assert again.dedup_hit is True and again.from_cache is False
    assert len(dedup_transport.calls) == 1
    dedup_report = dedup_ledger.report()
    assert dedup_report.dedup_hits == 1 and dedup_report.cache_hits == 0
    assert dedup_report.actual_total == 2 and dedup_report.requests_success == 1


# --- offline replay ----------------------------------------------------------

def test_replay_is_deterministic_sanitized_and_has_provenance(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("replay attempted a live network call")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    first = run_replay(
        endpoint="nrd_sample", fixture_pages={1: "nrd_sample_ok.json"}, starting_balance=0
    ).as_dict()
    second = run_replay(
        endpoint="nrd_sample", fixture_pages={1: "nrd_sample_ok.json"}, starting_balance=0
    ).as_dict()
    assert first == second
    assert first["network"] == "none"
    assert first["mode"] == "offline_replay"
    assert first["production_equivalent"] is False
    assert first["pages"] == [1]
    assert first["cost_total"] == 0
    assert len(first["records"]) == 2
    assert first["records"][0]["domain"] == "brandnew.example.com"
    assert "registrant" not in json.dumps(first["records"])
    provenance = first["provenance"][0]
    assert provenance["source_id"] == "whoisfreaks:nrd_sample"
    assert provenance["observation_time"] == "2026-11-28T09:00:00Z"
    assert provenance["collection_time"] == "2026-11-29T00:00:00Z"
    assert provenance["provenance"] == "PROVIDER_REPORTED"
    assert provenance["scope"] == "DOMAIN"
    assert provenance["failure_reasons"] == []
    assert provenance["is_admissible"] is True
    assert first["ledger"]["balance_status"] == "UNVERIFIED"
    assert KEY not in json.dumps(first)

    assert (FIXTURES_DIR / "nrd_sample_ok.json").is_file()


def test_replay_error_records_failure_reasons_without_spend():
    transport = ReplayTransport({("domain_whois", 1): "rate_limited.json"})
    ledger = CreditLedger(200, owner_authorization=OWNER)
    client = WhoisFreaksClient(ledger=ledger, transport=transport, clock=lambda: 0.0)
    with pytest.raises(RateLimitError):
        client.fetch("domain_whois", params={"domainName": "x.example.com"}, page=1)
    assert client.last_provenance.failure_reasons == (
        "NO_ENTITY", "NO_OBSERVATION_TIME", "NO_COLLECTION_TIME",
        "FAILED_OUTCOME", "FAILURE_RATE_LIMIT",
    )
    assert ledger.report().actual_total == 0
    assert ledger.report().error_counts == {"RATE_LIMIT": 1}


def test_provenance_helpers_are_experimental_and_fail_closed():
    good = make_provenance(
        source_id="whoisfreaks:nrd_sample", entity="a.example.com",
        observation_time="2026-11-28T00:00:00Z", collection_time="2026-11-29T00:00:00Z",
    )
    assert good.is_admissible is True
    assert good.production_equivalent is False
    assert good.threat_verdict == "NO_THREAT_VERDICT"
    bad = make_provenance(
        source_id="", entity="", observation_time=None, collection_time=None,
        scope="WILDCARD", outcome="FAILED",
    )
    assert bad.failure_reasons == (
        "NO_TRACEABLE_SOURCE", "NO_ENTITY", "NO_OBSERVATION_TIME",
        "NO_COLLECTION_TIME", "SCOPE_NOT_DOMAIN", "FAILED_OUTCOME",
    )
    assert bad.is_admissible is False


# --- no production / live integration ---------------------------------------

def test_default_client_and_replay_never_use_live_transport(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("live urlopen called")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    ledger = CreditLedger(100, owner_authorization=OWNER)
    client = WhoisFreaksClient(ledger=ledger, api_key=Secret(KEY))
    with pytest.raises(LiveTransportDisabled):
        client.fetch("domain_available", params={"domainName": "a.example.com"})
    report = ledger.report()
    assert report.refusals == ("LIVE_TRANSPORT_DISABLED",)
    assert report.actual_total == 0 and report.requests_success == 0

    with pytest.raises(LiveTransportDisabled):
        HttpTransport(api_key=Secret(KEY), enable_live=False)
    with pytest.raises(Exception):
        HttpTransport(api_key=Secret(KEY), enable_live=True, verify_tls=False)

    replay = run_replay(
        endpoint="domain_bulk",
        fixture_pages={1: "domain_bulk_page_1.json", 2: "domain_bulk_page_2.json"},
        starting_balance=200,
        owner_authorization=OWNER,
    )
    assert replay.cost_total == 6
    assert replay.ledger["actual_total"] == 6
    assert len(replay.records) == 4
