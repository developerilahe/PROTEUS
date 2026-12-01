"""Offline tests for the DIE-07A conditional WhoisJSON fallback adapter.

Every transport is injected and deterministic. No live request, credential
read from the real environment, Neon/DB access, migration or scoring change is
involved. Policy denial and durable-quota gating are asserted explicitly.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from core.enrichment.models import LookupResult, LookupStatus, Registration
from core.providers import ProviderPolicyRegistry
from core.providers.whoisjson import (
    BASE_URL,
    CACHE_TTL_SECONDS,
    DURABLE_QUOTA_AVAILABLE,
    REQUIRES_DURABLE_QUOTA,
    AdapterCapability,
    ClientTimeout,
    CollectionOutcome,
    EndpointBlocked,
    FallbackReason,
    ForcedRefreshDisabled,
    QuotaConfig,
    QuotaLedger,
    Secret,
    TransportBlocked,
    TransportRequest,
    TransportResponse,
    WhoisJsonFallbackAdapter,
    dns_semantics_for,
    evidence_from_observation,
    http_request_kwargs,
    merge_registration,
    resolve_endpoint,
    should_query_whoisjson,
    validate_response,
)

DOMAIN = "example.com"
FROZEN_EPOCH = 1_767_225_600.0  # 2026-01-01T00:00:00Z
CHECKED_AT = "2026-01-01T00:00:00Z"

WHOIS_PAYLOAD = {
    "name": DOMAIN,
    "registered": True,
    "status": ["clientTransferProhibited"],
    "nameserver": ["a.iana-servers.net.", "b.iana-servers.net."],
    "created": "1995-08-14 04:00:00",
    "changed": "2024-08-14 04:00:00",
    "expires": "2026-08-13 04:00:00",
    "registrar": {"id": "376", "name": "IANA"},
    "dnssec": "unsigned",
    "whoisserver": "whois.iana.org",
}

COMPLETE_RDAP = Registration(
    registration_date="1995-08-14",
    expiration_date="2026-08-13",
    registrar="IANA",
    domain_statuses=("clientTransferProhibited",),
    nameservers=("a.iana-servers.net.", "b.iana-servers.net."),
)
RDAP_OK = LookupResult(
    LookupStatus.FOUND, data=COMPLETE_RDAP, source="rdap.org", checked_at=CHECKED_AT
)
RDAP_FAIL = LookupResult(
    LookupStatus.LOOKUP_FAILED, source="rdap.org", checked_at=CHECKED_AT, detail="HTTP_STATUS"
)
RDAP_MISSING = LookupResult(
    LookupStatus.FOUND,
    data=replace(COMPLETE_RDAP, registrar=None, expiration_date=None),
    source="rdap.org",
    checked_at=CHECKED_AT,
)


class Clock:
    def __init__(self, value: float = FROZEN_EPOCH) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class FakeTransport:
    """Deterministic, in-memory transport; records safe request metadata only."""

    def __init__(self, responses: list[TransportResponse] | None = None) -> None:
        self.responses = list(responses or [])
        self.requests: list[dict] = []

    def request(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request.safe_dict())
        if not self.responses:
            raise AssertionError("unexpected transport call")
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


def response(payload: dict, *, status: int = 200, headers: dict | None = None) -> TransportResponse:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    return TransportResponse(status, body, headers or {"Remaining-Requests": "999"})


def whois_response() -> TransportResponse:
    return response(dict(WHOIS_PAYLOAD))


def make_adapter(
    transport: FakeTransport, clock: Clock | None = None, **kwargs
) -> WhoisJsonFallbackAdapter:
    return WhoisJsonFallbackAdapter(
        api_key=Secret("unit-test-key-not-real"),
        transport=transport,
        clock=clock or Clock(),
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1. RDAP success with complete fields -> no fallback
# ---------------------------------------------------------------------------
def test_rdap_success_complete_does_not_query_provider():
    transport = FakeTransport()
    decision = should_query_whoisjson(RDAP_OK)
    assert decision.should_query is False
    assert decision.reason is FallbackReason.RDAP_SUCCESS_COMPLETE
    assert decision.missing_fields == ()

    evidence = make_adapter(transport).collect_whois(DOMAIN, rdap_result=RDAP_OK)
    assert evidence.collection_outcome is CollectionOutcome.NOT_REQUESTED
    assert evidence.observed_at is None and evidence.observed_at_status == "UNKNOWN"
    assert transport.requests == []


def test_corroboration_requires_explicit_permit():
    denied = should_query_whoisjson(
        RDAP_OK, corroboration_requested=True, permitted_investigation=False
    )
    assert denied.should_query is False
    assert denied.reason is FallbackReason.CORROBORATION_NOT_PERMITTED
    permitted = should_query_whoisjson(
        RDAP_OK, corroboration_requested=True, permitted_investigation=True
    )
    assert permitted.should_query is True
    assert permitted.reason is FallbackReason.CORROBORATION_REQUESTED

    transport = FakeTransport()
    evidence = make_adapter(transport).collect_whois(
        DOMAIN, rdap_result=RDAP_OK, corroboration_requested=True
    )
    assert evidence.collection_outcome is CollectionOutcome.NOT_REQUESTED
    assert transport.requests == []


# ---------------------------------------------------------------------------
# 2. RDAP failure -> fallback with typed evidence
# ---------------------------------------------------------------------------
def test_rdap_failure_triggers_fallback_with_provenance():
    transport = FakeTransport([whois_response()])
    decision = should_query_whoisjson(RDAP_FAIL)
    assert decision.should_query is True
    assert decision.reason is FallbackReason.RDAP_FAILED_OR_UNSUPPORTED

    evidence = make_adapter(transport).collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.SUCCESS
    assert evidence.is_admissible is True
    assert evidence.source_id == "whoisjson:whois"
    assert evidence.provenance == "PROVIDER_REPORTED"
    assert evidence.license_reference and "WhoisJSON" in evidence.license_reference
    assert evidence.collection_time == "2026-01-01T00:00:00Z"
    assert evidence.observed_at == "1995-08-14T04:00:00Z"
    assert evidence.observed_at_status == "UTC_UNVERIFIED"
    assert evidence.fields["registrar"]["name"] == "IANA"
    assert evidence.threat_verdict == "NO_THREAT_VERDICT"
    assert evidence.cost_charged == 1
    assert len(transport.requests) == 1


# ---------------------------------------------------------------------------
# 3. Missing important field -> fallback
# ---------------------------------------------------------------------------
def test_missing_important_registration_field_triggers_fallback():
    decision = should_query_whoisjson(RDAP_MISSING)
    assert decision.should_query is True
    assert decision.reason is FallbackReason.RDAP_INCOMPLETE
    assert "registrar" in decision.missing_fields
    assert "expiration_date" in decision.missing_fields

    transport = FakeTransport([whois_response()])
    evidence = make_adapter(transport).collect_whois(DOMAIN, rdap_result=RDAP_MISSING)
    assert evidence.collection_outcome is CollectionOutcome.SUCCESS
    assert len(transport.requests) == 1


def test_merge_preserves_native_values_and_records_conflicts():
    evidence = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK,
        "whois",
        validate_response("whois", WHOIS_PAYLOAD, collection_time=CHECKED_AT),
    )
    native = replace(COMPLETE_RDAP, registrar="Native Registrar")
    merged = merge_registration(native, evidence)
    assert merged.native["registrar"] == "Native Registrar"
    assert merged.as_dict()["native_preserved"] is True
    assert any(item.field == "registrar" for item in merged.conflicts)
    assert all(item.resolution == "PRESERVED_BOTH" for item in merged.conflicts)

    merged_missing = merge_registration(replace(COMPLETE_RDAP, registrar=None), evidence)
    assert merged_missing.native.get("registrar") is None
    assert merged_missing.provider_only["registrar"] == "IANA"


# ---------------------------------------------------------------------------
# 4. Policy denial is fail-closed and makes no request
# ---------------------------------------------------------------------------
def test_policy_denial_blocks_whois_collection():
    transport = FakeTransport()
    adapter = WhoisJsonFallbackAdapter(
        api_key=Secret("unit-test-key-not-real"),
        transport=transport,
        policy_registry=ProviderPolicyRegistry([]),  # no registered policy
        clock=Clock(),
    )
    evidence = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.BLOCKED_POLICY
    assert "POLICY_UNKNOWN_PROVIDER" in evidence.failure_reasons
    assert transport.requests == []


def test_dns_and_certificate_capabilities_are_gated():
    transport = FakeTransport()
    adapter = make_adapter(transport)
    dns_evidence = adapter.collect_dns(DOMAIN, rdap_result=RDAP_FAIL)
    assert dns_evidence.collection_outcome is CollectionOutcome.BLOCKED_POLICY
    assert "POLICY_UNKNOWN_PROVIDER" in dns_evidence.failure_reasons

    cert_evidence = adapter.collect_certificate(DOMAIN)
    assert cert_evidence.collection_outcome is CollectionOutcome.BLOCKED_CAPABILITY
    assert "CERTIFICATE_FALLBACK_DISABLED" in cert_evidence.failure_reasons
    assert (
        "CACHED_PROVIDER_CERT_DOES_NOT_PROVE_CURRENT_LIVE_HTTPS" in cert_evidence.notes
    )

    enabled = make_adapter(transport, enable_certificate_fallback=True)
    enabled_evidence = enabled.collect_certificate(
        DOMAIN, corroboration_requested=True, permitted_investigation=True
    )
    assert enabled_evidence.collection_outcome is CollectionOutcome.BLOCKED_POLICY
    assert transport.requests == []


# ---------------------------------------------------------------------------
# 5. Cache and dedup semantics preserve the original observation time
# ---------------------------------------------------------------------------
def test_cache_then_dedup_do_not_spend_quota_or_relabel_observation():
    clock = Clock()
    transport = FakeTransport([whois_response()])
    adapter = make_adapter(transport, clock=clock)

    first = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    second = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert second.from_cache is True and second.dedup_hit is False
    assert second.cost_charged == 0
    assert second.collection_time == first.collection_time
    assert second.observed_at == first.observed_at
    assert len(transport.requests) == 1

    clock.advance(CACHE_TTL_SECONDS + 1.0)
    third = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert third.from_cache is False and third.dedup_hit is True
    assert third.cost_charged == 0
    assert third.collection_time == first.collection_time
    assert third.cache_age_seconds >= CACHE_TTL_SECONDS
    assert len(transport.requests) == 1
    report = adapter.safe_report()["ledger"]
    assert report["cache_hits"] == 1 and report["dedup_hits"] == 1
    assert report["requests_consumed"] == 1


# ---------------------------------------------------------------------------
# 6. Ambiguous negatives, missing TTL/time and no authoritative negative
# ---------------------------------------------------------------------------
def test_dns_and_no_match_negatives_are_explicit_and_not_authoritative():
    nx = validate_response(
        "nslookup", {"name": DOMAIN, "status": "NXDOMAIN"}, collection_time=CHECKED_AT
    )
    nx_semantics = dns_semantics_for(nx)
    assert nx.result_kind == "NXDOMAIN"
    assert nx_semantics.negative_kind == "PROVIDER_NXDOMAIN"
    assert nx_semantics.authoritative_negative is False
    assert nx_semantics.ambiguous_negative is True
    assert nx_semantics.observation_time_status == "UNKNOWN"

    nodata = validate_response("nslookup", {"name": DOMAIN}, collection_time=CHECKED_AT)
    nodata_semantics = dns_semantics_for(nodata)
    assert nodata.result_kind == "NODATA"
    assert nodata_semantics.negative_kind == "PROVIDER_NODATA"
    assert nodata_semantics.authoritative_negative is False
    assert nodata_semantics.ttl_status == "NOT_SUPPLIED"

    valued = validate_response(
        "nslookup", {"name": DOMAIN, "A": ["93.184.215.14"], "ttl": {"A": 3600}},
        collection_time=CHECKED_AT,
    )
    valued_semantics = dns_semantics_for(valued)
    assert valued_semantics.ttl_status == "PROVIDER_SUPPLIED"
    assert valued_semantics.negative_kind == "NONE"
    assert valued_semantics.authoritative_negative is False

    evidence = evidence_from_observation(
        AdapterCapability.CONDITIONAL_DNS, "nslookup", nodata
    )
    assert evidence.observed_at is None and evidence.observed_at_status == "UNKNOWN"
    assert "AMBIGUOUS_NEGATIVE_FROM_CACHED_PROVIDER" in evidence.notes

    no_match = validate_response(
        "whois", {"name": DOMAIN, "registered": False}, collection_time=CHECKED_AT
    )
    no_match_evidence = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois", no_match
    )
    assert no_match_evidence.collection_outcome is CollectionOutcome.NO_MATCH
    assert "PROVIDER_NO_MATCH_IS_NOT_AUTHORITATIVE_NEGATIVE" in no_match_evidence.notes
    assert "negative_assertion" not in no_match_evidence.as_dict()


def test_redaction_is_preserved_and_personal_fields_are_discarded():
    observation = validate_response(
        "whois",
        {
            "name": DOMAIN,
            "registered": True,
            "contacts": {
                "owner": [{"name": "REDACTED FOR PRIVACY", "email": "private@example.invalid"}]
            },
        },
        collection_time=CHECKED_AT,
    )
    assert observation.redaction_signal is True
    assert "contacts" not in observation.fields
    assert observation.discarded_fields >= 1
    evidence = evidence_from_observation(
        AdapterCapability.WHOIS_FALLBACK, "whois", observation
    )
    assert "REDACTION_PRESERVED" in evidence.notes
    assert "private@example.invalid" not in json.dumps(evidence.as_dict())


# ---------------------------------------------------------------------------
# 7. Quota exhaustion and Remaining-Requests reconciliation
# ---------------------------------------------------------------------------
def test_shared_monthly_quota_exhaustion_stops_requests():
    transport = FakeTransport([whois_response()])
    adapter = make_adapter(transport, quotas=QuotaConfig(monthly_request_ceiling=1))
    first = adapter.collect_whois("example.com", rdap_result=RDAP_FAIL)
    second = adapter.collect_whois("example.org", rdap_result=RDAP_FAIL)
    assert first.collection_outcome is CollectionOutcome.SUCCESS
    assert second.collection_outcome is CollectionOutcome.BLOCKED_QUOTA
    assert "QUOTA_EXHAUSTED" in second.failure_reasons
    assert len(transport.requests) == 1
    assert adapter.ledger.report()["requests_consumed"] == 1


def test_provider_remaining_header_can_stop_early():
    transport = FakeTransport([
        response(
            dict(WHOIS_PAYLOAD), headers={"Remaining-Requests": "0"}
        )
    ])
    adapter = make_adapter(transport)
    adapter.collect_whois("example.com", rdap_result=RDAP_FAIL)
    assert adapter.ledger.report()["remaining_reported"] == 0
    evidence = adapter.collect_whois("example.org", rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.BLOCKED_QUOTA
    assert len(transport.requests) == 1


def test_endpoint_costs_are_explicit_and_shared():
    ledger = QuotaLedger(QuotaConfig(), Clock())
    endpoint = resolve_endpoint("whois")
    assert ledger.reserve(endpoint) == 1
    forced = QuotaLedger(QuotaConfig(force_refresh_enabled=True), Clock())
    assert forced.reserve(endpoint, force_refresh=True) == 2


# ---------------------------------------------------------------------------
# 8. Authentication failure is classified and redacted
# ---------------------------------------------------------------------------
def test_auth_failure_is_classified_and_never_leaks_the_key():
    secret = "unit-test-key-not-real"
    transport = FakeTransport([
        response(
            {"message": f"invalid token TOKEN={secret}"}, status=401,
            headers={"Remaining-Requests": "999"},
        )
    ])
    adapter = WhoisJsonFallbackAdapter(
        api_key=Secret(secret), transport=transport, clock=Clock()
    )
    evidence = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.FAILURE
    assert "FAILURE_AUTH" in evidence.failure_reasons
    assert secret not in json.dumps(evidence.as_dict())
    assert secret not in json.dumps(adapter.safe_report())
    assert secret not in repr(adapter) and secret not in str(adapter._api_key)
    assert adapter.ledger.report()["error_counts"]["AUTH"] == 1


# ---------------------------------------------------------------------------
# 9. Rate limit is enforced without hidden retries
# ---------------------------------------------------------------------------
def test_rate_limit_blocks_without_waiting_or_retrying():
    clock = Clock()
    transport = FakeTransport([whois_response()])
    adapter = make_adapter(transport, clock=clock)
    first = adapter.collect_whois("example.com", rdap_result=RDAP_FAIL)
    second = adapter.collect_whois("example.org", rdap_result=RDAP_FAIL)
    assert first.collection_outcome is CollectionOutcome.SUCCESS
    assert second.collection_outcome is CollectionOutcome.BLOCKED_RATE_LIMIT
    assert "RATE_LIMIT" in second.failure_reasons
    assert len(transport.requests) == 1
    clock.advance(3.5)  # past the 3.1s minimum, avoiding float rounding noise
    third = adapter.collect_whois("example.org", rdap_result=RDAP_FAIL)
    assert third.collection_outcome is CollectionOutcome.SUCCESS
    assert len(transport.requests) == 2


# ---------------------------------------------------------------------------
# 10. Invalid responses fail closed
# ---------------------------------------------------------------------------
def test_invalid_json_and_schema_are_classified_as_failures():
    bad_json = FakeTransport([TransportResponse(200, b"{not json", {})])
    evidence = make_adapter(bad_json).collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.FAILURE
    assert "FAILURE_MALFORMED" in evidence.failure_reasons
    assert "{not json" not in json.dumps(evidence.as_dict())

    bad_schema = FakeTransport([
        response({"name": DOMAIN, "registered": True, "created": "not-a-date"})
    ])
    adapter = make_adapter(bad_schema)
    evidence = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.FAILURE
    assert "FAILURE_MALFORMED" in evidence.failure_reasons
    assert adapter.ledger.report()["error_counts"]["MALFORMED"] >= 1
    assert "not-a-date" not in json.dumps(adapter.safe_report())


# ---------------------------------------------------------------------------
# 11. Forced refresh is disabled by default
# ---------------------------------------------------------------------------
def test_forced_refresh_is_disabled_and_costs_two_only_when_explicitly_enabled():
    transport = FakeTransport()
    adapter = make_adapter(transport)
    evidence = adapter.collect_whois(
        DOMAIN, rdap_result=RDAP_FAIL, force_refresh=True
    )
    assert evidence.collection_outcome is CollectionOutcome.BLOCKED_CAPABILITY
    assert "FORCED_REFRESH_DISABLED" in evidence.failure_reasons
    assert transport.requests == []
    assert QuotaConfig().force_refresh_enabled is False
    with pytest.raises(ForcedRefreshDisabled):
        adapter._fetch("whois", DOMAIN, force_refresh=True)


# ---------------------------------------------------------------------------
# 12. No network: default and live-transport gate
# ---------------------------------------------------------------------------
def test_no_network_by_default_and_live_transport_blocked_by_durable_quota():
    adapter = WhoisJsonFallbackAdapter(clock=Clock())
    evidence = adapter.collect_whois(DOMAIN, rdap_result=RDAP_FAIL)
    assert evidence.collection_outcome is CollectionOutcome.BLOCKED_TRANSPORT
    assert "LIVE_TRANSPORT_DISABLED" in evidence.failure_reasons
    assert "LIVE_TRANSPORT_DISABLED" in adapter.safe_report()["ledger"]["refusals"]
    assert REQUIRES_DURABLE_QUOTA is True
    assert DURABLE_QUOTA_AVAILABLE is False
    with pytest.raises(TransportBlocked):
        WhoisJsonFallbackAdapter(
            api_key=Secret("unit-test-key-not-real"),
            allow_live_transport=True,
            clock=Clock(),
        )


def test_secure_transport_configuration_and_endpoint_allowlist():
    request = TransportRequest(
        endpoint="whois", path="/whois", params=(("domain", DOMAIN),),
        timeout=ClientTimeout(), capability=AdapterCapability.WHOIS_FALLBACK,
    )
    kwargs = http_request_kwargs(request, Secret("unit-secret-abc"))
    assert kwargs["url"] == BASE_URL + "/whois"
    assert "unit-secret-abc" not in kwargs["url"]
    assert "unit-secret-abc" not in str(kwargs["params"])
    assert kwargs["headers"]["Authorization"] == "TOKEN=unit-secret-abc"
    assert kwargs["verify"] is True
    assert kwargs["allow_redirects"] is False
    assert kwargs["timeout"] == (5.0, 10.0)
    for unsupported in ("subdomains", "reverseWhois", "domain/email-intelligence",
                        "whois?force=1", "/whois"):
        with pytest.raises(EndpointBlocked):
            resolve_endpoint(unsupported)


def test_production_module_does_not_import_experiments():
    source = Path(__file__).parents[1] / "core" / "providers" / "whoisjson.py"
    text = source.read_text(encoding="utf-8")
    assert "from experiments" not in text
    assert "import experiments" not in text
