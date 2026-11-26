"""CP9.1A tests for reusable, offline provider stubs."""
from __future__ import annotations

from core.enrichment.models import LookupStatus

from tests.cp91a import providers


def test_dns_stubs_cover_success_nxdomain_and_timeout() -> None:
    assert providers.dns_success().status is LookupStatus.FOUND
    assert providers.dns_success().data == ("203.0.113.10",)
    assert providers.dns_nxdomain().status is LookupStatus.NO_RECORDS
    assert providers.dns_nxdomain().data is None
    assert providers.dns_timeout().status is LookupStatus.LOOKUP_FAILED
    assert providers.dns_timeout().detail == "timeout"


def test_rdap_stubs_cover_registered_not_found_unavailable_and_rate_limit() -> None:
    registered = providers.rdap_registered("stub.example")
    assert registered.status is LookupStatus.FOUND
    assert registered.data is not None
    assert registered.data.registrar == "Stub Registrar"
    assert providers.rdap_not_found().status is LookupStatus.NO_RECORDS
    assert providers.rdap_unavailable().status is LookupStatus.SOURCE_UNAVAILABLE
    limited = providers.rdap_rate_limited()
    assert limited.http_status == 429
    assert limited.retry_after_seconds == 60


def test_ct_and_reputation_stubs() -> None:
    certificates = providers.ct_historical(("stub.example",))
    assert certificates.status is LookupStatus.FOUND
    assert certificates.data is not None
    assert certificates.data[0].logged_at == providers.CERT_LOGGED_AT
    assert providers.reputation_match().status is LookupStatus.FOUND
    assert providers.reputation_no_result().status is LookupStatus.NO_RECORDS
    assert providers.reputation_error().status is LookupStatus.SOURCE_UNAVAILABLE


def test_threat_intel_stubs_distinguish_match_stale_and_duplicate() -> None:
    match = providers.threat_match()
    stale = providers.threat_match(stale=True)
    assert match["stale"] is False and stale["stale"] is True
    assert match["checked_at"] != stale["checked_at"]
    left, right = providers.duplicate_reports()
    assert left["fingerprint"] == right["fingerprint"]
    assert left["source"] != right["source"]
    reg, missing = providers.conflicting_reports()
    assert reg.status is LookupStatus.FOUND
    assert missing.status is LookupStatus.NO_RECORDS


def test_stubs_are_deterministic_and_credential_free() -> None:
    assert providers.dns_success() == providers.dns_success()
    assert providers.rdap_registered("stub.example") == providers.rdap_registered("stub.example")
    assert providers.ct_historical(("stub.example",)) == providers.ct_historical(("stub.example",))
    assert providers.all_stub_checked_at() == providers.all_stub_checked_at()
    results = (
        providers.dns_success(), providers.dns_nxdomain(), providers.dns_timeout(),
        providers.rdap_registered("stub.example"), providers.rdap_not_found(),
        providers.rdap_unavailable(), providers.rdap_rate_limited(),
        providers.ct_historical(("stub.example",)), providers.reputation_match(),
        providers.reputation_no_result(), providers.reputation_error(),
    )
    for result in results:
        assert result.source is not None
        assert result.source.startswith("stub:"), result.source
