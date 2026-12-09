
"""Regression tests for live enrichment reliability."""

from unittest.mock import patch

from core.resolver import LIVE_SCAN_BUDGET, DynamicResolver

# Independent expected value: the production whole-scan budget is 40 seconds.
# The test must not derive its expectation from the constant it verifies.
EXPECTED_SCAN_BUDGET = 40.0
from core.enrichment.models import LookupResult, LookupStatus


def test_dns_exception_is_not_reported_as_timeout(tmp_path):
    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    with (
        patch(
            "core.resolver.lookup_dns",
            side_effect=RuntimeError("Unexpected DNS error"),
        ),
        patch(
            "core.resolver.lookup_rdap",
            return_value=unavailable,
        ),
        patch(
            "core.resolver.lookup_certificates",
            return_value=unavailable,
        ),
        patch(
            "core.resolver.lookup_reputation",
            return_value=unavailable,
        ),
    ):
        result = resolver.lookup_enrichment(
            "example.com",
            "example.com",
        )

    assert result.dns.a.status == LookupStatus.LOOKUP_FAILED
    assert result.dns.a.detail == "RuntimeError"
    assert result.dns.a.source == "System DNS"
    assert result.dns.a.checked_at is not None


def test_dns_timeout_is_classified_correctly():
    from core.resolver import _dns_status, _timed_out_lookup
    from core.enrichment.models import DnsEnrichment

    dns = DnsEnrichment(
        a=_timed_out_lookup("System DNS")
    )

    status, checked_at = _dns_status(dns)

    assert status == "timeout"
    assert checked_at is not None



def test_ip_lookup_exception_is_not_reported_as_skipped(tmp_path):
    from datetime import datetime, timezone
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True
    )

    dns = DnsEnrichment(
        a=LookupResult(
            status=LookupStatus.FOUND,
            data=("93.184.216.34",),
            source="Mock DNS",
            checked_at=datetime.now(timezone.utc).isoformat(),
        )
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    with (
        patch("core.resolver.lookup_dns", return_value=dns),
        patch("core.resolver.lookup_rdap", return_value=unavailable),
        patch("core.resolver.lookup_certificates", return_value=unavailable),
        patch("core.resolver.lookup_reputation", return_value=unavailable),
        patch("core.resolver.lookup_ip", side_effect=RuntimeError("IP lookup error")),
    ):
        result = resolver.lookup_enrichment(
            "example.com", "example.com"
        )

    assert len(result.infrastructure) == 1

    infrastructure = result.infrastructure[0]

    assert infrastructure.registration.status == LookupStatus.LOOKUP_FAILED
    assert infrastructure.ptr.status == LookupStatus.LOOKUP_FAILED



def test_ip_lookup_timeout_is_not_reported_as_skipped(tmp_path):
    from datetime import datetime, timezone
    from threading import Event
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    dns = DnsEnrichment(
        a=LookupResult(
            status=LookupStatus.FOUND,
            data=("93.184.216.34",),
            source="Mock DNS",
            checked_at=datetime.now(timezone.utc).isoformat(),
        )
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    started = Event()
    release = Event()

    def slow_ip_lookup(*args, **kwargs):
        started.set()
        release.wait(timeout=5)

    try:
        with (
            patch("core.resolver.LIVE_DOMAIN_BUDGET", 0.5),
            patch("core.resolver.lookup_dns", return_value=dns),
            patch("core.resolver.lookup_rdap", return_value=unavailable),
            patch("core.resolver.lookup_certificates", return_value=unavailable),
            patch("core.resolver.lookup_reputation", return_value=unavailable),
            patch("core.resolver.lookup_ip", side_effect=slow_ip_lookup),
        ):
            result = resolver.lookup_enrichment(
                "example.com", "example.com"
            )

        assert started.is_set()
        assert len(result.infrastructure) == 1

        infrastructure = result.infrastructure[0]

        assert infrastructure.registration.status == LookupStatus.LOOKUP_FAILED
        assert infrastructure.ptr.status == LookupStatus.LOOKUP_FAILED
        assert "timed out" in infrastructure.registration.detail.lower()

    finally:
        release.set()



def test_provider_failure_does_not_stop_enrichment(tmp_path):
    from datetime import datetime, timezone
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    timestamp = datetime.now(timezone.utc).isoformat()

    dns = DnsEnrichment(
        ns=LookupResult(
            status=LookupStatus.FOUND,
            data=("ns1.example.com.",),
            source="Mock DNS",
            checked_at=timestamp,
        )
    )

    certificates = LookupResult(
        status=LookupStatus.NO_RECORDS,
        source="Mock certificate provider",
        checked_at=timestamp,
    )

    reputation = LookupResult(
        status=LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock reputation provider",
        detail="Provider unavailable",
    )

    with (
        patch("core.resolver.lookup_dns", return_value=dns),
        patch("core.resolver.lookup_rdap", side_effect=RuntimeError("RDAP failure")),
        patch("core.resolver.lookup_certificates", return_value=certificates),
        patch("core.resolver.lookup_reputation", return_value=reputation),
        patch("core.resolver.lookup_ip") as ip_lookup,
    ):
        result = resolver.lookup_enrichment(
            "example.com", "example.com"
        )

    assert result.dns.ns == dns.ns

    assert result.rdap.status == LookupStatus.LOOKUP_FAILED
    assert result.rdap.source == "RDAP"
    assert result.rdap.detail == "RuntimeError"
    assert result.rdap.checked_at is not None

    assert result.certificates == certificates
    assert result.reputation == reputation

    ip_lookup.assert_not_called()



def test_live_enrichment_respects_eight_domain_cap(tmp_path):
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    with (
        patch("core.resolver.time.monotonic", return_value=100.0),
        patch("core.resolver.lookup_dns", return_value=DnsEnrichment()) as dns_mock,
        patch("core.resolver.lookup_rdap", return_value=unavailable) as rdap_mock,
        patch("core.resolver.lookup_certificates", return_value=unavailable) as cert_mock,
        patch("core.resolver.lookup_reputation", return_value=unavailable) as rep_mock,
        patch("core.resolver.lookup_ip") as ip_mock,
    ):
        results = [
            resolver.lookup_enrichment(
                f"domain{i}.example.com",
                "example.com",
            )
            for i in range(10)
        ]

    assert len(results) == 10

    assert dns_mock.call_count == 8
    assert rdap_mock.call_count == 8
    assert cert_mock.call_count == 8
    assert rep_mock.call_count == 8

    assert resolver._live_attempts == 8

    for result in results[:8]:
        assert result.rdap.status == LookupStatus.SOURCE_UNAVAILABLE

    for result in results[8:]:
        assert result.collection_note == "Scan lookup budget reached"
        assert result.dns.a.status == LookupStatus.NOT_COLLECTED
        assert result.rdap.status == LookupStatus.NOT_COLLECTED
        assert result.certificates.status == LookupStatus.NOT_COLLECTED
        assert result.reputation.status == LookupStatus.NOT_COLLECTED

    ip_mock.assert_not_called()






def test_ip_enrichment_respects_four_ip_cap(tmp_path):
    from datetime import datetime, timezone
    from core.enrichment.models import (
        DnsEnrichment,
        IpInfrastructure,
    )

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    addresses = (
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "208.67.222.222",
        "8.8.4.4",
        "1.0.0.1",
        "1.1.1.1",
    )

    timestamp = datetime.now(timezone.utc).isoformat()

    dns = DnsEnrichment(
        a=LookupResult(
            status=LookupStatus.FOUND,
            data=addresses,
            source="Mock DNS",
            checked_at=timestamp,
        )
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    def mock_ip_lookup(ip, **kwargs):
        return IpInfrastructure(
            ip,
            registration=unavailable,
            ptr=unavailable,
        )

    with (
        patch("core.resolver.lookup_dns", return_value=dns),
        patch("core.resolver.lookup_rdap", return_value=unavailable),
        patch("core.resolver.lookup_certificates", return_value=unavailable),
        patch("core.resolver.lookup_reputation", return_value=unavailable),
        patch("core.resolver.lookup_ip", side_effect=mock_ip_lookup) as ip_mock,
    ):
        result = resolver.lookup_enrichment(
            "example.com", "example.com"
        )

    assert ip_mock.call_count == 4
    assert len(result.infrastructure) == 6

    attempted_ips = {
        call.args[0] for call in ip_mock.call_args_list
    }

    assert attempted_ips == set(addresses[:4])

    for item in result.infrastructure[:4]:
        assert item.registration.status == LookupStatus.SOURCE_UNAVAILABLE
        assert item.ptr.status == LookupStatus.SOURCE_UNAVAILABLE

    for item in result.infrastructure[4:]:
        assert item.registration.status == LookupStatus.NOT_COLLECTED
        assert item.ptr.status == LookupStatus.NOT_COLLECTED
        assert item.registration.detail == "IP lookup budget reached"





def test_scan_budget_prevents_new_lookups(tmp_path):
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    with (
        patch("core.resolver.time.monotonic", return_value=100.0) as clock,
        patch("core.resolver.lookup_dns", return_value=DnsEnrichment()) as dns_mock,
        patch("core.resolver.lookup_rdap", return_value=unavailable) as rdap_mock,
        patch("core.resolver.lookup_certificates", return_value=unavailable) as cert_mock,
        patch("core.resolver.lookup_reputation", return_value=unavailable) as rep_mock,
        patch("core.resolver.lookup_ip") as ip_mock,
    ):
        first = resolver.lookup_enrichment(
            "first.example.com",
            "example.com",
        )

        assert LIVE_SCAN_BUDGET == EXPECTED_SCAN_BUDGET
        assert resolver._live_deadline == 100.0 + EXPECTED_SCAN_BUDGET

        # Simulate the whole live-lookup window passing: no new lookups allowed.
        clock.return_value = 100.0 + EXPECTED_SCAN_BUDGET + 1.0

        second = resolver.lookup_enrichment(
            "second.example.com",
            "example.com",
        )

    assert first.rdap.status == LookupStatus.SOURCE_UNAVAILABLE

    assert second.collection_note == "Scan lookup budget reached"
    assert second.dns.a.status == LookupStatus.NOT_COLLECTED
    assert second.rdap.status == LookupStatus.NOT_COLLECTED
    assert second.certificates.status == LookupStatus.NOT_COLLECTED
    assert second.reputation.status == LookupStatus.NOT_COLLECTED

    assert dns_mock.call_count == 1
    assert rdap_mock.call_count == 1
    assert cert_mock.call_count == 1
    assert rep_mock.call_count == 1

    assert resolver._live_attempts == 1

    ip_mock.assert_not_called()










def test_domain_budget_handles_slow_provider(tmp_path):
    from datetime import datetime, timezone
    from threading import Event
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    timestamp = datetime.now(timezone.utc).isoformat()

    dns = DnsEnrichment(
        ns=LookupResult(
            status=LookupStatus.FOUND,
            data=("ns1.example.com.",),
            source="Mock DNS",
            checked_at=timestamp,
        )
    )

    no_records = LookupResult(
        LookupStatus.NO_RECORDS,
        source="Mock provider",
        checked_at=timestamp,
    )

    started = Event()
    release = Event()
    finished = Event()

    def slow_rdap(*args, **kwargs):
        started.set()
        try:
            release.wait(timeout=5)
            return no_records
        finally:
            finished.set()

    try:
        with (
            patch("core.resolver.LIVE_DOMAIN_BUDGET", 0.5),
            patch("core.resolver.lookup_dns", return_value=dns),
            patch("core.resolver.lookup_rdap", side_effect=slow_rdap),
            patch("core.resolver.lookup_certificates", return_value=no_records),
            patch("core.resolver.lookup_reputation", return_value=no_records),
            patch("core.resolver.lookup_ip") as ip_mock,
        ):
            result = resolver.lookup_enrichment(
                "example.com", "example.com"
            )

            assert started.is_set()
            assert not finished.is_set()

            assert result.rdap.status == LookupStatus.LOOKUP_FAILED
            assert result.rdap.detail == "Lookup timed out"
            assert result.rdap.source == "RDAP"
            assert result.rdap.checked_at is not None

            assert result.dns.ns == dns.ns
            assert result.certificates == no_records
            assert result.reputation == no_records

            ip_mock.assert_not_called()

    finally:
        release.set()
        if started.is_set():
            finished.wait(timeout=2)



def test_live_mode_does_not_fall_back_to_fixture(tmp_path):
    from core.enrichment.models import DnsEnrichment

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    unavailable = LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="Mock provider",
        detail="Provider unavailable",
    )

    dns = DnsEnrichment(
        a=unavailable,
        aaaa=unavailable,
        mx=unavailable,
        ns=unavailable,
        txt=unavailable,
        spf=unavailable,
        dmarc=unavailable,
    )

    with (
        patch("core.resolver.lookup_dns", return_value=dns),
        patch("core.resolver.lookup_rdap", return_value=unavailable),
        patch("core.resolver.lookup_certificates", return_value=unavailable),
        patch("core.resolver.lookup_reputation", return_value=unavailable),
        patch("core.resolver.lookup_ip") as ip_mock,
        patch("core.resolver.FixtureResolver.lookup") as fixture_mock,
        patch("core.resolver._enrich") as synthetic_mock,
    ):
        facts, result = resolver.resolve(
            "example.com", "example.com"
        )

    assert resolver._fixture is None

    assert result.dns == dns
    assert result.rdap == unavailable
    assert result.certificates == unavailable
    assert result.reputation == unavailable

    assert result.dns.a.data is None
    assert result.dns.aaaa.data is None
    assert result.rdap.data is None
    assert result.certificates.data is None
    assert result.reputation.data is None

    assert not result.infrastructure

    fixture_mock.assert_not_called()
    synthetic_mock.assert_not_called()
    ip_mock.assert_not_called()



def test_offline_fixture_is_deterministic(tmp_path):
    import json
    from datetime import datetime, timezone

    fixture_path = tmp_path / "domains.json"

    fixture_path.write_text(
        json.dumps({
            "domains": {
                "example.com": {
                    "mx_records": ["mail.example.com"],
                    "created_days_ago": 120,
                }
            }
        }),
        encoding="utf-8",
    )

    fixed_time = datetime(
        2026, 1, 1, 12, 0, 0,
        tzinfo=timezone.utc,
    )

    with patch("core.resolver._now", return_value=fixed_time):
        first_resolver = DynamicResolver(
            fixture_path, online=False
        )

        second_resolver = DynamicResolver(
            fixture_path, online=False
        )

        first, _ = first_resolver.resolve(
            "example.com", "example.com"
        )

        second, _ = second_resolver.resolve(
            "example.com", "example.com"
        )

    assert first is not None
    assert second is not None

    assert first == second

    assert first.source == "OFFLINE FIXTURE"
    assert first.dns_status == "fixture"
    assert first.observed_at is None

    assert first.a_records
    assert first.asn
    assert first.tls_fingerprint




def test_offline_mode_never_calls_live_providers(tmp_path):
    import json

    fixture_path = tmp_path / "domains.json"

    fixture_path.write_text(
        json.dumps({
            "domains": {
                "example.com": {
                    "a_records": ["192.0.2.10"],
                    "created_days_ago": 120,
                }
            }
        }),
        encoding="utf-8",
    )

    with (
        patch("core.resolver.lookup_dns") as dns_mock,
        patch("core.resolver.lookup_rdap") as rdap_mock,
        patch("core.resolver.lookup_certificates") as cert_mock,
        patch("core.resolver.lookup_reputation") as rep_mock,
        patch("core.resolver.lookup_ip") as ip_mock,
    ):
        resolver = DynamicResolver(
            fixture_path, online=False
        )

        facts, result = resolver.resolve(
            "example.com", "example.com"
        )

    assert facts is not None
    assert facts.source == "OFFLINE FIXTURE"
    assert facts.dns_status == "fixture"
    assert facts.a_records == ("192.0.2.10",)

    assert result.collection_note == "Live enrichment disabled"

    for field in (
        "a", "aaaa", "mx", "ns",
        "txt", "spf", "dmarc",
    ):
        record = getattr(result.dns, field)
        assert record.status == LookupStatus.NOT_COLLECTED
        assert record.data is None

    assert result.rdap.status == LookupStatus.NOT_COLLECTED
    assert result.certificates.status == LookupStatus.NOT_COLLECTED
    assert result.reputation.status == LookupStatus.NOT_COLLECTED

    assert not result.infrastructure
    assert resolver._live_attempts == 0

    dns_mock.assert_not_called()
    rdap_mock.assert_not_called()
    cert_mock.assert_not_called()
    rep_mock.assert_not_called()
    ip_mock.assert_not_called()
