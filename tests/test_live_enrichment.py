
"""Controlled live enrichment smoke test.

Disabled by default. Run only against an authorized domain.
"""

import os
import time
from datetime import datetime, timedelta

import pytest

from core.resolver import DynamicResolver
from core.enrichment.models import LookupStatus


pytestmark = pytest.mark.skipif(
    os.environ.get("PROTEUS_LIVE_ENRICHMENT") != "1",
    reason="Set PROTEUS_LIVE_ENRICHMENT=1 to opt in",
)


def test_controlled_live_enrichment(tmp_path):
    domain = os.environ.get("PROTEUS_LIVE_DOMAIN")

    assert domain, "An authorized domain must be specified"

    resolver = DynamicResolver(
        tmp_path / "domains.json",
        online=True,
    )

    started = time.monotonic()

    facts, result = resolver.resolve(domain, domain)

    elapsed = time.monotonic() - started

    evidence = {
        "DNS A": result.dns.a,
        "DNS AAAA": result.dns.aaaa,
        "DNS MX": result.dns.mx,
        "DNS NS": result.dns.ns,
        "DNS TXT": result.dns.txt,
        "DNS SPF": result.dns.spf,
        "DNS DMARC": result.dns.dmarc,
        "RDAP": result.rdap,
        "Certificates": result.certificates,
        "Reputation": result.reputation,
    }

    for infra in result.infrastructure:
        evidence[f"IP {infra.address} registration"] = (
            infra.registration
        )
        evidence[f"IP {infra.address} PTR"] = infra.ptr

    print(f"\nDomain: {domain}")
    print(f"Elapsed: {elapsed:.2f} seconds")
    print(f"Collection note: {result.collection_note}")

    for name, item in evidence.items():
        print(
            f"\n{name}: {item.status.value}"
            f"\n  Source: {item.source}"
            f"\n  Checked at: {item.checked_at}"
            f"\n  Detail: {item.detail}"
            f"\n  Data: {item.data}"
        )

        if item.status == LookupStatus.FOUND:
            assert item.data is not None

        else:
            assert item.data is None

        if item.status in (
            LookupStatus.FOUND,
            LookupStatus.NO_RECORDS,
            LookupStatus.LOOKUP_FAILED,
        ):
            assert item.source
            assert item.checked_at

        if item.checked_at:
            timestamp = datetime.fromisoformat(
                item.checked_at.replace("Z", "+00:00")
            )
            assert timestamp.utcoffset() == timedelta(0)

        if item.status == LookupStatus.NOT_COLLECTED:
            assert item.checked_at is None

        assert "OFFLINE FIXTURE" not in (
            item.source or ""
        ).upper()

    if facts is not None:
        assert facts.source == "LIVE PUBLIC"

    assert resolver._fixture is None
    assert resolver._live_attempts == 1
    assert not result.collection_note

    attempted_ip_count = sum(
        1 for infra in result.infrastructure
        if (
            infra.registration.status
            != LookupStatus.NOT_COLLECTED
            or infra.ptr.status
            != LookupStatus.NOT_COLLECTED
        )
    )

    assert attempted_ip_count <= resolver.IP_CAP
