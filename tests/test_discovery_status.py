
"""Tests for conservative domain discovery status."""

import json

from core.discovery.status import classify_domain
from core.resolver import FixtureResolver, NoopResolver


def test_unknown_domain_is_not_called_unregistered():
    status = classify_domain(
        "unknown-example.az",
        NoopResolver(),
    )

    assert status.registered is None
    assert status.active_dns is None
    assert status.website_reachable is None
    assert status.labels == ("UNKNOWN",)


def test_ct_observation_is_separate_from_registration():
    status = classify_domain(
        "example-login.az",
        NoopResolver(),
        observed_in_ct=True,
    )

    assert status.observed_in_ct is True
    assert status.registered is None
    assert "CT_OBSERVED" in status.labels


def test_verified_registration():
    status = classify_domain(
        "example-login.az",
        NoopResolver(),
        verified_registration=True,
    )

    assert status.registered is True
    assert "REGISTERED" in status.labels


def test_unreachable_website_is_not_unregistered():
    status = classify_domain(
        "example-login.az",
        NoopResolver(),
        verified_registration=True,
        verified_website_reachable=False,
    )

    assert status.registered is True
    assert status.website_reachable is False
    assert "WEBSITE_UNREACHABLE" in status.labels


def test_fixture_dns_is_marked_as_simulated(tmp_path):
    fixture_path = tmp_path / "domains.json"

    fixture_path.write_text(
        json.dumps({
            "domains": {
                "example-login.az": {
                    "a_records": ["192.0.2.10"],
                }
            }
        }),
        encoding="utf-8",
    )

    resolver = FixtureResolver(fixture_path)

    status = classify_domain(
        "example-login.az",
        resolver,
    )

    assert status.active_dns is True
    assert status.simulated is True
    assert "DNS_ACTIVE_FIXTURE" in status.labels
    assert status.registered is None


def test_explicit_dns_verification():
    status = classify_domain(
        "example-login.az",
        NoopResolver(),
        verified_dns=False,
    )

    assert status.active_dns is False
    assert "DNS_INACTIVE" in status.labels


def test_subdomain_uses_registrable_domain():
    status = classify_domain(
        "login.example.com.az",
        NoopResolver(),
    )

    # Main intentionally treats .az as a single-label public suffix (d668cf2).
    assert status.registrable == "com.az"
