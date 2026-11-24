
"""Tests for optional domain verification."""

import pytest

from core.discovery import verification


def test_offline_mode_does_not_access_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Network access is not allowed")

    monkeypatch.setattr(
        verification,
        "_resolve_public_ips",
        forbidden,
    )

    result = verification.verify_domain("example.az")

    assert result.dns_active is None
    assert result.website_reachable is None
    assert result.source == "NOT CHECKED"


def test_active_dns_and_reachable_website(monkeypatch):
    monkeypatch.setattr(
        verification,
        "_resolve_public_ips",
        lambda domain: ("93.184.215.14",),
    )

    monkeypatch.setattr(
        verification,
        "_probe_site",
        lambda domain, scheme, timeout: True,
    )

    result = verification.verify_domain(
        "example.az",
        online=True,
    )

    assert result.dns_active is True
    assert result.website_reachable is True
    assert len(result.ip_addresses) == 1


def test_active_dns_but_unreachable_website(monkeypatch):
    monkeypatch.setattr(
        verification,
        "_resolve_public_ips",
        lambda domain: ("93.184.215.14",),
    )

    monkeypatch.setattr(
        verification,
        "_probe_site",
        lambda domain, scheme, timeout: False,
    )

    result = verification.verify_domain(
        "example.az",
        online=True,
    )

    assert result.dns_active is True
    assert result.website_reachable is False


def test_failed_dns_is_unknown(monkeypatch):
    def failed_lookup(domain):
        raise OSError("DNS timeout")

    monkeypatch.setattr(
        verification,
        "_resolve_public_ips",
        failed_lookup,
    )

    result = verification.verify_domain(
        "example.az",
        online=True,
    )

    assert result.dns_active is None
    assert result.website_reachable is None


def test_website_check_can_be_disabled(monkeypatch):
    monkeypatch.setattr(
        verification,
        "_resolve_public_ips",
        lambda domain: ("93.184.215.14",),
    )

    result = verification.verify_domain(
        "example.az",
        online=True,
        check_website=False,
    )

    assert result.dns_active is True
    assert result.website_reachable is None


def test_invalid_domain():
    with pytest.raises(ValueError):
        verification.verify_domain("")


def test_invalid_timeout():
    with pytest.raises(ValueError):
        verification.verify_domain("example.az", timeout=0)


def test_normalization():
    result = verification.verify_domain("EXAMPLE.AZ.")

    assert result.domain == "example.az"
