"""CP0.5 regression tests for the shared SSRF destination policy."""
from __future__ import annotations

import ipaddress

import pytest

from core.inspection.network import (
    NavigationBlocked,
    is_destination_allowed,
    is_prohibited_address,
    is_redirect_destination_allowed,
)


@pytest.mark.parametrize(
    "address",
    [
        "100.64.0.0",      # CGNAT first address
        "100.64.0.1",
        "100.100.100.100",
        "100.127.255.255", # CGNAT last address
    ],
)
def test_cgnat_is_blocked(address: str) -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed(f"http://{address}/")
    assert is_prohibited_address(ipaddress.ip_address(address)) is True


@pytest.mark.parametrize("address", ["100.63.255.255", "100.128.0.0", "8.8.8.8", "1.1.1.1"])
def test_addresses_outside_cgnat_remain_allowed(address: str) -> None:
    assert is_destination_allowed(f"http://{address}/") is True


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://127.0.0.1/",
        "http://169.254.169.254/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://[::1]/",
        "http://[0:0:0:0:0:0:0:1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:100.64.0.1]/",
    ],
)
def test_existing_prohibited_ranges_and_ipv6_forms_are_blocked(url: str) -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://8.8.8.8/",
        "https://1.1.1.1/",
        "http://[2606:4700:4700::1111]/",
        "http://[2001:4860:4860::8888]/",
    ],
)
def test_public_destinations_remain_allowed(url: str) -> None:
    assert is_destination_allowed(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://100.64.0.1/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
def test_redirects_to_prohibited_destinations_are_blocked(url: str) -> None:
    with pytest.raises(NavigationBlocked):
        is_redirect_destination_allowed(url)


def test_redirect_to_public_destination_is_allowed() -> None:
    assert is_redirect_destination_allowed("https://1.1.1.1/") is True


def test_ipv4_mapped_ipv6_is_classified_as_prohibited() -> None:
    assert is_prohibited_address(ipaddress.ip_address("::ffff:10.0.0.1")) is True
    assert is_prohibited_address(ipaddress.ip_address("::ffff:1.1.1.1")) is False
