"""Offline tests: no requests are sent to crt.sh."""
import json
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

import pytest

from core.discovery.certificate_transparency import (
    CTLookupError,
    search_ct_domains,
)
from core.normalize import to_ascii


RECORDS = [
    {
        "id": 101,
        "name_value": (
            "pashabank.az\nwww.pashabank.az\n"
            "pashabank-login.az\n*.pashabank-login.az\n"
            "unrelated.example"
        ),
    },
    {"id": 102, "name_value": "PASHABANK-LOGIN.AZ\nlogin-pashabank.xyz"},
    {"id": 103, "name_value": "pashabank-check.az\npаshabank-verify.az"},  # Cyrillic a
]


def fake_fetch(url: str, timeout: float) -> bytes:
    assert url.startswith("https://crt.sh/?")
    assert parse_qs(urlsplit(url).query)["q"] == ["%pashabank%"]
    assert parse_qs(urlsplit(url).query)["output"] == ["json"]
    assert timeout == 20.0
    return json.dumps(RECORDS).encode("utf-8")


def test_discovers_and_deduplicates_names():
    results = search_ct_domains("pashabank.az", fetcher=fake_fetch)
    names = {item.domain for item in results}
    assert "pashabank-login.az" in names
    assert "login-pashabank.xyz" in names
    assert to_ascii("pаshabank-verify.az") in names
    assert "pashabank.az" not in names
    assert "www.pashabank.az" not in names
    assert "unrelated.example" not in names
    assert len(names) == len(results)


def test_certificate_evidence_is_combined():
    results = search_ct_domains("pashabank.az", fetcher=fake_fetch)
    entry = next(r for r in results if r.domain == "pashabank-login.az")
    assert entry.certificate_ids == (101, 102)
    assert entry.source == "crt.sh"


def test_allowlist_excludes_additional_owned_domain():
    results = search_ct_domains(
        "pashabank.az", allowed_domains=("pashabank-login.az",),
        fetcher=fake_fetch,
    )
    assert all(r.domain != "pashabank-login.az" for r in results)


def test_results_are_limited():
    results = search_ct_domains("pashabank.az", max_results=1,
                                fetcher=fake_fetch)
    assert len(results) == 1


def test_http_failure_is_not_silent():
    def fail(url: str, timeout: float) -> bytes:
        raise URLError("service unavailable")

    with pytest.raises(CTLookupError):
        search_ct_domains("pashabank.az", fetcher=fail)


def test_invalid_json_is_not_silent():
    with pytest.raises(CTLookupError):
        search_ct_domains("pashabank.az", fetcher=lambda url, timeout: b"<html>")


def test_invalid_input_is_rejected():
    with pytest.raises(ValueError):
        search_ct_domains("not a domain", fetcher=fake_fetch)
