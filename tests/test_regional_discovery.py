"""Tests for the simplified regional-discovery contract.

Commit d668cf2 ("chore: clean up lexicon and configure environment") explicitly
removed non-English lure words and regional multi-part suffix definitions to
simplify core logic, but left this test file behind. These tests now verify the
authoritative resulting contract: generic English lure detection and
deterministic generation remain active, while the intentionally removed
regional lexicon/suffix behavior is explicitly absent.
"""
from __future__ import annotations

import pytest

from core.lures import LURE_WORDS, lures_in
from core.normalize import registrable_domain
from core.permutations import generate

REGIONAL_LURES = (
    "giris", "giriş", "tesdiq", "təsdiq", "odenis", "ödəniş", "hesab",
    "sifre", "şifrə", "yenile", "yenilə", "destek", "dəstək",
    "tehlukesizlik", "təhlükəsizlik",
    "вход", "vhod", "проверка", "proverka", "оплата", "oplata",
    "поддержка", "podderzhka", "кабинет", "kabinet",
)
ENGLISH_LURES = ("login", "secure", "payment", "verify", "account", "portal", "auth")


@pytest.mark.parametrize(
    "domain, expected",
    [
        # Regional suffixes are intentionally no longer multi-part public suffixes.
        ("bank.com.az", "com.az"),
        ("portal.gov.az", "gov.az"),
        ("shop.bank.com.az", "com.az"),
        # Generic registrable-domain behavior is unchanged.
        ("pashabank.az", "pashabank.az"),
        ("example.com", "example.com"),
    ],
)
def test_regional_suffix_simplification(domain, expected):
    assert registrable_domain(domain) == expected


@pytest.mark.parametrize(
    "domain, expected_lure",
    [
        ("bank-login.com", "login"),
        ("secure-payment.com", "secure"),
        ("verify-account.com", "verify"),
        ("portal-auth.com", "portal"),
    ],
)
def test_english_lure_detection(domain, expected_lure):
    assert expected_lure in lures_in(domain)


@pytest.mark.parametrize(
    "domain",
    [
        "bank-tesdiq.az",
        "bank-odenis.com.az",
        "bank-giris.az",
        "service-proverka.ru",
        "service-oplata.ru",
        "mygov-login.gov.az",  # regional suffix removal drops the labelled subdomain
    ],
)
def test_removed_regional_lure_detection(domain):
    assert lures_in(domain) == []


def test_regional_lure_words_absent_from_lexicon():
    for word in REGIONAL_LURES:
        assert word not in LURE_WORDS


@pytest.mark.parametrize(
    "expected_domain",
    [
        "pashabanksecurity.az",
        "pashabankverification.az",
        "pashabankpayment.az",
        "pashabanklogin.az",
        "paymentpashabank.az",
    ],
)
def test_english_combosquatting_generation(expected_domain):
    candidates = generate("pashabank.az")
    matches = [c for c in candidates if c.domain == expected_domain]
    assert matches, f"Missing generated domain: {expected_domain}"
    assert matches[0].technique == "combosquatting"
    assert matches[0].registrable == expected_domain


def test_regional_keywords_absent_from_generation():
    domains = [c.domain for c in generate("pashabank.az")]
    for keyword in ("tesdiq", "odenis", "giris", "proverka", "oplata"):
        assert not any(keyword in domain for domain in domains)


def test_generation_unique_and_deterministic():
    first_run = generate("pashabank.az")
    second_run = generate("pashabank.az")

    first_domains = [c.domain for c in first_run]
    second_domains = [c.domain for c in second_run]

    assert len(first_domains) == len(set(first_domains))
    assert first_domains == second_domains

    for keyword in ENGLISH_LURES:
        assert any(keyword in domain for domain in first_domains)
