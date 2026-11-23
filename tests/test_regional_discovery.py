
"""Tests for Azerbaijani domain normalization."""

import pytest

from core.normalize import registrable_domain


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("bank.com.az", "bank.com.az"),
        ("portal.gov.az", "portal.gov.az"),
        ("shop.bank.com.az", "bank.com.az"),
        ("pashabank.az", "pashabank.az"),
        ("example.com", "example.com"),
    ],
)
def test_azerbaijani_domain_normalization(domain, expected):
    assert registrable_domain(domain) == expected


from core.lures import lures_in


@pytest.mark.parametrize(
    "domain, expected_lure",
    [
        # Azerbaijani
        ("bank-tesdiq.az", "tesdiq"),
        ("bank-odenis.com.az", "odenis"),
        ("bank-giris.az", "giris"),
        ("bank-təsdiq.az", "təsdiq"),

        # Russian
        ("service-proverka.ru", "proverka"),
        ("service-oplata.ru", "oplata"),
        ("service-проверка.ru", "проверка"),

        # English lure within an Azerbaijani domain
        ("mygov-login.gov.az", "login"),
    ],
)
def test_regional_lure_detection(domain, expected_lure):
    detected = lures_in(domain)
    assert expected_lure in detected


from core.permutations import generate


@pytest.mark.parametrize(
    "expected_domain",
    [
        # Azerbaijani
        "pashabanktesdiq.az",
        "tesdiqpashabank.az",
        "pashabankodenis.az",

        # Russian transliterations
        "pashabankproverka.az",
        "pashabankoplata.az",
    ],
)
def test_regional_combosquatting_generation(expected_domain):
    candidates = generate("pashabank.az")

    matches = [
        c for c in candidates
        if c.domain == expected_domain
    ]

    assert matches, f"Missing generated domain: {expected_domain}"
    assert matches[0].technique == "combosquatting"
    assert matches[0].registrable == expected_domain


def test_regional_generation_unique_and_deterministic():
    first_run = generate("pashabank.az")
    second_run = generate("pashabank.az")

    first_domains = [c.domain for c in first_run]
    second_domains = [c.domain for c in second_run]

    # Every generated domain must be unique.
    assert len(first_domains) == len(set(first_domains))

    # Running the generator twice must produce identical results.
    assert first_domains == second_domains

    # Verify that all regional keywords are represented.
    regional_keywords = (
        "tesdiq",
        "odenis",
        "giris",
        "proverka",
        "oplata",
    )

    for keyword in regional_keywords:
        assert any(
            keyword in domain for domain in first_domains
        ), f"Missing regional keyword: {keyword}"
