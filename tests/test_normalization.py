
import pytest

from core.normalize import (
    normalize,
    to_ascii,
    from_ascii,
    to_ascii_label,
    from_ascii_label,
    scripts_in,
    has_mixed_script,
    registrable_domain,
    brand_in_subdomain_only,
)


def test_normalize_lowercase_and_trailing_dot():
    assert normalize("Example.COM.") == "example.com"


def test_normalize_whitespace():
    assert normalize("  Example.COM  ") == "example.com"


def test_ascii_domain_remains_unchanged():
    assert to_ascii("example.com") == "example.com"


def test_com_and_org_domains():
    assert registrable_domain("example.com") == "example.com"
    assert registrable_domain("example.org") == "example.org"


def test_unicode_to_punycode():
    domain = "пример.com"
    encoded = to_ascii(domain)

    assert encoded.startswith("xn--")
    assert encoded.endswith(".com")
    assert encoded.isascii()


def test_punycode_roundtrip():
    original = "пример.com"

    assert from_ascii(to_ascii(original)) == original


def test_punycode_decoding():
    encoded = to_ascii("пример.com")

    assert from_ascii(encoded) == "пример.com"


def test_unicode_russian_domain():
    domain = "пример.рф"
    encoded = to_ascii(domain)

    assert encoded.isascii()
    assert from_ascii(encoded) == domain


def test_cyrillic_ru_domain():
    domain = "пример.ru"
    encoded = to_ascii(domain)

    assert encoded.isascii()
    assert from_ascii(encoded) == domain


def test_azerbaijan_gov_domain():
    # DIE-03: pinned PSL lists gov.az as an ICANN suffix; registrable is the
    # label immediately below it, not the suffix itself.
    assert registrable_domain("example.gov.az") == "example.gov.az"


def test_azerbaijan_com_domain():
    assert registrable_domain("example.com.az") == "example.com.az"


def test_azerbaijan_subdomain():
    assert registrable_domain("login.example.gov.az") == "example.gov.az"


def test_russian_com_domain():
    assert registrable_domain("example.com.ru") == "com.ru"


def test_russian_gov_domain():
    assert registrable_domain("example.gov.ru") == "gov.ru"


def test_russian_subdomain():
    assert registrable_domain("login.example.gov.ru") == "gov.ru"


def test_mixed_script_detection():
    # Latin 'a' + Cyrillic 'а'
    assert has_mixed_script("aа")


def test_single_script_detection():
    assert not has_mixed_script("example")


def test_scripts_in_cyrillic():
    assert scripts_in("пример") == {"cyrillic"}


def test_scripts_in_latin():
    assert scripts_in("example") == {"latin"}


def test_brand_in_subdomain_only():
    assert brand_in_subdomain_only(
        "acme",
        "acme.login-portal.com",
    )


def test_brand_not_only_in_subdomain():
    assert not brand_in_subdomain_only(
        "acme",
        "acme-login.com",
    )


def test_empty_domain():
    assert normalize("") == ""
    assert to_ascii("") == ""
    assert from_ascii("") == ""


def test_invalid_idna_label_does_not_crash():
    result = to_ascii_label("invalid label")
    assert isinstance(result, str)


def test_ascii_label_decoding():
    assert from_ascii_label("example") == "example"
