
from core.lures import (
    lures_in,
    has_hyphenated_lure,
    tld_of,
)


def test_english_lure_detection():
    assert "login" in lures_in("acme-login.com")


def test_non_english_lures_are_not_reintroduced():
    # Main intentionally removed non-English lure data (d668cf2).
    assert lures_in("acme-giris.com") == []
    assert lures_in("акме-вход.ru") == []


def test_hyphenated_lure_detection():
    assert has_hyphenated_lure("acme-login.com")


def test_no_hyphenated_lure():
    assert not has_hyphenated_lure("acmelogin.com")


def test_tld_extraction():
    assert tld_of("example.com") == "com"
    assert tld_of("example.gov.az") == "az"
    assert tld_of("пример.рф") == "рф"
