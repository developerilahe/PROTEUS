
from core.lures import (
    lures_in,
    has_hyphenated_lure,
    tld_of,
)


def test_english_lure_detection():
    assert "login" in lures_in("acme-login.com")


def test_azerbaijani_lure_detection():
    assert "giris" in lures_in("acme-giris.com")


def test_russian_lure_detection():
    assert "вход" in lures_in("акме-вход.ru")


def test_hyphenated_lure_detection():
    assert has_hyphenated_lure("acme-login.com")


def test_no_hyphenated_lure():
    assert not has_hyphenated_lure("acmelogin.com")


def test_tld_extraction():
    assert tld_of("example.com") == "com"
    assert tld_of("example.gov.az") == "az"
    assert tld_of("пример.рф") == "рф"
