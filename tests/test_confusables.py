"""Tests for Unicode confusable detection and optional ASCII folding."""

from core.confusables import skeleton
from core.normalize import to_ascii


def test_cyrillic_a_looks_like_latin_a():
    assert skeleton("pаsha.az") == skeleton("pasha.az")


def test_cyrillic_o_looks_like_latin_o():
    assert skeleton("micrоsoft.com") == skeleton("microsoft.com")


def test_greek_omicron_looks_like_latin_o():
    assert skeleton("micrοsoft.com") == skeleton("microsoft.com")


def test_punycode_and_unicode_skeleton_match():
    unicode_domain = "pаsha.az"
    punycode_domain = to_ascii(unicode_domain)
    assert skeleton(unicode_domain) == skeleton(punycode_domain)


def test_multi_character_folding_is_optional():
    assert skeleton("rnicrosoft.com", aggressive=False) != skeleton(
        "microsoft.com", aggressive=False
    )
    assert skeleton("rnicrosoft.com", aggressive=True) == skeleton(
        "microsoft.com", aggressive=True
    )
