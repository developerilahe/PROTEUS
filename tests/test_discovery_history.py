"""Tests for first-seen discovery tracking."""

import json
import pytest

from core.discovery.history import compare_history, load_history, save_history
from core.normalize import to_ascii


def test_new_domains_are_identified():
    result = compare_history(["a.az", "b.az"], ["a.az"])
    assert result.newly_discovered == ("b.az",)
    assert result.previously_seen == ("a.az",)
    assert result.no_longer_present == ()


def test_removed_from_current_scan_is_not_called_unregistered():
    result = compare_history(["a.az"], ["a.az", "old.az"])
    assert result.no_longer_present == ("old.az",)


def test_unicode_and_punycode_are_deduplicated():
    domain = "pаshabank.az"  # Cyrillic 'а'
    result = compare_history([domain], [to_ascii(domain)])
    assert result.newly_discovered == ()
    assert result.previously_seen == (to_ascii(domain),)


def test_missing_history_is_empty(tmp_path):
    assert load_history(tmp_path / "missing.json") == set()


def test_saved_history_roundtrip(tmp_path):
    path = tmp_path / "history.json"
    save_history(path, ["B.az", "a.az", "a.az"])
    assert load_history(path) == {"a.az", "b.az"}
    assert json.loads(path.read_text(encoding="utf-8"))["domains"] == ["a.az", "b.az"]


def test_corrupt_history_is_not_silently_discarded(tmp_path):
    path = tmp_path / "history.json"
    path.write_text("not-json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_history(path)


def test_invalid_domain_is_rejected():
    with pytest.raises(ValueError):
        compare_history([""], [])
