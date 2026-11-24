"""Offline integration tests for optional scan history."""
import csv
import io
import json

import pytest

from core.discovery.pipeline import run_discovery, export_discovery_json, export_discovery_csv


def fake_ct_fetch(url, timeout):
    return json.dumps([
        {"id": 121, "name_value": "pashabank-login.az\npashabank-unique.az"}
    ]).encode("utf-8")


def test_history_first_scan_new_second_seen(tmp_path):
    from core.discovery.history import load_history

    path = tmp_path / "pashabank_history.json"
    first = run_discovery("pashabank.az", max_candidates=20, history_path=path)
    assert first
    assert all(r.history_state == "NEW" for r in first)
    assert path.exists()
    assert load_history(path) == {r.domain for r in first}

    second = run_discovery("pashabank.az", max_candidates=20, history_path=path)
    assert {r.domain for r in first} == {r.domain for r in second}
    assert all(r.history_state == "PREVIOUSLY_SEEN" for r in second)


def test_history_new_ct_domains(tmp_path):
    path = tmp_path / "pashabank_history.json"
    first = run_discovery("pashabank.az", max_candidates=0, history_path=path)
    assert first == []

    with_ct = run_discovery(
        "pashabank.az", max_candidates=0,
        include_ct=True, ct_fetcher=fake_ct_fetch, history_path=path,
    )
    assert with_ct
    assert all(r.history_state == "NEW" for r in with_ct)

    again = run_discovery(
        "pashabank.az", max_candidates=0,
        include_ct=True, ct_fetcher=fake_ct_fetch, history_path=path,
    )
    assert all(r.history_state == "PREVIOUSLY_SEEN" for r in again)


def test_history_is_optional_and_exported():
    records = run_discovery("pashabank.az", max_candidates=5)
    assert all(r.history_state == "UNTRACKED" for r in records)
    payload = json.loads(export_discovery_json(records, official_domain="pashabank.az"))
    assert payload["records"][0]["history_state"] == "UNTRACKED"
    rows = list(csv.DictReader(io.StringIO(export_discovery_csv(records))))
    assert rows[0]["history_state"] == "UNTRACKED"


def test_failed_ct_scan_does_not_overwrite_history(tmp_path):
    from core.discovery.history import load_history
    from core.discovery.certificate_transparency import CTLookupError

    path = tmp_path / "pashabank_history.json"
    original = run_discovery("pashabank.az", max_candidates=10, history_path=path)
    original_domains = {r.domain for r in original}

    def broken_fetch(url, timeout):
        raise OSError("offline")

    with pytest.raises(CTLookupError):
        run_discovery(
            "pashabank.az", max_candidates=0,
            include_ct=True, ct_fetcher=broken_fetch, history_path=path,
        )
    assert load_history(path) == original_domains
