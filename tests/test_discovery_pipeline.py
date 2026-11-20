"""Offline tests for the unified discovery pipeline."""
import csv
import io
import json

import pytest

from core.discovery.pipeline import (
    export_discovery_csv,
    export_discovery_json,
    run_discovery,
)
from core.resolver import NoopResolver


def fake_ct_fetch(url, timeout):
    return json.dumps([
        {"id": 121, "name_value": "pashabank-login.az\nwww.pashabank.az"},
        {"id": 122, "name_value": "pashabank-login.az\npashabank-unique.az"},
    ]).encode("utf-8")


def test_permutations_are_available_offline():
    records = run_discovery("pashabank.az", max_candidates=40)
    assert records
    assert all("permutation" in r.sources for r in records)
    assert all(not r.status.observed_in_ct for r in records)


def test_ct_only_and_overlap_merge():
    records = run_discovery(
        "pashabank.az", max_candidates=5000, include_ct=True,
        ct_fetcher=fake_ct_fetch,
    )
    by_domain = {r.domain: r for r in records}
    assert "pashabank.az" not in by_domain
    assert "www.pashabank.az" not in by_domain
    overlap = by_domain["pashabank-login.az"]
    assert set(overlap.sources) == {"permutation", "crt.sh"}
    assert overlap.certificate_ids == (121, 122)
    assert overlap.status.observed_in_ct is True
    assert overlap.status.registered is None


def test_ct_can_be_used_without_permutations():
    records = run_discovery(
        "pashabank.az", max_candidates=0,
        include_ct=True, ct_fetcher=fake_ct_fetch,
    )
    assert records
    assert all(r.candidate is None for r in records)
    assert all(r.sources == ("crt.sh",) for r in records)


def test_no_duplicates_and_deterministic():
    a = run_discovery("pashabank.az", max_candidates=100, resolver=NoopResolver())
    b = run_discovery("pashabank.az", max_candidates=100, resolver=NoopResolver())
    assert a == b
    assert len({r.domain for r in a}) == len(a)


def test_exports_include_evidence_and_unknowns():
    records = run_discovery(
        "pashabank.az", max_candidates=0,
        include_ct=True, ct_fetcher=fake_ct_fetch,
    )
    payload = json.loads(export_discovery_json(records, official_domain="pashabank.az"))
    assert payload["count"] == len(records)
    assert payload["records"][0]["candidate"] is None
    assert payload["records"][0]["status"]["registered"] is None
    rows = list(csv.DictReader(io.StringIO(export_discovery_csv(records))))
    assert len(rows) == len(records)
    assert rows[0]["certificate_ids"]
    assert rows[0]["registered"] == ""


def test_owned_domains_are_filtered():
    records = run_discovery(
        "pashabank.az", max_candidates=0,
        include_ct=True, ct_fetcher=fake_ct_fetch,
        allowed_domains=("pashabank-login.az",),
    )
    assert all(r.registrable != "pashabank-login.az" for r in records)


def test_invalid_limits():
    with pytest.raises(ValueError):
        run_discovery("pashabank.az", max_candidates=-1)
