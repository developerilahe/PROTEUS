"""Separate company-name and official-domain input in PROTEUS."""

import csv
import io
import json

import pytest

from core.discovery.pipeline import (
    run_discovery,
    export_discovery_csv,
    export_discovery_json,
)


def test_company_name_and_domain_are_accepted():
    records = run_discovery(
        "pashabank.az", company_name="PAŞA Bank", max_candidates=20,
    )
    assert records
    assert all(r.company_name == "PAŞA Bank" for r in records)
    assert all(r.domain.endswith(".az") or "." in r.domain for r in records)


def test_company_name_does_not_change_domain_generation():
    with_name = run_discovery(
        "pashabank.az", company_name="PAŞA Bank", max_candidates=20,
    )
    without_name = run_discovery("pashabank.az", max_candidates=20)
    assert [r.domain for r in with_name] == [r.domain for r in without_name]
    assert [r.similarity_pct for r in with_name] == [r.similarity_pct for r in without_name]


def test_company_name_is_in_json():
    records = run_discovery("pashabank.az", company_name="PAŞA Bank", max_candidates=3)
    payload = json.loads(export_discovery_json(records, official_domain="pashabank.az"))
    assert payload["company_name"] == "PAŞA Bank"
    assert payload["records"][0]["company_name"] == "PAŞA Bank"


def test_company_name_is_in_csv():
    records = run_discovery("pashabank.az", company_name="PAŞA Bank", max_candidates=3)
    rows = list(csv.DictReader(io.StringIO(export_discovery_csv(records))))
    assert rows
    assert all(row["company_name"] == "PAŞA Bank" for row in rows)


def test_old_api_still_works():
    records = run_discovery("pashabank.az", max_candidates=3)
    assert records
    assert all(record.company_name is None for record in records)


@pytest.mark.parametrize("name", ["", "   ", 123])
def test_invalid_company_name_rejected(name):
    with pytest.raises(ValueError):
        run_discovery("pashabank.az", company_name=name)


def test_company_name_trimmed():
    records = run_discovery("pashabank.az", company_name="  PAŞA Bank  ", max_candidates=2)
    assert records[0].company_name == "PAŞA Bank"
