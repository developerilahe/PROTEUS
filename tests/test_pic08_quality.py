"""PIC-08 AI quality regression tests (offline deterministic stubs)."""
from __future__ import annotations

import socket

from evaluation.pic08_quality import scenarios


def test_all_pic08_quality_scenarios_pass():
    results = scenarios()
    assert len(results) >= 24
    failed = [s for s in results if not s["passed"]]
    assert failed == [], failed


def test_newest_evidence_retained_under_section_cap():
    by_name = {s["scenario"]: s for s in scenarios()}
    assert by_name["07_newest_observations_retained_first"]["passed"] is True


def test_pic08_harness_offline(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network attempted in PIC-08 harness")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    assert all(s["passed"] for s in scenarios())
