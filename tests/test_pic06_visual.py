"""PIC-06 visual correctness regression tests (offline, synthetic images)."""
from __future__ import annotations

import socket

from core.visual.ocr import BoundedFakeOcrEngine
from evaluation.pic06_visual import (
    _analyze, _ref_profile, _to_visual_set, make_image, resource_profile, scenarios,
)
from core.intelligence.adapters import observations_from_visual


def test_all_controlled_visual_scenarios_pass():
    results = scenarios()
    failed = [s for s in results if not s["passed"]]
    assert failed == [], failed


def test_fake_ocr_never_becomes_live_observation():
    ref = _ref_profile("alpha-bank", "alpha")
    analysis = _analyze(make_image("alpha"), ref,
                        ocr_engine=BoundedFakeOcrEngine("ACME BANK"))
    obs = observations_from_visual(_to_visual_set(analysis),
                                   domain="candidate.example", tenant_id="pic06-tenant")
    ocr_obs = [o for o in obs if o.transform_id == "VISUAL_OCR"]
    assert ocr_obs
    assert all(o.provenance.value == "FIXTURE" for o in ocr_obs)
    assert all(o.status.value != "OBSERVED" for o in ocr_obs)
    assert all(o.collection_outcome.value == "UNAVAILABLE" for o in ocr_obs)


def test_ground_truth_label_does_not_change_prediction_inputs():
    png = make_image("alpha")
    a = _analyze(png, _ref_profile("alpha-bank", "alpha"))
    b = _analyze(png, _ref_profile("gamma-bank", "alpha"))
    assert a.screenshot_sha256 == b.screenshot_sha256
    assert a.methods["structural"].similarity == b.methods["structural"].similarity


def test_resource_profile_runs():
    profile = resource_profile()
    assert profile["runs"] == 20
    assert profile["per_run_ms"] > 0


def test_pic06_harness_makes_no_network_calls(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network attempted in PIC-06 harness")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    assert all(s["passed"] for s in scenarios())
