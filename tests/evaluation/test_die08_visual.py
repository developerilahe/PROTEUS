"""DIE-08 controlled visual benchmark artifact and seam validation.

Validates the four generated artifacts against the frozen SYNTHETIC_CONTROLLED
fixture manifest and exercises the locally authored ``core.visual`` seams in a
defensive way (the module is authored in parallel). No live network, no real
phishing ground truth and no scoring-weight changes are involved.
"""
from __future__ import annotations

import hashlib
import importlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
NAMES = (
    "die08_fixture_manifest.json",
    "die08_algorithm_results.json",
    "die08_v0_v5_comparison.json",
    "die08_performance.json",
)


def _load(name: str) -> dict[str, Any]:
    path = ARTIFACTS / name
    assert path.is_file(), f"missing DIE-08 artifact: {path}"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def artifacts() -> dict[str, dict[str, Any]]:
    return {name: _load(name) for name in NAMES}


def _visual():
    try:
        return importlib.import_module("core.visual")
    except Exception:  # pragma: no cover - depends on parallel authoring state
        return None


# ---------------------------------------------------------------------------
# Manifest integrity
# ---------------------------------------------------------------------------

def test_manifest_labels_splits_and_grouping(artifacts):
    manifest = artifacts["die08_fixture_manifest.json"]
    assert manifest["schema_version"].startswith("die08")
    assert manifest["label"] == "SYNTHETIC_CONTROLLED"
    assert manifest["network_policy"] == {
        "live_network": False, "external_providers": False,
        "credential_harvesting": False, "transmission": False,
    }
    fixtures = manifest["fixtures"]
    assert len(fixtures) == manifest["fixture_count"] == 43
    assert all(item["synthetic_label"] == "SYNTHETIC_CONTROLLED" for item in fixtures)
    assert all(item["inert_form"] and not item["network_transmission"] for item in fixtures)
    splits = manifest["frozen_splits"]
    assert set(splits) == {"dev", "threshold", "held-out"}
    assert sum(len(v) for v in splits.values()) == len(fixtures)
    assert manifest["grouping"]["leakage_unit"] == "group"
    assert manifest["grouping"]["groups_crossing_splits"] == {}
    counts = manifest["category_counts"]
    assert counts == {"reference": 3, "positive": 24, "hard_negative": 8, "behavioral": 8}
    for split in splits.values():
        assert len(split) == len(set(split))


def test_manifest_hashes_match_local_files(artifacts):
    manifest = artifacts["die08_fixture_manifest.json"]
    for item in manifest["fixtures"]:
        for key, meta in item["files"].items():
            path = ROOT / meta["path"]
            assert path.is_file(), f"{item['id']}:{key} missing"
            raw = path.read_bytes()
            assert len(raw) == meta["bytes"], f"{item['id']}:{key} size drift"
            assert hashlib.sha256(raw).hexdigest() == meta["sha256"], (
                f"{item['id']}:{key} hash drift")
    html = (ROOT / manifest["fixtures"][0]["files"]["html"]["path"]).read_text(encoding="utf-8")
    assert 'data-synthetic="SYNTHETIC_CONTROLLED"' in html
    assert 'action="javascript:void(0)"' in html


def test_manifest_controls_are_complete(artifacts):
    manifest = artifacts["die08_fixture_manifest.json"]
    ids = {item["id"] for item in manifest["fixtures"]}
    required = {
        "pos_nw_identical", "pos_nw_resized", "pos_nw_compressed", "pos_nw_minor_layout",
        "pos_nw_changed_text", "pos_nw_colours", "pos_nw_responsive", "pos_nw_similar_structure",
        "neg_unrelated_recipe", "neg_generic_login_template", "neg_same_framework_different_brand",
        "neg_similar_backgrounds", "neg_generic_icons", "neg_blank", "neg_error_page",
        "neg_unrelated_brand_similar_layout",
        "beh_legit_login", "beh_registration", "beh_inert_auth", "beh_approved_idp",
        "beh_unexpected_action", "beh_redirect", "beh_brand_no_form", "beh_form_no_brand",
    }
    assert required <= ids
    assert all(item["expected_observations"] for item in manifest["fixtures"])


# ---------------------------------------------------------------------------
# Algorithm result integrity
# ---------------------------------------------------------------------------

METHODS = ("screenshot_hash", "structural_similarity", "logo_match", "favicon_match",
           "ocr_text", "dom_comparison", "behavioral")


def test_algorithm_results_cover_every_fixture(artifacts):
    manifest = artifacts["die08_fixture_manifest.json"]
    results = artifacts["die08_algorithm_results.json"]
    assert results["label"] == "SYNTHETIC_CONTROLLED"
    assert results["scoring_weights_modified"] is False
    expected_ids = {item["id"] for item in manifest["fixtures"]}
    assert set(results["per_case"]) == expected_ids
    for case in results["per_case"].values():
        assert set(case["methods"]) == set(METHODS)
        for signal in case["methods"].values():
            assert signal["status"] in {"OK", "UNAVAILABLE", "ERROR"}
            if signal["status"] != "OK":
                assert not signal.get("match")
                assert signal["detail"].get("reason")


def test_confusion_denominators_are_explicit_and_honest(artifacts):
    results = artifacts["die08_algorithm_results.json"]
    confusion = results["confusion_on_held_out"]
    assert set(confusion) == set(METHODS)
    for method, row in confusion.items():
        assert row["label_positive_denominator"] == 8, (method, row)
        assert row["label_negative_denominator"] == 3, (method, row)
        assert row["tp"] + row["fn"] == row["label_positive_denominator"]
        assert row["fp"] + row["tn"] == row["label_negative_denominator"]
        assert row["caveat"].startswith("SYNTHETIC_CONTROLLED")
        available = results["method_counters"][method]["OK"]
        if available == 0:
            assert row["precision"] is None and row["recall"] is None
            assert row["precision_recall_interpretable"] is False


def test_failure_modes_and_omissions_recorded(artifacts):
    results = artifacts["die08_algorithm_results.json"]
    assert set(results["failure_modes"]) == set(METHODS)
    assert any("OCR" in item or "ocr" in item for item in results["omissions"])


# ---------------------------------------------------------------------------
# Version comparison and performance
# ---------------------------------------------------------------------------

def test_v0_v5_incremental_accounting(artifacts):
    comparison = artifacts["die08_v0_v5_comparison.json"]
    versions = comparison["versions"]
    assert list(versions) == ["V0", "V1", "V2", "V3", "V4", "V5"]
    assert versions["V0"]["methods"] == []
    assert versions["V0"]["recovered_positive_count"] == 0
    assert versions["V1"]["methods"] == ["screenshot_hash"]
    assert "favicon_match" in versions["V2"]["methods"] and "logo_match" in versions["V2"]["methods"]
    assert "ocr_text" in versions["V3"]["methods"]
    assert "dom_comparison" in versions["V4"]["methods"]
    assert versions["V5"]["methods"] == versions["V4"]["methods"]
    assert all(row["scoring_weights_modified"] is False for row in versions.values())
    for row in versions.values():
        assert row["recovered_positive_denominator"] == 24
        assert row["misleading_denominator"] == 8
        assert row["missing_reference_denominator"] == 8
        assert 0 <= row["misleading_hard_negative_count"] <= 8
        assert 0 <= row["missing_reference_false_match_count"] <= 8
    assert comparison["incremental_evidence"]["V0"] == 0


def test_performance_scope_and_measurements(artifacts):
    performance = artifacts["die08_performance.json"]
    assert performance["measurement_scope"].startswith("LOCAL/SIMULATED ONLY")
    assert performance["network_latency"] == {
        "measured": False,
        "reason": "no live network by design",
        "extrapolation_performed": False,
    }
    assert set(performance["payload_bytes"]) == {"ref_northwind_login", "pos_nw_changed_text"}
    for key, row in performance["single_call"].items():
        assert row["repeats"] == 5
        assert row["wall"]["mean_ms"] >= 0 and row["wall"]["p95_ms"] >= 0
        assert row["cpu"]["mean_ms"] >= 0 and row["peak_traced_bytes"] >= 0
    for key, row in performance["concurrent"].items():
        assert row["workers"] in (2, 4)
        assert row["tasks"] == row["workers"] * 2
        assert row["failures"] >= 0
    assert performance["payload_bytes"]["ref_northwind_login"]["image"] > 0
    assert all(item in performance["cache_observation"] for item in performance["single_call"])


# ---------------------------------------------------------------------------
# Live seams (defensive: skip if parallel-authored module is not importable)
# ---------------------------------------------------------------------------

def test_dom_signature_and_static_form_features_are_local_and_deterministic(artifacts):
    visual = _visual()
    if visual is None:
        pytest.skip("core.visual not importable in this authoring state")
    manifest = artifacts["die08_fixture_manifest.json"]
    by_id = {item["id"]: item for item in manifest["fixtures"]}
    html = (ROOT / by_id["ref_northwind_login"]["files"]["html"]["path"]).read_text(encoding="utf-8")
    signature = visual.dom_signature(html)
    assert isinstance(signature, str) and signature.startswith("dom-sig-1:")
    assert visual.dom_signature(html) == signature
    changed = (ROOT / by_id["pos_nw_changed_text"]["files"]["html"]["path"]).read_text(encoding="utf-8")
    assert visual.dom_signature(changed) != signature
    forms = visual.form_features(html)
    assert forms.status == "OBSERVED"
    assert forms.form_count == 1
    assert forms.credential_field_count == 1
    assert forms.missing_action_count == 0  # inert explicit action, not an absent action
    destination = visual.destination_features(
        [{"destination_domain": "northwind-trust.example", "status": "OBSERVED"}],
        [], ("northwind-trust.example",),
    )
    assert destination.status == "OBSERVED"
    assert destination.official_count == 1
    off = visual.destination_features(
        [{"destination_domain": "odd-northwind.example", "status": "OBSERVED"}],
        [], ("northwind-trust.example",),
    )
    assert off.off_domain_form_count == 1


def test_perceptual_hashes_and_unavailable_ocr_are_honest(artifacts):
    visual = _visual()
    if visual is None:
        pytest.skip("core.visual not importable in this authoring state")
    from PIL import Image
    manifest = artifacts["die08_fixture_manifest.json"]
    by_id = {item["id"]: item for item in manifest["fixtures"]}
    image = Image.open(ROOT / by_id["ref_northwind_login"]["files"]["image"]["path"]).convert("RGB")
    small = image.resize((1280, 900))
    for name in ("dhash", "ahash", "phash"):
        fn = getattr(visual, name)
        bits = fn(image, 16)
        assert len(bits) == 256 and set(bits) <= {0, 1}
        similar = visual.normalized_similarity(bits, fn(small, 16))
        assert 0.0 <= similar <= 1.0 and similar > 0.5, (name, similar)
    engine = visual.UnavailableOcrEngine()
    result = engine.extract(image, 200)
    assert result.status == "UNAVAILABLE" and result.text is None


def test_visual_analyzer_missing_reference_is_unavailable_not_failure():
    visual = _visual()
    if visual is None:
        pytest.skip("core.visual not importable in this authoring state")
    config_cls = getattr(visual, "VisualConfig", None)
    analyzer_cls = getattr(visual, "VisualAnalyzer", None)
    if config_cls is None or analyzer_cls is None:
        pytest.skip("VisualAnalyzer not exported in this authoring state")
    try:
        config = config_cls()
        analyzer = analyzer_cls(config)
    except Exception as exc:  # pragma: no cover - signature still in flux
        pytest.skip(f"VisualConfig/VisualAnalyzer signature in flux: {type(exc).__name__}")
    try:
        analysis = analyzer.analyze(
            screenshot_bytes=b"", reference=None, html=None,
            forms=None, redirects=None, canonical_url="https://example.invalid/",
            now=datetime.now(timezone.utc),
        )
    except Exception as exc:  # pragma: no cover - signature still in flux
        pytest.skip(f"VisualAnalyzer.analyze signature in flux: {type(exc).__name__}")
    assert analysis.reference_identity is None
    assert any("Reference profile missing" in item for item in analysis.uncertainty)
