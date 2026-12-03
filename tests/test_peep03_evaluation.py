"""PEEP-03 regression tests: benchmark integrity, isolation, metrics and semantics."""
from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "docs/peep/manifests"


def _load(name: str) -> dict:
    return json.loads((MANIFESTS / name).read_text(encoding="utf-8"))


def test_eligibility_hashes_and_sealed_boundary():
    data = _load("peep03_benchmark_eligibility.json")
    assert data["resources"] and all(r["hash_match"] for r in data["resources"].values())
    sealed = data["sealed_records"]
    assert len(sealed) == 3
    assert all(not entry["opened"] and entry["content_access"] == "STAT_ONLY"
               for entry in sealed.values())
    assert sealed["final_test_001"]["documented_rows"] + sealed["final_test_002"]["documented_rows"] == 10995
    assert sealed["cgo3_acceptance"]["documented_rows"] == 1121


def test_no_final_test_access_or_predictions():
    text = (MANIFESTS / "peep03_evaluation_results.json").read_text(encoding="utf-8")
    assert "test-001" not in text and "test-002" not in text
    results = _load("peep03_evaluation_results.json")
    assert results["population"]["development"]["n"] + results["population"]["internal_validation"]["n"] <= 5780
    assert results["population"]["diagnostic"]["n"] <= 1000


def test_target_label_leakage_controls():
    results = _load("peep03_evaluation_results.json")
    control = results["target_leakage_control"]
    assert control["target_column_used_as_detector_input"] is False
    assert control["brand_profiles_are_official_source_only"] is True
    assert "predictions unchanged" in control["permutation_test"]


def test_confusion_denominators_are_explicit():
    results = _load("peep03_evaluation_results.json")
    containers = [results["classification"][s][c]
                  for s in ("development", "internal_validation", "diagnostic")
                  for c in ("M0", "M1", "M2", "M4")]
    containers += list(results["missing_evidence"]["variants"].values())
    for stats in containers:
        assert stats["tp"] + stats["fp"] + stats["tn"] + stats["fn"] + stats["abstentions"] == stats["n"]
        assert stats["positive_denominator"] == stats["tp"] + stats["fn"] + stats["positive_abstentions"]
        assert stats["negative_denominator"] == stats["tn"] + stats["fp"] + stats["negative_abstentions"]


def test_native_policies_not_computable():
    results = _load("peep03_evaluation_results.json")
    native = results["classification"]["development"]["native_policy"]
    assert native["M7_legacy_authoritative"]["status"] == "NOT COMPUTABLE"
    assert native["M8_die10_unified"]["status"] == "NOT COMPUTABLE"
    assert results["visual"]["classification"]["status"] == "NOT COMPUTABLE"


def test_missing_evidence_never_becomes_safety_evidence():
    variants = _load("peep03_evaluation_results.json")["missing_evidence"]["variants"]
    for name in ("missing_html", "missing_visual", "unrecognized_brand",
                 "conflicting_evidence", "expired_evidence"):
        stats = variants[name]
        assert stats["abstentions"] == stats["n"]
        assert stats["tp"] == stats["fp"] == stats["tn"] == stats["fn"] == 0


def test_hcd5_descriptive_only_no_accuracy():
    data = _load("peep03_evaluation_results.json")["hcd5_compatibility"]
    assert data["independent_phishing_ground_truth"] is False
    assert data["accuracy_claimed"] is False
    assert data["no_new_live_requests"] is True
    assert data["assessed"] == 600


def test_deterministic_execution():
    assert _load("peep03_evaluation_results.json")["determinism"]["repeat_match"] is True


def test_offline_html_parsing_has_no_network(monkeypatch):
    from core.visual.dom import form_features, destination_features, dom_signature

    def blocked(*args, **kwargs):
        raise AssertionError("network attempted during offline HTML parsing")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    html = ('<html><script src="https://evil.test/x.js"></script>'
            '<form action="https://login.evil.test/"><input type="password" name="pw"></form></html>')
    features = form_features(html, max_bytes=2_000_000)
    assert features.status == "OBSERVED"
    assert features.credential_form_count >= 1
    dest = destination_features([{"action": "https://login.evil.test/"}], [],
                                ["official.example"])
    assert dest.off_domain_form_count == 1
    assert dom_signature(html, max_bytes=2_000_000).startswith("dom-sig-1:")


def test_oversized_html_is_blocked_not_truncated_into_evidence():
    from core.visual.dom import form_features
    huge = "<form>" + ("a" * (2_000_001)) + "</form>"
    assert form_features(huge, max_bytes=2_000_000).status == "BLOCKED"


def test_visual_reference_separation_and_duplicates():
    visual = _load("peep03_evaluation_results.json")["visual"]
    assert visual["classification"]["status"] == "NOT COMPUTABLE"
    assert visual["meta"]["gallery_source"].startswith("frozen deterministic")
    assert visual["meta"]["byte_duplicates_excluded"] >= 0
    assert 0 < visual["meta"]["evaluation_images"] < visual["meta"]["archive_images"]


def test_capability_manifest_does_not_count_ui_or_simulated_features():
    manifest = _load("peep03_detection_capabilities.json")
    assert not manifest["missing_source_paths"]
    assert all(not row["ui_field_counted_as_detector"] for row in manifest["capabilities"])
    names = {row["capability"] for row in manifest["capabilities"]}
    assert not ({"suspicious_content_detector", "image_brand_identification"} & names)
