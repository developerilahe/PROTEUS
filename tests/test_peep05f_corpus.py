"""PEEP-05F frozen corpus integrity. No provider or network call."""
from __future__ import annotations

import json
import re
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[1] / "docs/peep/manifests/peep05f_case_manifest.json"
DOC_IP = re.compile(r"^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$")
REQUIRED_CATEGORIES = {
    "suspicious_brand_impersonation": 3,
    "ambiguous_lookalike": 3,
    "benign_or_authorized": 2,
    "related_infrastructure": 2,
    "incomplete_or_contradictory": 2,
}


def _manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_corpus_is_frozen_and_has_required_distribution():
    data = _manifest()
    assert data["label"] == "SYNTHETIC_CONTROLLED"
    assert data["frozen_at"]
    assert data["counts"] == REQUIRED_CATEGORIES
    assert len(data["cases"]) == 12
    assert len({case["case_id"] for case in data["cases"]}) == 12
    assert data["scoring_rubric"]["total_points"] == 100


def test_all_cases_are_reviewable_and_use_reserved_infrastructure():
    data = _manifest()
    for case in data["cases"]:
        assert case["synthetic_notice"]
        assert case["selector"]["domain"].endswith(".example")
        assert case["frozen_evidence_package"]
        assert case["expected_factual_observations"]
        assert case["acceptable_interpretations"]
        assert case["prohibited_conclusions"]
        assert case["expected_uncertainty"]
        assert case["appropriate_investigative_actions"]
        assert case["reference_answer"]
        assert set(case["rubric_criteria"]) == {
            "factual_accuracy", "evidence_coverage", "uncertainty_handling",
            "prohibited_conclusions", "recommendation_quality", "citation_correctness",
        }
        for item in case["frozen_evidence_package"]:
            assert item["data_provenance"] == "synthetic_fixture"
            text = json.dumps(item["facts"])
            for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
                assert DOC_IP.match(ip), (case["case_id"], ip)
