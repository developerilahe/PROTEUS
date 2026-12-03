from core.experimental.detection_refinement import refine


def test_fallback_is_distinct_from_unreachable_benignness():
    result = {"classification": "ABSTAIN", "model_score": None, "modality_scores": {"D1": .95}}
    assert refine(result)["classification"] == "PHISH"
    assert refine(result, reachable=False)["classification"] == "ABSTAIN"
    assert refine({**result, "model_score": .4})["classification"] == "ABSTAIN"
    assert refine({**result, "model_score": .1})["classification"] == "BENIGN"
    assert refine({**result, "model_score": .575})["classification"] == "PHISH"
