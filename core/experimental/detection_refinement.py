"""Frozen PEEP-04-FINAL calibration-selected operating point."""
THRESHOLD = 0.575
ABSTAIN_BELOW = 0.20
POLICY = "peep04-final-fusion-url-fallback-0575-v1"


def refine(result, *, reachable=None):
    fused = result.get("model_score")
    score = fused if fused is not None else result.get("modality_scores", {}).get("D1")
    classification = ("ABSTAIN" if reachable is False or score is None else
                      "PHISH" if score >= THRESHOLD else
                      "BENIGN" if score < ABSTAIN_BELOW else "ABSTAIN")
    return {**result, "delivered_classification": result["classification"],
            "classification": classification, "refined_classification": classification,
            "refined_policy": POLICY, "operating_score": score,
            "operating_modality": "URL_HTML" if fused is not None else "URL_ONLY",
            "investigation_priority": "REVIEW" if classification == "PHISH" else "UNASSIGNED"}
