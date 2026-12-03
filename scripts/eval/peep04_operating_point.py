"""Calibration-only stricter operating-point diagnostic; does not modify models."""
import argparse
import json
from pathlib import Path

from scripts.eval.peep03_evaluate import confusion


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, required=True)
    args = parser.parse_args()
    rows = json.loads((args.artifacts / "predictions.json").read_text())
    calibration = [r for r in rows if r["partition"] == "calibration"]
    positives = sum(r["label"] == "phish" for r in calibration)
    negatives = len(calibration)-positives
    candidates = []
    for threshold in sorted({r["D4_score"] for r in calibration if r["D4_score"] is not None}):
        predicted = [r for r in calibration if r["D4_score"] is not None and r["D4_score"] >= threshold]
        tp = sum(r["label"] == "phish" for r in predicted)
        fp = len(predicted)-tp
        if len(predicted) >= 10 and tp/len(predicted) >= .9 and fp/negatives <= .05:
            candidates.append((tp/positives, threshold))
    chosen = max(candidates, default=None)
    result = {"status": "DIAGNOSTIC_NOT_SELECTED", "selection_population": "calibration only",
              "policy": "max recall with calibration precision>=.90, FPR<=.05, at least 10 positive predictions",
              "model_or_primary_threshold_modified": False, "final_test_access": False}
    if chosen:
        result["threshold"] = chosen[1]
        result["classification"] = {}
        for split in ("calibration", "validation"):
            sample = [dict(r, strict=("ABSTAIN" if r["D4_score"] is None else
                                      "PHISH" if r["D4_score"] >= chosen[1] else "BENIGN"))
                      for r in rows if r["partition"] == split]
            result["classification"][split] = confusion(sample, "strict", "D4_score")
    (args.artifacts / "operating-point.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
