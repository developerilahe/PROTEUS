"""Fixed calibration-only operating-point selection; no model retraining."""
import argparse
import hashlib
import json
from pathlib import Path

from scripts.eval.peep03_evaluate import confusion

ROOT = Path(__file__).resolve().parents[2]


def decision(row, family, threshold):
    a, b, fused = row["D1_score"], row["D2_score"], row["D4_score"]
    score = fused
    if family == "fusion_with_url_fallback" and fused is None:
        score = a
    elif family == "url_html_agreement":
        score = min(a, b) if a is not None and b is not None else None
    return ("ABSTAIN" if score is None else "PHISH" if score >= threshold
            else "BENIGN" if score < .2 else "ABSTAIN"), score


def metrics(rows, family, threshold):
    evaluated = []
    for row in rows:
        label, score = decision(row, family, threshold)
        evaluated.append({**row, "refined": label, "refined_score": score})
    return confusion(evaluated, "refined", "refined_score")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    protocol_path = ROOT / "docs/peep/manifests/peep04_final_refinement_protocol.json"
    protocol = json.loads(protocol_path.read_text())
    source = args.artifacts / "predictions.json"
    rows = json.loads(source.read_text())
    if {r["partition"] for r in rows} - {"training", "validation", "calibration"}:
        raise ValueError("reserved_partition_rejected")
    calibration = [r for r in rows if r["partition"] == "calibration"]
    candidates = []
    for family in protocol["families"]:
        for index in range(27):
            threshold = round(.3 + index*.025, 3)
            stats = metrics(calibration, family, threshold)
            candidates.append({"id": f"{family}:{threshold:.3f}", "family": family,
                               "threshold": threshold, "calibration": stats})
    feasible = [c for c in candidates if c["calibration"]["precision"] is not None
                and c["calibration"]["precision"] >= .9
                and c["calibration"]["recall"] >= .7
                and c["calibration"]["false_positive_rate"] <= .05
                and c["calibration"]["tp"] + c["calibration"]["fp"] >= 30]
    feasible.sort(key=lambda c: (-c["calibration"]["recall"], -c["calibration"]["precision"],
                                c["calibration"]["false_positive_rate"], c["id"]))
    chosen = feasible[0] if feasible else None
    populations = {}
    for split in ("calibration", "validation"):
        sample = [r for r in rows if r["partition"] == split]
        for paired in (False, True):
            subset = [r for r in sample if r["paired"]] if paired else sample
            comparisons = {name: confusion(subset, detector, detector+"_score")
                           for name, detector in (("R0", "D0"), ("R1", "D1"), ("R2", "D2"), ("R3", "D4"))}
            if chosen:
                comparisons["R4"] = metrics(subset, chosen["family"], chosen["threshold"])
            populations[f"{split}_{'paired' if paired else 'full'}"] = comparisons
    result = {"protocol_sha256": hashlib.sha256(protocol_path.read_bytes()).hexdigest(),
              "predictions_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
              "bundle_sha256": hashlib.sha256((args.artifacts/"bundle.json").read_bytes()).hexdigest(),
              "selection": chosen, "operating_curves": candidates, "comparisons": populations,
              "validation_status": "DEVELOPMENT_EXPOSED_NOT_INDEPENDENT",
              "model_retrained": False, "final_test_access": False,
              "R5": "separate visual recognition evaluation required",
              "R6": "NOT_COMPUTABLE_WITHOUT_JOINED_INDEPENDENT_LABELS"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    print(json.dumps({"selection": chosen, "development_full": populations["validation_full"].get("R4")}, indent=2))


if __name__ == "__main__":
    main()
