"""Derive the standalone PEEP-03 error-analysis manifest from evaluation results."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "docs/peep/manifests"


def main() -> None:
    results = json.loads((MANIFESTS / "peep03_evaluation_results.json").read_text(encoding="utf-8"))
    error = results["error_analysis"]
    m4_dev = results["classification"]["development"]["M4"]
    m4_val = results["classification"]["internal_validation"]["M4"]
    manifest = {
        "checkpoint": "PEEP-03",
        "configuration": error["configuration"],
        "development_confusion": {k: m4_dev[k] for k in (
            "n", "tp", "fp", "tn", "fn", "abstentions", "precision", "recall",
            "specificity", "f1", "false_positive_rate", "false_negative_rate",
            "balanced_accuracy", "decision_coverage")},
        "validation_confusion": {k: m4_val[k] for k in (
            "n", "tp", "fp", "tn", "fn", "abstentions", "precision", "recall",
            "specificity", "f1", "false_positive_rate", "false_negative_rate",
            "balanced_accuracy", "decision_coverage")},
        "false_positives": error["false_positives"],
        "false_negatives": error["false_negatives"],
        "largest_categories": error["categories"],
        "authorization_unknown": error["authorization_unknown"],
        "signal_prevalence": results["signals"]["prevalence"],
        "label_association": results["signals"]["label_association"],
        "primary_bottleneck": (
            "Static credential-form evidence has low standalone discrimination and "
            "lexical resemblance alone does not separate phishing from benign; "
            "joined, independently labelled multimodal populations are unavailable."
        ),
        "peep04_priorities_not_executed": True,
        "no_ground_truth_manipulation": True,
    }
    (MANIFESTS / "peep03_error_analysis.json").write_text(
        json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"fp": manifest["false_positives"]["n"],
                      "fn": manifest["false_negatives"]["n"]}, indent=2))


if __name__ == "__main__":
    main()
