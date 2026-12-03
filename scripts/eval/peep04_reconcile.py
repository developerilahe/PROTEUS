"""Reconcile committed PEEP-03 counts without opening any dataset."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scripts.eval.peep03_evaluate import confusion

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "docs/peep/manifests"


def reconcile(source: dict) -> dict:
    corrected = {}
    for partition in ("development", "internal_validation", "diagnostic"):
        corrected[partition] = {}
        for config in ("M0", "M1", "M2", "M4"):
            old = source["classification"][partition][config]
            assert old["tp"] + old["fn"] + old["positive_abstentions"] == old["positive_denominator"]
            assert old["tn"] + old["fp"] + old["negative_abstentions"] == old["negative_denominator"]
            rows = []
            for count, label, decision in (
                (old["tp"], "phish", "PHISH"),
                (old["fn"], "phish", "BENIGN"),
                (old["positive_abstentions"], "phish", "ABSTAIN"),
                (old["fp"], "benign", "PHISH"),
                (old["tn"], "benign", "BENIGN"),
                (old["negative_abstentions"], "benign", "ABSTAIN"),
            ):
                rows.extend({"label": label, "decision": decision} for _ in range(count))
            assert len(rows) == old["n"]
            stats = confusion(rows, "decision")
            stats["ranking_metrics_status"] = "Not recoverable from aggregate confusion counts"
            corrected[partition][config] = stats
    return {
        "schema_version": "peep04-peep03-corrections-v1",
        "source": "peep03_evaluation_results.json",
        "method": "Reconstruct confusion counts only; no dataset access or detector rerun",
        "classification": corrected,
        "corrections": [
            "Primary recall now includes positive abstentions as undetected; decided recall is separate.",
            "Specificity counts explicit true negatives only; negative abstention is not a benign decision.",
            "Population FPR uses all negative labels; decided FPR is separately labelled.",
            "FNR includes positive abstentions; FN remains the explicit negative-decision count.",
            "M4 development 1575 undetected positives = 1011 FN + 564 positive abstentions.",
            "M1 validation precision is zero (0 TP, 26 FP); population F1 is zero.",
            "Diagnostic eligible class counts are 453 phishing and 540 benign, not 406 and 587.",
            "Historical PR-AUC was tie-order-sensitive; corrected code groups equal scores. Aggregate counts cannot recover corrected AUC.",
            "Visual archive references lack independent legitimacy; historical top-k is not validated legitimate-gallery performance.",
            "Known-target image rejection is not a measured unknown-brand rejection rate.",
            "HCD5 adapter priority distributions do not establish compatibility: provenance and freshness were synthesized.",
            "Historical claims that all four failures reproduce at ce8bd38f are unverified; only its failed workflow conclusion was established.",
        ],
        "historical_report_modified": False,
        "final_test_access": False,
        "final_test_predictions": 0,
    }


def main() -> None:
    path = MANIFESTS / "peep03_evaluation_results.json"
    result = reconcile(json.loads(path.read_text(encoding="utf-8")))
    result["source_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    output = MANIFESTS / "peep04_peep03_correction_ledger.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
