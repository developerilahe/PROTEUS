"""Build the PEEP-04R-E measurement reconciliation ledger.

Reads the frozen PEEP-04R-D acceptance results and model freeze records and
emits docs/peep/manifests/peep04r_e_measurement_corrections.json. Historical
results are copied, never altered.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "docs/peep/manifests/peep04r_d_acceptance_results.json"
BC_FREEZE = ROOT / "docs/peep/manifests/peep04r_bc_model_freeze.json"
OLD_FREEZE = ROOT / "docs/peep/manifests/peep04_model_freeze.json"
OUT = ROOT / "docs/peep/manifests/peep04r_e_measurement_corrections.json"

B4_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\internal-v2")
NEW_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def reconciled(metrics, stages):
    tp, fp, tn, fn = metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]
    pos_abs = metrics.get("positive_abstentions", 0)
    neg_abs = metrics.get("negative_abstentions", 0)
    # tp + fp + tn + fn partitions the population; positive abstentions are
    # already folded into fn and negative abstentions into tn.
    positives = tp + fn
    negatives = fp + tn
    decided_pos = tp + fn - pos_abs
    decided_neg = fp + tn - neg_abs
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "positive_abstentions": pos_abs, "negative_abstentions": neg_abs,
        "population": metrics["n"], "positive_denominator": positives,
        "negative_denominator": negatives,
        "positive_decided_denominator": decided_pos,
        "negative_decided_denominator": decided_neg,
        "partition_check": tp + fp + tn + fn == metrics["n"],
        "precision_exact": tp / (tp + fp) if tp + fp else None,
        "recall_full_exact": tp / positives if positives else None,
        "recall_decided_exact": tp / decided_pos if decided_pos else None,
        "fpr_exact": fp / negatives if negatives else None,
        "specificity_exact": tn / negatives if negatives else None,
        "coverage_exact": (tp + fp + tn + fn - pos_abs - neg_abs) / metrics["n"] if metrics["n"] else None,
        "f1_exact": (2 * tp) / (2 * tp + fp + fn) if tp else None,
        "reported": {
            key: metrics.get(key) for key in
            ("precision", "recall_full", "recall_decided", "fpr", "specificity", "coverage", "f1")
        },
        "stages": stages,
    }


def main():
    results = json.loads(RESULTS.read_text())
    bc = json.loads(BC_FREEZE.read_text())
    old = json.loads(OLD_FREEZE.read_text())
    new_bundle = json.loads((NEW_ROOT / "bundle.json").read_text())
    ledger = {
        "checkpoint": "PEEP-04R-E",
        "baseline_sha": "b3766b9d99c8e1dd656bbf432255661abd7199e1",
        "historical_results_altered": False,
        "sources": {
            "acceptance_results": str(RESULTS.relative_to(ROOT)),
            "bc_model_freeze": str(BC_FREEZE.relative_to(ROOT)),
            "b4_model_freeze": str(OLD_FREEZE.relative_to(ROOT)),
        },
        "artifact_checksums": {
            "B4": {
                "bundle_sha256": sha256(B4_ROOT / "bundle.json"),
                "D1_sha256": sha256(B4_ROOT / "D1.json"),
                "D2_sha256": sha256(B4_ROOT / "D2.json"),
                "fusion_sha256": sha256(B4_ROOT / "fusion.json"),
                "membership_sha256": sha256(B4_ROOT / "membership.json"),
                "matches_freeze": (
                    sha256(B4_ROOT / "bundle.json") == old["bundle_sha256"]
                    and sha256(B4_ROOT / "D1.json") == old["models"]["D1"]["model_sha256"]
                    and sha256(B4_ROOT / "D2.json") == old["models"]["D2"]["model_sha256"]
                    and sha256(B4_ROOT / "fusion.json") == old["fusion_sha256"]
                    and sha256(B4_ROOT / "membership.json") == old["membership_sha256"]
                ),
            },
            "Phish360_v1": {
                "bundle_sha256": sha256(NEW_ROOT / "bundle.json"),
                "D1_sha256": sha256(NEW_ROOT / "D1.json"),
                "D2_sha256": sha256(NEW_ROOT / "D2.json"),
                "D3_sha256": sha256(NEW_ROOT / "D3.json"),
                "matches_freeze": all((
                    sha256(NEW_ROOT / "bundle.json") == bc["model_artifacts"]["bundle_sha256"],
                    sha256(NEW_ROOT / "D1.json") == bc["model_artifacts"]["D1_sha256"],
                    sha256(NEW_ROOT / "D2.json") == bc["model_artifacts"]["D2_sha256"],
                    sha256(NEW_ROOT / "D3.json") == bc["model_artifacts"]["D3_sha256"],
                )),
            },
        },
        "reconciled_primary_populations": {},
        "corrections": [],
    }
    for dataset in ("phish360_test", "phreshphish_final"):
        entry = results["results"][dataset]
        selected = entry["stage_metrics"]["domain_qualified"]["selected_url_html"]
        b4 = entry["stage_metrics"]["domain_qualified"]["B4_fixed_0_575"]
        ledger["reconciled_primary_populations"][dataset] = {
            "stages": entry["stages"],
            "leakage_counts": entry["leakage_counts"],
            "selected_url_html": reconciled(selected, entry["stages"]),
            "B4_fixed_0_575": reconciled(b4, entry["stages"]),
        }
    ph360 = ledger["reconciled_primary_populations"]["phish360_test"]
    phresh = ledger["reconciled_primary_populations"]["phreshphish_final"]

    ledger["corrections"] = [
        {
            "id": "C1",
            "claim": "Phish360 primary false positives were 107; diagnostic false positives were 81.",
            "correction": (
                "107 is the selected model's false-positive count on the domain-qualified primary "
                "population. 81 is not a false-positive count: it is the number of legitimate pages "
                "with password inputs in that population. 14 of those 81 were selected-model false positives."
            ),
            "evidence": {
                "selected_fp": ph360["selected_url_html"]["fp"],
                "legitimate_password_pages": entry_diag(results, "phish360_test")["legitimate_password_pages"],
                "legitimate_password_false_positives": entry_diag(results, "phish360_test")["legitimate_password_false_positives"],
            },
        },
        {
            "id": "C2",
            "claim": "PhreshPhish primary false positives were 687; diagnostic false positives were 488.",
            "correction": (
                "687 is the selected model's false-positive count on the domain-qualified primary "
                "population. 488 is the number of legitimate pages with password inputs; 279 of those "
                "488 were selected-model false positives."
            ),
            "evidence": {
                "selected_fp": phresh["selected_url_html"]["fp"],
                "legitimate_password_pages": entry_diag(results, "phreshphish_final")["legitimate_password_pages"],
                "legitimate_password_false_positives": entry_diag(results, "phreshphish_final")["legitimate_password_false_positives"],
            },
        },
        {
            "id": "C3",
            "claim": "B4 Phish360 FPR was exactly 5.00%.",
            "correction": (
                "B4 Phish360 FPR is 64/1281 = 0.0499609680 (4.9961%), which rounds to 5.00% at two "
                "decimals but is below the 5% ceiling before rounding."
            ),
            "evidence": {"fp": ph360["B4_fixed_0_575"]["fp"], "negatives": ph360["B4_fixed_0_575"]["negative_denominator"],
                         "fpr_exact": ph360["B4_fixed_0_575"]["fpr_exact"]},
        },
        {
            "id": "C4",
            "claim": "B4 PhreshPhish FPR was 4.79%.",
            "correction": "B4 PhreshPhish FPR is 174/3629 = 0.0479470929 (4.7947%), confirming the reported value.",
            "evidence": {"fp": phresh["B4_fixed_0_575"]["fp"], "negatives": phresh["B4_fixed_0_575"]["negative_denominator"],
                         "fpr_exact": phresh["B4_fixed_0_575"]["fpr_exact"]},
        },
        {
            "id": "C5",
            "claim": "Exclusion categories can be summed to derive the qualified population.",
            "correction": (
                "The published categories overlap and must not be summed. Phish360 loses 5 missing-HTML "
                "records to reach the paired population, then 31 unique records across exact-URL, "
                "exact-HTML and near-duplicate-text exclusions, then 498 unique domain-overlap records. "
                "PhreshPhish loses 582 missing-HTML records, then 6 near-duplicate records, then 3,407 "
                "unique domain-overlap records."
            ),
            "evidence": {dataset: results["results"][dataset]["leakage_counts"] for dataset in
                         ("phish360_test", "phreshphish_final")},
        },
        {
            "id": "C6",
            "claim": "Recall and FPR denominators are interchangeable.",
            "correction": (
                "The 2x2 is a complete partition of the population: TP+FP+TN+FN equals the population. "
                "Positive abstentions are counted inside FN and negative abstentions inside TN, so "
                "full-population recall TP/(TP+FN) already treats positive abstentions as misses. "
                "Decided-sample recall TP/(TP+FN-positive_abstentions) removes them. FPR FP/(FP+TN) treats "
                "negative abstentions as non-alerts. Coverage removes both abstention classes from the numerator."
            ),
            "evidence": {
                "B4_phish360": {k: ph360["B4_fixed_0_575"][k] for k in
                                ("positive_abstentions", "negative_abstentions", "recall_full_exact",
                                 "recall_decided_exact", "fpr_exact", "coverage_exact")},
                "B4_phreshphish": {k: phresh["B4_fixed_0_575"][k] for k in
                                   ("positive_abstentions", "negative_abstentions", "recall_full_exact",
                                    "recall_decided_exact", "fpr_exact", "coverage_exact")},
            },
        },
        {
            "id": "C7",
            "claim": "B4 and the Phish360 model use the same threshold semantics.",
            "correction": (
                "Both scores are sigmoid-calibrated fusion outputs. B4's stored bundle threshold is "
                "0.3258769362, but the frozen acceptance comparator applies the PEEP-04-FINAL operating "
                "point 0.575 via detection_refinement.refine, so B4 acceptance decisions use 0.575. "
                "The Phish360 model applies its stored fusion threshold 0.0387643309 directly and has no "
                "refinement override. Scores are research estimates, not production probabilities."
            ),
            "evidence": {
                "B4_bundle_threshold": old["models"]["D4"]["threshold"],
                "B4_acceptance_operating_point": 0.575,
                "Phish360_threshold": new_bundle["selected"]["D4"]["threshold"],
                "B4_D1_threshold": old["models"]["D1"]["threshold"],
                "B4_D2_threshold": old["models"]["D2"]["threshold"],
                "Phish360_D1_threshold": new_bundle["selected"]["D1"]["threshold"],
                "Phish360_D2_threshold": new_bundle["selected"]["D2"]["threshold"],
            },
        },
        {
            "id": "C8",
            "claim": "The Phish360 test and PhreshPhish final remain untouched acceptance data.",
            "correction": (
                "Both are acceptance-exposed as of PEEP-04R-D and must not be used for further model "
                "selection. PEEP-04R-E experiments use only the trainval/development partitions. The "
                "1,121 CGO3 acceptance records remain sealed."
            ),
            "evidence": {"exposed": ["Phish360 publisher test", "PhreshPhish final"],
                         "sealed_records": 1121, "acceptance_predictions_in_peep04r_e": 0},
        },
    ]
    ledger["denominator_definitions"] = {
        "partition": "TP + FP + TN + FN = population; FN contains positive abstentions and TN contains negative abstentions",
        "full_population_recall": "TP / (TP + FN)",
        "decided_sample_recall": "TP / (TP + FN - positive_abstentions)",
        "false_positive_rate": "FP / (FP + TN)",
        "coverage": "(TP + FP + TN + FN - positive_abstentions - negative_abstentions) / population",
        "precision": "TP / (TP + FP)",
    }
    ledger["summary"] = {
        "selected_url_html": {
            dataset: {
                "precision": ledger["reconciled_primary_populations"][dataset]["selected_url_html"]["precision_exact"],
                "recall_full": ledger["reconciled_primary_populations"][dataset]["selected_url_html"]["recall_full_exact"],
                "fpr": ledger["reconciled_primary_populations"][dataset]["selected_url_html"]["fpr_exact"],
            }
            for dataset in ("phish360_test", "phreshphish_final")
        },
        "B4_fixed_0_575": {
            dataset: {
                "precision": ledger["reconciled_primary_populations"][dataset]["B4_fixed_0_575"]["precision_exact"],
                "recall_full": ledger["reconciled_primary_populations"][dataset]["B4_fixed_0_575"]["recall_full_exact"],
                "fpr": ledger["reconciled_primary_populations"][dataset]["B4_fixed_0_575"]["fpr_exact"],
            }
            for dataset in ("phish360_test", "phreshphish_final")
        },
    }
    OUT.write_text(json.dumps(ledger, indent=2, allow_nan=False) + "\n")
    print("wrote", OUT)


def entry_diag(results, dataset):
    return results["results"][dataset]["diagnostics"]


if __name__ == "__main__":
    main()
