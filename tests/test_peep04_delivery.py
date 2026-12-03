import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "docs/peep/manifests"


def test_manifest_class_accounting_and_acceptance_seal():
    results = json.loads((MANIFESTS / "peep04_experiments.json").read_text())
    for population in ("all_eligible", "paired"):
        for configs in results["fixed_artifact_evaluation"][population].values():
            for stats in configs.values():
                assert stats["tp"] + stats["fn"] + stats["positive_abstentions"] == stats["positive_denominator"]
                assert stats["tn"] + stats["fp"] + stats["negative_abstentions"] == stats["negative_denominator"]
                assert stats["recall"] == stats["tp"] / stats["positive_denominator"]
    acceptance = json.loads((MANIFESTS / "peep04_acceptance_results.json").read_text())
    assert acceptance["entry_gate"] == "FAIL"
    assert acceptance["final_test_access"] is False
    assert acceptance["final_test_predictions"] == 0


def test_group_membership_is_disjoint():
    data = json.loads((MANIFESTS / "peep04_benchmark_partitions.json").read_text())
    partitions = {}
    samples = set()
    for row in data["membership"]:
        assert row["sample_id"] not in samples
        samples.add(row["sample_id"])
        assert partitions.setdefault(row["group"], row["partition"]) == row["partition"]
    assert len(samples) == data["eligible_rows"]


def test_fusion_out_of_fold_and_no_visual_accuracy_claim():
    data = json.loads((MANIFESTS / "peep04_experiments.json").read_text())
    assert len(data["training"]["fusion_folds"]) == 3
    assert all(fold["group_overlap"] == 0 for fold in data["training"]["fusion_folds"])
    assert data["visual_engineering_only"]["real_world_visual_accuracy"] == "NOT_ESTABLISHED"
    assert data["browser_acceptance"]["quota_sequence_after_first_ui_request"][-1]["status"] == 429
