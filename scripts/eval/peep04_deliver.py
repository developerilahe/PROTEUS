"""Publish aggregate internal evidence and an explicit non-acceptance record."""
from __future__ import annotations

import argparse
import hashlib
from importlib.metadata import distribution
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "docs/peep/manifests"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(name, value):
    (DEST / name).write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--research", type=Path, required=True)
    args = parser.parse_args()
    research = args.research
    artifacts = research / "internal-v2"
    training = load(artifacts / "experiments.json")
    evaluation = load(artifacts / "evaluation.json")
    visual = load(research / "visual-controls-v2/visual-controls.json")
    browser = load(research / "browser/browser.json")
    dependency = load(research / "dependency-audit.json")
    acquisition = load(research / "visual-model/acquisition.json")
    pip_report = load(research / "visual-model/dependency-install.json")
    extras = [{"name": entry["metadata"]["name"], "version": entry["metadata"]["version"],
               "url": entry["download_info"]["url"],
               "sha256": entry["download_info"]["archive_info"]["hashes"]["sha256"]}
              for entry in pip_report["install"]]
    new_dependencies = ["scikit-learn", "scipy", "joblib", "cloudpickle", "narwhals",
                        "threadpoolctl", "onnxruntime", "flatbuffers", "protobuf"]
    installed = {}
    for name in new_dependencies:
        dist = distribution(name)
        installed[name] = {"version": dist.version,
                           "license_expression": dist.metadata.get("License-Expression"),
                           "license_metadata_excerpt": (dist.metadata.get("License") or "")[:256],
                           "installed_file_bytes": sum(dist.locate_file(p).stat().st_size
                                                       for p in dist.files if dist.locate_file(p).is_file())}
    write("peep04_acquisition_ledger.json", {
        "new_datasets": 0, "new_labelled_records": 0, "new_archived_html": 0,
        "new_screenshots": 0, "new_pretrained_families": 1,
        "model_family": "OpenAI CLIP ViT-B/32, Xenova quantized ONNX conversion, MIT",
        "prior_dependency_install": dependency,
        "visual_acquisition": acquisition, "additional_dependencies": extras,
        "installed_dependencies": installed,
        "known_primary_artifact_bytes": dependency["artifact_bytes"] + acquisition["transferred_bytes"],
        "research_directory_bytes": sum(p.stat().st_size for p in research.rglob("*") if p.is_file()),
        "total_http_attempts": None, "total_network_bytes": None,
        "accounting_limitations": [
            "Original pip acquisition retained only truncated output; exact transport attempt count cannot be reconstructed.",
            "Known primary artifact bytes excludes later small dependency wheels, metadata and documentation responses.",
            "No claim of exact total transfer/HTTP accounting; artifacts have independently verified checksums.",
        ],
        "ceilings": {"datasets": 6, "labelled_metadata": 50000, "html": 10000,
                     "screenshots": 10000, "model_families": 3, "transfer_bytes": 5_000_000_000,
                     "extracted_bytes": 10_000_000_000, "http_attempts": 300, "cpu_seconds": 43200},
        "rights": {
            "PhreshPhish": "Dalton et al., v1.0.1, CC BY 4.0; anti-phishing research only; existing 30-day local retention",
            "CLIP_ONNX": "MIT; converted publisher model card and checksum-pinned LFS object; no remote model code",
            "Windows_OCR": "Preinstalled OS component, en-GB; proprietary Windows runtime, not an open-source OCR claim",
            "derived_artifacts": "Local research only; no dataset/model binaries or learned vocabulary committed",
        },
        "source_investigations": [
            {"url": "https://raw.githubusercontent.com/lindsey98/Phishpedia/master/README.md",
             "finding": "30k joined benchmark advertised; third-party imagery rights and bounded benign controls not qualified"},
            {"url": "https://raw.githubusercontent.com/lindsey98/Phishpedia/master/LICENSE",
             "finding": "Repository CC0 does not clear third-party trademark/image rights"},
            {"url": "https://raw.githubusercontent.com/lindsey98/PhishIntention/main/README.md",
             "finding": "Dynamic CRP locator excluded; pth/pkl artifacts not loaded"},
            {"url": "https://raw.githubusercontent.com/lindsey98/PhishingBaseline/main/README.md",
             "finding": "Old TensorFlow/OpenCV baselines and pickle-linked dictionaries not executed"},
            {"url": "https://huggingface.co/datasets/phreshphish/phreshphish/raw/main/README.md",
             "finding": "Publisher confirms URL/HTML pairs and research-only CC BY 4.0"},
            {"url": "https://huggingface.co/datasets/Visual-AI/VLBrandPhish/raw/main/README.md",
             "finding": "Unverified candidate URL returned 401; not an authenticated or qualified dataset source"},
            {"url": "https://huggingface.co/Xenova/clip-vit-base-patch32/raw/main/README.md",
             "finding": "MIT ONNX conversion of OpenAI CLIP"},
            {"url": "https://huggingface.co/Xenova/clip-vit-base-patch32/raw/main/preprocessor_config.json",
             "finding": "224px bicubic preprocessing and normalization parameters inspected"},
        ],
        "financial_expenditure_usd": 0, "external_ai_inference": 0,
        "unsafe_pickle_loaded": False, "downloaded_scripts_executed": False,
    })
    membership = load(artifacts / "membership.json")
    group_partitions = {}
    for row in membership:
        previous = group_partitions.setdefault(row["group"], row["partition"])
        assert previous == row["partition"]
    write("peep04_benchmark_partitions.json", {
        "source_sha256": training["source_sha256"], "source_rows": training["source_rows"],
        "eligible_rows": training["eligible_rows"], "exclusions": training["exclusions"],
        "partitions": training["partitions"], "membership": membership,
        "membership_sha256": sha(artifacts / "membership.json"),
        "grouping": training["grouping"], "cross_partition_group_overlap": 0,
        "limitations": training["limitations"], "joined_url_html": True,
        "joined_url_html_visual": False, "final_overlap_check": "DEFERRED_WITHOUT_ACCESS",
        "diagnostic_usage": "PEEP-03 test-000 remains exposed diagnostic; not used in this training run",
    })
    write("peep04_experiments.json", {
        "training": training, "fixed_artifact_evaluation": evaluation,
        "stricter_operating_point_diagnostic": load(artifacts / "operating-point.json"),
        "visual_engineering_only": visual, "browser_acceptance": browser,
        "unavailable": {name: "No qualified joined visual classification population" for name in ("D3", "D5", "D6", "D7")},
        "superseded_runs": [
            {"run": "internal-v1", "reason": "Inserted text separators exceeded the intended 100k model bound; retained externally"},
            {"run": "visual-controls-v1", "reason": "Center crop discarded peripheral synthetic logo text; isolated assets now letterboxed"},
        ],
        "browser_boundary_incident": {
            "first_attempt": "Failed login through teammate Vite default hosted proxy; session closed",
            "corrective_action": "Restarted Vite with explicit PROTEUS_API_TARGET=http://127.0.0.1:8000",
            "direct_shared_neon_access": False, "hosted_backend_database_access": "UNKNOWN",
            "successful_acceptance": "Verified disposable loopback database only",
        },
    })
    code = sorted([*ROOT.glob("experiments/detection/*.py"), *ROOT.glob("core/experimental/detection_*.py"),
                   *ROOT.glob("scripts/eval/peep04_*.py"),
                   *ROOT.glob("scripts/eval/peep04_*.ps1"),
                   ROOT / "scripts/eval/peep03_evaluate.py", ROOT / "deploy/requirements-peep04-research.txt",
                   ROOT / "core/experimental/discovery.py", ROOT / "app.py",
                   ROOT / "docs/peep/manifests/peep02_cgo3_brand_profiles.json",
                   ROOT / "frontend/src/app/pages/ExperimentalDiscoveryPage.tsx"])
    write("peep04_model_freeze.json", {
        "status": "INTERNAL_ARTIFACT_SNAPSHOT_NOT_ACCEPTANCE_AUTHORIZATION",
        "feature_version": training["feature_version"], "models": training["selected"],
        "bundle_sha256": sha(artifacts / "bundle.json"),
        "fusion_sha256": sha(artifacts / "fusion.json"),
        "membership_sha256": sha(artifacts / "membership.json"),
        "code_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in code},
        "gallery": "No independent legitimate real-brand gallery frozen",
        "acceptance_protocol": "NOT_ACTIVATED: gate fails; no reserved input paths are accepted by training/evaluation commands",
        "post_acceptance_retuning": False,
    })
    write("peep04_acceptance_results.json", {
        "entry_gate": "FAIL", "execution_status": "NOT_EXECUTED",
        "reasons": ["Selected paired validation precision 0.870229 < 0.90",
                    "Selected paired validation FPR 0.089947 > 0.05",
                    "Unselected calibration-derived stricter diagnostic validation FPR 0.050086 still exceeds 0.05",
                    "Independent visual benchmark and legitimate gallery not qualified",
                    "Temporal/campaign isolation not established; final partition overlap remains unverified",
                    "Acquisition transport accounting and first browser proxy boundary incident remain disclosed limitations"],
        "sealed_phreshphish_records": 10995, "sealed_cgo3_records": 1121,
        "final_test_access": False, "final_test_predictions": 0,
        "post_acceptance_model_retuning": False,
        "model_promotion": False, "deployment": False,
    })
    print("Published six PEEP-04 manifests; acceptance NOT_EXECUTED.")


if __name__ == "__main__":
    main()
