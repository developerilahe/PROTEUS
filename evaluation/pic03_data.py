"""PIC-03 evaluation-data foundation: inventory, integrity, eligibility, manifests.

Offline. Reads existing local datasets (LegitPhish V2, PhiUSIIL V2,
PhreshPhish test shard, newly acquired PhreshPhish train subset, DEMO-03A)
and freezes partition manifests. No scoring/effectiveness evaluation is
performed here; held-out partitions are counted for integrity only and
never used for development decisions.

    python -m evaluation.pic03_data
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.normalize import registrable_domain  # noqa: E402
from evaluation.datasets import load_manifest, validate_manifest  # noqa: E402
from evaluation.phreshphish_adapter import adapt_record  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-03"

TASK_CONTRACTS: dict[str, dict[str, Any]] = {
    "A_controlled_assessment_correctness": {
        "population": "synthetic controlled fixtures with recorded evidence bundles",
        "eligible_datasets": ["demo03a_controlled (development partition only)"],
        "metrics_allowed": ["stage reconciliation", "eligibility/abstention behaviour",
                            "signal semantics", "tier/confidence distributions by construction label"],
        "metrics_forbidden": ["real-world precision/recall/FPR", "confirmed maliciousness"],
        "verdict": "READY (existing DEMO-03A development partition + PIC-02 invariant synthetics)",
    },
    "B_historical_evidence_interpretation": {
        "population": "historical records with inert recorded metadata (no live enrichment)",
        "eligible_datasets": ["phreshphish_train_subset", "phreshphish_test_shard (held-out, frozen)"],
        "metrics_allowed": ["adapter eligibility/abstention counts", "evidence-availability states",
                            "normalization correctness"],
        "metrics_forbidden": ["live detection effectiveness", "binary precision/FPR (no brand-mapped negatives)"],
        "verdict": "READY for eligibility/availability measurement; NOT an effectiveness benchmark",
    },
    "C_brand_attribution": {
        "population": "phishing records with source-provided target brand",
        "eligible_datasets": ["phreshphish_train_subset (development-side)", "phreshphish_test_shard (held-out)"],
        "metrics_allowed": ["attribution coverage", "adapter brand-context handling"],
        "metrics_forbidden": ["attribution accuracy claims without a frozen evaluation run (PIC-04+)"],
        "verdict": "POPULATION ACQUIRED in PIC-03 (train subset); effectiveness evaluation deferred",
    },
    "D_archived_visual_evidence": {
        "population": "records with recorded screenshots/DOM snapshots",
        "eligible_datasets": [],
        "metrics_allowed": [],
        "metrics_forbidden": ["visual effectiveness (no visual population held)"],
        "verdict": "NOT READY — Phish360 (screenshots+brand) identified but license unconfirmed on official page; not acquired",
    },
    "E_generic_phishing_classification_research": {
        "population": "URL-feature datasets (external classifier research only)",
        "eligible_datasets": ["legitphish_v2", "phiusiil_v2"],
        "metrics_allowed": ["external URL-classifier benchmarking by others"],
        "metrics_forbidden": ["PROTEUS pipeline precision/FPR", "brand-scoped detection claims"],
        "verdict": "REGISTERED for research context only; no PROTEUS classifier built (per PIC-03 §5)",
    },
    "F_evidence_availability_uncertainty": {
        "population": "records across datasets with typed availability states",
        "eligible_datasets": ["demo03a_controlled", "phreshphish_train_subset", "phreshphish_test_shard"],
        "metrics_allowed": ["availability-state counts", "abstention correctness (evaluated only)"],
        "metrics_forbidden": ["treating missing evidence as safety or guilt"],
        "verdict": "READY (adapter UNAVAILABLE states + DEMO-03A abstention classes)",
    },
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inventory_csv(path: Path, url_col: str, label_col: str) -> dict[str, Any]:
    entry: dict[str, Any] = {"present": path.exists(),
                             "sha256": sha256_file(path) if path.exists() else None,
                             "bytes": path.stat().st_size if path.exists() else None}
    if not path.exists():
        return entry
    labels: Counter = Counter()
    urls: Counter = Counter()
    url_labels: dict[str, set[str]] = defaultdict(set)
    rows = 0
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        entry["fields"] = reader.fieldnames or []
        for row in reader:
            rows += 1
            url = (row.get(url_col) or "").strip()
            label = (row.get(label_col) or "").strip()
            labels[label] += 1
            if url:
                urls[url] += 1
                url_labels[url].add(label)
    entry.update({
        "records": rows,
        "label_distribution": dict(labels),
        "unique_urls": len(urls),
        "duplicate_url_records": sum(c - 1 for c in urls.values() if c > 1),
        "urls_with_conflicting_labels": sum(1 for s in url_labels.values() if len(s) > 1),
        "temporal_coverage": None,
        "brand_identity": "none (no brand/target column)",
    })
    return entry


def load_phresh_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.open(encoding="utf-8") if line.strip()]


def phresh_stats(records: list[dict[str, Any]]) -> dict[str, Any]:
    labels = Counter(r.get("label") for r in records)
    urls = Counter(r.get("url") for r in records if r.get("url"))
    url_labels: dict[str, set[str]] = defaultdict(set)
    for r in records:
        if r.get("url"):
            url_labels[r["url"]].add(str(r.get("label")))
    dates = sorted(str(r["date"]) for r in records if r.get("date"))
    phish_target = [r for r in records if r.get("label") == "phish" and (r.get("target") or "").strip()]
    return {
        "records": len(records),
        "label_distribution": dict(labels),
        "unique_urls": len(urls),
        "duplicate_url_records": sum(c - 1 for c in urls.values() if c > 1),
        "urls_with_conflicting_labels": sum(1 for s in url_labels.values() if len(s) > 1),
        "temporal_coverage": [dates[0], dates[-1]] if dates else None,
        "phish_with_source_target": len(phish_target),
        "benign_with_source_target": sum(
            1 for r in records if r.get("label") == "benign" and (r.get("target") or "").strip()),
        "distinct_targets": len({(r.get("target") or "").strip() for r in phish_target}),
    }


def adapter_eligibility(records: list[dict[str, Any]]) -> dict[str, Any]:
    eligible = abstained = 0
    reasons: Counter = Counter()
    for rec in records:
        _, assessment, _ = adapt_record(rec, partition="train")
        if assessment.eligible:
            eligible += 1
        else:
            abstained += 1
            reasons[assessment.abstention_reason] += 1
    return {"brand_conditioned_eligible": eligible, "abstained": abstained,
            "abstention_reasons": dict(reasons)}


def overlap_stats(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> dict[str, Any]:
    def keys(records, field):
        return {str(r.get(field) or "").strip() for r in records if (r.get(field) or "")}
    sha_overlap = keys(a, "sha256") & keys(b, "sha256")
    url_overlap = keys(a, "url") & keys(b, "url")
    def registrables(records):
        out = set()
        for r in records:
            url = r.get("url") or ""
            host = url.split("://")[-1].split("/")[0].split("?")[0].split(":")[0]
            if host:
                try:
                    out.add(registrable_domain(host))
                except Exception:
                    pass
        return out
    reg_overlap = registrables(a) & registrables(b)
    targets_a = {(r.get("target") or "").strip() for r in a if (r.get("target") or "").strip()}
    targets_b = {(r.get("target") or "").strip() for r in b if (r.get("target") or "").strip()}
    return {
        "sha256_overlap": len(sha_overlap),
        "url_overlap": len(url_overlap),
        "registrable_domain_overlap": len(reg_overlap),
        "target_brand_overlap": len(targets_a & targets_b),
        "note": "registrable/target overlap is expected across upstream splits and "
                "is reported as a related-family leakage risk, not silently ignored",
    }


def build_train_manifest(root: Path, records: list[dict[str, Any]]) -> dict[str, Any]:
    subset = root / "datasets" / "pic03" / "phreshphish_train_subset_1000.jsonl"
    dates = sorted(str(r["date"]) for r in records if r.get("date"))
    return {
        "dataset_id": "phreshphish-train-subset-pic03",
        "version": "1.0.0",
        "dataset_type": "historical_brand_conditioned",
        "license": "CC BY 4.0",
        "license_evidence": "https://huggingface.co/datasets/phreshphish/phreshphish (official distribution)",
        "publisher": "PhreshPhish contributors",
        "observation_period": f"{dates[0]}/{dates[-1]}" if dates else "unknown",
        "source_files": [["phreshphish_train_subset_1000.jsonl", sha256_file(subset)]],
        "partitions": {"development": sorted(str(r.get("sha256") or "") for r in records)},
        "exclusion_rules": [
            "html excluded at acquisition (inert records only)",
            "upstream train split only; upstream test shard remains frozen held-out",
            "labels isolated from assessment inputs (adapter separates representations)",
            "no brand-mapped benign records: binary precision/FPR NOT EVALUABLE",
        ],
        "notes": "Deterministic first-1000 train rows via official datasets-server API (offsets 0-900).",
        "record_count": len(records),
    }


def main(out_dir: str | Path = OUT) -> dict[str, Any]:
    root = ROOT
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    legit = inventory_csv(root / "datasets/ddi01/legitphish_v2.csv", "URL", "ClassLabel")
    legit.update({
        "dataset": "legitphish_v2", "license_documentation": "NOT FOUND locally (no manifest)",
        "evidence_fields": ["url lexical features only"],
        "suitable_tasks": ["E_generic_phishing_classification_research (external only)"],
        "unsuitable_tasks": ["A", "B", "C", "D", "F (no brand/evidence semantics)"],
    })
    phi = inventory_csv(root / "datasets/ddi01/phiusiil_v2.csv", "URL", "label")
    phi.update({
        "dataset": "phiusiil_v2", "license_documentation": "NOT FOUND locally (no manifest)",
        "evidence_fields": ["url/page feature columns (no archived payload)"],
        "suitable_tasks": ["E_generic_phishing_classification_research (external only)"],
        "unsuitable_tasks": ["A", "B", "C", "D", "F (no brand/evidence semantics)"],
    })

    test_records = load_phresh_jsonl(root / "datasets/ddi02/phreshphish_test_0000.jsonl")
    train_records = load_phresh_jsonl(root / "datasets/pic03/phreshphish_train_subset_1000.jsonl")
    phresh_test = {
        "dataset": "phreshphish_test_shard", "license": "CC BY 4.0",
        "sha256": sha256_file(root / "datasets/ddi02/phreshphish_test_0000.jsonl") if test_records else None,
        "evidence_fields": ["url", "date", "lang", "lang_score (html excluded upstream)"],
        "partition_role": "upstream test — FROZEN HELD-OUT; integrity counting only in PIC-03",
        **phresh_stats(test_records),
    }
    phresh_train = {
        "dataset": "phreshphish_train_subset_pic03", "license": "CC BY 4.0",
        "sha256": sha256_file(root / "datasets/pic03/phreshphish_train_subset_1000.jsonl") if train_records else None,
        "evidence_fields": ["url", "date", "lang", "lang_score (html excluded at acquisition)"],
        "partition_role": "upstream train — PIC-03 development-side population",
        "acquired": bool(train_records),
        **phresh_stats(train_records),
    }
    demo03a = json.loads((root / "docs/validation/demo-03a/manifest.json").read_text(encoding="utf-8"))
    demo03a_entry = {
        "dataset": "demo03a_controlled", "license": demo03a["license"],
        "sha256": dict(demo03a["source_files"])["corpus.jsonl"],
        "records": demo03a["record_count"],
        "partitions": {k: len(v) for k, v in demo03a["partitions"].items()},
        "evidence_fields": ["dns", "registration", "tls", "mail", "reputation fixture flags"],
        "suitable_tasks": ["A_controlled_assessment_correctness", "F_evidence_availability_uncertainty"],
        "unsuitable_tasks": ["historical/prospective effectiveness (synthetic)"],
    }

    inventory = {
        "checkpoint": "PIC-03", "expenditure_usd": 0,
        "datasets": [legit, phi, phresh_train, phresh_test, demo03a_entry],
        "pic01_pic02_reconciliation": {
            "pic01_frozen_elevated_negatives": "11/26 (bc3c5dd1 artifacts, historical record)",
            "pic02_after_elevated_negatives": "1/26; elevated positives 28/43 (was 30/43); candidate inclusion 69=69; abstentions 9/9",
            "downgraded_positives": "2 synthetic_impersonation records HIGH->WATCH in PIC-02 (assessment-differences.json)",
            "remaining_lexical_elevated_negative": "umibankhelp.net HIGH 55 post-fix (lexical baseline only; research residual G4)",
            "note": "PIC-01 tests were updated in PIC-02 to current semantics; frozen PIC-01 artifacts unchanged.",
        },
    }
    (out / "dataset-inventory.json").write_text(
        json.dumps(inventory, indent=1, sort_keys=True), encoding="utf-8")

    manifests: dict[str, Any] = {}
    if train_records:
        manifest = build_train_manifest(root, train_records)
        mpath = root / "datasets" / "pic03" / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")
        loaded = load_manifest(mpath)
        report = validate_manifest(loaded, root=str(mpath.parent))
        manifests["phreshphish_train_subset_pic03"] = {
            "manifest_path": "datasets/pic03/manifest.json",
            "dataset_id": loaded.dataset_id, "version": loaded.version,
            "license": loaded.license, "source_files": loaded.source_files,
            "partitions": {k: len(v) for k, v in loaded.partitions.items()},
            "validation_ok": report["ok"],
        }
    manifests["demo03a_controlled"] = {
        "dataset_id": demo03a["dataset_id"], "version": demo03a["version"],
        "license": demo03a["license"],
        "partitions": {k: len(v) for k, v in demo03a["partitions"].items()},
    }
    test_manifest_path = root / "datasets/ddi02/manifest.json"
    if test_manifest_path.exists():
        tm = json.loads(test_manifest_path.read_text(encoding="utf-8"))
        manifests["phreshphish_test_shard"] = {
            "dataset_id": tm.get("dataset_id"), "version": tm.get("version"),
            "license": tm.get("license"), "record_count": tm.get("record_count"),
        }
    (out / "dataset-manifests.json").write_text(
        json.dumps({"checkpoint": "PIC-03", "manifests": manifests}, indent=1, sort_keys=True),
        encoding="utf-8")

    eligibility = {
        "checkpoint": "PIC-03",
        "task_contracts": TASK_CONTRACTS,
        "phreshphish_train_subset": adapter_eligibility(train_records) if train_records else None,
        "phreshphish_test_shard_counts_only": (
            {"records": len(test_records),
             "note": "upstream test held-out; eligibility counts from existing DDI-02 manifest, not re-evaluated"}) if test_records else None,
        "negative_class_statement": (
            "NO independently supported brand-mapped legitimate population exists in any "
            "held dataset: PhreshPhish benign records carry no target brand (0 in both "
            "train subset if present and test shard); LegitPhish/PhiUSIIL negatives are "
            "URL-class only. Brand-conditioned precision/FPR/specificity are therefore "
            "NOT EVALUABLE."),
        "brand_identity_taxonomy_applied": {
            "explicit_source_provided": "PhreshPhish target on phish records",
            "independently_documented_reference": "none held",
            "ambiguous": "none assigned",
            "missing": "all benign PhreshPhish records; all LegitPhish/PhiUSIIL records",
            "unsupported_attribution": "none created (no domain-string inference)",
        },
    }
    (out / "task-eligibility.json").write_text(
        json.dumps(eligibility, indent=1, sort_keys=True), encoding="utf-8")

    integrity = {
        "checkpoint": "PIC-03",
        "phresh_train_subset_vs_test_shard": overlap_stats(train_records, test_records) if (train_records and test_records) else None,
        "within_dataset": {
            "legitphish_v2": {"duplicate_url_records": legit.get("duplicate_url_records"),
                              "conflicting_label_urls": legit.get("urls_with_conflicting_labels")},
            "phiusiil_v2": {"duplicate_url_records": phi.get("duplicate_url_records"),
                            "conflicting_label_urls": phi.get("urls_with_conflicting_labels")},
            "phreshphish_train_subset": {"duplicate_url_records": phresh_train.get("duplicate_url_records"),
                                         "conflicting_label_urls": phresh_train.get("urls_with_conflicting_labels")},
            "phreshphish_test_shard": {"duplicate_url_records": phresh_test.get("duplicate_url_records"),
                                       "conflicting_label_urls": phresh_test.get("urls_with_conflicting_labels")},
        },
        "partitions_frozen": {
            "phreshphish_train_subset": {"development": len(train_records)},
            "phreshphish_test_shard": {"heldout_upstream_test": len(test_records)},
            "demo03a": demo03a_entry["partitions"],
        },
        "label_leakage_check": "adapter separates source/truth/assessment-input representations (existing DDI-02 design; tested in PIC-03 tests)",
        "temporal_overlap_note": "upstream split is temporal: train subset observations end 2025-09-08 and test shard begins 2025-09-08 (shared boundary date only); registrable/target-family overlap (55/16) remains a related-family leakage risk for any future effectiveness run",
    }
    (out / "partition-integrity.json").write_text(
        json.dumps(integrity, indent=1, sort_keys=True), encoding="utf-8")

    coverage = {
        "checkpoint": "PIC-03",
        "dimensions": ["registration_rdap", "dns", "ip_asn", "tls", "reputation",
                       "website_behavior", "visual", "historical", "infrastructure_relationships"],
        "by_dataset": {
            "legitphish_v2": {"available": [], "unavailable": "all (url features only)"},
            "phiusiil_v2": {"available": [], "unavailable": "all (url/page feature columns only)"},
            "phreshphish_train_subset": {"available": ["url", "date", "lang"],
                                         "unavailable": ["dns", "ip", "rdap", "tls", "reputation", "website", "html_visual"],
                                         "visual_evidence_records": 0},
            "phreshphish_test_shard": {"available": ["url", "date", "lang"],
                                       "unavailable": ["dns", "ip", "rdap", "tls", "reputation", "website", "html_visual"],
                                       "visual_evidence_records": 0},
            "demo03a_controlled": {"available": ["dns fixture", "registration fixture", "tls fixture", "mail fixture"],
                                   "unavailable": ["website_behavior", "visual"]},
        },
        "usable_historical_evidence": (
            "PhreshPhish train subset: inert url/date/lang metadata only — usable for "
            "historical eligibility/availability interpretation (Task B/F), not for "
            "infrastructure assessment"),
    }
    (out / "evidence-coverage.json").write_text(
        json.dumps(coverage, indent=1, sort_keys=True), encoding="utf-8")

    return {
        "datasets": len(inventory["datasets"]),
        "train_records": len(train_records),
        "train_adapter_eligible": eligibility["phreshphish_train_subset"]["brand_conditioned_eligible"] if train_records else 0,
        "manifest_validation_ok": manifests.get("phreshphish_train_subset_pic03", {}).get("validation_ok"),
    }


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
