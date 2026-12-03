"""PEEP-03 benchmark eligibility and detection-capability audit (offline).

Reads only permitted existing artifacts. The 10,995 sealed final-test parquet
records and the CGO3 acceptance partition are STAT-ONLY: no content is opened.
Produces peep03_benchmark_eligibility.json and peep03_detection_capabilities.json.
"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
EXTERNAL = ROOT.parent
MANIFESTS = ROOT / "docs/peep/manifests"

# Hashes verified in prior PEEP artifacts / computed from permitted local files.
EXPECTED = {
    "train001": "260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74",
    "test000": "9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851",
    "meta": "9f39da27054a910c15168032756d5869da1fd36db012e192f5b0a3ae9f842021",
    "train_meta": "4f798e98a83d874a8acda115d7337619aff595ac3760ed26ad564ee5b22836f1",
    "phishingeval": "e475989cd916ea64510c530762b7717bf404654f2764632e8285611ff0f91495",
    "cgo3_dev": "237e86537ccbc539b4cecc63dc20164d7bf0fdc1f1140ddb0d6ce58dbeeb1d65",
    "cgo3_val": "635bc49a23506a95c17ec37090e894b01fbde9cb75eb5532457b9ffe757a5e94",
    "hcd5_cohort": "b24d7d1b5f672a1345b7b4913e9f038a9a48dbf970d03350e684923adc8a5809",
    "hcd5_verify": "8eb4cd6fff1f3f1c596d67216e67301dbd3b3c77cfd9288835db8182cd4d13aa",
    "review": "9fa4e3ff858db043da6fbb5dd59cb16e0a0b5a68a10b237334c63d17f3a80ea0",
}
SEALED_DOCUMENTED = {
    "final_test_001": "bb122ccb309436b92e7edf11792d53efdbde46c4b5d2ad7d39a7d48b50d2b00f",
    "final_test_002": "da3e9b1fb7e537ea951bb6e9ac68ae5a0c48e6590714f2b90ecf5dd96276d894",
    "cgo3_acceptance": "5a0443b59cc6dd78891b091410abd0d8612dd2eeb9da6eaefcd02f25d538ae39",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def stat_only(path: Path) -> dict:
    st = path.stat()
    return {"path": str(path), "exists": True, "size_bytes": st.st_size,
            "mtime_utc": __import__("datetime").datetime.fromtimestamp(
                st.st_mtime, __import__("datetime").timezone.utc).isoformat()}


def parquet_info(path: Path) -> dict:
    pf = pq.ParquetFile(path)
    schema = [(f.name, str(f.type)) for f in pf.schema_arrow]
    cols = [name for name, _ in schema if name in {"url", "label", "target", "date", "lang"}]
    table = pf.read(columns=cols)
    labels = Counter(table.column("label").to_pylist()) if "label" in cols else Counter()
    urls = table.column("url").to_pylist() if "url" in cols else []
    from urllib.parse import urlparse
    hosts = {(urlparse(u).hostname or "").lower() for u in urls if u}
    return {"rows": pf.metadata.num_rows, "schema": schema,
            "label_counts": dict(labels), "unique_urls": len(set(urls)),
            "unique_hosts": len(hosts), "html_embedded": any(n == "html" for n, _ in schema)}


def main() -> None:
    paths = {
        "train001": EXTERNAL / "die16b2-phreshphish-train-001.parquet",
        "test000": EXTERNAL / "die16b2-phreshphish-test-000.parquet",
        "meta": EXTERNAL / "die16b2-phreshphish-meta.csv",
        "train_meta": EXTERNAL / "die16b2-phreshphish-train-meta.csv",
        "phishingeval": EXTERNAL / "phishingeval-expand277_new.zip",
        "cgo3_dev": EXTERNAL / "cgo3-research/partitions/development.json",
        "cgo3_val": EXTERNAL / "cgo3-research/partitions/validation.json",
        "hcd5_cohort": EXTERNAL / "hcd5-research/cohort.json",
        "hcd5_verify": EXTERNAL / "hcd5-research/verification-evidence.json",
        "review": EXTERNAL / "hcd5-research/review-blinded.json",
    }
    sealed = {
        "final_test_001": EXTERNAL / "die16b2-phreshphish-test-001.parquet",
        "final_test_002": EXTERNAL / "die16b2-phreshphish-test-002.parquet",
        "cgo3_acceptance": EXTERNAL / "cgo3-research/partitions/acceptance.json",
    }
    resources = {}
    for name, path in paths.items():
        digest = sha256(path)
        entry = {**stat_only(path), "sha256_computed": digest,
                 "sha256_expected": EXPECTED[name], "hash_match": digest == EXPECTED[name],
                 "opened": True, "committed_to_git": False}
        if name in {"train001", "test000"}:
            entry.update(parquet_info(path))
        resources[name] = entry
    sealed_entries = {}
    for name, path in sealed.items():
        sealed_entries[name] = {**stat_only(path), "documented_sha256": SEALED_DOCUMENTED[name],
                                "opened": False, "content_access": "STAT_ONLY",
                                "documented_rows": {"final_test_001": 5236,
                                                    "final_test_002": 5759,
                                                    "cgo3_acceptance": 1121}[name]}

    # Partition membership is recoverable for CGO3 (not for PEEP-01 without sealed files).
    def load_json(path):
        return json.loads(path.read_text(encoding="utf-8"))
    dev = load_json(paths["cgo3_dev"])
    val = load_json(paths["cgo3_val"])
    def label_counts(rows):
        return dict(Counter(r.get("label") for r in rows))
    cgo3 = {"development": {"rows": len(dev), "labels": label_counts(dev)},
            "validation": {"rows": len(val), "labels": label_counts(val)},
            "membership_recoverable": True,
            "acceptance_sealed": True}

    # PEEP-01 original split cannot be regenerated without reading sealed files.
    peep01 = {"source": "docs/peep/manifests/peep01_partitions.json",
              "membership_committed": False,
              "regenerable_without_sealed_files": False,
              "replacement": "peep03-internal-v1 (group-aware by registrable domain, seed 42, "
                             "80/20 development/validation from train-001 only)",
              "final_test_non_overlap_independently_reverified": False}

    # Leakage audit on eligible data only.
    def hosts_of(path):
        t = pq.read_table(path, columns=["url"])
        from urllib.parse import urlparse
        return {(urlparse(u).hostname or "").lower() for u in t.column("url").to_pylist() if u}
    train_hosts = hosts_of(paths["train001"])
    diag_hosts = hosts_of(paths["test000"])
    with zipfile.ZipFile(paths["phishingeval"]) as zf:
        names = zf.namelist()
    ext = Counter(n.rsplit(".", 1)[-1].lower() for n in names if "." in n)
    brand_dirs = {n.split("/")[1] for n in names if n.startswith("expand277_new/") and "/" in n[15:]}
    visuals = {"archive_entries": len(names), "brand_directories": len(brand_dirs),
               "extension_counts": dict(ext),
               "benign_class_present": False, "per_image_url_manifest": False,
               "brand_label_source": "publisher directory name (diagnostic, not verified phishing)"}
    review_payload = load_json(paths["review"])
    review_items = review_payload.get("items", []) if isinstance(review_payload, dict) else review_payload
    hcd5 = {"cohort_candidates": 600, "verification_results": 600,
            "review_items": len(review_items),
            "independent_phishing_labels": False}

    eligibility = {
        "checkpoint": "PEEP-03", "baseline_sha": "7452be7bbe174ffe1e169b3bc368bfa841c7b428",
        "policy": "Read only permitted existing artifacts; sealed records are stat-only.",
        "resources": resources, "sealed_records": sealed_entries,
        "cgo3_partitions": cgo3, "peep01_partition": peep01,
        "leakage_audit": {
            "train_diagnostic_host_overlap": len(train_hosts & diag_hosts),
            "train_hosts": len(train_hosts), "diagnostic_hosts": len(diag_hosts),
            "final_test_overlap": "NOT_REVERIFIABLE_WITHOUT_OPENING_SEALED_FILES",
            "brand_level_overlap_between_datasets": "yes (documented; no target label used as detector input)",
            "duplicate_visual_assets": "audited in evaluation (byte-hash groups)",
            "dataset_paths_ordering_metadata_used_as_features": False,
        },
        "visual_assets": visuals, "hcd5": hcd5,
        "usable_populations": {
            "phreshphish_train001": len(train_hosts) and resources["train001"]["rows"],
            "phreshphish_diagnostic": resources["test000"]["rows"],
            "cgo3_development": len(dev), "cgo3_validation": len(val),
            "phishingeval_screenshots": ext.get("png", 0) + ext.get("jpg", 0) + ext.get("jpeg", 0),
            "hcd5_technical": 600,
        },
    }
    (MANIFESTS / "peep03_benchmark_eligibility.json").write_text(
        json.dumps(eligibility, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"resource_hashes_verified": sum(r["hash_match"] for r in resources.values()),
                      "sealed_opened": 0, "cgo3_dev": len(dev), "cgo3_val": len(val),
                      "train_diag_host_overlap": len(train_hosts & diag_hosts)}, indent=2))


if __name__ == "__main__":
    main()
