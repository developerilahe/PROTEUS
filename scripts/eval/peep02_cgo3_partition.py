"""Project licensed source CSV metadata; seal acceptance before any experiments."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.identity import parse_domain_identity
from evaluation.generation_benchmark import partition_records, digest, load_broad_records
from scripts.eval.peep02_cgo3_profiles import validate_registry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--profiles", required=True)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--broad", required=True)
    parser.add_argument("--broad-manifest", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    external = Path(args.external).resolve()
    if external.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError("raw data must remain outside Git")
    ledger = json.loads(Path(args.ledger).read_text())
    registry = validate_registry(json.loads(Path(args.profiles).read_text()))
    old = json.loads(Path(args.broad_manifest).read_text())
    broad = load_broad_records(args.broad, old["records_sha256"])
    source = {}
    for filename in ("brands.csv", "phishing.csv", "not-phishing.csv"):
        entry = next(r for r in ledger["requests"] if r.get("local_file") == filename and r["status"] == 200)
        raw = (external / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"] or not entry["publisher_md5_verified"]:
            raise ValueError("source integrity mismatch")
        source[filename] = {"sha256": entry["sha256"], "bytes": len(raw), "url": entry["url"]}
    csv.field_size_limit(20_000_000)
    compact = lambda s: re.sub("[^a-z0-9]", "", s.casefold())
    mapping = {}
    for p in registry["profiles"]:
        for name in [p["official_name"], *p["dns_representations"]]:
            key = compact(name)
            if key in mapping and mapping[key] != p["id"]:
                raise ValueError("ambiguous official representation")
            mapping[key] = p["id"]
    published = {}
    with (external / "brands.csv").open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            published[row["identifier"]] = (
                mapping.get(compact(row["identifier"])) or mapping.get(compact(row["name"]))
                or "unprofiled:" + row["identifier"])
    rows, counts = [], Counter()
    for filename, label in (("phishing.csv", "phish"), ("not-phishing.csv", "benign")):
        with (external / filename).open(encoding="utf-8-sig", newline="") as f:
            for index, row in enumerate(csv.DictReader(f)):
                counts[label] += 1
                brands = json.loads(row["brands"]) if label == "phish" and row.get("brands") else [""]
                if not brands:
                    brands = [""]
                parsed = urlsplit(row["url"])
                hostname = parsed.hostname or row["domain"]
                for target in brands:
                    rows.append({
                        "id": digest([source[filename]["sha256"], index, target]),
                        "source_row": index, "source_file": filename,
                        "hostname": hostname, "brand": published.get(target, "unprofiled:" + target) if target else "",
                        "published_target": target, "label": label, "date": row["scan_date"],
                        "identity_scope": "hostname projected from URL",
                        "label_provenance": "Zenodo 8041387 v1 publisher-curated; detailed annotation protocol unspecified",
                    })
    exposed = {parse_domain_identity(r["hostname"]).registrable_domain for r in broad}
    records, summary = partition_records(rows, exposed)
    assert (records, summary) == partition_records(list(reversed(rows)), exposed)
    output = external / "partitions"
    output.mkdir(exist_ok=True)
    hashes = {}
    for partition in ("development", "validation", "acceptance"):
        path = output / (partition + ".json")
        path.write_text(json.dumps([r for r in records if r["partition"] == partition],
                                   indent=2) + "\n", encoding="utf-8")
        hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    summary.update({
        "sources": source, "source_url_rows": dict(counts),
        "source_target_count": len(published), "source_brand_host_rows": len(rows),
        "publisher_positive_url_rows": counts["phish"],
        "independent_of_generator": True,
        "annotation_method_limit": "Publisher states curated phishing/legitimate labels; annotator agreement, upstream feeds and campaign IDs not provided.",
        "permission": {"license": "CC-BY-4.0", "doi": "10.5281/zenodo.8041387",
                       "attribution": "I Kadek Agus Ariesta Putra, Phishing Website Dataset, version 1, 2023",
                       "research_storage_analysis_derivatives": "permitted with attribution and change disclosure",
                       "raw_retention": "30-day local policy; no shorter source limit stated"},
        "partition_sha256": hashes,
        "profiles_sha256": hashlib.sha256(Path(args.profiles).read_bytes()).hexdigest(),
        "psl_manifest_sha256": hashlib.sha256(Path("data/identity/MANIFEST.json").read_bytes()).hexdigest(),
        "domain_contract": "core.identity full vendored PSL, ICANN registrable grouping",
        "original_final_test_isolation": "not independently reverified; original reserved files never accessed",
        "new_acceptance": "created and sealed; no evaluation loader accepts acceptance.json",
        "pre_seal_exposure": "schema, published brand vocabulary and first three target-label cells inspected; no hostname identities inspected",
        "benchmarks": {"A": "permitted PhreshPhish broad research split",
                       "B": "publisher-labelled domain/brand benchmark; independent adjudication unavailable",
                       "C": "synthetic correctness only", "D": "publisher-labelled legitimate and official-domain safeguards"},
    })
    Path(args.output).write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items()
                      if k in {"input_rows", "included_rows", "excluded", "partitions", "partition_labels",
                               "domain_overlap", "brand_overlap", "source_url_rows", "source_target_count"}}, indent=2))


if __name__ == "__main__":
    main()
