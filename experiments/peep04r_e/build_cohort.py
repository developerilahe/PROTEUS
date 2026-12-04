"""Qualify the PEEP-04R-E untouched acceptance cohort from PWD2016.

The cohort is built from an academic URL+HTML dataset that was not used to
train either the B4 or Phish360 detectors. This script performs schema and
rights checks, in-cohort de-duplication, and cross-source overlap exclusion.
It does NOT extract detector features, score any record, or open CGO3.

Raw HTML is written only to the sealed location outside Git. The committed
manifest contains aggregate counts and hashes.
"""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pyarrow as pa
import pyarrow.parquet as pq

from experiments.detection.partitions import fingerprint

FAST_TAG = re.compile(r"<script.*?</script>|<style.*?</style>", re.S | re.I)
TAG = re.compile(r"<[^>]+>")
SPACE = re.compile(r"\s+")


def sha(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def domain_of(url):
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return ".".join(host.split(".")[-2:])


def normalize_url(url):
    value = str(url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    return value


def valid_url(url):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(normalize_url(url))
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def fast_text(html):
    text = FAST_TAG.sub(" ", html or "")
    text = TAG.sub(" ", text)
    return SPACE.sub(" ", text).strip().lower()[:100_000]


def iter_rows(path, columns):
    reader = pq.ParquetFile(path)
    for batch in reader.iter_batches(batch_size=512, columns=columns):
        yield from batch.to_pylist()


def text_of(row):
    for key in ("trafilatura_text", "BeautifulSoup_text", "lxml_text", "html_extract_text"):
        value = row.get(key)
        if value and len(str(value).strip()) >= 20:
            return str(value)
    return ""


def collect(path, label, seen):
    rows = []
    for row in iter_rows(path, ["Class", "URL", "full_html", "trafilatura_text",
                                "BeautifulSoup_text", "lxml_text", "html_extract_text"]):
        url = normalize_url(row.get("URL"))
        html = str(row.get("full_html") or "")
        text = text_of(row)
        if not valid_url(url) or len(html) < 500 or len(text) < 20:
            continue
        url_hash = sha(url.lower())
        html_hash = sha(html)
        if url_hash in seen:
            continue
        seen.add(url_hash)
        rows.append({
            "sample_id": url_hash,
            "label": label,
            "url": url,
            "domain": domain_of(url),
            "html_sha256": html_hash,
            "text_sha256": sha(text),
            "simhash": fingerprint(text),
            "html_length": len(html),
            "text_length": len(text),
            "dataset_class": str(row.get("Class") or ""),
        })
    return rows


def near_duplicates(rows):
    """Return the set of sample_ids that are near-duplicates of an earlier row."""
    buckets = defaultdict(list)
    duplicates = set()
    for row in rows:
        value = row["simhash"]
        if value is None:
            continue
        hit = False
        for band in range(4):
            key = (band, (value >> (16 * band)) & 65535)
            for other_id, other in buckets[key]:
                if (value ^ other).bit_count() <= 3:
                    duplicates.add(row["sample_id"])
                    hit = True
                    break
            if hit:
                break
        if not hit:
            for band in range(4):
                buckets[(band, (value >> (16 * band)) & 65535)].append((row["sample_id"], value))
    return duplicates


def existing_populations(work, parq, phish360_trainval, phresh_train):
    """Build identifier sets for training and exposed acceptance populations."""
    urls, htmls, domains, buckets = set(), set(), set(), defaultdict(list)

    def add(url, html, text=""):
        urls.add(sha(str(url).lower()))
        htmls.add(sha(str(html)))
        domains.add(domain_of(str(url)))
        value = fingerprint(text) if text else None
        if value is not None:
            for band in range(4):
                buckets[(band, (value >> (16 * band)) & 65535)].append(value)

    for path in (phish360_trainval, phresh_train):
        if not Path(path).exists():
            continue
        columns = ["url", "html_hash", "domain", "text"]
        available = set(pq.ParquetFile(path).schema_arrow.names)
        if "html" in available:
            columns = ["url", "html"]
        for row in iter_rows(path, [c for c in columns if c in available]):
            url = row.get("url") or row.get("URL")
            html = str(row.get("html") or "")
            text = str(row.get("text") or "")
            if row.get("html_hash"):
                urls.add(sha(str(url).lower()))
                htmls.add(str(row["html_hash"]))
                domains.add(domain_of(str(url)))
                if text:
                    value = fingerprint(text)
                    if value is not None:
                        for band in range(4):
                            buckets[(band, (value >> (16 * band)) & 65535)].append(value)
            else:
                add(url, html, text or fast_text(html))
    trainval_ids = set()
    ids_path = Path(parq) / "trainval_folder_ids.json"
    if ids_path.exists():
        trainval_ids = set(json.loads(ids_path.read_text()))
    for name in ("Phish360_phish.parquet", "Phish360_legit.parquet"):
        path = Path(parq) / name
        if not path.exists():
            continue
        for row in iter_rows(path, ["folder_name", "URL", "full_html"]):
            if trainval_ids and row["folder_name"] in trainval_ids:
                continue
            html = str(row.get("full_html") or "")
            add(row.get("URL"), html, fast_text(html))
    for path in sorted(Path(r"C:\Users\hm\AppData\Local\Temp\opencode").glob("die16b2-phreshphish-test-*.parquet")):
        for row in iter_rows(path, ["url", "html"]):
            html = str(row.get("html") or "")
            add(row.get("url"), html, fast_text(html))
    return {"urls": urls, "htmls": htmls, "domains": domains, "buckets": buckets}


def near_in(value, buckets):
    if value is None:
        return False
    for band in range(4):
        for other in buckets.get((band, (value >> (16 * band)) & 65535), ()):
            if (value ^ other).bit_count() <= 3:
                return True
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cohort", default=r"C:\Users\hm\AppData\Local\Temp\opencode\cohort")
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work")
    parser.add_argument("--parq", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_parquet")
    parser.add_argument("--phresh-train", default=r"C:\Users\hm\AppData\Local\Temp\opencode\die16b2-phreshphish-train-001.parquet")
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_e_acceptance_eligibility.json"))
    parser.add_argument("--phish-cap", type=int, default=800)
    parser.add_argument("--legit-cap", type=int, default=1400)
    args = parser.parse_args()

    cohort_dir = Path(args.cohort)
    phish_path = cohort_dir / "PWD2016_phish.parquet"
    legit_path = cohort_dir / "PWD2016_legit.parquet"
    if not legit_path.exists():
        raise SystemExit(f"missing {legit_path}")

    seen = set()
    phish = collect(phish_path, 1, seen)
    legit = collect(legit_path, 0, seen)
    raw = {"phish": len(phish), "legit": len(legit)}
    print("valid rows", raw, flush=True)

    # In-cohort de-duplication: exact HTML first, then near-duplicate text.
    def dedup(rows):
        by_html = {}
        for row in sorted(rows, key=lambda r: (r["domain"], r["sample_id"])):
            by_html.setdefault(row["html_sha256"], row)
        unique = list(by_html.values())
        duplicates = near_duplicates(unique)
        unique = [row for row in unique if row["sample_id"] not in duplicates]
        by_domain = {}
        for row in sorted(unique, key=lambda r: r["sample_id"]):
            by_domain.setdefault(row["domain"], row)
        return list(by_domain.values()), {
            "exact_html_removed": len(rows) - len(by_html),
            "near_text_removed": len(duplicates),
            "domain_removed": len(unique) - len(by_domain),
        }

    phish_dedup, phish_dedup_stats = dedup(phish)
    legit_dedup, legit_dedup_stats = dedup(legit)
    print("dedup", len(phish_dedup), len(legit_dedup), flush=True)

    existing = existing_populations(
        args.work, args.parq,
        Path(args.work) / "features.parquet",
        Path(args.phresh_train),
    )

    def exclude(rows):
        kept, stats = [], Counter()
        for row in rows:
            if row["sample_id"] in existing["urls"]:
                stats["exact_url"] += 1
            elif row["html_sha256"] in existing["htmls"]:
                stats["exact_html"] += 1
            elif near_in(row["simhash"], existing["buckets"]):
                stats["near_duplicate_text"] += 1
            elif row["domain"] in existing["domains"]:
                stats["domain"] += 1
            else:
                kept.append(row)
        return kept, dict(stats)

    phish_kept, phish_overlap = exclude(phish_dedup)
    legit_kept, legit_overlap = exclude(legit_dedup)
    print("after overlap", len(phish_kept), len(legit_kept), phish_overlap, legit_overlap, flush=True)

    def sample(rows, cap):
        return sorted(rows, key=lambda r: r["sample_id"])[:cap]

    phish_final = sample(phish_kept, args.phish_cap)
    legit_final = sample(legit_kept, args.legit_cap)
    if len(phish_final) < 500 or len(legit_final) < 1000:
        raise SystemExit(f"cohort below minimum: {len(phish_final)} phish / {len(legit_final)} legit")

    selected_by_label = {
        1: {row["sample_id"] for row in phish_final},
        0: {row["sample_id"] for row in legit_final},
    }
    selected = set().union(*selected_by_label.values())
    sealed_path = cohort_dir / "peep04r_e_acceptance_cohort.parquet"
    schema = pa.schema([
        ("sample_id", pa.string()), ("label", pa.int8()), ("url", pa.string()),
        ("domain", pa.string()), ("html_sha256", pa.string()),
        ("text_sha256", pa.string()), ("html", pa.string()), ("text", pa.string()),
        ("dataset", pa.string()), ("era", pa.string()),
    ])
    written = 0
    written_ids = set()
    with pq.ParquetWriter(sealed_path, schema, compression="zstd") as writer:
        for path, label, era in ((phish_path, 1, "PWD2016"), (legit_path, 0, "PWD2016")):
            for row in iter_rows(path, ["Class", "URL", "full_html", "trafilatura_text",
                                        "BeautifulSoup_text", "lxml_text", "html_extract_text"]):
                url = normalize_url(row.get("URL"))
                sample_id = sha(url.lower())
                if sample_id not in selected_by_label[label] or sample_id in written_ids:
                    continue
                if not valid_url(url):
                    continue
                html = str(row.get("full_html") or "")
                text = text_of(row)
                if len(html) < 500 or len(text) < 20:
                    continue
                writer.write_table(pa.Table.from_pylist([{
                    "sample_id": sample_id, "label": label, "url": url,
                    "domain": domain_of(url), "html_sha256": sha(html),
                    "text_sha256": sha(text), "html": html, "text": text,
                    "dataset": "PWD2016", "era": era,
                }], schema=schema))
                written_ids.add(sample_id)
                written += 1
    cohort_bytes = sealed_path.read_bytes()
    membership = [
        {"sample_id": row["sample_id"], "label": row["label"], "domain": row["domain"],
         "html_sha256": row["html_sha256"], "text_sha256": row["text_sha256"]}
        for row in sorted(phish_final + legit_final, key=lambda r: r["sample_id"])
    ]
    membership_bytes = json.dumps(membership, sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "checkpoint": "PEEP-04R-E",
        "status": "QUALIFIED_SEALED_NOT_EVALUATED",
        "source": {
            "name": "PWD2016",
            "record": "Zenodo/almakhamreh Multimodal-Phishing-Benchmarks mirror",
            "publication": "Chiew, Chang, Tan, Abdullah & Yong (2018), Building Standard Offline Anti-phishing Dataset for Benchmarking",
            "access": "open download",
            "license": "no explicit dataset licence located; academic research use asserted by the source publication; raw content kept outside Git",
            "documented_records": 30000,
            "modalities": ["URL", "raw HTML", "extracted text", "screenshot reference"],
            "timestamps": "no per-record collection timestamp; dataset published 2016/2018; page content references 2015-2016",
            "brand_labels": "not provided (all PWD2016 phishing rows carry brand=unknown)",
        },
        "filters": {
            "valid_url_http_https": True,
            "html_min_bytes": 500,
            "text_min_chars": 20,
            "exact_url_deduplicated": True,
            "exact_html_deduplicated": True,
            "near_duplicate_text_threshold": "64-bit simhash Hamming distance <= 3",
            "one_record_per_registrable_domain": True,
        },
        "counts": {
            "raw_valid": raw,
            "after_in_cohort_dedup": {"phish": len(phish_dedup), "legit": len(legit_dedup)},
            "dedup_removed": {"phish": phish_dedup_stats, "legit": legit_dedup_stats},
            "after_cross_source_overlap": {"phish": len(phish_kept), "legit": len(legit_kept)},
            "cross_source_overlap_removed": {"phish": phish_overlap, "legit": legit_overlap},
            "selected": {"phish": len(phish_final), "legit": len(legit_final)},
            "total": len(phish_final) + len(legit_final),
            "minimum_met": len(phish_final) >= 500 and len(legit_final) >= 1000
            and len(phish_final) + len(legit_final) >= 2000,
        },
        "modalities_available": {
            "url": True, "html": True, "text": True, "visual": "reference only; not used",
        },
        "sealed": {
            "path": str(sealed_path),
            "records_written": written,
            "file_sha256": hashlib.sha256(cohort_bytes).hexdigest(),
            "membership_sha256": hashlib.sha256(membership_bytes).hexdigest(),
            "inside_git": False,
        },
        "isolation": {
            "acceptance_predictions": 0,
            "detector_features_extracted": False,
            "used_for_model_development": False,
            "cgo3_records_accessed": False,
            "phish360_visual_test_imagery_accessed": False,
        },
        "limitations": [
            "PWD2016 is temporally distant (2015-2016) from the 2023-2025 development sources.",
            "No per-record collection timestamp or brand label is available.",
            "The source has high content duplication; de-duplication reduces 30,000 rows to the counts above.",
            "The cohort is qualified for URL+HTML evaluation only; visual acceptance remains deferred.",
            "Overlap was audited against development and exposed acceptance identifiers by URL, exact HTML, near-duplicate text and registrable domain; residual overlap cannot be excluded.",
        ],
    }
    Path(args.out).write_text(json.dumps(manifest, indent=2, allow_nan=False) + "\n")
    print(json.dumps(manifest["counts"], indent=2), flush=True)
    print("sealed", sealed_path, written, manifest["sealed"]["file_sha256"], flush=True)


if __name__ == "__main__":
    main()
