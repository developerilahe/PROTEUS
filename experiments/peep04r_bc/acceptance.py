"""PEEP-04R-D acceptance runner used for the reported independent results.

Paths at the top are the verified local owner-provided dataset/model locations.
The runner never trains or tunes the frozen detector. It writes aggregate
results outside Git; the committed manifests are the authoritative aggregates.
"""
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep03-integration")
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import numpy as np
import pyarrow.parquet as pq
import zipfile
from sklearn.metrics import roc_auc_score

from core.experimental.detection_features import extract, numeric_features
from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine
from experiments.detection.partitions import fingerprint
from experiments.peep04r_bc.metrics import alert_burden, confusion, decisions

PARQ = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_parquet")
WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work")
NEW_MODELS = WORK / "dev" / "models"
NEW_SHA = "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb"
OLD_MODELS = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\internal-v2")
OLD_SHA = "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da"
ZIP = Path(r"C:\Users\hm\Downloads\phish360.zip")

_NEW = None
_OLD = None
_NEW_BUNDLE = None


def _init():
    global _NEW, _OLD, _NEW_BUNDLE
    _NEW = Detector(NEW_MODELS, NEW_SHA)
    _OLD = Detector(OLD_MODELS, OLD_SHA)
    _NEW_BUNDLE = json.loads((NEW_MODELS / "bundle.json").read_text())


def fast_text(html):
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip().lower()[:100000]


def _classify(score, threshold):
    if score is None:
        return "ABSTAIN"
    return "PHISH" if score >= threshold else "ABSTAIN" if score >= min(0.2, threshold) else "BENIGN"


def _process(item):
    url = str(item["url"])
    html = str(item.get("html") or "")
    sample_id = hashlib.sha256(url.lower().encode("utf-8")).hexdigest()
    try:
        evidence = extract(url, html)
    except (ValueError, TypeError):
        return {
            "dataset": item["dataset"],
            "sample_id": sample_id,
            "url": url,
            "domain": item.get("domain") or "",
            "label": int(item["label"]),
            "brand": str(item.get("brand") or "unknown").lower(),
            "date": item.get("date"),
            "html_hash": hashlib.sha256(html.encode("utf-8")).hexdigest(),
            "text_length": 0,
            "simhash": None,
            "html_status": "INVALID",
            "numeric": {},
            "available": False,
            "valid": False,
            "new_classification": "ABSTAIN",
            "new_score": None,
            "new_d1": None,
            "new_d2": None,
            "d1_classification": "ABSTAIN",
            "d2_classification": "ABSTAIN",
            "b4_classification": "ABSTAIN",
            "b4_score": None,
            "new_version": _NEW.version,
            "evidence_reference": None,
        }
    text = str(evidence.get("text") or "")
    available = evidence["html_status"] == "AVAILABLE" and bool(text)
    new = _NEW.detect(url, html if available else None)
    old = _OLD.detect(url, html if available else None)
    new_d1 = new["modality_scores"].get("D1")
    new_d2 = new["modality_scores"].get("D2")
    d1_threshold = _NEW_BUNDLE["selected"]["D1"]["threshold"]
    d2_threshold = _NEW_BUNDLE["selected"]["D2"]["threshold"]
    old_refined = refine(
        {"classification": old["classification"], "model_score": old.get("model_score"),
         "modality_scores": old.get("modality_scores", {})},
        reachable=available,
    )["classification"]
    return {
        "dataset": item["dataset"],
        "sample_id": sample_id,
        "url": url,
        "domain": item.get("domain") or "",
        "label": int(item["label"]),
        "brand": str(item.get("brand") or "unknown").lower(),
        "date": item.get("date"),
        "html_hash": hashlib.sha256(html.encode("utf-8")).hexdigest(),
        "text_length": len(text),
        "simhash": fingerprint(fast_text(html)),
        "html_status": evidence["html_status"],
        "numeric": numeric_features(evidence),
        "available": available,
        "valid": True,
        "new_classification": new["classification"],
        "new_score": new.get("model_score"),
        "new_d1": new_d1,
        "new_d2": new_d2,
        "d1_classification": _classify(new_d1, d1_threshold),
        "d2_classification": _classify(new_d2, d2_threshold) if available else "ABSTAIN",
        "b4_classification": old_refined,
        "b4_score": old.get("model_score"),
        "new_version": new["detector_version"],
        "evidence_reference": new["evidence_reference"],
    }


def _test_prefixes():
    with zipfile.ZipFile(ZIP) as zf:
        ids = {
            p[2] for name in zf.namelist()
            if (p := name.split("/")) and len(p) == 4
            and p[0] == "Phish360" and p[1] == "test" and p[3] == ""
        }
    return {item.split("_", 1)[0] for item in ids}, len(ids)


def _domain(url):
    from urllib.parse import urlsplit
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return ".".join(host.split(".")[-2:])


def _iter_batches(path, columns, batch_size=32):
    reader = pq.ParquetFile(path)
    for batch in reader.iter_batches(batch_size=batch_size, columns=columns):
        yield from batch.to_pylist()


def _load_acceptance():
    prefixes, expected = _test_prefixes()
    print("test ids", expected, flush=True)
    for filename in ("Phish360_phish.parquet", "Phish360_legit.parquet"):
        for item in _iter_batches(
            PARQ / filename, ["folder_name", "Class", "brand", "URL", "full_html"],
        ):
            if item["folder_name"] not in prefixes:
                continue
            yield {
                "dataset": "phish360_test",
                "url": item["URL"],
                "html": item["full_html"],
                "label": 1 if str(item["Class"]).lower() == "phish" else 0,
                "brand": item["brand"],
                "domain": _domain(item["URL"]),
                "date": None,
            }
    for n in ("001", "002"):
        for item in _iter_batches(
            Path(rf"C:\Users\hm\AppData\Local\Temp\opencode\die16b2-phreshphish-test-{n}.parquet"),
            ["url", "label", "target", "date", "html"],
        ):
            yield {
                "dataset": "phreshphish_final",
                "url": item["url"],
                "html": item["html"],
                "label": 1 if str(item["label"]).lower() == "phish" else 0,
                "brand": item["target"] or "unknown",
                "domain": _domain(item["url"]),
                "date": str(item["date"]) if item["date"] else None,
            }


def _dev_sets():
    cache = pq.read_table(WORK / "features.parquet", columns=["sample_id", "url", "domain", "brand", "html_hash", "text"]).to_pylist()
    phish360 = [
        {"sample_id": hashlib.sha256(str(r["url"]).lower().encode("utf-8")).hexdigest(),
         "domain": _domain(r["url"]), "brand": str(r["brand"] or "unknown").lower(),
         "html_hash": r["html_hash"], "simhash": fingerprint(r["text"] or "")}
        for r in cache
    ]
    manifest = json.loads((ROOT / "docs/peep/manifests/peep04_benchmark_partitions.json").read_text())
    wanted = {item["sample_id"] for item in manifest["membership"]}
    phresh = []
    for item in _iter_batches(
        Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die16b2-phreshphish-train-001.parquet"),
        ["url", "target", "html"], batch_size=64,
    ):
        sample_id = hashlib.sha256(str(item["url"]).lower().encode("utf-8")).hexdigest()
        if sample_id not in wanted:
            continue
        phresh.append({
            "sample_id": sample_id,
            "domain": _domain(item["url"]),
            "brand": str(item.get("target") or "unknown").lower(),
            "html_hash": hashlib.sha256(str(item["html"] or "").encode("utf-8")).hexdigest(),
            "simhash": fingerprint(fast_text(str(item["html"] or ""))),
        })
    return phish360, phresh


def _buckets(rows):
    buckets = defaultdict(list)
    prints = []
    for row in rows:
        value = row.get("simhash")
        if value is None:
            continue
        prints.append((row["sample_id"], value))
        for band in range(4):
            buckets[(band, (value >> (16 * band)) & 65535)].append((row["sample_id"], value))
    return buckets


def _near(value, buckets):
    if value is None:
        return False
    for band in range(4):
        for _, other in buckets.get((band, (value >> (16 * band)) & 65535), ()):
            if (value ^ other).bit_count() <= 3:
                return True
    return False


def _qualify(rows, dev):
    urls = {row["sample_id"] for row in dev}
    htmls = {row["html_hash"] for row in dev}
    domains = {row["domain"] for row in dev}
    buckets = _buckets(dev)
    for row in rows:
        row["paired"] = bool(row["available"])
        row["leak_exact_url"] = row["sample_id"] in urls
        row["leak_exact_html"] = row["html_hash"] in htmls
        row["leak_near"] = _near(row.get("simhash"), buckets) if row["paired"] else False
        row["leak_domain"] = row["domain"] in domains
        row["leak_exact"] = row["leak_exact_url"] or row["leak_exact_html"] or row["leak_near"]
    return rows


def _metrics(rows, decision_key, score_key, *, ci=True):
    labels = [row["label"] for row in rows]
    calls = [row[decision_key] for row in rows]
    scores = [row[score_key] if row[score_key] is not None else float("nan") for row in rows]
    result = confusion(labels, calls)
    if len(set(labels)) == 2 and not any(np.isnan(scores)):
        result["roc_auc"] = float(roc_auc_score(labels, scores))
        from sklearn.metrics import average_precision_score
        result["pr_auc"] = float(average_precision_score(labels, scores))
    if ci:
        groups = [row["domain"] or row["sample_id"] for row in rows]
        rng = np.random.default_rng(42)
        by_group = defaultdict(list)
        for index, group in enumerate(groups):
            by_group[group].append(index)
        keys = list(by_group)
        values = {name: [] for name in ("precision", "recall_full", "fpr", "f1")}
        for _ in range(500):
            sampled = rng.choice(len(keys), len(keys), replace=True)
            indices = [i for key in sampled for i in by_group[keys[key]]]
            sample = confusion([labels[i] for i in indices], [calls[i] for i in indices])
            for name in values:
                values[name].append(sample[name])
        result["group_ci"] = {name: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for name, v in values.items()}
    return result


def main():
    started = time.perf_counter()
    rows = _load_acceptance()
    phish360_dev, phresh_dev = _dev_sets()
    print("dev", len(phish360_dev), len(phresh_dev), flush=True)
    scored = []
    with ProcessPoolExecutor(max_workers=8, initializer=_init) as executor:
        batch = []
        for item in rows:
            batch.append(item)
            if len(batch) >= 256:
                scored.extend(executor.map(_process, batch, chunksize=8))
                batch = []
                print("scored", len(scored), f"{time.perf_counter()-started:.1f}s", flush=True)
        if batch:
            scored.extend(executor.map(_process, batch, chunksize=8))
    print("scored total", len(scored), f"{time.perf_counter()-started:.1f}s", flush=True)
    results = {}
    for dataset, dev in (
        ("phish360_test", phish360_dev),
        ("phreshphish_final", phish360_dev + phresh_dev),
    ):
        subset = _qualify([row for row in scored if row["dataset"] == dataset], dev)
        stages = {
            "original": [row for row in subset if row.get("valid")],
            "paired_html": [row for row in subset if row.get("paired")],
            "exact_qualified": [row for row in subset if row["paired"] and not row["leak_exact"]],
            "domain_qualified": [row for row in subset if row["paired"] and not row["leak_exact"] and not row["leak_domain"]],
        }
        stage_counts = {name: {"n": len(items), "positive": sum(r["label"] for r in items), "negative": len(items) - sum(r["label"] for r in items)} for name, items in stages.items()}
        leak_counts = {
            "exact_url": sum(1 for r in subset if r.get("paired") and r.get("leak_exact_url")),
            "exact_html": sum(1 for r in subset if r.get("paired") and r.get("leak_exact_html")),
            "near_duplicate_html": sum(1 for r in subset if r.get("paired") and r.get("leak_near")),
            "domain_overlap": sum(1 for r in subset if r.get("paired") and r.get("leak_domain")),
            "invalid_or_missing_url": sum(1 for r in subset if not r.get("valid")),
            "missing_html": sum(1 for r in subset if r.get("valid") and not r.get("paired")),
        }
        stage_metrics = {}
        for stage_name in ("paired_html", "exact_qualified", "domain_qualified"):
            stage_metrics[stage_name] = {
                name: _metrics(stages[stage_name], key, score, ci=False)
                for name, key, score in (
                    ("D1", "d1_classification", "new_d1"),
                    ("D2", "d2_classification", "new_d2"),
                    ("selected_url_html", "new_classification", "new_score"),
                    ("B4_fixed_0_575", "b4_classification", "b4_score"),
                )
            }
        primary = stages["domain_qualified"]
        metrics = {}
        for name, key, score in (
            ("D1", "d1_classification", "new_d1"),
            ("D2", "d2_classification", "new_d2"),
            ("selected_url_html", "new_classification", "new_score"),
            ("B4_fixed_0_575", "b4_classification", "b4_score"),
        ):
            metrics[name] = _metrics(primary, key, score)
        # Diagnostics on primary.
        diag = {}
        labels = np.asarray([r["label"] for r in primary])
        for name, values in (
            ("html_text_length", -np.asarray([r["text_length"] for r in primary], dtype=float)),
            ("url_length", -np.asarray([len(r["url"]) for r in primary], dtype=float)),
            ("password_form_count", np.asarray([r["numeric"].get("html_password_inputs", 0) for r in primary])),
        ):
            diag[name + "_auc"] = float(roc_auc_score(labels, values)) if len(set(labels)) == 2 else None
        legit_login = [r for r in primary if r["label"] == 0 and r["numeric"].get("html_password_inputs", 0) > 0]
        diag["legitimate_password_pages"] = len(legit_login)
        diag["legitimate_password_false_positives"] = sum(1 for r in legit_login if r["new_classification"] == "PHISH")
        diag["missing_html_records_original"] = sum(1 for r in subset if not r["paired"])
        missing_rows = [r for r in subset if r.get("valid") and not r.get("paired")]
        diag["missing_html_url_only"] = {
            "n": len(missing_rows),
            "positive": sum(r["label"] for r in missing_rows),
            "metrics": _metrics(missing_rows, "d1_classification", "new_d1") if missing_rows else None,
        }
        unseen = [r for r in primary if r["domain"] not in {d["domain"] for d in dev}]
        diag["unseen_domain_population"] = {"n": len(unseen), "positive": sum(r["label"] for r in unseen), "metrics": _metrics(unseen, "new_classification", "new_score") if unseen else None}
        dev_brands = {row.get("brand", "unknown") for row in dev}
        unseen_brand = [
            r for r in primary
            if r["label"] == 1 and r["brand"] not in {"unknown", ""} and r["brand"] not in dev_brands
        ]
        diag["unseen_brand_population"] = {
            "n": len(unseen_brand),
            "positive": len(unseen_brand),
            "metrics": _metrics(unseen_brand, "new_classification", "new_score") if unseen_brand else None,
        }
        # Error categories.
        fp = Counter(); fn = Counter()
        for r in primary:
            if r["label"] == 0 and r["new_classification"] == "PHISH":
                if r["numeric"].get("html_password_inputs", 0) > 0: fp["legitimate_login_or_password"] += 1
                elif r["numeric"].get("url_term_payment", 0) or r["numeric"].get("html_term_payment", 0): fp["legitimate_payment"] += 1
                else: fp["other_legitimate"] += 1
            if r["label"] == 1 and r["new_classification"] != "PHISH":
                if not r["paired"]: fn["missing_html"] += 1
                elif r["numeric"].get("html_password_inputs", 0) == 0: fn["phishing_without_password"] += 1
                else: fn["other_phishing"] += 1
        results[dataset] = {
            "stages": stage_counts,
            "leakage_counts": leak_counts,
            "stage_metrics": stage_metrics,
            "metrics": metrics,
            "diagnostics": diag,
            "errors": {"false_positive_categories": dict(fp), "false_negative_categories": dict(fn)},
            "alert_burden": [alert_burden(metrics["selected_url_html"]["precision"], metrics["selected_url_html"]["recall_full"], metrics["selected_url_html"]["fpr"], p) for p in (0.001, 0.01, 0.05, 0.10)],
            "periods": {},
        }
        if dataset == "phreshphish_final":
            from collections import defaultdict as dd
            periods = dd(list)
            for r in primary:
                if r["date"]:
                    periods[r["date"][:7]].append(r)
            results[dataset]["periods"] = {
                period: _metrics(items, "new_classification", "new_score", ci=False)
                for period, items in sorted(periods.items()) if len(items) >= 50
            }
    out = {
        "checkpoint": "PEEP-04R-D",
        "baseline_sha": "3f7e4bc9113e046280f5e29c0d0b1647a4e6f256",
        "model": {"bundle_sha256": NEW_SHA, "threshold": 0.03876433093579745},
        "protocol": "docs/peep/manifests/peep04r_d_acceptance_protocol.json",
        "results": results,
        "resources": {"wall_seconds": time.perf_counter() - started},
    }
    Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\acceptance_results.json").write_text(json.dumps(out, indent=2, allow_nan=False))
    print(json.dumps(out, indent=2)[:12000])


if __name__ == "__main__":
    main()
