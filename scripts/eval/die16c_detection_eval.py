"""DIE-16C: empirical detection effectiveness on PhreshPhish (offline, no network, no live AI)."""
from __future__ import annotations

import csv
import json
import math
import re
import time
import uuid
from pathlib import Path
from collections import Counter
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
import sys; sys.path.insert(0, str(ROOT))

from core.models import Candidate, DnsFacts, Finding
from core.scoring import analyze_candidate
from core.normalize import normalize, to_ascii, registrable_domain
from core.permutations import generate as _gen

DATA = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-phreshphish-meta.csv")
OUT = ROOT / "docs/intelligence/benchmarks/artifacts/die16c_detection_eval.json"
REPORT = ROOT / "docs/validation/DIE_16C_DETECTION_EFFECTIVENESS_REPORT.md"


def load():
    rows = list(csv.DictReader(open(DATA, encoding="utf-8")))
    out = []
    for r in rows:
        url = r["url"]
        domain = ""
        try:
            domain = urlparse(url).hostname or ""
        except Exception:
            domain = ""
        out.append({"url": url, "domain": domain, "label": r["label"],
                    "target": r["target"], "date": r["date"], "lang": r["lang"]})
    return out


def url_features(url, domain):
    return {
        "url_len": len(url),
        "num_dots": url.count("."),
        "num_subdomains": max(0, domain.count(".") - 1) if domain else 0,
        "has_ip": 1 if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain or "") else 0,
        "has_at": 1 if "@" in url else 0,
        "suspicious_tld": 1 if (domain or "").rsplit(".", 1)[-1].lower() in {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click"} else 0,
        "num_hyphens": (domain or "").count("-"),
        "num_digits": sum(c.isdigit() for c in (domain or "")),
        "path_len": len(urlparse(url).path or ""),
    }


def metrics(tp, fp, tn, fn, abst=0, n=None):
    n = n or (tp + fp + tn + fn + abst)
    prec = tp / (tp + fp) if (tp + fp) > 0 else None
    rec = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) > 0 else None
    spec = tn / (tn + fp) if (tn + fp) > 0 else None
    fpr = fp / (tn + fp) if (tn + fp) > 0 else None
    bal = (rec + spec) / 2 if (rec is not None and spec is not None) else None
    cov = (tp + fp + tn + fn) / n if n > 0 else 0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "abstentions": abst,
            "n": n, "precision": prec, "recall": rec, "f1": f1,
            "specificity": spec, "fpr": fpr, "balanced_accuracy": bal,
            "coverage": round(cov, 4), "abstention_rate": round(abst / n, 4) if n else 0}


def run():
    rows = load()
    n = len(rows)
    t0 = time.perf_counter()
    # E0 baselines
    # Majority class
    phish_count = sum(1 for r in rows if r["label"] == "phish")
    benign_count = n - phish_count
    majority = "phish" if phish_count >= benign_count else "benign"
    # E0a majority
    e0a = {"tp": phish_count if majority == "phish" else 0,
           "fp": benign_count if majority == "phish" else 0,
           "tn": benign_count if majority == "benign" else 0,
           "fn": phish_count if majority == "benign" else 0,
           "abstentions": 0}
    # E0b URL length heuristic: phish if url_len > median
    url_lens = sorted(len(r["url"]) for r in rows)
    median_len = url_lens[n // 2]
    e0b = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstentions": 0}
    for r in rows:
        pred = "phish" if len(r["url"]) > median_len else "benign"
        if pred == "phish" and r["label"] == "phish": e0b["tp"] += 1
        elif pred == "phish" and r["label"] == "benign": e0b["fp"] += 1
        elif pred == "benign" and r["label"] == "benign": e0b["tn"] += 1
        else: e0b["fn"] += 1
    # E0c simple lexical brand heuristic: phish if target present and domain doesn't contain brand
    e0c = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstentions": 0}
    for r in rows:
        domain = r["domain"].lower()
        target = (r["target"] or "").lower()
        if target and target not in ("null", "none", ""):
            # phish if target brand not in domain
            pred = "phish" if target.split("_")[0] not in domain else "benign"
        else:
            pred = "benign"  # no target -> benign (majority-ish)
        if pred == "phish" and r["label"] == "phish": e0c["tp"] += 1
        elif pred == "phish" and r["label"] == "benign": e0c["fp"] += 1
        elif pred == "benign" and r["label"] == "benign": e0c["tn"] += 1
        else: e0c["fn"] += 1
    # E1 legacy assessment (analyze_candidate with facts=None, brand from target or generic)
    e1 = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstentions": 0}
    e1_scores = []
    for r in rows:
        domain = r["domain"]
        if not domain:
            e1["abstentions"] += 1; continue
        brand = "example"  # generic; no ground-truth target supplied
        try:
            cand = Candidate(domain=domain, ascii_form=domain, registrable=domain.split(".")[-2] if "." in domain else domain,
                             family="unknown", rule="die16c", technique="unknown", importance="Low", weight=50, provenance=())
            finding = analyze_candidate(brand, cand, None, allowlist=frozenset())
            score = finding.score if finding else 0
            tier = finding.tier if finding else "LOW"
            e1_scores.append((score, tier, r["label"]))
            # classify as phish if score > 0 or tier != LOW
            pred = "phish" if (score > 0 or tier in ("CRITICAL", "HIGH", "WATCH")) else "benign"
            if pred == "phish" and r["label"] == "phish": e1["tp"] += 1
            elif pred == "phish" and r["label"] == "benign": e1["fp"] += 1
            elif pred == "benign" and r["label"] == "benign": e1["tn"] += 1
            else: e1["fn"] += 1
        except Exception:
            e1["abstentions"] += 1
    # E2 unified shadow: requires more evidence -> UNSUPPORTED
    e2 = {"status": "UNSUPPORTED", "reason": "unified assessment requires DnsFacts/enrichment/threat-intel/inspection; only URL available. No defensible classification."}
    # E3 feature ablation: URL length only
    e3 = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstentions": 0}
    for r in rows:
        f = url_features(r["url"], r["domain"])
        pred = "phish" if f["url_len"] > median_len else "benign"
        if pred == "phish" and r["label"] == "phish": e3["tp"] += 1
        elif pred == "phish" and r["label"] == "benign": e3["fp"] += 1
        elif pred == "benign" and r["label"] == "benign": e3["tn"] += 1
        else: e3["fn"] += 1
    elapsed = time.perf_counter() - t0
    # unknown-brand vs known-brand: for known-brand, use target as brand (but don't leak into prediction for E1)
    # We report both scenarios conceptually; E1 uses generic brand (unknown-brand scenario)
    known_brand_results = {"note": "Known-brand scenario: protected brand profiles configured from target field would be leakage. Not executed. E1 uses generic brand only (unknown-brand scenario)."}
    out = {
        "artifact": "die16c_detection_eval",
        "baseline_sha": "fafd0857e09f5e6f309102d0c8f734cd91f26c79",
        "dataset": {"file": str(DATA), "rows": n, "phish": phish_count, "benign": benign_count,
                    "unique_targets": len(set(r["target"] for r in rows if r["target"] and r["target"] not in ("null", "None"))),
                    "sha256": __import__("hashlib").sha256(open(DATA, "rb").read()).hexdigest(),
                    "license": "CC BY 4.0 (PhreshPhish), research use"},
        "configurations": {
            "E0_majority": metrics(e0a["tp"], e0a["fp"], e0a["tn"], e0a["fn"], e0a["abstentions"], n),
            "E0_url_length": metrics(e0b["tp"], e0b["fp"], e0b["tn"], e0b["fn"], e0b["abstentions"], n),
            "E0_lexical_brand": metrics(e0c["tp"], e0c["fp"], e0c["tn"], e0c["fn"], e0c["abstentions"], n),
            "E1_legacy_assessment": metrics(e1["tp"], e1["fp"], e1["tn"], e1["fn"], e1["abstentions"], n),
            "E2_unified_shadow": e2,
            "E3_url_length_ablation": metrics(e3["tp"], e3["fp"], e3["tn"], e3["fn"], e3["abstentions"], n),
        },
        "known_brand_scenario": known_brand_results,
        "performance": {"elapsed_seconds": round(elapsed, 3), "samples": n, "median_latency_ms": round(elapsed / n * 1000, 4)},
        "feature_availability": {
            "available": ["url", "domain", "url_length", "num_dots", "num_subdomains", "has_ip", "has_at", "suspicious_tld", "num_hyphens", "num_digits", "path_len", "target", "date", "lang"],
            "unavailable": ["DNS records", "registration dates", "TLS certificates", "website screenshots", "visual similarity", "login forms", "redirect chains", "relationship associations", "security-provider verdicts", "historical observations"],
        },
        "unsupported_capabilities": ["E2 unified shadow (requires DnsFacts/enrichment/threat-intel/inspection)", "visual/behavioral/infrastructure intelligence (no evidence available)", "known-brand protection (would require leaking target into prediction)"],
    }
    OUT.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    run()
