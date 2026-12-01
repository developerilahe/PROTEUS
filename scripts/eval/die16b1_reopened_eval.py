"""DIE-16B1 reopened: actual D0/D1/D2 discovery experiments on permitted inputs."""
from __future__ import annotations

import json
import re
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
import sys; sys.path.insert(0, str(ROOT))

from evaluation.adapters.baseline import BaselineAdapter

KS = (8, 25, 50, 100, 250)
BRANDS_FILE = Path("C:/Users/hm/AppData/Local/Temp/opencode/die05br/dnsniffer/brands.json")
CT_HOSTS = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-acq/ct_bulk_hostnames.txt")
NRD_ZIP = Path("C:/Users/hm/AppData/Local/Temp/opencode/die05d/raw/nrd_2026-11-28.zip")
DNSNIFFER_DIR = Path("C:/Users/hm/AppData/Local/Temp/opencode/die05br/dnsniffer/responses")


def load_brands():
    data = json.loads(BRANDS_FILE.read_text())
    out = []
    for b in data["brands"]:
        tokens = [b["brand_id"]] + (b.get("aliases") or [])
        # primary domain brand token
        out.append({"id": b["brand_id"], "domain": b["primary_domain"], "tokens": tokens})
    return out


def match_brand(domain, brands):
    dl = domain.lower()
    for b in brands:
        for t in b["tokens"]:
            if t and t.lower() in dl:
                return b["id"]
    return None


def load_d1_inputs():
    # CT hostnames
    ct = [x.strip() for x in CT_HOSTS.read_text().splitlines() if x.strip()]
    # DNSniffer
    dns = set()
    for f in DNSNIFFER_DIR.glob("*.json"):
        data = json.loads(f.read_text())
        for rec in data.get("body", {}).get("data", []):
            if rec.get("domain"): dns.add(rec["domain"].lower())
            if rec.get("fqdn"): dns.add(rec["fqdn"].lower())
    # WhoisDS
    z = zipfile.ZipFile(NRD_ZIP)
    nrd = z.read("domain-names.txt").decode("utf-8").splitlines()
    return ct, sorted(dns), nrd


def main():
    brands = load_brands()
    ct, dns, nrd = load_d1_inputs()
    adapter = BaselineAdapter()

    # Audit inputs
    audit = {
        "ct_hostnames": len(ct),
        "ct_unique": len(set(ct)),
        "dnsniffer_domains": len(dns),
        "whoisds_domains": len(nrd),
        "whoisds_unique": len(set(nrd)),
        "brands": len(brands),
        "brand_tokens": {b["id"]: b["tokens"] for b in brands},
    }

    # D0: generation only
    d0 = {}
    t0 = time.perf_counter()
    for b in brands:
        cands = adapter.generate(b["id"], cap=250)
        d0[b["id"]] = [c.domain for c in cands]
    d0_time = time.perf_counter() - t0

    # D1: independent observations matched to brands
    d1_by_brand = {b["id"]: set() for b in brands}
    d1_all = set()
    for domain in set(ct) | set(dns) | set(nrd):
        bid = match_brand(domain, brands)
        if bid:
            d1_by_brand[bid].add(domain)
            d1_all.add(domain)
    d1_time = 0.0

    # D2: combined, dedup by canonical identity
    d2_by_brand = {b["id"]: set() for b in brands}
    for b in brands:
        d2_by_brand[b["id"]] = set(d0[b["id"]]) | d1_by_brand[b["id"]]

    # Per-brand funnel
    per_brand = {}
    for b in brands:
        d0set = set(d0[b["id"]])
        d1set = d1_by_brand[b["id"]]
        d2set = d2_by_brand[b["id"]]
        overlap = d0set & d1set
        d1_only = d1set - d0set
        d0_only = d0set - d1set
        displaced = d0set - d2set  # none expected since D2 is union
        per_brand[b["id"]] = {
            "d0_generated": len(d0set),
            "d1_observed": len(d1set),
            "d2_combined": len(d2set),
            "overlap": len(overlap),
            "d1_only": len(d1_only),
            "d0_only": len(d0_only),
            "displaced_from_d0": len(displaced),
            "at_k": {str(k): {
                "d0": min(k, len(d0set)),
                "d1": min(k, len(d1set)),
                "d2": min(k, len(d2set)),
            } for k in KS},
        }

    aggregate = {
        "brands": len(brands),
        "d0_total_candidates": sum(len(set(d0[b["id"]])) for b in brands),
        "d1_total_observed": len(d1_all),
        "d2_total_combined": sum(len(d2_by_brand[b["id"]]) for b in brands),
        "d1_only_total": sum(per_brand[b["id"]]["d1_only"] for b in brands),
        "overlap_total": sum(per_brand[b["id"]]["overlap"] for b in brands),
        "d0_time_seconds": round(d0_time, 4),
        "unknown_label_rate": 1.0,
        "independent_labels_available": 0,
    }

    out = {
        "artifact": "die16b1_reopened_eval",
        "baseline_sha": "f2042bce489ebde015a19a6db39a4ac1c7c0429a",
        "audit_inputs": audit,
        "d0_d1_d2": {"per_brand": per_brand, "aggregate": aggregate},
        "note": "Descriptive retrieval only. No independent maliciousness labels. D1/D2 are candidate-set comparisons, not recall/precision. No production code changed.",
    }
    path = ROOT / "docs/intelligence/benchmarks/artifacts/die16b1_reopened_eval.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
