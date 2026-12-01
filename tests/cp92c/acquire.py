"""Metadata-only acquisition from the approved PhreshPhish snapshot.

This script is data preparation, not part of the offline benchmark. It reads
the public Hugging Face dataset-viewer API and keeps only URL, brand, label,
date and sample hash. Page HTML is discarded immediately and never written to
disk. No URL from the dataset is opened or resolved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from core.normalize import registrable_domain, to_ascii
from core.similarity import similarity_ratio

from . import brand_reference

API = "https://datasets-server.huggingface.co/filter"
REPO = "phreshphish/phreshphish"
CONFIG = "default"
SPLIT = "test"
PAGES_PER_BRAND = 1
# Deeper pages are fetched only for brands with a large published sample count.
# The page allocation is fixed here before evaluating any candidate outcome.
DEEP_PAGES = {
    "betwinner": 4, "ledger": 4, "robinhood": 4, "naver": 4, "trezor": 4,
    "roblox": 4, "kleinanzeigen": 4, "pointum_dk": 4,
}
BENIGN_PAGES = 10
SNAPSHOT_VERSION = "phreshphish-v1.0.1"


def _fetch(where: str, offset: int, length: int = 100) -> dict:
    query = urllib.parse.urlencode({
        "dataset": REPO, "config": CONFIG, "split": SPLIT,
        "where": where, "offset": offset, "length": length,
    })
    request = urllib.request.Request(
        f"{API}?{query}", headers={"User-Agent": "PROTEUS-CP92C-evaluation"}
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        payload = json.loads(response.read().decode("utf-8"))
    # Strip untrusted page content before any further processing.
    for row in payload.get("rows", []):
        row["row"].pop("html", None)
    return payload


def _domain(url: str) -> str:
    host = urllib.parse.urlparse(url).hostname or ""
    return registrable_domain(host.lower())


def _label_of(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def acquire(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    positives: list[dict] = []
    per_brand: dict[str, int] = {}
    for brand, official in sorted(brand_reference.BRAND_OFFICIAL.items()):
        if not brand_reference.unseen(brand):
            continue
        collected = 0
        for page in range(DEEP_PAGES.get(brand, PAGES_PER_BRAND)):
            payload = _fetch(
                f"\"label\"='phish' AND \"target\"='{brand}'",
                page * 100,
            )
            rows = payload.get("rows", [])
            for item in rows:
                row = item["row"]
                original = (urllib.parse.urlparse(row["url"]).hostname or "").lower()
                domain = registrable_domain(original)
                similarity = similarity_ratio(
                    _label_of(domain), _label_of(official)
                )
                if original != domain or domain == official:
                    continue
                positives.append({
                    "sha256": row["sha256"],
                    "domain": domain,
                    "original_host": original,
                    "brand": brand,
                    "official_domain": official,
                    "label": "PHISHER_PUBLISHER_LABELED",
                    "observed_at": str(row["date"]),
                    "similarity": round(similarity, 4),
                    "strict_lookalike": similarity >= 0.70,
                })
                collected += 1
            if len(rows) < 100:
                break
        per_brand[brand] = collected

    benign: list[dict] = []
    for page in range(BENIGN_PAGES):
        payload = _fetch("\"label\"='benign'", page * 100)
        rows = payload.get("rows", [])
        for item in rows:
            row = item["row"]
            original = (urllib.parse.urlparse(row["url"]).hostname or "").lower()
            benign.append({
                "sha256": row["sha256"],
                "domain": registrable_domain(original),
                "observed_at": str(row["date"]),
            })
        if len(rows) < 100:
            break

    # Deterministic deduplication by sample hash and domain.
    positives = sorted({item["sha256"]: item for item in positives}.values(),
                       key=lambda item: item["domain"])
    benign_domains = sorted({item["domain"] for item in benign})

    payload = {
        "schema_version": "cp92c-independent-snapshot-1",
        "source": REPO,
        "source_url": "https://huggingface.co/datasets/phreshphish/phreshphish",
        "version": SNAPSHOT_VERSION,
        "repo_commit_sha": "eca603e0ecd4f698f8d4d226c088659e72681239",
        "license": "CC BY 4.0 (anti-phishing research use only)",
        "access_date": time.strftime("%Y-%m-%d", time.gmtime()),
        "filter_partial": True,
        "pages_per_brand": PAGES_PER_BRAND,
        "benign_pages": BENIGN_PAGES,
        "per_brand": per_brand,
        "positives": positives,
        "benign_domains": benign_domains,
    }
    encoded = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    (out_dir / "independent_snapshot.json").write_text(encoded, encoding="utf-8")
    return {
        "positives": len(positives),
        "brands": sum(1 for value in per_brand.values() if value),
        "benign_domains": len(benign_domains),
        "sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        "per_brand": per_brand,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(acquire(args.out_dir), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
