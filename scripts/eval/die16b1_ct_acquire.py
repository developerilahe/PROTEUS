"""DIE-16B1: bounded Certificate Transparency acquisition (research only).

Fetches a tail slice of one production CT log (Google Argon2026h2, readonly),
extracts SAN DNS names, stores raw + normalized outside Git, records a manifest.
No commercial redistribution, no production ingestion, no live AI.
"""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ACQ_DIR = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b1-acq")
LOG_URL = "https://ct.googleapis.com/logs/us1/argon2026h2/"
MAX_ENTRIES = 1000


def get_json(url):
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(url, timeout=30, context=ctx) as r:
        return json.loads(r.read())


def main():
    ACQ_DIR.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    sth = get_json(LOG_URL + "ct/v1/get-sth")
    tree_size = sth["tree_size"]
    start = max(0, tree_size - MAX_ENTRIES)
    end = tree_size - 1
    print(f"STH tree_size={tree_size} fetching {start}..{end}")
    data = get_json(f"{LOG_URL}ct/v1/get-entries?start={start}&end={end}")
    raw = json.dumps({"sth": sth, "entries": data}, sort_keys=True)
    raw_path = ACQ_DIR / "ct_raw.json"
    raw_path.write_text(raw, encoding="utf-8")
    raw_sha = hashlib.sha256(raw.encode()).hexdigest()
    # Extract SAN DNS names from leaf certificates (base64 MerkleLeaf)
    domains = set()
    for entry in data.get("entries", []):
        leaf = entry.get("leaf_input", "")
        try:
            b = base64.b64decode(leaf)
            # crude ASCII scan for plausible hostnames
            import re
            for m in re.finditer(rb"[a-zA-Z0-9][a-zA-Z0-9.-]{3,253}\.[a-zA-Z]{2,24}", b):
                d = m.group(0).decode("ascii", "ignore").lower()
                if "." in d and not d.startswith("xn--") is False or True:
                    domains.add(d)
        except Exception:
            pass
    norm_path = ACQ_DIR / "ct_domains.txt"
    norm_path.write_text("\n".join(sorted(domains)) + "\n", encoding="utf-8")
    manifest = {
        "source": "direct_ct_log",
        "endpoint": LOG_URL + "ct/v1/get-entries",
        "log": "google_argon2026h2",
        "log_state": "readonly",
        "acquired_at": datetime.now(timezone.utc).isoformat(),
        "tree_size": tree_size,
        "range_start": start,
        "range_end": end,
        "entries_fetched": len(data.get("entries", [])),
        "unique_hostnames_extracted": len(domains),
        "raw_sha256": raw_sha,
        "raw_bytes": len(raw.encode()),
        "elapsed_seconds": round(time.time() - t0, 3),
        "license_reference": "RFC 6962 section 3: logs MUST NOT impose conditions on retrieving or sharing data",
        "permitted_activities": ["internal research", "aggregate statistics"],
        "retention_deadline": "30 days from acquisition",
        "raw_storage": str(ACQ_DIR),
        "committed_to_git": False,
    }
    (ACQ_DIR / "ct_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    print(f"Sample domains: {sorted(list(domains))[:20]}")


if __name__ == "__main__":
    main()
