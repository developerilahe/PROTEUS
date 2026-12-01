"""DIE-16B2: bounded CT bulk acquisition. 200 requests x ~32 entries."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ACQ_DIR = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-acq")
LOG_URL = "https://ct.googleapis.com/logs/us1/argon2026h2/"
MAX_REQUESTS = 200
BATCH = 32


def get_json(url):
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(url, timeout=30, context=ctx) as r:
        return json.loads(r.read())


def extract_hostnames(b64_leaf):
    try:
        b = base64.b64decode(b64_leaf)
    except Exception:
        return []
    out = set()
    for m in re.finditer(rb"[a-zA-Z0-9][a-zA-Z0-9.-]{3,253}\.[a-zA-Z]{2,24}", b):
        d = m.group(0).decode("ascii", "ignore").lower()
        if "." in d and len(d) <= 253:
            out.add(d)
    return out


def main():
    ACQ_DIR.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    sth = get_json(LOG_URL + "ct/v1/get-sth")
    tree_size = sth["tree_size"]
    # Start from near the end, go backwards in batches
    all_entries = []
    all_hostnames = set()
    requests_made = 0
    start = max(0, tree_size - MAX_REQUESTS * BATCH)
    for i in range(MAX_REQUESTS):
        s = start + i * BATCH
        e = s + BATCH - 1
        if e >= tree_size:
            break
        url = "%sct/v1/get-entries?start=%d&end=%d" % (LOG_URL, s, e)
        try:
            data = get_json(url)
            entries = data.get("entries", [])
            all_entries.extend(entries)
            for entry in entries:
                all_hostnames.update(extract_hostnames(entry.get("leaf_input", "")))
            requests_made += 1
            if i % 20 == 0:
                print("req %d/%d: entries=%d total_hostnames=%d" % (i + 1, MAX_REQUESTS, len(entries), len(all_hostnames)), flush=True)
            time.sleep(0.5)
        except Exception as ex:
            print("req %d ERROR: %s" % (i, str(ex)[:100]), flush=True)
            break
    raw = json.dumps({"sth": sth, "entries": all_entries}, sort_keys=True)
    raw_path = ACQ_DIR / "ct_bulk_raw.json"
    raw_path.write_text(raw, encoding="utf-8")
    norm_path = ACQ_DIR / "ct_bulk_hostnames.txt"
    norm_path.write_text("\n".join(sorted(all_hostnames)) + "\n", encoding="utf-8")
    manifest = {
        "source": "direct_ct_log_bulk",
        "endpoint": LOG_URL + "ct/v1/get-entries",
        "log": "google_argon2026h2",
        "log_state": "readonly",
        "acquired_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "tree_size": tree_size,
        "range_start": start,
        "range_end": start + requests_made * BATCH - 1,
        "requests_made": requests_made,
        "entries_fetched": len(all_entries),
        "unique_hostnames_extracted": len(all_hostnames),
        "raw_sha256": __import__("hashlib").sha256(raw.encode()).hexdigest(),
        "raw_bytes": len(raw.encode()),
        "elapsed_seconds": round(time.time() - t0, 2),
        "license_reference": "RFC 6962 section 3",
        "permitted_activities": ["internal research", "aggregate statistics"],
        "retention_deadline": "30 days",
        "raw_storage": str(ACQ_DIR),
        "committed_to_git": False,
    }
    (ACQ_DIR / "ct_bulk_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    print("Sample hostnames:", sorted(list(all_hostnames))[:20])


if __name__ == "__main__":
    main()
