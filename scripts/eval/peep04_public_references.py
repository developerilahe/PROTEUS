"""Bounded public reference acquisition against 5 ordinary public websites."""
import argparse
import hashlib
import json
from pathlib import Path
import time

from core.experimental.inspection_transport import fetch_public

ROOT = Path(__file__).resolve().parents[2]
RESEARCH = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-final-research")

REFERENCES = [
    "httpbin.org",
    "www.wikipedia.org",
    "www.google.com",
    "www.github.com",
    "www.python.org",
]


def main():
    out = RESEARCH / "public-reference-results.json"
    results = []
    total_bytes = 0
    for host in REFERENCES:
        url = "https://" + host + "/"
        start = time.monotonic()
        try:
            acquired = fetch_public(url, {host}, max_bytes=262144, timeout=15)
            total_bytes += acquired["bytes"]
            results.append({
                "host": host, "status": "SUCCESS",
                "http_status": acquired["status"],
                "final_url": acquired["final_url"],
                "bytes": acquired["bytes"],
                "duration_seconds": round(acquired["duration_seconds"], 3),
                "redirects": acquired["redirects"],
                "content_type": acquired["headers"].get("content-type", "UNKNOWN"),
                "html_length": len(acquired["body"]),
                "body_sha256": hashlib.sha256(acquired["body"]).hexdigest(),
            })
            # Save the HTML
            html_dir = RESEARCH / "public-reference-html"
            html_dir.mkdir(exist_ok=True)
            (html_dir / (host.replace(".", "_") + ".html")).write_bytes(acquired["body"])
        except Exception as exc:
            results.append({
                "host": host, "status": "FAILED",
                "error": type(exc).__name__ if not isinstance(exc, ValueError) else str(exc),
                "duration_seconds": round(time.monotonic() - start, 3),
            })
    summary = {
        "checkpoint": "PEEP-04-CLOSURE",
        "total_targets": len(REFERENCES),
        "successful": sum(1 for r in results if r["status"] == "SUCCESS"),
        "failed": sum(1 for r in results if r["status"] == "FAILED"),
        "total_bytes": total_bytes,
        "results": results,
    }
    out.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
