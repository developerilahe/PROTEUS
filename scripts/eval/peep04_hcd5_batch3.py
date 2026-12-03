"""Try more HCD5 candidates for public reference acquisition - batch 3."""
import json
from pathlib import Path
import time

from core.experimental.inspection_transport import fetch_public

RESEARCH = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-final-research")
HCD5 = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\hcd5-research")


def main():
    source = HCD5 / "verification-evidence.json"
    rows = json.loads(source.read_text())["results"]
    ready = sorted([r for r in rows if r.get("investigation_ready") and r.get("observed_identity")],
                   key=lambda r: r["identity"])
    # Load previously tried
    tried = {"aisalesforce.us", "allegro.careers", "allegro.gift", "amazon-support.help"}
    for f in ["hcd5-batch2-results.json"]:
        try:
            d = json.loads((RESEARCH / f).read_text())
            for r in d["results"]:
                tried.add(r["host"])
        except FileNotFoundError:
            pass
    remaining = [r for r in ready if r["identity"] not in tried]
    batch = remaining[:10]
    results = []
    for r in batch:
        host = r["identity"]
        start = time.monotonic()
        try:
            acquired = fetch_public("https://" + host + "/", {host}, max_bytes=262144, timeout=15)
            results.append({
                "host": host, "status": "SUCCESS",
                "http_status": acquired["status"],
                "bytes": acquired["bytes"],
                "duration": round(acquired["duration_seconds"], 3),
                "redirects": len(acquired["redirects"]),
                "content_type": acquired["headers"].get("content-type", "UNKNOWN"),
            })
            html_dir = RESEARCH / "hcd5-capture-html"
            html_dir.mkdir(exist_ok=True)
            (html_dir / (host.replace(".", "_") + ".html")).write_bytes(acquired["body"])
        except Exception as exc:
            results.append({
                "host": host, "status": "FAILED",
                "error": type(exc).__name__ if not isinstance(exc, ValueError) else str(exc),
                "duration": round(time.monotonic() - start, 3),
            })
    summary = {
        "batch_size": len(batch),
        "successful": sum(1 for r in results if r["status"] == "SUCCESS"),
        "failed": sum(1 for r in results if r["status"] == "FAILED"),
        "results": results,
    }
    (RESEARCH / "hcd5-batch3-results.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
