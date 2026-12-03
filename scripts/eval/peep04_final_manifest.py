"""Summarize retained research artifacts without publishing website content."""
import argparse
import hashlib
import json
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--research", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.research
    inventory = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in {".json", ".png", ".html", ".log"}:
            continue
        if "acceptance-receipt" in path.name:
            continue
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        inventory.append({"path": path.relative_to(root).as_posix(),
                          "bytes": path.stat().st_size, "sha256": digest})
    live = json.loads((root/"live-results.json").read_text())
    acquisition = json.loads((root/"visual-diagnostic/acquisition.json").read_text())
    artifacts = json.loads((root/"container-artifact-audit.json").read_text())
    sources = json.loads((root/"visual-diagnostic/source.json").read_text())
    backend_log = (root/"backend-final.log").read_text(encoding="utf-8-sig", errors="replace")
    backend_summaries = re.findall(r"^.*\d+ passed.*$", backend_log, flags=re.MULTILINE)
    result = {
        "checkpoint": "PEEP-04-FINAL",
        "baseline": "36e2639f3fd3f13eea26eb54b723688522326d03",
        "engineering": "PARTIAL", "empirical_acceptance": "FAIL",
        "sealed_acceptance_access": False, "R6": "NOT_COMPUTABLE",
        "public": {"selected": live["selected"], "stored_records": len(live["records"]),
                   "historical_ready": live["historical_ready"],
                   "original_outcomes": [r["reason"] for r in live["skipped"]],
                   "failed_request_bytes": "UNKNOWN",
                   "exact_http_attempts_including_failed_handshakes": "UNKNOWN",
                   "reservation_ceiling": "4 reservations, <=6 requests each, <=2MB each",
                   "browser_public_network_requests": 0},
        "visual": {"evaluation_images": len(sources), "legitimate_reference_icons": 2,
                   "qualified_independent_acceptance_images": 0,
                   "new_publisher_http_attempts": len(acquisition),
                   "new_publisher_response_bytes": sum(r.get("bytes", 0) for r in acquisition),
                   "archive_extracted_probe_bytes": sum(r["bytes"] for r in sources),
                   "acquisition": acquisition},
        "dependencies": {"verified_wheel_artifacts": artifacts,
                         "wheel_bytes": sum(r["bytes"] for r in artifacts),
                         "pip_http_attempts_and_metadata_bytes": "NOT_FULLY_CONSOLIDATED",
                         "seccomp_bytes": (root/"seccomp_profile.json").stat().st_size},
        "cost_usd": 0,
        "resource_accounting": {"ocr_child_cpu": "UNKNOWN",
                                "all_failed_runs_transfer_bytes": "UNKNOWN"},
        "raw_evidence_external": True, "inventory": inventory,
        "regressions": {"frontend": "156 passed; lint and build passed",
                        "backend": backend_summaries[-1].strip() if backend_summaries else "RUNNING",
                        "evaluation": "219 passed in151.43s",
                        "browser": "browser-verified; real screenshot and HTTP429 observed"},
        "limitations": [
            "Not an acceptance freeze; sealed populations remain closed",
            "No scheduled automatic discovery integration",
            "No proven end-to-end30-second deadline",
            "No atomic cross-process stored-byte reservation",
            "Public offline replay excludes external assets",
            "Independent visual eligibility and archive image rights unresolved",
        ],
    }
    args.output.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
