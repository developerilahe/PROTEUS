"""Run the frozen PEEP-02-HCD experiments and write permitted artifacts.

Raw provider responses and candidate identities stay outside Git. Only
aggregate counts and provenance are written to committed manifests.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from experiments.hcd.discovery import (  # noqa: E402
    collect_dnsniffer_live, collect_dnsniffer_replay, collect_whoisds_retained,
    build_brand_profiles, eligible_terms, learn_observation_patterns,
    match_observations, related_expansion,
)
from experiments.hcd.evaluator import evaluate  # noqa: E402
from experiments.hcd.qualification import (  # noqa: E402
    credential_presence, operation_catalog, qualification_digest,
)
from experiments.hcd.transport import Ledger  # noqa: E402

MAX_DNSNIFFER_REQUESTS = 80
MAX_TRANSFER_BYTES = 150_000_000
MAX_OBSERVATIONS = 250_000
MAX_EXTRACTED_BYTES = 500_000_000
PAGES_PER_BRAND = 1
MAX_BRANDS = 30
WHOISDS_MAX_LINES = 100_000


def aggregate(results: dict, acquisition: dict, qualification: dict) -> dict:
    """Project full results to a Git-safe aggregate manifest."""
    strategies = {}
    for name, item in results["strategies"].items():
        strategies[name] = {k: v for k, v in item.items() if k != "selected_candidates_at_k"}
    return {
        "schema": "hcd-results-v1",
        "status": "RESEARCH_ONLY_NO_PROMOTION",
        "checkpoint": "PEEP-02-HCD",
        "capacity": results["capacity"],
        "k_values": results["k_values"],
        "profiles": results["profiles"],
        "strategies": strategies,
        "incremental_coverage": results["incremental_coverage"],
        "runtime_seconds": results["runtime_seconds"],
        "median_strategy_seconds": results["median_strategy_seconds"],
        "peak_python_bytes": results["peak_python_bytes"],
        "memory_scope": results["memory_scope"],
        "label_policy": results["label_policy"],
        "threat_verdict": results["threat_verdict"],
        "production_change": False,
        "acquisition_summary": {
            "live_requests": acquisition["dnsniffer_live"]["ledger"]["attempted"],
            "live_successful": acquisition["dnsniffer_live"]["ledger"]["successful"],
            "live_failed": acquisition["dnsniffer_live"]["ledger"]["failed"],
            "network_bytes": acquisition["dnsniffer_live"]["ledger"]["bytes_transferred"],
            "raw_observations": acquisition["dnsniffer_live"]["report"]["raw_observations"],
            "replay_observations": acquisition["dnsniffer_replay"]["report"]["raw_observations"],
            "whoisds_lines": acquisition["whoisds"]["report"].get("stats", {}).get("lines_read", 0),
            "whoisds_observations": acquisition["whoisds"]["report"].get("stats", {}).get("observations_emitted", 0),
        },
        "provider_qualification_sha256": qualification["sha256"],
        "financial_usd": 0,
        "active_website_inspections": 0,
        "external_ai_requests": 0,
        "final_test_access": False,
        "final_test_predictions": 0,
        "shared_neon_accessed": False,
        "production_discovery_activated": False,
        "continuous_collection_started": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--profiles", required=True)
    parser.add_argument("--qualification", required=True)
    parser.add_argument("--acquisition", required=True)
    parser.add_argument("--full-results", required=True)
    parser.add_argument("--results", required=True)
    parser.add_argument("--mode", choices=("live", "replay"), default="live")
    args = parser.parse_args()

    external = Path(args.external).resolve()
    if external.is_relative_to(REPO):
        raise ValueError("restricted research data must remain outside Git")
    external.mkdir(parents=True, exist_ok=True)
    profiles = build_brand_profiles(args.profiles)
    credentials = credential_presence()
    catalog = operation_catalog()
    qualification = {
        "schema": "hcd-provider-qualification-v1",
        "qualified_on": "2026-12-02",
        "sha256": qualification_digest(),
        "credential_presence": credentials,
        "credential_policy": "only presence booleans are recorded; no values are logged or committed",
        "operations": catalog,
        "request_ceiling_authorization": {
            "DNSniffer": 80, "WhoisFreaks": 20, "WhoisJSON": 40, "OTX": 30,
            "Pulsedive": 25, "abuse.ch": 10, "IPinfo": 20, "AbuseIPDB": 20,
            "WhoisDS": 2,
        },
        "whoisfreaks_credit_ceiling": 50,
        "whoisfreaks_reserve_policy": "at least half of verified free credits reserved for demonstration",
        "unresolved_policy": "no operation with UNAVAILABLE or PERMISSION_UNRESOLVED was executed",
    }
    Path(args.qualification).write_text(json.dumps(qualification, indent=2) + "\n")

    raw_dir = external / "dnsniffer-raw"
    ledger = Ledger(MAX_DNSNIFFER_REQUESTS, MAX_TRANSFER_BYTES)
    started = time.perf_counter()
    if args.mode == "live":
        live_obs, live_report = collect_dnsniffer_live(
            profiles, ledger, raw_dir, pages_per_brand=PAGES_PER_BRAND,
            max_brands=MAX_BRANDS)
    else:
        live_obs, live_report = [], {
            "mode": "NOT_ATTEMPTED", "provider": "dnsniffer_public_keyword",
            "reason": "explicit replay-only mode", "raw_observations": 0,
        }
    replay_dir = Path(args.external).parent / "die05br" / "dnsniffer" / "responses"
    replay_obs, replay_report = collect_dnsniffer_replay(replay_dir, profiles)
    nrd_snapshot = Path(args.external).parent / "die05d" / "raw" / "extracted" / "domain-names.txt"
    nrd_obs, nrd_report = collect_whoisds_retained(
        nrd_snapshot, profiles, max_lines=WHOISDS_MAX_LINES)

    observations = live_obs + replay_obs + nrd_obs
    if len(observations) > MAX_OBSERVATIONS:
        raise ValueError("observation ceiling exceeded")

    dnsniffer_matched = match_observations(live_obs + replay_obs, profiles)
    nrd_matched = match_observations(nrd_obs, profiles)
    patterns = learn_observation_patterns(
        {**dnsniffer_matched, **nrd_matched}, profiles, minimum_brands=2)
    related = related_expansion(live_obs + replay_obs + nrd_obs)
    results = evaluate(profiles, dnsniffer_matched, nrd_matched, patterns, related)

    acquisition = {
        "schema": "hcd-acquisition-v1",
        "dnsniffer_live": {"report": live_report, "ledger": ledger.as_dict()},
        "dnsniffer_replay": {"report": replay_report},
        "whoisds": {"report": nrd_report},
        "observation_counts": {
            "live": len(live_obs), "replay": len(replay_obs),
            "whoisds_retained": len(nrd_obs), "total": len(observations),
        },
        "patterns": patterns,
        "related_expansion_candidates": len(related),
        "provider_attempts": {
            "DNSniffer": ledger.attempted,
            "WhoisFreaks": 0, "WhoisJSON": 0, "OTX": 0, "Pulsedive": 0,
            "abuse.ch": 0, "IPinfo": 0, "AbuseIPDB": 0, "WhoisDS": 0,
        },
        "credits_consumed": {"WhoisFreaks": 0, "WhoisJSON": 0,
                             "OTX": 0, "Pulsedive": 0, "AbuseIPDB": 0},
        "network_bytes_total": ledger.bytes_transferred,
        "extracted_bytes": sum(
            p.stat().st_size for p in raw_dir.glob("*.json")) if raw_dir.exists() else 0,
        "elapsed_seconds": round(time.perf_counter() - started, 6),
        "financial_usd": 0,
        "ceiling_checks": {
            "dnsniffer_requests": ledger.attempted <= MAX_DNSNIFFER_REQUESTS,
            "network_bytes": ledger.bytes_transferred <= MAX_TRANSFER_BYTES,
            "observations": len(observations) <= MAX_OBSERVATIONS,
            "extracted_bytes": (sum(p.stat().st_size for p in raw_dir.glob("*.json"))
                                if raw_dir.exists() else 0) <= MAX_EXTRACTED_BYTES,
        },
    }
    assert all(acquisition["ceiling_checks"].values())
    Path(args.acquisition).write_text(json.dumps({
        k: v for k, v in acquisition.items() if k != "patterns"
    }, indent=2) + "\n")
    Path(args.full_results).write_text(json.dumps({
        "results": results, "patterns": patterns, "acquisition": acquisition,
    }, indent=2) + "\n")
    Path(args.results).write_text(json.dumps(
        aggregate(results, acquisition, qualification), indent=2) + "\n")

    print(json.dumps({
        "mode": args.mode,
        "live_requests": ledger.attempted,
        "live_success": ledger.successful,
        "live_failed": ledger.failed,
        "observations": acquisition["observation_counts"],
        "patterns": patterns,
        "ceiling_checks": acquisition["ceiling_checks"],
        "strategies": {
            name: {"pool": r["pool"], "new": r["new_vs_baseline"],
                   "k50": r["selected_at_k"]["50"], "k250": r["selected_at_k"]["250"]}
            for name, r in results["strategies"].items()
        },
    }, indent=2))


if __name__ == "__main__":
    main()
