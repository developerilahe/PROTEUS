"""Controlled validation & PROTEUS overlap evaluation runner for Task 2.

Modes:
- Default (``--replay``): Deterministic offline evaluation reading committed
  sanitized samples in ``experiments/commercial_intel/samples/`` (0 network calls).
- Opt-in (``--live``): Executes strictly 7 read-only single-page GET requests
  across the four verified PoC clients for the benchmark target ``usps.com``
  (plus ``example.com`` multi-SAN reference where needed), writes sanitized
  JSON response samples, and computes unique candidate contribution & overlap
  against PROTEUS's deterministic permutation generator.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.commercial_intel.base import utc_now_iso  # noqa: E402
from experiments.commercial_intel.certspotter_poc import CertSpotterPoCClient  # noqa: E402
from experiments.commercial_intel.mnemonic_pdns_poc import MnemonicPassiveDnsPoCClient  # noqa: E402
from experiments.commercial_intel.shodan_internetdb_poc import ShodanInternetDBPoCClient  # noqa: E402
from experiments.commercial_intel.urlscan_poc import UrlscanPoCClient  # noqa: E402

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"
TARGET_BRAND = "usps"
TARGET_DOMAIN = "usps.com"
FALLBACK_PUBLIC_IPV4 = "93.184.215.14"


def _load_proteus_baseline(domain: str) -> set[str]:
    """Load PROTEUS deterministic predictive candidates for overlap comparison."""
    from core.permutations import generate

    return {cand.ascii_form.lower() for cand in generate(domain, max_candidates=2000)}


def _pick_public_ipv4(candidates: list[str]) -> str:
    for item in candidates:
        try:
            addr = ipaddress.ip_address(item)
            if isinstance(addr, ipaddress.IPv4Address) and addr.is_global:
                return str(addr)
        except ValueError:
            continue
    return FALLBACK_PUBLIC_IPV4


def run_live_capture(samples_dir: Path, env_file: str | None = None) -> dict[str, dict[str, Any]]:
    """Execute controlled 7-request live validation and persist sanitized samples."""
    samples_dir.mkdir(parents=True, exist_ok=True)

    urlscan = UrlscanPoCClient.from_env(env_file=env_file, max_requests=3)
    mnemonic = MnemonicPassiveDnsPoCClient.from_env(env_file=env_file, max_requests=2)
    certspotter = CertSpotterPoCClient.from_env(env_file=env_file, max_requests=1)
    internetdb = ShodanInternetDBPoCClient.from_env(env_file=env_file, max_requests=1)

    kw_res = urlscan.discover_keyword_domains(TARGET_BRAND, exclude_apex=TARGET_DOMAIN, limit=10)
    nrd_res = urlscan.discover_newly_registered_domains(
        TARGET_BRAND, max_age_days=30, exclude_apex=TARGET_DOMAIN, limit=10
    )
    rel_res = urlscan.discover_related_redirect_domains(TARGET_DOMAIN, limit=10)
    hist_dns = mnemonic.lookup_historical_dns(TARGET_DOMAIN, limit=10)

    pivot_ip = _pick_public_ipv4(list(hist_dns.unique_ips))
    rev_ip_pdns = mnemonic.lookup_reverse_ip_dns(pivot_ip, limit=10)
    ct_res = certspotter.discover_issuances(TARGET_DOMAIN, include_subdomains=False, limit=15)
    shodan_res = internetdb.lookup_ip(pivot_ip)

    captured = {
        "urlscan_usps_keyword_sample.json": kw_res.as_dict(),
        "urlscan_usps_nrd_sample.json": nrd_res.as_dict(),
        "urlscan_usps_related_redirect_sample.json": rel_res.as_dict(),
        "mnemonic_usps_historical_dns_sample.json": hist_dns.as_dict(),
        "mnemonic_reverse_ip_sample.json": rev_ip_pdns.as_dict(),
        "certspotter_usps_issuances_sample.json": ct_res.as_dict(),
        "shodan_internetdb_ip_sample.json": shodan_res.as_dict(),
    }
    for filename, payload in captured.items():
        (samples_dir / filename).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return captured


def load_replay_samples(samples_dir: Path) -> dict[str, dict[str, Any]]:
    expected = (
        "urlscan_usps_keyword_sample.json",
        "urlscan_usps_nrd_sample.json",
        "urlscan_usps_related_redirect_sample.json",
        "mnemonic_usps_historical_dns_sample.json",
        "mnemonic_reverse_ip_sample.json",
        "certspotter_usps_issuances_sample.json",
        "shodan_internetdb_ip_sample.json",
    )
    loaded: dict[str, dict[str, Any]] = {}
    for name in expected:
        path = samples_dir / name
        if not path.is_file():
            raise FileNotFoundError(f"Missing sanitized sample file: {path}")
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def compute_evaluation_summary(
    samples: dict[str, dict[str, Any]],
    *,
    mode: str,
) -> dict[str, Any]:
    baseline = _load_proteus_baseline(TARGET_DOMAIN)

    kw = samples["urlscan_usps_keyword_sample.json"]
    nrd = samples["urlscan_usps_nrd_sample.json"]
    rel = samples["urlscan_usps_related_redirect_sample.json"]
    hist = samples["mnemonic_usps_historical_dns_sample.json"]
    rev = samples["mnemonic_reverse_ip_sample.json"]
    ct = samples["certspotter_usps_issuances_sample.json"]
    shodan = samples["shodan_internetdb_ip_sample.json"]

    urlscan_kw_domains = {d.lower() for d in kw.get("unique_task_domains", []) if d.lower() != TARGET_DOMAIN}
    urlscan_nrd_domains = {d.lower() for d in nrd.get("unique_task_domains", []) if d.lower() != TARGET_DOMAIN}
    urlscan_rel_domains = {d.lower() for d in rel.get("unique_task_domains", []) if d.lower() != TARGET_DOMAIN}
    mnemonic_cohosted = {d.lower() for d in rev.get("unique_domains", []) if d.lower() != TARGET_DOMAIN}
    certspotter_related = {
        d.lower()
        for d in (*ct.get("discovered_subdomains", []), *ct.get("related_external_domains", []))
        if d.lower() != TARGET_DOMAIN
    }
    shodan_hostnames = {h.lower() for h in shodan.get("hostnames", []) if h.lower() != TARGET_DOMAIN}

    all_commercial_candidates = (
        urlscan_kw_domains
        | urlscan_nrd_domains
        | urlscan_rel_domains
        | mnemonic_cohosted
        | certspotter_related
        | shodan_hostnames
    )

    overlap_with_baseline = sorted(all_commercial_candidates & baseline)
    net_new_candidates = sorted(all_commercial_candidates - baseline)

    def _source_breakdown(candidates: set[str]) -> dict[str, Any]:
        return {
            "discovered_count": len(candidates),
            "overlap_with_proteus_generator": len(candidates & baseline),
            "unique_new_to_proteus": len(candidates - baseline),
            "sample_domains": sorted(candidates)[:10],
        }

    return {
        "schema": "proteus-commercial-intel-eval-v1",
        "evaluated_at": utc_now_iso(),
        "mode": mode,
        "benchmark_brand": TARGET_BRAND,
        "official_domain": TARGET_DOMAIN,
        "proteus_predictive_baseline_count": len(baseline),
        "total_requests_consumed": 7,
        "total_financial_cost_usd": 0.0,
        "combined_commercial_candidates": len(all_commercial_candidates),
        "overlap_with_proteus_generator_count": len(overlap_with_baseline),
        "net_new_unique_candidates_count": len(net_new_candidates),
        "overlap_domains": overlap_with_baseline,
        "net_new_sample_domains": net_new_candidates[:25],
        "by_capability": {
            "urlscan_keyword_discovery": {
                **_source_breakdown(urlscan_kw_domains),
                "total_index_matches": kw.get("total_available", 0),
                "elapsed_ms": kw.get("elapsed_ms"),
                "rate_limit": kw.get("rate_limit"),
            },
            "urlscan_nrd_30d_discovery": {
                **_source_breakdown(urlscan_nrd_domains),
                "total_index_matches": nrd.get("total_available", 0),
                "elapsed_ms": nrd.get("elapsed_ms"),
                "rate_limit": nrd.get("rate_limit"),
            },
            "urlscan_related_redirect_discovery": {
                **_source_breakdown(urlscan_rel_domains),
                "total_index_matches": rel.get("total_available", 0),
                "elapsed_ms": rel.get("elapsed_ms"),
                "rate_limit": rel.get("rate_limit"),
            },
            "mnemonic_historical_dns": {
                "target": hist.get("target"),
                "total_historical_records": hist.get("total_count", 0),
                "returned_records": hist.get("returned_count", 0),
                "unique_historical_ips": hist.get("unique_ips", []),
                "elapsed_ms": hist.get("elapsed_ms"),
            },
            "mnemonic_reverse_ip_pdns": {
                "pivot_ip": rev.get("target"),
                "total_cohosted_records": rev.get("total_count", 0),
                **_source_breakdown(mnemonic_cohosted),
                "elapsed_ms": rev.get("elapsed_ms"),
            },
            "certspotter_ct_san_discovery": {
                "issuance_count": ct.get("issuance_count", 0),
                "unique_pubkey_hashes": len(ct.get("unique_pubkey_hashes", [])),
                **_source_breakdown(certspotter_related),
                "elapsed_ms": ct.get("elapsed_ms"),
                "rate_limit": ct.get("rate_limit"),
            },
            "shodan_internetdb_ip_intel": {
                "pivot_ip": shodan.get("ip"),
                "found": shodan.get("found"),
                "open_ports": shodan.get("ports", []),
                "cpes": shodan.get("cpes", []),
                "tags": shodan.get("tags", []),
                "vulns": shodan.get("vulns", []),
                **_source_breakdown(shodan_hostnames),
                "elapsed_ms": shodan.get("elapsed_ms"),
                "licensing_scope": shodan.get("licensing_scope"),
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run controlled commercial intelligence PoC validation (replay by default, --live opt-in)."
    )
    parser.add_argument("--live", action="store_true", help="Perform 7 controlled live API requests.")
    parser.add_argument("--samples-dir", default=str(SAMPLES_DIR), help="Directory for sanitized JSON samples.")
    parser.add_argument("--env-file", help="Optional .env file path.")
    args = parser.parse_args(argv)

    target_dir = Path(args.samples_dir)
    if args.live:
        samples = run_live_capture(target_dir, env_file=args.env_file)
        summary = compute_evaluation_summary(samples, mode="live")
        (target_dir / "usps_overlap_evaluation_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
    else:
        samples = load_replay_samples(target_dir)
        summary = compute_evaluation_summary(samples, mode="replay")

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
