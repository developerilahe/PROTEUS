"""Isolated experimental demo: one protected brand, bounded hybrid discovery.

The owner selects a brand; the workflow prints predictive candidates, observed
candidates, source contributions, a deduplicated ranked pool, explanations,
provenance and quota consumption. Unavailable providers are reported, never
simulated. No production route or scoring path is touched.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from core.permutations import generate  # noqa: E402
from experiments.hcd.discovery import (  # noqa: E402
    collect_dnsniffer_live, collect_dnsniffer_replay, build_brand_profiles,
    eligible_terms, match_observations,
)
from experiments.hcd.qualification import (  # noqa: E402
    credential_presence, operation_catalog,
)
from experiments.hcd.registry import Attribution, Registry  # noqa: E402
from experiments.hcd.transport import Ledger  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profiles", required=True)
    parser.add_argument("--brand", required=True)
    parser.add_argument("--external", required=True)
    parser.add_argument("--mode", choices=("live", "replay"), default="live")
    parser.add_argument("--capacity", type=int, default=50)
    parser.add_argument("--k", type=int, default=10)
    args = parser.parse_args()

    profiles = build_brand_profiles(args.profiles)
    profile = next((p for p in profiles if p.brand_id == args.brand), None)
    if profile is None:
        choices = ", ".join(p.brand_id for p in profiles)
        raise SystemExit(f"unknown brand {args.brand!r}; choose from: {choices}")

    external = Path(args.external).resolve()
    if external.is_relative_to(REPO):
        raise ValueError("restricted research data must remain outside Git")
    ledger = Ledger(2, 4_000_000)
    terms = eligible_terms([profile])
    if args.mode == "live":
        observations, report = collect_dnsniffer_live(
            [profile], ledger, external / "demo-raw",
            pages_per_brand=1, max_brands=1)
    else:
        observations, report = collect_dnsniffer_replay(
            external.parent / "die05br" / "dnsniffer" / "responses", [profile])
    matched = match_observations(observations, [profile])

    registry = Registry()
    for hostname in [c.ascii_form for c in generate(profile.primary_domain,
                                                     max_candidates=max(2000, args.capacity))][:args.capacity]:
        registry.add(profile.brand_id, hostname, Attribution(
            source_id="predictive_generation", source_category="PREDICTIVE_GENERATION",
            source_record_id="", observed_at=None, acquired_at="",
            match_method="production_predictive_generator",
            match_explanation="score=0.50 reason=predictive_hypothesis",
            evidence_ref="core.permutations.generate", source_permissions="EXPERIMENTAL",
            freshness="NOT_APPLICABLE"))
    for explanation, observation, _ in matched.get(profile.brand_id, []):
        registry.add(profile.brand_id, observation.canonical_hostname, Attribution(
            source_id=observation.source_id, source_category="OBSERVED_DOMAIN",
            source_record_id=observation.source_record_id or "",
            observed_at=observation.observed_at,
            acquired_at=observation.collected_at or "",
            match_method="M4", match_explanation=explanation,
            evidence_ref=f"{observation.source_id}:{observation.source_record_id}",
            source_permissions="DNSNIFFER_PUBLIC_READ_ONLY",
            freshness=observation.freshness.value,
            registration_evidence="UNKNOWN",
            existence_evidence=observation.source_metadata.get("source_observation_type", "provider_index"),
            known_threat_status="NOT_ASSESSED",
            replay=bool(observation.source_metadata.get("replay", False))))

    ranked = sorted(registry.candidates(profile.brand_id),
                    key=lambda c: (-max((float(a.match_explanation.split("score=")[-1].split()[0])
                                         if "score=" in a.match_explanation else 0)
                                        for a in c.attributions), c.canonical_hostname))[:args.k]
    qualified = [op for op in operation_catalog()
                 if op["provider"] != "DNSniffer"]
    unavailable = sorted({op["provider"] for op in qualified
                          if op["status"] != "QUALIFIED_DISCOVERY"})
    payload = {
        "schema": "hcd-demo-v1",
        "brand": profile.brand_id,
        "official_domain": profile.primary_domain,
        "search_term": terms.get(profile.brand_id),
        "mode": args.mode,
        "replay_not_live": args.mode == "replay",
        "predictive_candidates": args.capacity,
        "observed_candidates": len(matched.get(profile.brand_id, [])),
        "deduplicated_pool": len(registry.candidates(profile.brand_id)),
        "source_contributions": {
            "PREDICTIVE_GENERATION": sum(
                "PREDICTIVE_GENERATION" in c.source_categories for c in registry.candidates()),
            "OBSERVED_DOMAIN": sum(
                "OBSERVED_DOMAIN" in c.source_categories for c in registry.candidates()),
        },
        "ranked_investigation_candidates": [
            {"hostname": c.canonical_hostname,
             "categories": sorted(c.source_categories),
             "fresh": c.fresh, "ambiguous": c.ambiguous,
             "explanations": [a.match_explanation for a in c.attributions],
             "evidence": [a.evidence_ref for a in c.attributions],
             "threat_verdict": c.threat_verdict}
            for c in ranked],
        "enrichment": {
            "status": "UNAVAILABLE",
            "reason": "WHOISJSON_API_KEY, WHOISFREAKS_API_KEY, IPINFO_TOKEN and ABUSEIPDB_API_KEY are absent",
            "unknown_fields_remain_unknown": True,
        },
        "unavailable_providers": unavailable,
        "quota": ledger.as_dict(),
        "provider_report": report,
        "credential_presence": credential_presence(),
        "financial_usd": 0,
        "production_change": False,
        "threat_verdict": "NO_THREAT_VERDICT",
    }
    output = external / "hcd-demo-payload.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({
        k: payload[k] for k in ("brand", "mode", "replay_not_live", "predictive_candidates",
                                "observed_candidates", "deduplicated_pool", "source_contributions",
                                "enrichment", "unavailable_providers", "quota")
    }, indent=2))
    print(f"Ranked candidates ({len(ranked)}):")
    for item in ranked:
        print(f"  {item.canonical_hostname:55s} {','.join(sorted(item.source_categories))}")
    print(f"Full evidence payload: {output}")


if __name__ == "__main__":
    main()
