"""DIE-05B-R: bounded real IPinfo Lite evaluation, no production integration.

The owner authorized at most 30 requests at $0 and the IPinfo Lite service is
free/unlimited with CC BY-SA 4.0 attribution required. This script:

1. freezes <=20 public IP addresses resolved from a small allowlist of
   authorized, non-sensitive public research domains;
2. calls only GET https://api.ipinfo.io/lite/{ip}?token=... with IPINFO_TOKEN
   loaded from the owner .env; every other key is ignored;
3. compares the results with the repository's existing collected-only IP
   RDAP/PTR evidence and measures coverage, conflicts, latency and budget;
4. writes raw responses ONLY outside Git, and two sanitized versioned artifacts
   with implementation/config hashes, request count and classification.

No production module is imported or changed, nothing is committed, and the
credential is never printed, logged or embedded in an artifact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.enrichment.infrastructure import lookup_ip, project_infrastructure  # noqa: E402
from experiments.discovery.adapters import ipinfo as adapter  # noqa: E402
from experiments.providers.ipinfo import (  # noqa: E402
    ATTRIBUTION_NOTE,
    LICENSE_REF,
    MAX_REQUESTS_PER_RUN,
)
from experiments.providers.ipinfo.client import (  # noqa: E402
    HttpTransport,
    IpinfoClient,
    TransportResponse,
    load_api_key,
    validate_public_ip,
)

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
OWNER_ENV_PATH = Path(r"C:\Users\hm\PROTEUS\.env")
OWNER_AUTHORIZATION = "DIE-05B-R owner: <=30 IPinfo Lite requests at $0, no production integration"
DEFAULT_RAW_DIR = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die05br\ipinfo\raw")
RESULT_NAME = "die05br_ipinfo_results.json"
MANIFEST_NAME = "die05br_ipinfo_manifest.json"
CLASSIFICATION = "REAL_PROVIDER_EVALUATION"
SCHEMA_VERSION = "die05br-ipinfo-results-v1"
MANIFEST_SCHEMA_VERSION = "die05br-ipinfo-manifest-v1"

# Frozen from public DNS A records on 2026-11-29. These are RFC 2606
# documentation names and public, non-sensitive research infrastructure whose
# addresses are published for open measurement; no phishing target, private,
# reserved, link-local, CGNAT or metadata address is included. The exact list
# is frozen here so the run does not depend on live DNS round-robin behaviour.
FROZEN_DOMAIN_IPS: dict[str, tuple[str, ...]] = {
    "example.com": ("104.20.23.154", "172.66.147.243"),
    "example.org": ("104.20.26.136", "172.66.157.237"),
    "example.net": ("104.20.21.8", "172.66.175.59"),
    "iana.org": ("192.0.43.8",),
    "icann.org": ("192.0.43.7",),
    "wikipedia.org": ("185.15.59.224",),
    "cloudflare.com": ("104.16.132.229", "104.16.133.229"),
    "python.org": ("151.101.0.223",),
}
FROZEN_IPS: tuple[str, ...] = tuple(
    dict.fromkeys(ip for ips in FROZEN_DOMAIN_IPS.values() for ip in ips)
)
# Transparency: an initial 18-address attempt aborted after the live calls
# because of a projection field-name defect (primary_ptr vs rdns). No raw
# response from that attempt was retained. The frozen set above was reduced to
# 12 addresses so the total number of IPinfo requests stays at exactly 30.
ABORTED_ATTEMPT = {
    "requests_consumed": 18,
    "raw_retained": False,
    "reason": "InfrastructureProjection exposes rdns, not primary_ptr; defect corrected in collect_existing.",
    "data_claimed": False,
}


def sha256_json(payload: Any) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def frozen_ips() -> tuple[str, ...]:
    """Validate the frozen set; abort on any prohibited or duplicate address."""
    if not FROZEN_IPS or len(FROZEN_IPS) > 20:
        raise SystemExit("REFUSING: frozen IP set must contain 1..20 addresses")
    for ip in FROZEN_IPS:
        validate_public_ip(ip)  # raises before any network call if prohibited
    return FROZEN_IPS


def config_hashes() -> dict[str, str]:
    files = {
        "client": ROOT / "experiments" / "providers" / "ipinfo" / "client.py",
        "replay": ROOT / "experiments" / "providers" / "ipinfo" / "replay.py",
        "adapter": ROOT / "experiments" / "discovery" / "adapters" / "ipinfo.py",
        "script": Path(__file__).resolve(),
    }
    hashes = {name: sha256_file(path) for name, path in files.items()}
    hashes["frozen_ip_set"] = sha256_json({
        "domains": FROZEN_DOMAIN_IPS, "ips": FROZEN_IPS,
    })
    hashes["budget"] = sha256_json({
        "max_requests": MAX_REQUESTS_PER_RUN, "cost_usd_per_request": 0.0,
    })
    hashes["license"] = sha256_json({
        "license_ref": LICENSE_REF, "attribution": ATTRIBUTION_NOTE,
    })
    return hashes


class CapturingTransport:
    """Wrap the opt-in HTTP transport to retain raw bodies outside Git only."""

    def __init__(self, token: Any) -> None:
        self._live = HttpTransport(token=token, enable_live=True)
        self.raw: dict[str, bytes] = {}

    def request(self, request: Any) -> TransportResponse:
        response = self._live.request(request)
        self.raw[request.ip] = response.body
        return response


def collect_lite(
    ips: tuple[str, ...], raw_dir: Path
) -> tuple[list[dict[str, Any]], dict[str, bytes], dict[str, Any], list[float], str]:
    token = load_api_key(credential_path=OWNER_ENV_PATH)
    transport = CapturingTransport(token)
    client = IpinfoClient(
        token=token, transport=transport, owner_authorization=OWNER_AUTHORIZATION,
    )
    records: list[dict[str, Any]] = []
    latencies: list[float] = []
    errors: dict[str, int] = {}
    raw_dir.mkdir(parents=True, exist_ok=True)
    for ip in ips:
        try:
            result = client.fetch(ip)
        except Exception as exc:  # keep the experiment alive; classify only
            kind = type(exc).__name__
            errors[kind] = errors.get(kind, 0) + 1
            continue
        if ip in transport.raw:
            # Persist immediately: a later defect must not lose paid-for data.
            (raw_dir / f"{ip.replace(':', '_')}.json").write_bytes(transport.raw[ip])
        if result.record is not None:
            records.append(result.record.as_dict())
            latencies.append(result.metadata.latency_ms)
        else:
            kind = (result.metadata.error_kind or "UNKNOWN").upper()
            errors[kind] = errors.get(kind, 0) + 1
    report = {"client": client.safe_report(), "errors": errors}
    return records, transport.raw, report, latencies, token.fingerprint()


def reuse_raw(ips: tuple[str, ...], raw_dir: Path) -> tuple[list[dict[str, Any]], dict[str, bytes], dict[str, Any], list[float], str]:
    """Rebuild artifacts from raw responses outside Git with zero new requests."""
    from experiments.providers.ipinfo.replay import ReplayTransport

    payloads: dict[str, Any] = {}
    bodies: dict[str, bytes] = {}
    for ip in ips:
        path = raw_dir / f"{ip.replace(':', '_')}.json"
        if not path.is_file():
            continue
        body = path.read_bytes()
        bodies[ip] = body
        try:
            payloads[ip] = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
    transport = ReplayTransport(payloads)
    client = IpinfoClient(
        transport=transport, clock=lambda: 1_000_000.0,
        owner_authorization=OWNER_AUTHORIZATION,
    )
    records: list[dict[str, Any]] = []
    errors: dict[str, int] = {}
    for ip in sorted(payloads):
        result = client.fetch(ip)
        if result.record is not None:
            records.append(result.record.as_dict())
        else:
            kind = (result.metadata.error_kind or "UNKNOWN").upper()
            errors[kind] = errors.get(kind, 0) + 1
    return records, bodies, {"client": client.safe_report(), "errors": errors}, [], "not-loaded"


def collect_existing(ips: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """Use the repository's collected-only RDAP/PTR path; no IPinfo request."""
    collected_at = datetime.now(timezone.utc).isoformat()
    existing: dict[str, dict[str, Any]] = {}
    for ip in ips:
        record = lookup_ip(ip, timeout=2.0)
        projection = project_infrastructure([record], collected_at=collected_at)
        existing[ip] = {
            "asn": projection.asn,
            "asn_org": projection.asn_org,
            "country_code": projection.country_code,
            "netblock": projection.netblock,
            "primary_ptr": projection.rdns,
            "registration_outcome": projection.addresses[0].registration_outcome.value
            if projection.addresses else "NOT_ATTEMPTED",
            "ptr_outcome": projection.addresses[0].ptr_outcome.value
            if projection.addresses else "NOT_ATTEMPTED",
        }
    return existing


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 3)


def projection_defects() -> list[dict[str, str]]:
    """Reported, not modified: core/infrastructure files are outside this scope."""
    return [
        {
            "id": "IPINFO-NO-CLIENT",
            "evidence": "core/intel.py:230 emits only https://ipinfo.io/{ip} as an external lookup link; no repository module calls api.ipinfo.io.",
            "impact": "No IP attributes are collected or attributed; the link is inert UI data.",
        },
        {
            "id": "ASN-ALWAYS-NONE",
            "evidence": "core/enrichment/infrastructure.py:330 sets asn=None unconditionally; core/resolver.py:455 promotes it into DnsFacts.asn.",
            "impact": "ASN is never populated from the existing collected-only evidence path.",
        },
        {
            "id": "ASN-ORG-MISLABEL",
            "evidence": "core/enrichment/infrastructure.py:331 assigns the RDAP network registration name to asn_org; core/intel.py:386, core/ai_analyst.py:392 and core/exporters.py:334,387 present it as ASN organization.",
            "impact": "An RDAP network handle/name is presented as an ASN operator; it is not site ownership or ASN operator attribution.",
        },
        {
            "id": "COUNTRY-AS-GEO",
            "evidence": "core/resolver.py:457 copies the RDAP registration country into DnsFacts.country; exporters/AI surface it as geography.",
            "impact": "Registration country is not the physical server location; no location claim is supportable.",
        },
        {
            "id": "NO-OBSERVATION-TIME",
            "evidence": "IPinfo Lite has no observation timestamp; the adapter sets observed_at=None and failure_reasons=NO_OBSERVATION_TIME.",
            "impact": "Values cannot be promoted to current observations; only collection time is recorded.",
        },
        {
            "id": "NO-ATTRIBUTION",
            "evidence": "No repository file carries the CC BY-SA 4.0 IPinfo attribution or a license_ref for ipinfo data.",
            "impact": "Any future use requires attribution; the experimental adapter supplies license_ref=ipinfo-lite-cc-by-sa-4.0 and an explicit note.",
        },
    ]


def build_artifacts(raw_dir: Path, *, reuse: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    ips = frozen_ips()
    head = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain=v1", "-uno")
    generated_at = datetime.now(timezone.utc).isoformat()
    hashes = config_hashes()
    implementation_sha = sha256_json({"head": head, **hashes})

    if reuse:
        records, raw_bodies, run, latencies, token_fingerprint = reuse_raw(ips, raw_dir)
    else:
        records, raw_bodies, run, latencies, token_fingerprint = collect_lite(ips, raw_dir)
    existing = collect_existing(ips)

    raw_hashes: dict[str, str] = {}
    for ip in sorted(raw_bodies):
        path = raw_dir / f"{ip.replace(':', '_')}.json"
        if path.is_file():
            raw_hashes[path.name] = sha256_file(path)

    records_by_ip = {record["ip"]: record for record in records}
    per_ip: list[dict[str, Any]] = []
    comparison: list[dict[str, Any]] = []
    for ip in ips:
        record = records_by_ip.get(ip)
        if record is not None:
            per_ip.append({
                "ip_sha256": hashlib.sha256(ip.encode("utf-8")).hexdigest(),
                "asn": record["asn"],
                "as_name": record["as_name"],
                "as_domain": record["as_domain"],
                "country_code": record["country_code"],
                "country": record["country"],
                "continent_code": record["continent_code"],
                "continent": record["continent"],
                "discarded_fields": record["discarded_fields"],
                "license_ref": record["license_ref"],
                "attribution": record["attribution"],
            })
            comparison.append(adapter.compare_with_projection(record, existing[ip]))

    observations = adapter.parse_records(records)
    evidence = adapter.to_die03_evidence(observations)
    coverage = {
        key: sum(1 for r in records if r.get(key)) for key in (
            "asn", "as_name", "as_domain", "country_code", "country", "continent"
        )
    }
    existing_coverage = {
        key: sum(1 for e in existing.values() if e.get(key)) for key in (
            "asn", "asn_org", "country_code", "netblock", "primary_ptr"
        )
    }
    results: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "checkpoint": "DIE-05B-R",
        "classification": CLASSIFICATION,
        "production_equivalent": False,
        "generated_at_utc": generated_at,
        "implementation_sha": implementation_sha,
        "repo_head_sha": head,
        "dirty_tree": bool(dirty),
        "policy_versions": {
            "client": "ipinfo-experimental-v1",
            "adapter": adapter.POLICY_VERSION,
            "contracts": contracts_version(),
        },
        "purpose": "Non-production provider evaluation only; no discovery or threat verdict.",
        "license_ref": LICENSE_REF,
        "attribution": ATTRIBUTION_NOTE,
        "attribution_required": True,
        "budget": {
            "max_requests": MAX_REQUESTS_PER_RUN,
            "requests_used": run["client"]["requests_used"],
            "requests_consumed_including_aborted_attempt": (
                ABORTED_ATTEMPT["requests_consumed"] if not reuse else 0
            ) + run["client"]["requests_used"],
            "cost_usd": 0.0,
            "provider_entitlement": "IPinfo Lite: free, unlimited, CC BY-SA 4.0 with attribution",
            "cap_breached": (
                ABORTED_ATTEMPT["requests_consumed"] if not reuse else 0
            ) + run["client"]["requests_used"] > MAX_REQUESTS_PER_RUN,
            "aborted_attempt": ABORTED_ATTEMPT,
            "reused_raw_responses": reuse,
        },
        "frozen_set": {
            "domain_count": len(FROZEN_DOMAIN_IPS),
            "ip_count": len(ips),
            "all_public_and_allowed": True,
            "private_reserved_linklocal_cgnat_or_metadata_targets": 0,
            "domains": sorted(FROZEN_DOMAIN_IPS),
        },
        "coverage": {
            "ipinfo_lite": coverage,
            "existing_rdap_ptr": existing_coverage,
            "records_received": len(records),
            "targets": len(ips),
        },
        "recovered_fields": {
            "asn_where_projection_has_none": sum(
                1 for c in comparison if c["asn_recovered_by_lite"]
            ),
            "city_vpn_proxy": 0,
            "note": "Lite has no city/VPN/proxy field; no such value was inferred.",
        },
        "conflicts": {
            "asn_org_vs_rdap_network_name": sum(
                1 for c in comparison if c["asn_org_label_conflict"]
            ),
            "country_vs_rdap_registration_country": sum(
                1 for c in comparison if c["country_conflict"]
            ),
            "semantics": "Different semantics are reported, never silently reconciled.",
        },
        "latency_ms": {
            "samples": len(latencies),
            "min": min(latencies) if latencies else None,
            "median": round(statistics.median(latencies), 3) if latencies else None,
            "p95": percentile(latencies, 0.95),
            "max": max(latencies) if latencies else None,
        },
        "errors": run["errors"],
        "client_report": run["client"],
        "semantics_preserved": {
            "asn_org_not_site_owner": all(
                o.source_metadata["asn_org_is_site_owner"] is False for o in observations
            ) if observations else None,
            "country_not_physical_server_location": all(
                o.source_metadata["country_is_physical_server_location"] is False
                for o in observations
            ) if observations else None,
            "shared_asn_not_campaign": all(
                o.source_metadata["shared_asn_is_campaign"] is False for o in observations
            ) if observations else None,
            "no_observation_time_promoted": all(o.observed_at is None for o in observations),
            "no_discovery_introduction": all(
                not o.can_introduce_discovery for o in observations
            ) if observations else None,
        },
        "evidence_projection": {
            "observations": len(observations),
            "die03_evidence_records": len(evidence),
            "license_ref_present_on_all": all(
                item["license_ref"] == LICENSE_REF for item in evidence
            ) if evidence else None,
            "attribution_present_on_all": all(
                item["attribution"] == ATTRIBUTION_NOTE for item in evidence
            ) if evidence else None,
            "observation_time_supplied": False,
            "parse_stats": {
                "records_read": observations.stats.records_read,
                "records_rejected": observations.stats.records_rejected,
                "duplicates_dropped": observations.stats.duplicates_dropped,
            },
        },
        "projection_defects": projection_defects(),
        "per_ip_sanitized": per_ip,
        "limitations": [
            "No city, VPN or proxy field exists in IPinfo Lite; absence is not a negative finding.",
            "Lite has no observation timestamp; collection time is not observation time.",
            "Provider-reported ASN organization and country are labels, not ownership, campaign or physical-location claims.",
            "No empirical detection effectiveness is claimed; this is a provider/coverage evaluation only.",
            "Raw responses are stored outside Git; only sanitized derived values appear here.",
        ],
        "live_network": not reuse,
        "provider_activation": False,
        "database_access": False,
        "production_change": False,
    }

    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "artifact_version": "1",
        "checkpoint": "DIE-05B-R",
        "classification": CLASSIFICATION,
        "generated_at_utc": generated_at,
        "implementation_sha": implementation_sha,
        "repo_head_sha": head,
        "dirty_tree": bool(dirty),
        "config_hashes": hashes,
        "budget": results["budget"],
        "request_count": run["client"]["requests_used"],
        "license_ref": LICENSE_REF,
        "attribution": ATTRIBUTION_NOTE,
        "raw_data": {
            "committed": False,
            "directory": str(raw_dir),
            "outside_git": True,
            "file_count": len(raw_hashes),
            "sha256_by_file": raw_hashes,
            "contains_credential": False,
        },
        "artifacts": {
            RESULT_NAME: sha256_json(results),
        },
        "credential": {
            "key_name": "IPINFO_TOKEN",
            "source": str(OWNER_ENV_PATH),
            "other_keys_read": False,
            "value_logged_or_committed": False,
            "fingerprint": token_fingerprint,
        },
        "raw_response_count": len(raw_bodies),
        "offline_replay": {
            "available": True,
            "network": "none",
            "credential_loaded": False,
            "classification": "SYNTHETIC_CONTROLLED_REPLAY",
        },
        "commit_performed": False,
    }
    return results, manifest


def contracts_version() -> str:
    from experiments.discovery import contracts
    return contracts.POLICY_VERSION


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--output-dir", type=Path, default=ARTIFACT_DIR)
    parser.add_argument(
        "--reuse-raw", action="store_true",
        help="rebuild artifacts from raw responses outside Git with zero new requests",
    )
    args = parser.parse_args(argv)
    results, manifest = build_artifacts(args.raw_dir, reuse=args.reuse_raw)
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    result_path = output / RESULT_NAME
    manifest_path = output / MANIFEST_NAME
    result_path.write_text(json.dumps(results, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "results": str(result_path),
        "manifest": str(manifest_path),
        "classification": results["classification"],
        "requests_used": results["budget"]["requests_used"],
        "request_cap": results["budget"]["max_requests"],
        "cost_usd": results["budget"]["cost_usd"],
        "records_received": results["coverage"]["records_received"],
        "coverage": results["coverage"]["ipinfo_lite"],
        "conflicts": results["conflicts"],
        "errors": results["errors"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
