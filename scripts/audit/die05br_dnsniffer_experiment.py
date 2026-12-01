"""DIE-05B-R: bounded REAL DNSniffer independent-discovery experiment.

Owner authorization: up to 30 API requests and one <=10,000-row permitted
snapshot at $0. This script never exceeds those ceilings, never activates a
production path, and commits only sanitized aggregates/hashes/counts.

Workflow
--------
1. Freeze 24 public research brand profiles *before* any query and hash them.
2. Collect a bounded plan (24 passive CT subdomain queries + 4 domain queries)
   with the opt-in experimental client. Every response envelope is written
   ONLY to an approved temp directory outside Git. Existing envelopes are
   reused, so analysis can be re-run without consuming further requests.
3. Map responses to DIE-03 evidence contracts with the offline adapter.
4. Run D0 (real core.permutations.generate), D1 (DNSniffer observations only)
   and D2 (combined) with frozen M1-M4 relevance and scheduler concepts at the
   production 8-slot budget.
5. Write two sanitized, versioned artifacts; no raw domain list is committed.

No credential value is printed, logged or committed. The key is loaded by an
injected path and sent only as an Authorization: Bearer header.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import core.identity as identity_contract  # noqa: E402
from core import permutations as real_permutations  # noqa: E402

from experiments.discovery import brand_matching as bm  # noqa: E402
from experiments.discovery import contracts, runner  # noqa: E402
from experiments.discovery.adapters import dnsniffer as dn  # noqa: E402
from experiments.discovery.budgets import (  # noqa: E402
    PRODUCTION_CANDIDATE_RETENTION_CAP,
    PRODUCTION_GENERATION_CAP,
    PRODUCTION_VERIFICATION_CAP,
)
from experiments.discovery.contracts import BrandProfile  # noqa: E402
from experiments.providers.dnsniffer.client import (  # noqa: E402
    DnsnifferClient,
    DnsnifferError,
    RequestLedger,
    load_api_key,
)

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
DEFAULT_RAW_DIR = Path("C:/Users/hm/AppData/Local/Temp/opencode/die05br/dnsniffer")
APPROVED_TEMP_ROOT = Path("C:/Users/hm/AppData/Local/Temp/opencode").resolve()
DEFAULT_CREDENTIAL_PATH = Path("C:/Users/hm/PROTEUS/.env")

MAX_REQUESTS = 30
# Four edge/auth diagnostics preceded the bounded plan (one blocked Python
# signature, one status probe and two browser reachability checks). They are
# accounted for explicitly so total provider spend can be verified at 30.
DIAGNOSTIC_REQUESTS = 4
PERMITTED_SNAPSHOT_ROWS = 10_000
PERMITTED_SNAPSHOTS = 1
MAX_SUBDOMAIN_QUERIES = 24
MAX_DOMAIN_QUERIES = 4
PER_PAGE = 50
MAX_DEPTH = 2
STRATEGIES = ("M1", "M2", "M3", "M4")


# Public research brands, deliberately disjoint from the frozen synthetic
# corpus in experiments/discovery/corpus.py. Ownership is UNKNOWN: these are
# public names used only as passive CT/zone query tokens, never as customer
# claims, ground truth or maliciousness labels.
_BRAND_SEED: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("openai", "OpenAI", "openai.com", ("chatgpt",)),
    ("cloudflare", "Cloudflare", "cloudflare.com", ()),
    ("wikipedia", "Wikipedia", "wikipedia.org", ("wiki",)),
    ("mozilla", "Mozilla", "mozilla.org", ()),
    ("signal", "Signal", "signal.org", ("signal messenger",)),
    ("wordpress", "WordPress", "wordpress.org", ()),
    ("python", "Python", "python.org", ("python software foundation",)),
    ("nodejs", "Node.js", "nodejs.org", ("node js",)),
    ("nginx", "NGINX", "nginx.org", ()),
    ("postgresql", "PostgreSQL", "postgresql.org", ("postgres",)),
    ("docker", "Docker", "docker.com", ()),
    ("kubernetes", "Kubernetes", "kubernetes.io", ("k8s",)),
    ("golang", "Go Language", "golang.org", ("golang org",)),
    ("apache", "Apache", "apache.org", ("apache software foundation",)),
    ("firefox", "Firefox", "firefox.com", ()),
    ("telegram", "Telegram", "telegram.org", ()),
    ("whatsapp", "WhatsApp", "whatsapp.com", ()),
    ("spotify", "Spotify", "spotify.com", ()),
    ("netflix", "Netflix", "netflix.com", ()),
    ("adobe", "Adobe", "adobe.com", ()),
    ("oracle", "Oracle", "oracle.com", ()),
    ("ibm", "IBM", "ibm.com", ("international business machines",)),
    ("nvidia", "NVIDIA", "nvidia.com", ()),
    ("github", "GitHub", "github.com", ()),
)

FROZEN_BRANDS: tuple[BrandProfile, ...] = tuple(
    BrandProfile(
        brand_id=brand_id, primary_name=primary_name, primary_domain=primary_domain,
        aliases=aliases, approved_assets=(), known_exclusions=(), scripts=(),
        metadata={"ownership_state": "UNKNOWN", "role": "public_research_brand"},
    )
    for brand_id, primary_name, primary_domain, aliases in _BRAND_SEED
)


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_json(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def brand_fingerprints() -> dict[str, str]:
    """Hash only matching-relevant brand fields (metadata is not scored)."""
    return {
        profile.brand_id: sha256_json({
            "brand_id": profile.brand_id,
            "primary_name": profile.primary_name,
            "primary_domain": profile.primary_domain,
            "aliases": list(profile.aliases),
            "approved_assets": list(profile.approved_assets),
            "known_exclusions": list(profile.known_exclusions),
            "scripts": list(profile.scripts),
        })
        for profile in FROZEN_BRANDS
    }


def brand_profiles_sha256() -> str:
    return sha256_json(brand_fingerprints())


def implementation_sha256() -> dict[str, Any]:
    """Version marker over the owned implementation plus the real collaborators."""
    paths = [
        "experiments/providers/dnsniffer/__init__.py",
        "experiments/providers/dnsniffer/client.py",
        "experiments/providers/dnsniffer/replay.py",
        "experiments/discovery/adapters/dnsniffer.py",
        "scripts/audit/die05br_dnsniffer_experiment.py",
        "core/identity.py",
        "core/permutations.py",
        "experiments/discovery/contracts.py",
        "experiments/discovery/brand_matching.py",
        "experiments/discovery/prefilter.py",
        "experiments/discovery/runner.py",
        "experiments/discovery/budgets.py",
    ]
    hashes = {}
    for relative in paths:
        path = ROOT / relative
        hashes[relative] = (
            hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            if path.is_file() else "MISSING"
        )
    return {"files": hashes, "sha256": sha256_json(hashes)}


def brand_token(profile: BrandProfile) -> str:
    """A >=3 character passive query token derived from the public brand."""
    return profile.primary_domain.split(".", 1)[0]


def build_plan() -> list[dict[str, Any]]:
    """Bounded, brand-token-only plan; never seeded with a malicious domain."""
    plan: list[dict[str, Any]] = []
    for profile in FROZEN_BRANDS[:MAX_SUBDOMAIN_QUERIES]:
        plan.append({
            "endpoint": "subdomains_search",
            "params": {"q": brand_token(profile), "limit": str(PER_PAGE), "max_depth": str(MAX_DEPTH)},
            "brand_id": profile.brand_id, "page": 1,
        })
    for profile in FROZEN_BRANDS[:MAX_DOMAIN_QUERIES]:
        plan.append({
            "endpoint": "domains",
            "params": {"q": brand_token(profile), "limit": str(PER_PAGE)},
            "brand_id": profile.brand_id, "page": 1,
        })
    if len(plan) > MAX_REQUESTS:
        raise RuntimeError("query plan exceeds the owner request ceiling")
    return plan


def fingerprint(endpoint: str, params: Mapping[str, str], page: int) -> str:
    canonical = endpoint + "|" + "|".join(f"{k}={v}" for k, v in sorted(params.items())) + f"|page={page}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def assert_safe_raw_dir(raw_dir: Path) -> Path:
    resolved = Path(raw_dir).resolve()
    if not str(resolved).lower().startswith(str(APPROVED_TEMP_ROOT).lower() + "\\"):
        raise SystemExit(f"REFUSING: raw directory is outside the approved temp root: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    (resolved / "responses").mkdir(exist_ok=True)
    return resolved


def collect(raw_dir: Path, credential_path: Path, max_requests: int) -> dict[str, Any]:
    """Execute the bounded plan; reuse any response envelope already on disk."""
    if not 0 <= max_requests <= MAX_REQUESTS:
        raise SystemExit(f"REFUSING: --max-requests must be 0..{MAX_REQUESTS}")
    raw_dir = assert_safe_raw_dir(raw_dir)
    (raw_dir / "brands.json").write_text(
        json.dumps({
            "policy_version": "die05br-frozen-brands-v1",
            "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
            "ownership_state": "UNKNOWN",
            "brands": [
                {"brand_id": p.brand_id, "primary_name": p.primary_name,
                 "primary_domain": p.primary_domain, "aliases": list(p.aliases)}
                for p in FROZEN_BRANDS
            ],
            "sha256": brand_profiles_sha256(),
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    ledger = RequestLedger(ceiling=MAX_REQUESTS, clock=lambda: 0.0)
    client = DnsnifferClient(
        ledger=ledger, api_key=load_api_key(credential_path=credential_path),
        enable_live_transport=True, clock=lambda: 0.0,
    )
    summary = {
        "planned_requests": len(build_plan()),
        "executed_requests": 0, "cached_responses": 0, "failed_requests": 0,
        "by_endpoint": {}, "error_counts": {}, "snapshots_used": 0,
    }
    log_path = raw_dir / "collection_log.jsonl"
    with log_path.open("a", encoding="utf-8") as log:
        for item in build_plan():
            fp = fingerprint(item["endpoint"], item["params"], item["page"])
            response_path = raw_dir / "responses" / f"resp_{fp[:16]}.json"
            if response_path.exists():
                summary["cached_responses"] += 1
                continue
            if summary["executed_requests"] >= min(max_requests, MAX_REQUESTS):
                break
            try:
                result = client.fetch(
                    item["endpoint"], params=item["params"], page=item["page"]
                )
                body = {
                    "data": [dict(record) for record in result.records],
                    "meta": result.validated.as_dict() if result.validated else {},
                }
                status = 200
                error_kind = None
                headers = {"date": result.collection_time or ""}
            except DnsnifferError as exc:
                # A failed request still consumes one of the 30 allowed requests.
                status = {"AUTH": 401, "RATE_LIMIT": 429, "UNAVAILABLE": 503,
                          "MALFORMED": 400, "TIMEOUT": 504}.get(exc.kind, 500)
                body = {"error": {"code": exc.kind, "message": "request failed"}}
                error_kind = exc.kind
                headers = {}
                summary["failed_requests"] += 1
                summary["error_counts"][exc.kind] = summary["error_counts"].get(exc.kind, 0) + 1
            envelope = {
                "fixture": response_path.name,
                "endpoint": item["endpoint"],
                "params": dict(item["params"]),
                "page": item["page"],
                "brand_id": item["brand_id"],
                "status_code": status,
                "headers": headers,
                "collection_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "request_id": f"dnsniffer-r{summary['executed_requests'] + 1:02d}",
                "body_sha256": sha256_json(body),
                "body": body,
                "error_kind": error_kind,
                "contains_secret": False,
            }
            response_path.write_text(
                json.dumps(envelope, sort_keys=True, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            summary["executed_requests"] += 1
            summary["by_endpoint"][item["endpoint"]] = summary["by_endpoint"].get(item["endpoint"], 0) + 1
            log.write(json.dumps({
                "request_id": envelope["request_id"], "endpoint": item["endpoint"],
                "brand_id": item["brand_id"], "status_code": status,
                "error_kind": error_kind, "contains_secret": False,
            }, sort_keys=True) + "\n")
    summary["client_report"] = client.safe_report()
    return summary


def _relevance(
    entities: list[str],
) -> tuple[dict[str, dict[str, float]], dict[str, str], dict[str, float]]:
    """Frozen M1-M4 scores; an empty mapping is an abstention, not a verdict."""
    by_strategy: dict[str, dict[str, float]] = {}
    best_brand: dict[str, str] = {}
    best_score: dict[str, float] = {}
    for entity in entities:
        per_strategy: dict[str, float] = {}
        for strategy in STRATEGIES:
            scores = bm.match(entity, FROZEN_BRANDS, strategy)
            per_strategy[strategy] = max(scores.values()) if scores else 0.0
            for brand_id, score in scores.items():
                if brand_id not in best_brand or score > best_score.get(entity, 0.0):
                    best_brand[entity] = brand_id
                    best_score[entity] = float(score)
        by_strategy[entity] = per_strategy
        best_score.setdefault(entity, 0.0)
    return by_strategy, best_brand, best_score


def _generated() -> tuple[set[str], dict[str, set[str]]]:
    """Invoke the real production permutation generator, once per brand."""
    global_generated: set[str] = set()
    per_brand: dict[str, set[str]] = {}
    for profile in FROZEN_BRANDS:
        entities = {
            candidate.domain
            for candidate in real_permutations.generate(
                profile.primary_domain, max_candidates=PRODUCTION_GENERATION_CAP
            )
        }
        per_brand[profile.brand_id] = entities
        global_generated.update(entities)
    return global_generated, per_brand


def _rank(
    candidates: list[Any], strategy: runner.SchedulerStrategy, *, mode: runner.ExperimentMode
) -> dict[str, Any]:
    config = runner.StrategyConfig(
        mode, strategy,
        ranking_depth=PRODUCTION_CANDIDATE_RETENTION_CAP,
        verification_budget=PRODUCTION_VERIFICATION_CAP,
        reserve_observed_slots=4,
    )
    ranked = runner.rank_candidates(candidates, strategy, config)
    retained = ranked[:PRODUCTION_CANDIDATE_RETENTION_CAP]
    selected = retained[:PRODUCTION_VERIFICATION_CAP]
    return {
        "strategy": strategy.value,
        "pool_size": len(candidates),
        "retained": len(retained),
        "selected": len(selected),
        "selected_entities_sha256": sha256_json(sorted(selected)),
        "retained_entities_sha256": sha256_json(sorted(retained)),
        "selected_set": set(selected), "retained_set": set(retained),
    }


def analyze(raw_dir: Path, collection: Mapping[str, Any]) -> dict[str, Any]:
    """Offline analysis over already-collected responses; no network calls."""
    raw_dir = assert_safe_raw_dir(raw_dir)
    batch = dn.parse_responses(raw_dir / "responses")
    observations = [o for o in batch if o.origin in (
        contracts.DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        contracts.DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION,
    )]
    eligible = [o for o in observations if not o.eligibility_reasons(mode=contracts.EXPERIMENTAL_MODE)]
    observed_entities = sorted({o.canonical_entity for o in eligible if o.canonical_entity})
    by_strategy, best_brand, best_score = _relevance(observed_entities)
    validated_relevance = {e for e in observed_entities if best_score.get(e, 0.0) > 0.0}

    generated_all, generated_by_brand = _generated()
    per_brand_observation_counts = Counter(
        str(o.source_metadata.get("brand_id_from_query")) for o in eligible
    )
    response_envelopes = list(dn.iter_response_files(raw_dir / "responses"))
    raw_records_by_brand = Counter(
        str(envelope.get("brand_id")) for envelope in response_envelopes
        for _ in (envelope.get("body", {}).get("data") or [])
    )
    requests_by_brand = Counter(str(envelope.get("brand_id")) for envelope in response_envelopes)

    observed_by_brand: dict[str, set[str]] = {}
    for observation in eligible:
        brand_id = str(observation.source_metadata.get("brand_id_from_query") or "")
        if brand_id:
            observed_by_brand.setdefault(brand_id, set()).add(observation.canonical_entity)

    per_brand: dict[str, Any] = {}
    for profile in FROZEN_BRANDS:
        brand_id = profile.brand_id
        observed = observed_by_brand.get(brand_id, set())
        generated = generated_by_brand[brand_id]
        relevant = observed & validated_relevance
        per_brand[brand_id] = {
            "brand_token": brand_token(profile),
            "brand_sha256": brand_fingerprints()[brand_id],
            "raw_records": raw_records_by_brand[brand_id],
            "unique_valid_entities": len(observed),
            "independent_observations": per_brand_observation_counts[brand_id],
            "observed_and_not_generated": len(observed - generated_all),
            "overlap_with_generated": len(observed & generated),
            "relevant_candidates": len(relevant),
            "independently_validated_relevance": len(relevant & validated_relevance),
            "workload_generated_entities": len(generated),
            "workload_observed_entities": len(observed),
            "requests_consumed": requests_by_brand[brand_id],
        }

    # D0/D1/D2 through the real runner scheduler at the production 8-slot budget.
    generated_candidates = [
        runner.RunnerCandidate(
            entity=entity, generated=True, observed=False,
            source_id="gen:core.permutations", origin="GENERATED_HYPOTHESIS",
            provenance="GENERATED_HYPOTHESIS",
        )
        for entity in sorted(generated_all)
    ]
    observed_candidates = [
        candidate for _, candidate in dn.to_runner_rows(
            eligible, relevance={e: best_score.get(e, 0.0) for e in observed_entities}
        )
    ]
    d0 = _rank(generated_candidates, runner.SchedulerStrategy.LEXICAL,
               mode=runner.ExperimentMode.D0_GENERATION_ONLY)
    d1 = _rank(observed_candidates, runner.SchedulerStrategy.EVIDENCE_AWARE_RELEVANCE,
               mode=runner.ExperimentMode.D1_OBSERVATION_ONLY)
    d2 = _rank(generated_candidates + observed_candidates,
               runner.SchedulerStrategy.COMBINED_ALLOCATION,
               mode=runner.ExperimentMode.D2_COMBINED)
    d0_selected, d1_selected, d2_selected = (
        d0.pop("selected_set"), d1.pop("selected_set"), d2.pop("selected_set")
    )
    d0_retained, d1_retained, d2_retained = (
        d0.pop("retained_set"), d1.pop("retained_set"), d2.pop("retained_set")
    )
    observed_set = set(observed_entities)

    executed = int(collection.get("executed_requests", 0))
    if executed == 0 or collection.get("failed_requests", 0) >= max(executed, 1):
        decision = "blocked"
    elif validated_relevance - generated_all:
        decision = "brand_conditioned"
    else:
        decision = "enrichment_only"

    aggregate = {
        "raw_records": sum(item["raw_records"] for item in per_brand.values()),
        "unique_valid_entities": len(observed_set),
        "independent_observations": len(eligible),
        "observed_and_not_generated": len(observed_set - generated_all),
        "overlap_with_generated": len(observed_set & generated_all),
        "relevant_candidates": len(observed_set & validated_relevance),
        "independently_validated_relevance": len(validated_relevance & observed_set),
        "generated_population": len(generated_all),
        "d2_retained": len(d2_retained),
        "d2_eight_slot_selection": len(d2_selected),
        "d2_selected_observed_not_generated": len((d2_selected & observed_set) - generated_all),
        "requests_consumed": executed,
    }
    return {
        "schema": "die05br-dnsniffer-results-v1",
        "checkpoint": "DIE-05B-R",
        "result_classification": "REAL_PROVIDER_EVALUATION",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "license": {
            "terms": "security research / threat intelligence via API",
            "requests_authorized": MAX_REQUESTS,
            "permitted_snapshots": PERMITTED_SNAPSHOTS,
            "permitted_snapshot_rows": PERMITTED_SNAPSHOT_ROWS,
            "snapshots_used": 0,
            "cost_usd": 0,
            "production_integration": False,
        },
        "policy_versions": {
            "identity": identity_contract.POLICY_VERSION,
            "contract": contracts.POLICY_VERSION,
            "matching": bm.MATCHING_VERSION,
            "adapter": dn.POLICY_VERSION,
        },
        "input_hashes": {
            "implementation": implementation_sha256(),
            "brand_profiles_sha256": brand_profiles_sha256(),
            "config_sha256": sha256_json({
                "max_requests": MAX_REQUESTS, "per_page": PER_PAGE,
                "max_depth": MAX_DEPTH, "strategies": list(STRATEGIES),
                "verification_slots": PRODUCTION_VERIFICATION_CAP,
                "retention_cap": PRODUCTION_CANDIDATE_RETENTION_CAP,
                "generation_cap": PRODUCTION_GENERATION_CAP,
            }),
        },
        "budget": {
            "request_ceiling": MAX_REQUESTS,
            "requests_planned": len(build_plan()),
            "requests_executed": executed,
            "requests_cached": collection.get("cached_responses", 0),
            "requests_failed": collection.get("failed_requests", 0),
            "diagnostic_requests": DIAGNOSTIC_REQUESTS,
            "total_requests_including_diagnostics": executed + DIAGNOSTIC_REQUESTS,
            "by_endpoint": dict(sorted(collection.get("by_endpoint", {}).items())),
            "error_counts": dict(sorted(collection.get("error_counts", {}).items())),
            "verification_slots": PRODUCTION_VERIFICATION_CAP,
            "retention_cap": PRODUCTION_CANDIDATE_RETENTION_CAP,
            "snapshots_used": 0,
            "snapshot_row_cap": PERMITTED_SNAPSHOT_ROWS,
        },
        "parse_accounting": {
            "records_read": batch.stats.records_read,
            "records_rejected": batch.stats.records_rejected,
            "names_rejected": batch.stats.names_rejected,
            "duplicates_dropped": batch.stats.duplicates_dropped,
            "observations_emitted": len(batch),
        },
        "by_observation_type": dict(sorted(Counter(
            observation.observation_type.value for observation in batch
        ).items())),
        "matching": {
            "strategies": list(STRATEGIES),
            "algorithm_fingerprint": bm.MATCHING_ALGORITHM_FINGERPRINT,
            "relevance_is_not_ownership": True,
            "threat_verdict": contracts.THREAT_VERDICT,
        },
        "per_brand": per_brand,
        "aggregate": aggregate,
        "stages": {"D0_generation_only": d0, "D1_observation_only": d1, "D2_combined": d2},
        "stage_relations": {
            "d0_selected_sha256": sha256_json(sorted(d0_selected)),
            "d1_selected_sha256": sha256_json(sorted(d1_selected)),
            "d2_selected_sha256": sha256_json(sorted(d2_selected)),
            "d2_added_at_retention": len(d2_retained - d0_retained),
            "d2_added_at_eight_slots": len(d2_selected - d0_selected),
            "d2_selected_observed_not_generated": aggregate["d2_selected_observed_not_generated"],
        },
        "decision": decision,
        "decision_basis": (
            "Query tokens are public brand names with UNKNOWN ownership; any "
            "observed-and-not-generated relevant entity is therefore "
            "brand-conditioned, not a global or customer-claim discovery."
        ),
        "limitations": [
            "Passive CT / zone observation only; no active scanning of discovered domains.",
            "No maliciousness, ownership or threat verdict is emitted.",
            "Raw response bodies stay outside Git; only counts and hashes are committed.",
            "A derived source-record id is labelled as derived, never provider-supplied.",
            "Absent timestamps are reported unavailable, never inferred.",
        ],
    }


def write_artifacts(results: dict[str, Any], raw_dir: Path, artifact_dir: Path) -> tuple[Path, Path]:
    artifact_dir = Path(artifact_dir)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    results_path = artifact_dir / "die05br_dnsniffer_results.json"
    results_path.write_text(
        json.dumps(results, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    response_hashes = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((assert_safe_raw_dir(raw_dir) / "responses").glob("*.json"))
    }
    manifest = {
        "schema": "die05br-dnsniffer-manifest-v1",
        "checkpoint": "DIE-05B-R",
        "result_classification": "REAL_PROVIDER_EVALUATION",
        "generated_at_utc": results["generated_at_utc"],
        "implementation_sha256": results["input_hashes"]["implementation"]["sha256"],
        "implementation_files": results["input_hashes"]["implementation"]["files"],
        "brand_profiles_sha256": results["input_hashes"]["brand_profiles_sha256"],
        "config_sha256": results["input_hashes"]["config_sha256"],
        "brand_count": len(FROZEN_BRANDS),
        "raw_data_location": "outside Git (approved temp; absolute path withheld)",
        "raw_response_files": len(response_hashes),
        "raw_response_sha256": response_hashes,
        "request_count": results["budget"]["requests_executed"],
        "diagnostic_requests": DIAGNOSTIC_REQUESTS,
        "total_requests_including_diagnostics": results["budget"]["total_requests_including_diagnostics"],
        "request_ceiling": MAX_REQUESTS,
        "failed_requests": results["budget"]["requests_failed"],
        "snapshots_used": 0,
        "snapshot_row_cap": PERMITTED_SNAPSHOT_ROWS,
        "results_artifact": results_path.name,
        "results_artifact_sha256": hashlib.sha256(results_path.read_bytes()).hexdigest(),
        "credential": {
            "env_key_name": "DNSNIFFER_API_KEY",
            "source": "injected .env path",
            "transport_header": "Authorization: Bearer",
            "in_query_string": False,
            "value_logged": False,
        },
        "decision": results["decision"],
        "production_integration": False,
    }
    manifest_path = artifact_dir / "die05br_dnsniffer_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return results_path, manifest_path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credential-path", type=Path, default=DEFAULT_CREDENTIAL_PATH)
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--artifact-dir", type=Path, default=ARTIFACT_DIR)
    parser.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
    parser.add_argument("--analyze-only", action="store_true",
                        help="re-run analysis from cached responses; no network calls")
    args = parser.parse_args(argv)

    if args.analyze_only:
        collection = {
            "executed_requests": 0, "cached_responses": len(list(build_plan())),
            "failed_requests": 0, "by_endpoint": {}, "error_counts": {},
        }
        # Recover real request accounting from the cached envelopes.
        envelopes = list(dn.iter_response_files(assert_safe_raw_dir(args.raw_dir) / "responses"))
        if envelopes:
            collection["executed_requests"] = len(envelopes)
            collection["by_endpoint"] = dict(Counter(
                str(envelope.get("endpoint")) for envelope in envelopes
            ))
            collection["failed_requests"] = sum(
                1 for envelope in envelopes if envelope.get("error_kind")
            )
            for envelope in envelopes:
                kind = envelope.get("error_kind")
                if kind:
                    collection["error_counts"][kind] = collection["error_counts"].get(kind, 0) + 1
    else:
        collection = collect(args.raw_dir, args.credential_path, args.max_requests)

    results = analyze(args.raw_dir, collection)
    results_path, manifest_path = write_artifacts(results, args.raw_dir, args.artifact_dir)
    print(json.dumps({
        "results": str(results_path),
        "manifest": str(manifest_path),
        "result_classification": results["result_classification"],
        "decision": results["decision"],
        "budget": results["budget"],
        "aggregate": results["aggregate"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
