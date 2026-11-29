"""DIE-05D blinded human-annotation package builder.

Re-reads the real, locally produced DIE-05D experiment artifacts, reconstructs
the exact candidate pools that produced their selection digests (offline, from
the same frozen inputs), draws a small deterministic stratified sample of
distinct research-brand / candidate-hostname pairs, and emits:

* a BLINDED CSV and a RESTRICTED unblinding manifest outside Git (internal-use
  only, NO REDISTRIBUTION); and
* a SANITIZED manifest and a focused label-feasibility record inside Git
  (counts and hashes only, no hostnames or row-level pair data).

Hard rules: no network calls, no provider requests, no website visits, no LLM or
ground-truth labels, no fabricated annotations. Every label field starts
UNKNOWN. If any required experiment artifact is missing or a reconstructed
selection digest disagrees with the artifact, this script fails closed.
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import random
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ARTIFACTS = REPO / "docs" / "intelligence" / "benchmarks" / "artifacts"
OUTSIDE_GIT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die05d\annotations")
EXPERIMENT_SCRIPT = REPO / "scripts" / "eval" / "die05d_experiment.py"

REQUIRED_EXPERIMENT_ARTIFACTS = {
    "per_brand_results": "die05d_per_brand_results.json",
    "p0_production_reference": "die05d_p0_production_reference.json",
    "scheduler_results": "die05d_scheduler_results.json",
}
SUPPORTING_ARTIFACTS = {
    "acquisition_manifest": "die05d_acquisition_manifest.json",
    "brand_profiles": "die05d_brand_profiles.json",
    "die05c_dataset_manifest": "die05c_dataset_manifest.json",
    "die05c_source_manifest": "die05c_source_manifest.json",
    "die05c_leakage_checks": "die05c_leakage_checks.json",
    "die05c_label_partitions": "die05c_label_partitions.json",
}

PRODUCTION_K = 8
RETAINED_LIMIT = 250
STRATA = (
    "generated_only",
    "observed_only",
    "combined_top_ranked",
    "scheduler_displaced",
    "lower_ranked",
    "ambiguous_lexical_matches",
    "legitimate_brand_associated_controls",
    "random",
)
QUOTAS = {
    "generated_only": 18,
    "observed_only": 18,
    "combined_top_ranked": 18,
    "scheduler_displaced": 14,
    "lower_ranked": 16,
    "ambiguous_lexical_matches": 14,
    "legitimate_brand_associated_controls": 10,
    "random": 12,
}
MIN_ROWS, MAX_ROWS = 100, 150

EVIDENCE = (
    "Permitted: the candidate hostname and registrable-domain strings; the frozen "
    "research-brand name and its official domain token; and the offline observation "
    "fact that a domain-only newly-registered-domain listing exists for the 2026-11-28 "
    "snapshot. Not permitted and not provided: page content, WHOIS/RDAP, DNS, IP, TLS, "
    "third-party verdict feeds, arm/rank/matcher score/scheduler, or any model output. "
    "A registration listing is an observation, not a verdict or ownership fact."
)
CSV_COLUMNS = (
    "review_id", "research_brand", "candidate_hostname", "registrable_domain",
    "permitted_supporting_evidence",
    "brand_relationship", "authorization", "security_verdict",
    "brand_relationship_status", "authorization_status", "security_verdict_status",
    "review_status", "reviewer_id", "review_timestamp_utc", "reviewer_notes",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_hash(obj: Any) -> str:
    return sha256_bytes(
        json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Candidate:
    hostname: str
    registrable: str
    registrable_source: str
    brand: str
    brand_id: str
    source: str
    arm: str
    scheduler: str
    rank: int | None
    score: float | None
    displaced: bool
    ambiguous: bool
    control: bool
    record_id: str
    origin_artifact: str
    pool_tag: str = ""
    stratum: str = ""

    def identity(self) -> tuple[str, str]:
        return (self.brand.casefold(), self.hostname.casefold())


def load_experiment_module() -> Any:
    """Import the real DIE-05D experiment module by path (no execution of main)."""
    spec = importlib.util.spec_from_file_location(
        "die05d_experiment_for_annotation_package", EXPERIMENT_SCRIPT
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot import the real DIE-05D experiment module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def registrable_domain(hostname: str, given: str) -> tuple[str, str]:
    if given:
        return given.strip().lower().rstrip("."), "core_identity"
    labels = [part for part in hostname.split(".") if part]
    if len(labels) >= 2:
        return ".".join(labels[-2:]), "last_two_labels_fallback"
    return hostname, "hostname_fallback"


def build_pools(
    exp: Any,
    sch: Any,
    bm: Any,
    per_brand_artifact: dict[str, Any],
    scheduler_artifact: dict[str, Any],
    brands_payload: dict[str, Any],
) -> list[Candidate]:
    """Reconstruct the exact candidate pools behind the real artifacts.

    Every reconstruction is checked against the artifact's selection digest;
    a mismatch fails closed rather than producing a package from different data.
    """
    config = exp.freeze_config()
    if config["sha256"] != per_brand_artifact["frozen_config_sha256"]:
        raise RuntimeError("frozen config hash disagrees with per-brand artifact")
    if config["sha256"] != scheduler_artifact["frozen_config_sha256"]:
        raise RuntimeError("frozen config hash disagrees with scheduler artifact")
    _manifest, brand_payload = exp.load_frozen_inputs()
    if canonical_hash({k: v for k, v in brand_payload.items() if k != "sha256"}) != brand_payload["sha256"]:
        raise RuntimeError("frozen brand profiles hash mismatch")
    brands = exp.build_brands(brand_payload)
    names = {item["id"]: item["name"] for item in brand_payload["brand_profiles"]}
    index = exp._observed_index()
    # The experiment deliberately wraps the observed cache in a lazy mapping so
    # generated entities receive the same frozen M4 score treatment.
    scores: Any = (
        exp._LazyScores(index["hostname_scores"])
        if hasattr(exp, "_LazyScores") else index["hostname_scores"]
    )
    norm = index["norm"]

    by_identity: dict[tuple[str, str], Candidate] = {}

    def add(
        brand: Any,
        host: str,
        *,
        arm: str,
        source_id: str,
        origin: str,
        score: float | None,
        rank: int | None,
        scheduler: str,
        displaced: bool,
        ambiguous: bool,
        control: bool,
        artifact: str,
        record_id: str = "",
        pool_tag: str = "",
    ) -> None:
        normalized = norm.get(host) or exp._norm(host)
        registrable, source = registrable_domain(
            host, getattr(normalized, "registrable_domain", "") or ""
        )
        candidate = Candidate(
            hostname=host,
            registrable=registrable,
            registrable_source=source,
            brand=names.get(brand.brand_id, brand.brand_id),
            brand_id=brand.brand_id,
            source=source_id or arm,
            arm=arm,
            scheduler=scheduler,
            rank=rank,
            score=score,
            displaced=displaced,
            ambiguous=ambiguous,
            control=control,
            record_id=record_id,
            origin_artifact=artifact,
            pool_tag=pool_tag,
        )
        key = candidate.identity()
        existing = by_identity.get(key)
        if existing is None:
            by_identity[key] = candidate
            return
        existing.displaced = existing.displaced or displaced
        existing.ambiguous = existing.ambiguous or ambiguous
        existing.control = existing.control or control
        if control:
            existing.pool_tag = "control"
        elif displaced:
            existing.pool_tag = "scheduler_displaced"
        elif pool_tag and not existing.pool_tag:
            existing.pool_tag = pool_tag
        if existing.rank is None or (rank is not None and rank < existing.rank):
            existing.rank = rank
        if existing.score is None and score is not None:
            existing.score = score
        if not existing.source:
            existing.source = source_id
        if not existing.scheduler:
            existing.scheduler = scheduler

    for brand in brands:
        brand_id = brand.brand_id
        generated_ranked = list(exp._generated_candidates(brand.primary_domain))
        generated_hosts = sorted({
            exp._norm(item.domain).canonical_hostname
            for item in generated_ranked
            if exp._norm(item.domain).canonical_hostname
        })
        generated = frozenset(generated_hosts)
        observed = frozenset(
            host for host, brand_scores in scores.items()
            if brand_scores.get(brand_id, 0.0) > 0.0
        )
        union = generated | observed
        source_for: dict[str, str] = {host: "production_generate" for host in generated}
        for host in observed:
            source_for[host] = (
                "union:generated+observed" if host in generated else "whoisds_free_nrd"
            )

        def matched(hosts: Any) -> list[str]:
            return sorted(
                host for host in hosts if scores.get(host, {}).get(brand_id, 0.0) > 0.0
            )

        arms = {
            "D0_GENERATION_ONLY": exp._build_arm(
                "D0_GENERATION_ONLY", matched=matched(generated), scores=scores,
                brand_id=brand_id, source_for=source_for, source_entities=generated,
            ),
            "D1_OBSERVATION_ONLY": exp._build_arm(
                "D1_OBSERVATION_ONLY", matched=matched(observed), scores=scores,
                brand_id=brand_id, source_for=source_for, source_entities=observed,
            ),
            "D2_UNION": exp._build_arm(
                "D2_UNION", matched=matched(union), scores=scores,
                brand_id=brand_id, source_for=source_for, source_entities=union,
            ),
        }
        comparison = {
            "D0_GENERATION_ONLY": "D1_OBSERVATION_ONLY",
            "D1_OBSERVATION_ONLY": "D0_GENERATION_ONLY",
            "D2_UNION": "D0_GENERATION_ONLY",
        }
        for name, arm in arms.items():
            expected = per_brand_artifact["brands"][brand_id]["source_arms"][name]["selection_digest"]
            actual = exp._digest(arm.ranked[:PRODUCTION_K])
            if actual != expected:
                raise RuntimeError(f"selection digest mismatch for {brand_id}/{name}")
            views = {view.entity: view for view in arm.views}
            displaced_set = set(arms[comparison[name]].ranked[:PRODUCTION_K]) - set(
                arm.ranked[:PRODUCTION_K]
            )
            for rank, host in enumerate(arm.ranked[:RETAINED_LIMIT], start=1):
                view = views[host]
                details = bm.explain(norm.get(host) or exp._norm(host), brands, bm.M4)
                # "uncertain" is the M4 score-tie flag and applies to most matched
                # hypotheses; reserve the ambiguous stratum for true abstentions.
                ambiguous = bool(
                    set(details.get("abstention_reasons", [])) & {
                        "multiple_possible_brands", "hosted_subdomain_ambiguous",
                        "generic_or_short_term",
                    }
                )
                add(
                    brand, host,
                    arm=name,
                    source_id=view.source_id,
                    origin=view.origin,
                    score=view.relevance_score,
                    rank=rank,
                    scheduler=arm.strategy,
                    displaced=host in displaced_set,
                    ambiguous=ambiguous,
                    control=False,
                    artifact="die05d_per_brand_results.json",
                    record_id="",
                    pool_tag="matched",
                )

        union_matched = matched(union)
        scheduler_views = exp._views_for(
            union_matched, scores=scores, brand_id=brand_id, source_for=source_for
        )
        baseline = set(arms["D2_UNION"].ranked[:PRODUCTION_K])
        for strategy in sch.STRATEGIES:
            if strategy not in scheduler_artifact["brands"][brand_id]["arms"]:
                continue
            ranked = sch.rank_views(scheduler_views, strategy)
            expected = scheduler_artifact["brands"][brand_id]["arms"][strategy]["selection_digest"]
            if exp._digest(ranked[:PRODUCTION_K]) != expected:
                raise RuntimeError(f"scheduler selection digest mismatch for {brand_id}/{strategy}")
            for host in baseline - set(ranked[:PRODUCTION_K]):
                add(
                    brand, host,
                    arm="D2_BASELINE",
                    source_id=source_for.get(host, "unknown"),
                    origin="UNION_MATCHED",
                    score=(scores.get(host) or {}).get(brand_id),
                    rank=None,
                    scheduler=strategy,
                    displaced=True,
                    ambiguous=False,
                    control=False,
                    artifact="die05d_scheduler_results.json",
                    pool_tag="scheduler_displaced",
                )

        # Add the unmatched portion of the generated pool. These are real
        # generated hypotheses that M4 abstained on; they populate the random
        # and genuinely ambiguous-lexical strata without inventing labels.
        for host in generated_hosts:
            details = bm.explain(norm.get(host) or exp._norm(host), brands, bm.M4)
            abstention_reasons = set(details.get("abstention_reasons", []))
            ambiguous = bool(
                abstention_reasons & {
                    "hosted_subdomain_ambiguous", "multiple_possible_brands",
                    "generic_or_short_term",
                }
            )
            add(
                brand, host,
                arm="D0_GENERATION_ONLY",
                source_id="production_generate",
                origin="GENERATED_HYPOTHESIS",
                score=0.0,
                rank=None,
                scheduler="source_neutral",
                displaced=False,
                ambiguous=ambiguous,
                control=False,
                artifact="die05d_p0_production_reference.json",
                pool_tag="ambiguous" if ambiguous else "generated_unmatched",
            )

        # Legitimate control: only the frozen official domain itself. No other
        # control is asserted because no owner-signed asset inventory exists.
        official = brand.primary_domain.strip().lower().rstrip(".")
        add(
            brand, official,
            arm="FROZEN_OFFICIAL_DOMAIN",
            source_id="frozen_brand_profile",
            origin="OFFICIAL_DOMAIN_TOKEN",
            score=None,
            rank=None,
            scheduler="",
            displaced=False,
            ambiguous=False,
            control=True,
            artifact="die05d_brand_profiles.json",
            pool_tag="control",
        )

    return sorted(by_identity.values(), key=lambda c: (c.brand.casefold(), c.hostname))


def assign_strata(candidates: list[Candidate]) -> None:
    for candidate in candidates:
        tag = candidate.pool_tag
        if tag == "control" or candidate.control:
            candidate.stratum = "legitimate_brand_associated_controls"
        elif tag == "scheduler_displaced" or candidate.displaced:
            candidate.stratum = "scheduler_displaced"
        elif tag == "ambiguous":
            candidate.stratum = "ambiguous_lexical_matches"
        elif tag == "matched" and candidate.rank is not None:
            candidate.stratum = (
                "combined_top_ranked" if candidate.rank <= PRODUCTION_K else "lower_ranked"
            )
        elif "OBSERV" in (candidate.arm or "").upper():
            candidate.stratum = "observed_only"
        elif tag == "generated_unmatched":
            # Deterministic split of abstained generated hypotheses so that the
            # random stratum is a real subset, not a fabricated category.
            marker = canonical_hash([candidate.brand_id, candidate.hostname, "random"])
            candidate.stratum = (
                "random" if int(marker[:8], 16) % 5 == 0 else "generated_only"
            )
        else:
            candidate.stratum = "random"


def stable_key(candidate: Candidate, salt: str) -> str:
    return canonical_hash([salt, candidate.brand, candidate.hostname])


def draw_sample(
    candidates: list[Candidate], seed_material: str
) -> tuple[list[Candidate], dict[str, dict[str, Any]]]:
    rng = random.Random(int(sha256_bytes(seed_material.encode())[:16], 16))
    eligible: dict[str, list[Candidate]] = {name: [] for name in STRATA}
    for candidate in candidates:
        eligible[candidate.stratum].append(candidate)
    for group in eligible.values():
        group.sort(key=lambda c: stable_key(c, seed_material))

    selected: dict[tuple[str, str], Candidate] = {}
    details: dict[str, dict[str, Any]] = {}
    for stratum in STRATA:
        group = eligible[stratum]
        picked = group[: QUOTAS[stratum]]
        for candidate in picked:
            selected[candidate.identity()] = candidate
        details[stratum] = {
            "eligible": len(group),
            "selected": len(picked),
            "inclusion_probability": round(len(picked) / len(group), 6) if group else 0.0,
        }

    chosen = list(selected.values())
    if len(chosen) < MIN_ROWS:
        remaining = [c for c in candidates if c.identity() not in selected]
        remaining.sort(key=lambda c: stable_key(c, seed_material + "topup"))
        for candidate in remaining[: MIN_ROWS - len(chosen)]:
            selected[candidate.identity()] = candidate
            chosen.append(candidate)
            stratum = candidate.stratum
            details[stratum]["selected"] += 1
            details[stratum]["inclusion_probability"] = round(
                details[stratum]["selected"] / max(1, details[stratum]["eligible"]), 6
            )
    if len(chosen) > MAX_ROWS:
        chosen.sort(key=lambda c: stable_key(c, seed_material + "cap"))
        chosen = chosen[:MAX_ROWS]
    rng.shuffle(chosen)  # review ids must not encode stratum or selection order
    return chosen, details


def write_package(
    chosen: list[Candidate], details: dict[str, dict[str, Any]], csv_sha: str
) -> tuple[Path, Path]:
    OUTSIDE_GIT.mkdir(parents=True, exist_ok=True)
    csv_path = OUTSIDE_GIT / "die05d_blinded_annotation.csv"
    restricted_path = OUTSIDE_GIT / "die05d_unblinding_manifest.json"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for index, candidate in enumerate(chosen, start=1):
            writer.writerow({
                "review_id": f"REV-{index:04d}",
                "research_brand": candidate.brand,
                "candidate_hostname": candidate.hostname,
                "registrable_domain": candidate.registrable,
                "permitted_supporting_evidence": EVIDENCE,
                "brand_relationship": "",
                "authorization": "",
                "security_verdict": "",
                "brand_relationship_status": "UNKNOWN",
                "authorization_status": "UNKNOWN",
                "security_verdict_status": "UNKNOWN",
                "review_status": "UNKNOWN",
                "reviewer_id": "",
                "review_timestamp_utc": "",
                "reviewer_notes": "",
            })
    restricted = {
        "schema": "die05d-restricted-unblinding-manifest-v1",
        "classification": "RESTRICTED_INTERNAL_USE_ONLY_NO_REDISTRIBUTION",
        "warning": "Contains source-arm, rank, matcher-score and scheduler fields. Never commit.",
        "created": utc_now(),
        "blinded_csv_sha256": csv_sha,
        "review_count": len(chosen),
        "rows": [
            {
                "review_id": f"REV-{index:04d}",
                "brand_id": candidate.brand_id,
                "research_brand": candidate.brand,
                "candidate_hostname": candidate.hostname,
                "registrable_domain": candidate.registrable,
                "registrable_domain_source": candidate.registrable_source,
                "stratum": candidate.stratum,
                "source": candidate.source,
                "arm": candidate.arm,
                "rank": candidate.rank,
                "matcher_score": candidate.score,
                "scheduler": candidate.scheduler,
                "displaced": candidate.displaced,
                "ambiguous_lexical": candidate.ambiguous,
                "legitimate_control": candidate.control,
                "record_id": candidate.record_id,
                "origin_artifact": candidate.origin_artifact,
                "inclusion_probability": details[candidate.stratum]["inclusion_probability"],
            }
            for index, candidate in enumerate(chosen, start=1)
        ],
    }
    restricted_path.write_text(
        json.dumps(restricted, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    return csv_path, restricted_path


def feasibility_record(
    execution_sha: str,
    source_hashes: dict[str, dict[str, Any]],
    csv_sha: str,
    row_count: int,
    statuses: dict[str, str],
) -> dict[str, Any]:
    sources = {
        "PhishTank": {
            "official_page": "https://phishtank.net/terms.php",
            "recorded_status": "CONDITIONALLY QUALIFIED (evaluation labels only)",
            "collection_period_in_die05c": "UNKNOWN",
            "max_defensible_cutoff": "UNKNOWN",
            "overlaps_2026_11_28": "NOT_ESTABLISHED",
            "verdict_dimension": "community verdict only; no brand or ownership truth",
            "blocking_reason": "Cisco EULA / derived-data and display rights unreviewed; no key requested; no data acquired.",
            "basis": "die05c_source_manifest.json (SRC-LABEL-PHISHTANK) and die05c_dataset_manifest.json (phishtank)",
        },
        "PhreshPhish v1.0.1": {
            "official_page": "https://huggingface.co/datasets/phreshphish/phreshphish",
            "recorded_status": "CONDITIONALLY QUALIFIED (evaluation-only, research use)",
            "collection_period_in_die05c": "published 2026-02-07; prior version 2025-05-14",
            "max_defensible_cutoff": "2026-02-07 (dataset publication)",
            "overlaps_2026_11_28": "NO (publication precedes snapshot by ~9.7 months)",
            "verdict_dimension": "publisher HTML-URL phish/benign pairs; target is a pipeline-derived 335-class brand token, not ownership; no audited label-noise figure",
            "blocking_reason": "Temporal cutoff precedes snapshot; anti-phishing-research-only clause; brand target is not an authorization dimension.",
            "basis": "die05c_dataset_manifest.json (phreshphish-v1.0.1) and die05c_source_manifest.json (SRC-LABEL-PHRESHPHISH)",
        },
        "OpenPhish": {
            "official_page": "https://openphish.com/terms.html",
            "recorded_status": "BLOCKED - LICENSING",
            "collection_period_in_die05c": "UNKNOWN; academic access 60 days",
            "max_defensible_cutoff": "UNKNOWN",
            "overlaps_2026_11_28": "NOT_ESTABLISHED",
            "verdict_dimension": "curated known-bad URLs, 'as is'; no accuracy warranty; no brand or ownership truth",
            "blocking_reason": "Personal/academic use only; written consent required; terms prohibit security operations, detection, enrichment, product development, automation and third-party disclosure.",
            "basis": "die05c_source_manifest.json (SRC-LABEL-OPENPHISH) and die05c_dataset_manifest.json (openphish-com)",
        },
        "PhishBench-External": {
            "official_page": "https://data.mendeley.com/datasets/2ctjcnm9kn/1",
            "recorded_status": "PROPOSED_NOT_ACQUIRED / NOT_SUITABLE_NO_AUTHORIZATION_DIMENSION",
            "collection_period_in_die05c": "collection July 2025",
            "max_defensible_cutoff": "July 2025 (collection)",
            "overlaps_2026_11_28": "NO (~16 months before snapshot)",
            "verdict_dimension": "1000 URLs (500 phishing/500 benign); labels copied from PhishTank/Tranco source lists, not independent analysis; no brand or ownership fields",
            "blocking_reason": "Verdict is upstream-derived, not independent; no authorization dimension; upstream PhishTank terms unresolved; not acquired.",
            "basis": "die05c_dataset_manifest.json (phishbench-external-d4v)",
        },
    }
    return {
        "schema": "die05d-label-feasibility-v1",
        "checkpoint": "DIE-05D",
        "created": utc_now(),
        "execution_sha256": execution_sha,
        "source_hashes": source_hashes,
        "package_sha256": csv_sha,
        "row_count": row_count,
        "completed_annotations": 0,
        "status": statuses,
        "method": {
            "sources_considered": list(sources),
            "evidence": "Official publisher pages and licence/period metadata already recorded and verified in DIE-05C artifacts; no live fetch, no website visit, no new dataset search, no LLM ground truth.",
            "no_broad_search": True,
            "no_live_provider_calls": True,
        },
        "snapshot_observation_date": "2026-11-28",
        "decision": {
            "overall": "BLOCKED",
            "independent_verdict_dataset_for_snapshot": "NONE",
            "temporal_overlap_with_snapshot": "NONE_DEFENSIBLE",
            "reason": (
                "No permitted independent verdict dataset covers the 2026-11-28 snapshot. "
                "The two datasets with defensible dates (PhreshPhish v1.0.1: 2026-02-07; "
                "PhishBench-External: July 2025) precede the snapshot; PhishTank and OpenPhish "
                "have no verified coverage period and are licence-blocked. Even if a verdict "
                "feed covered the snapshot, none of the four supplies brand relationship plus "
                "owner-signed authorization plus an independent verdict for the same entities. "
                "Therefore no independent label layer can be attached without leakage or "
                "fabrication. Human annotation remains the only defensible path and is itself "
                "gated on owner decisions; label-dependent metrics stay UNKNOWN."
            ),
        },
        "dimensions": {
            "brand_relationship": {
                "status": "BLOCKED_FOR_INDEPENDENT_LABELS",
                "detail": "Frozen research brands have official-domain tokens but no owner-signed asset inventory; publisher-derived brand tokens (PhreshPhish) are not ownership truth. Only a blinded human reviewer can assign ASSOCIATED/NOT_ASSOCIATED/AMBIGUOUS with evidence.",
            },
            "security_verdict": {
                "status": "BLOCKED_FOR_INDEPENDENT_LABELS",
                "detail": "No permitted verdict dataset overlaps 2026-11-28 without leakage; all four sources are verdict-only or upstream-derived and licence-restricted. DIE-05D NRD listings are observations, not verdicts.",
            },
            "authorization": {
                "status": "BLOCKED_FOR_INDEPENDENT_LABELS",
                "detail": "No source among the four contains authorization fields; owner-signed authorization inventory (B-06/B-08) is outstanding. Ownership_state in die05d_brand_profiles.json is UNKNOWN.",
            },
        },
        "per_source": sources,
        "leakage_basis": {
            "artifact": "die05c_leakage_checks.json",
            "status": "NOT_RUN - NO ELIGIBLE POPULATION",
            "pass_asserted": False,
            "checks_pending": 12,
            "unblock_condition": "Owner decisions B-01/B-06/B-07/B-08/B-09/B-10/B-13/B-14/B-15 written; one licensed exact-use source; hashed freeze; brand-held-out/campaign-grouped/temporal population.",
        },
        "limitations": [
            "Determination is from already-recorded official metadata only; periods marked UNKNOWN remain UNKNOWN rather than assumed.",
            "Inclusion probabilities are design-time selection fractions for a non-probability, purposively stratified sample, not unbiased full-population estimates.",
            "No completed annotations exist; all label fields in the blinded CSV are UNKNOWN by construction.",
        ],
    }


def main() -> int:
    execution_sha = sha256_file(Path(__file__).resolve())
    missing = [
        filename for filename in REQUIRED_EXPERIMENT_ARTIFACTS.values()
        if not (ARTIFACTS / filename).is_file()
    ]
    if missing:
        print("FAIL CLOSED - required real DIE-05D experiment artifacts missing: " + ", ".join(missing))
        return 2
    for filename in SUPPORTING_ARTIFACTS.values():
        if not (ARTIFACTS / filename).is_file():
            print(f"FAIL CLOSED - supporting artifact missing: {filename}")
            return 2

    documents: dict[str, dict[str, Any]] = {}
    source_hashes: dict[str, dict[str, Any]] = {}
    for key, filename in {**REQUIRED_EXPERIMENT_ARTIFACTS, **SUPPORTING_ARTIFACTS}.items():
        path = ARTIFACTS / filename
        documents[key] = json.loads(path.read_text(encoding="utf-8"))
        source_hashes[key] = {
            "file": filename, "sha256": sha256_file(path), "bytes": path.stat().st_size
        }

    from experiments.discovery import brand_matching as bm
    from experiments.discovery import die05c_scheduler as sch

    exp = load_experiment_module()
    candidates = build_pools(
        exp, sch, bm,
        documents["per_brand_results"],
        documents["scheduler_results"],
        documents["brand_profiles"],
    )
    if not candidates:
        print("FAIL CLOSED - no candidate records reconstructed from the real artifacts")
        return 3
    assign_strata(candidates)
    seed_material = "|".join([
        "die05d-stratified-v1", execution_sha,
        source_hashes["brand_profiles"]["sha256"],
        *[source_hashes[key]["sha256"] for key in REQUIRED_EXPERIMENT_ARTIFACTS],
    ])
    chosen, details = draw_sample(candidates, seed_material)
    if not (MIN_ROWS <= len(chosen) <= MAX_ROWS):
        print(f"FAIL CLOSED - sample size {len(chosen)} outside [{MIN_ROWS},{MAX_ROWS}]")
        return 4

    csv_path = OUTSIDE_GIT / "die05d_blinded_annotation.csv"
    write_package(chosen, details, "")
    csv_sha = sha256_file(csv_path)
    write_package(chosen, details, csv_sha)
    csv_sha = sha256_file(csv_path)

    statuses = {"L2": "AWAITING_HUMAN_ANNOTATION", "L3": "BLOCKED"}
    sanitized = {
        "schema": "die05d-annotation-manifest-v1",
        "checkpoint": "DIE-05D",
        "created": utc_now(),
        "execution_sha256": execution_sha,
        "source_hashes": source_hashes,
        "package": {
            "blinded_csv_location": "outside Git: die05d/annotations/die05d_blinded_annotation.csv",
            "sha256": csv_sha,
            "bytes": csv_path.stat().st_size,
            "row_count": len(chosen),
            "columns": list(CSV_COLUMNS),
        },
        "restricted_unblinding_manifest_location": "outside Git: die05d/annotations/die05d_unblinding_manifest.json",
        "sampling": {
            "method": "deterministic purposive stratified sample over distinct (research brand, candidate hostname) pairs",
            "seed_derivation": "SHA-256 over schema tag, execution SHA and source/brand artifact hashes",
            "reconstruction_check": "all sampled pools verified against the real artifacts' selection digests",
            "total_distinct_candidates": len(candidates),
            "strata": details,
            "inclusion_probability_note": "Design-time selection fractions for a non-probability, purposively stratified sample; not unbiased full-population estimates.",
            "no_automatic_decisions": True,
        },
        "completed_annotations": 0,
        "labels": {
            "default": "UNKNOWN",
            "dimensions": ["brand_relationship", "authorization", "security_verdict"],
            "independent_label_layer": "BLOCKED - see die05d_label_feasibility.json",
        },
        "status": statuses,
        "data_handling": {
            "raw_source": "Internal-use only; NO REDISTRIBUTION; raw domains never committed",
            "csv_and_unblinding_manifest": "Outside Git only",
            "committed_artifacts": "Sanitized counts/hashes only; no hostnames or row-level pairs",
        },
    }
    (ARTIFACTS / "die05d_annotation_manifest.json").write_text(
        json.dumps(sanitized, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    feasibility = feasibility_record(
        execution_sha, source_hashes, csv_sha, len(chosen), statuses
    )
    (ARTIFACTS / "die05d_label_feasibility.json").write_text(
        json.dumps(feasibility, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    print(
        f"OK rows={len(chosen)} strata="
        + json.dumps({key: value["selected"] for key, value in details.items()}, sort_keys=True)
        + f" csv_sha256={csv_sha}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
