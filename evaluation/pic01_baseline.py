"""PIC-01 detection-capability baseline diagnostic (offline, development only).

Reuses DEMO-03A corpus construction + production interfaces
(generate/scheduler/analyze_candidate/assess_verification). No network,
no new dependencies, no production behavior changes. Held-out records are
never profiled here: historical held-out aggregates are read from the frozen
DEMO-03C artifact for reconciliation only.

One-command reproduction:
    python -m evaluation.pic01_baseline
Writes docs/validation/pic-01/{baseline-results,pipeline-resource-profile,
assessment-error-analysis,evidence-completeness,dataset-suitability}.json
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.analysis.confidence import calculate_confidence  # noqa: E402
from core.analysis.risk import calculate_risk  # noqa: E402
from core.discovery.deduplication import deduplicate_candidates  # noqa: E402
from core.discovery.similarity import rank_candidates  # noqa: E402
from core.enrichment.models import LookupStatus  # noqa: E402
from core.intelligence.orchestrator import VerificationScheduler  # noqa: E402
from core.normalize import is_valid_domain, registrable_domain  # noqa: E402
from core.permutations import (  # noqa: E402
    TECHNIQUE_CANDIDATE_CAP, VERIFICATION_REQUEST_CAP, _base_brand, _GENERATORS, generate,
)
from core.scoring import analyze_candidate  # noqa: E402
from core.verification import assess_verification, should_emit_finding  # noqa: E402
from evaluation.demo03a_corpus import (  # noqa: E402
    build_corpus, prediction_input, LABEL_BENIGN_SIMILARITY, LABEL_LEGITIMATE,
    LABEL_SYNTHETIC_IMPERSONATION,
)
from evaluation.demo03b_metrics import corrected_metrics  # noqa: E402

CHECKPOINT = "PIC-01"
ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "validation" / "pic-01"
DIMENSIONS = (
    "registration_rdap", "dns", "ip_asn", "tls", "reputation",
    "website_behavior", "visual", "historical", "infrastructure_relationships",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_frozen_artifacts(root: Path = ROOT) -> dict[str, Any]:
    """Checksum frozen corpus/artifacts against their own manifests (read-only)."""
    manifest = json.loads((root / "docs/validation/demo-03a/manifest.json").read_text(encoding="utf-8"))
    expected_corpus = manifest["source_files"][0][1]
    corpus_path = root / "docs/validation/demo-03a/corpus.jsonl"
    actual_corpus = sha256_file(corpus_path)
    artifacts: dict[str, Any] = {}
    for rel in (
        "docs/validation/demo-03a/baseline-results.json",
        "docs/validation/demo-03b/results.json",
        "docs/validation/demo-03c/corrected-results.json",
        "docs/validation/demo-03a/manifest.json",
    ):
        p = root / rel
        artifacts[rel] = {"present": p.exists(), "sha256": sha256_file(p) if p.exists() else None}
    # DEMO-03B frozen artifact self-reports the corpus checksum it froze against.
    demo03b = json.loads((root / "docs/validation/demo-03b/results.json").read_text(encoding="utf-8"))
    return {
        "corpus_sha256_expected_from_manifest": expected_corpus,
        "corpus_sha256_actual_file": actual_corpus,
        "corpus_checksum_matches_manifest": actual_corpus == expected_corpus,
        "demo03b_frozen_corpus_sha256": demo03b.get("corpus_sha256"),
        "demo03b_corpus_checksum_matches": demo03b.get("corpus_sha256") == actual_corpus,
        "demo03b_frozen_implementation_revision": demo03b.get("frozen_implementation_revision"),
        "artifacts_sha256_recorded": artifacts,
        "note": (
            "baseline-results.json sha256 is recorded as-found; its historical "
            "content is not modified by PIC-01."
        ),
    }


def instrumented_generate(brand: str) -> tuple[list[Any], dict[str, Any]]:
    """Replicate core.permutations.generate() with stage accounting.

    Mirrors generate() exactly (validity filter -> per-technique cap ->
    deduplicate -> rank_by_similarity -> global cap 2000) while timing each
    stage. Cross-checked against generate() in tests.
    """
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    label, tld = _base_brand(brand)
    raw: list[Any] = []
    per_technique: dict[str, int] = {}
    invalid = 0
    cap_dropped = 0
    for generator in _GENERATORS:
        for candidate in generator(label, tld):
            raw.append(candidate)
            if not is_valid_domain(candidate.domain):
                invalid += 1
                continue
            used = per_technique.get(candidate.technique, 0)
            if used >= TECHNIQUE_CANDIDATE_CAP:
                cap_dropped += 1
                continue
            per_technique[candidate.technique] = used + 1
    valid_pre_dedup: list[Any] = []
    per_technique = {}
    for candidate in raw:
        if not is_valid_domain(candidate.domain):
            continue
        used = per_technique.get(candidate.technique, 0)
        if used >= TECHNIQUE_CANDIDATE_CAP:
            continue
        per_technique[candidate.technique] = used + 1
        valid_pre_dedup.append(candidate)
    timings["generation_raw_ms"] = round((time.monotonic() - t0) * 1000, 3)

    t0 = time.monotonic()
    deduped = deduplicate_candidates(valid_pre_dedup)
    timings["deduplication_ms"] = round((time.monotonic() - t0) * 1000, 3)

    t0 = time.monotonic()
    ranked = rank_candidates(deduped, brand)
    timings["ranking_ms"] = round((time.monotonic() - t0) * 1000, 3)

    candidates = ranked[:2000]
    stats = {
        "brand": brand,
        "generated_raw": len(raw),
        "invalid_dropped": invalid,
        "technique_cap_dropped": cap_dropped,
        "valid_pre_dedup": len(valid_pre_dedup),
        "unique_after_dedup": len(deduped),
        "duplicates_collapsed_in_dedup": len(valid_pre_dedup) - len(deduped),
        "after_ranking_global_cap": len(candidates),
        "truncated_by_global_cap": len(ranked) - len(candidates),
        "timings_ms": timings,
    }
    return candidates, stats


def _dimension_states(record, facts, enrichment, threat_intel, assessment) -> dict[str, str]:
    """Classify each evidence dimension for one assessed record (fixture facts)."""
    scenario = str(record.evidence.get("scenario") or "")
    timeout = scenario == "timeout"
    not_collected_scenario = scenario == "not_collected"

    def lookup_state(result) -> str:
        if result.status is LookupStatus.FOUND:
            return "available"
        if result.status is LookupStatus.NO_RECORDS:
            return "available_authoritative_negative"
        if result.status in (LookupStatus.LOOKUP_FAILED, LookupStatus.SOURCE_UNAVAILABLE):
            return "unavailable"
        return "not_collected"

    states: dict[str, str] = {}
    states["registration_rdap"] = lookup_state(enrichment.rdap)
    if facts.dns_status == "resolved":
        states["dns"] = "stale" if scenario == "stale_dns" else "available"
    elif timeout:
        states["dns"] = "unavailable"
    elif not_collected_scenario:
        states["dns"] = "not_collected"
    else:
        states["dns"] = lookup_state(enrichment.dns.a)
    states["ip_asn"] = (
        "available" if facts.asn else ("unavailable" if timeout else "not_collected")
    )
    cert_state = lookup_state(enrichment.certificates)
    if cert_state == "available" or facts.tls_issuer:
        states["tls"] = "available"
    elif timeout:
        states["tls"] = "unavailable"
    else:
        states["tls"] = cert_state
    if threat_intel and threat_intel.get("conflicting"):
        states["reputation"] = "conflicting"
    elif threat_intel and threat_intel.get("stale"):
        states["reputation"] = "stale"
    elif threat_intel and threat_intel.get("blocklists"):
        states["reputation"] = "available"
    else:
        rep = lookup_state(enrichment.reputation)
        states["reputation"] = "unavailable" if timeout and rep == "not_collected" else rep
    states["website_behavior"] = "not_collected"  # corpus supplies no inspection input
    states["visual"] = "not_collected"  # corpus supplies no visual/DNA input
    if scenario == "stale_dns":
        states["historical"] = "stale"
    elif assessment.certificate_observed:
        states["historical"] = "available_historical_certificate_only"
    elif timeout:
        states["historical"] = "unavailable"
    else:
        states["historical"] = "not_collected"
    if scenario == "shared_infra":
        states["infrastructure_relationships"] = "available_association_only_no_ownership"
    elif facts.asn:
        states["infrastructure_relationships"] = "available_association_only_no_ownership"
    elif timeout:
        states["infrastructure_relationships"] = "unavailable"
    else:
        states["infrastructure_relationships"] = "not_collected"
    return states


def profile_development(records, mode_cap: int | None) -> dict[str, Any]:
    """Profile DEVELOPMENT records only through production interfaces."""
    if any(r.partition != "development" for r in records):
        raise ValueError("PIC-01 profiling accepts development partition only; held-out is frozen")
    brands: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    totals = {
        "generated_raw": 0, "unique_after_dedup": 0, "duplicates_collapsed_in_dedup": 0,
        "evaluated": 0, "deferred_budget": 0, "not_generated": 0, "emitted": 0,
        "correct_abstentions_evaluated": 0, "unavailable_evidence_records": 0,
        "analyze_candidate_calls": 0, "assess_verification_calls": 0,
        "calculate_risk_breakdown_calls": 0, "calculate_confidence_calls": 0,
    }
    stage_ms = {"evidence_and_scoring_ms": 0.0, "verification_ms": 0.0,
                "breakdown_ms": 0.0, "scheduler_ms": 0.0}
    dimension_counts: dict[str, dict[str, int]] = {d: {} for d in DIMENSIONS}

    for brand in sorted({r.monitored_brand for r in records}):
        candidates, gen_stats = instrumented_generate(brand)
        by_domain = {c.domain.lower(): c for c in candidates}
        by_reg: dict[str, str] = {}
        for c in candidates:
            by_reg.setdefault(c.registrable.lower(), c.domain.lower())

        t0 = time.monotonic()
        scheduler = VerificationScheduler(max_requests=mode_cap)
        plan = scheduler.plan(candidates)
        planned = set(scheduler.selected_domains(plan))
        stage_ms["scheduler_ms"] += (time.monotonic() - t0) * 1000
        brands[brand] = {
            "generation": gen_stats,
            "generate_matches_production_generate": len(candidates)
            == len(generate(brand, rank_by_similarity=True)),
            "scheduler_counters": plan.counters.to_dict(),
            "planned_domains": len(planned),
        }
        for k in ("generated_raw", "unique_after_dedup", "duplicates_collapsed_in_dedup"):
            totals[k] += gen_stats[k]

        for record in [r for r in records if r.monitored_brand == brand]:
            domain = record.candidate_domain
            found = domain.lower() if domain.lower() in by_domain else by_reg.get(
                registrable_domain(domain).lower())
            base = {"sample_id": record.sample_id, "brand": brand, "domain": domain,
                    "label": record.label, "family_id": record.family_id,
                    "partition": record.partition, "scenario": record.evidence.get("scenario"),
                    "family": record.family_id}
            if found is None:
                rows.append({**base, "stage": "not_generated", "emitted": False})
                totals["not_generated"] += 1
                continue
            if found not in planned:
                rows.append({**base, "stage": "deferred_budget", "emitted": False,
                             "generated_as": found})
                totals["deferred_budget"] += 1
                for dim in DIMENSIONS:
                    dimension_counts[dim]["excluded_by_context_limits"] = (
                        dimension_counts[dim].get("excluded_by_context_limits", 0) + 1)
                continue
            candidate = by_domain[found]
            t0 = time.monotonic()
            facts, enrichment, threat_intel = prediction_input(record)
            finding = analyze_candidate(brand, candidate, facts,
                                        allowlist={brand}, threat_intel=threat_intel)
            stage_ms["evidence_and_scoring_ms"] += (time.monotonic() - t0) * 1000
            totals["analyze_candidate_calls"] += 1

            t0 = time.monotonic()
            assessment = assess_verification(brand, candidate, facts,
                                             enrichment=enrichment, threat_intel=threat_intel)
            stage_ms["verification_ms"] += (time.monotonic() - t0) * 1000
            totals["assess_verification_calls"] += 1

            t0 = time.monotonic()
            breakdown = calculate_risk(brand, candidate, facts,
                                       threat_intel=threat_intel).breakdown_by_category
            stage_ms["breakdown_ms"] += (time.monotonic() - t0) * 1000
            totals["calculate_risk_breakdown_calls"] += 1

            # Production fallback confidence path (app.py calculate_confidence
            # when no final assessment); recorded for traceability, not scored here.
            confidence = calculate_confidence(candidate, facts, None, threat_intel)
            totals["calculate_confidence_calls"] += 1

            emitted = should_emit_finding(finding is not None, assessment)
            signals = [{"key": s.key, "label": s.label, "points": s.points,
                        "evidence": s.evidence, "provenance": s.provenance}
                       for s in (finding.signals if finding else ())]
            dim_states = _dimension_states(record, facts, enrichment, threat_intel, assessment)
            for dim, state in dim_states.items():
                dimension_counts[dim][state] = dimension_counts[dim].get(state, 0) + 1
            if "unavailable" in dim_states.values():
                totals["unavailable_evidence_records"] += 1
            totals["evaluated"] += 1
            totals["emitted"] += int(emitted)
            if emitted:
                pass
            rows.append({
                **base, "stage": "emitted" if emitted else "not_emitted",
                "emitted": emitted, "generated_as": found,
                "tier": finding.tier if finding else None,
                "score": finding.score if finding else None,
                "similarity_pct": finding.similarity_pct if finding else None,
                "signals": signals, "breakdown_by_category": breakdown,
                "confidence_score": confidence.confidence_score,
                "confidence_level": confidence.confidence_level,
                "confidence_factors": confidence.corroborating_factors,
                "confidence_missing_evidence": confidence.missing_evidence,
                "eligible": assessment.eligible,
                "observation": assessment.observation.value,
                "polarity": assessment.polarity.value,
                "registration": assessment.registration.value,
                "dns_state": assessment.dns.value,
                "website_state": assessment.website.value,
                "intelligence_state": assessment.intelligence.value,
                "contradictory": assessment.contradictory,
                "certificate_observed": assessment.certificate_observed,
                "evidence_sources": list(assessment.evidence_sources),
                "assessment_reason": assessment.reason,
                "dimensions": dim_states,
                "facts_summary": {
                    "created_days_ago": facts.created_days_ago,
                    "dns_status": facts.dns_status,
                    "has_a": bool(facts.a_records), "has_mx": bool(facts.mx_records),
                    "has_spf": bool(facts.spf), "has_dmarc": bool(facts.dmarc),
                    "observed_at": facts.observed_at, "source": facts.source,
                },
                "conflicts": list(record.evidence_conflicts),
            })
    abstain_eval = [r for r in rows if r["label"] in (
        "insufficient_evidence", "similarity_without_supporting_evidence")
        and r["stage"] in ("emitted", "not_emitted")]
    totals["correct_abstentions_evaluated"] = sum(1 for r in abstain_eval if not r["emitted"])
    return {
        "mode_cap": mode_cap, "brands": brands, "rows": rows,
        "totals": totals,
        "stage_timings_ms": {k: round(v, 3) for k, v in stage_ms.items()},
        "dimension_counts": dimension_counts,
        "metrics_corrected": corrected_metrics(rows),
    }


def error_analysis(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Elevated-priority negative-class records (unlimited dev run)."""
    elevated = [r for r in rows if r["label"] in (LABEL_LEGITIMATE, LABEL_BENIGN_SIMILARITY)
                and r["stage"] == "emitted" and r.get("tier") in ("HIGH", "CRITICAL")]
    analyses = []
    for r in elevated:
        signals = r.get("signals") or []
        lexical = sum(s["points"] for s in signals if s["provenance"] in ("lexical", "heuristic", "static"))
        observed = sum(s["points"] for s in signals if s["provenance"] in ("fixture", "observed", "threat_intel"))
        breakdown = r.get("breakdown_by_category") or {}
        facts = r.get("facts_summary") or {}
        mitigating_present = bool(
            (facts.get("created_days_ago") or 0) >= 90 or facts.get("has_spf") or facts.get("has_dmarc"))
        duplicate_keys = sorted({s["key"] for s in signals if [x["key"] for x in signals].count(s["key"]) > 1})
        # Transparent classification rules (see report §7); no weights tuned to labels.
        if r.get("contradictory"):
            classification = "intended_triage_behavior_contradiction_retained_not_scored"
            rationale = ("Conflicting intelligence is retained in verification and contributes "
                         "no threat-intel points (DEMO-03 fix); elevation comes from lexical baseline.")
        elif lexical >= 55:
            classification = "intended_triage_behavior_lexical_baseline_no_mitigating_credit"
            rationale = ("Technique+similarity+lure points alone reach HIGH/CRITICAL; established "
                         "age/SPF/DMARC evidence gates eligibility but earns no mitigating points, "
                         "and live DNS/MX add risk points. Emission is candidate inclusion, not a verdict.")
        elif breakdown.get("infra", 0) >= 9 and lexical + breakdown.get("infra", 0) >= 55:
            classification = "incorrect_evidence_interpretation_existence_counted_as_risk"
            rationale = "Existence observations (A/MX) contribute positive risk points toward elevation."
        else:
            classification = "unsupported_inference_requires_followup"
            rationale = "Elevation not explained by the two measured rules above; see signals."
        analyses.append({
            "sample_id": r["sample_id"], "brand": r["brand"], "domain": r["domain"],
            "construction_label": r["label"], "scenario": r.get("scenario"),
            "tier": r.get("tier"), "score": r.get("score"),
            "confidence_score": r.get("confidence_score"),
            "confidence_level": r.get("confidence_level"),
            "confidence_factors": r.get("confidence_factors"),
            "confidence_missing_evidence": r.get("confidence_missing_evidence"),
            "polarity": r.get("polarity"), "observation": r.get("observation"),
            "eligible": r.get("eligible"), "contradictory": r.get("contradictory"),
            "breakdown_by_category": breakdown,
            "lexical_heuristic_static_points": lexical,
            "observed_fixture_threat_points": observed,
            "signals": signals,
            "duplicate_signal_keys": duplicate_keys,
            "dimensions_available": [d for d, s in (r.get("dimensions") or {}).items()
                                     if s.startswith("available")],
            "dimensions_missing_or_other": {d: s for d, s in (r.get("dimensions") or {}).items()
                                            if not s.startswith("available")},
            "mitigating_evidence_present_without_scoring_credit": mitigating_present,
            "facts_summary": facts,
            "classification": classification, "rationale": rationale,
        })
    by_class: dict[str, int] = {}
    for a in analyses:
        by_class[a["classification"]] = by_class.get(a["classification"], 0) + 1
    evaluated_neg = [r for r in rows if r["label"] in (LABEL_LEGITIMATE, LABEL_BENIGN_SIMILARITY)
                     and r["stage"] in ("emitted", "not_emitted")]
    return {
        "definitions": {
            "elevated_priority": "emitted with tier HIGH or CRITICAL (DEMO-03C corrected definition)",
            "note": "Elevated priority is investigation triage, not confirmed maliciousness.",
        },
        "evaluated_negative_total": len(evaluated_neg),
        "elevated_negative_count": len(analyses),
        "elevated_negative_rate_of_evaluated": (
            len(analyses) / len(evaluated_neg) if evaluated_neg else None),
        "classification_counts": by_class,
        "records": analyses,
    }


def dataset_suitability(root: Path = ROOT, scan_large: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {}

    def csv_inventory(rel: str, label_col: str) -> dict[str, Any]:
        path = root / rel
        entry: dict[str, Any] = {"present": path.exists(),
                                 "sha256": sha256_file(path) if path.exists() else None}
        if not path.exists():
            return entry
        with path.open(encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, [])
            entry["fields"] = header
            entry["field_count"] = len(header)
            if scan_large:
                labels: dict[str, int] = {}
                rows = malformed = 0
                idx = header.index(label_col) if label_col in header else -1
                for row in reader:
                    rows += 1
                    if len(row) != len(header):
                        malformed += 1
                    if 0 <= idx < len(row):
                        labels[row[idx]] = labels.get(row[idx], 0) + 1
                entry.update({"data_rows": rows, "malformed_rows": malformed,
                              "label_distribution": labels})
        return entry

    legit = csv_inventory("datasets/ddi01/legitphish_v2.csv", "ClassLabel")
    legit.update({
        "label_semantics": "ClassLabel 0/1 URL-level class (generic, not brand-scoped)",
        "brand_identity_available": False,
        "negative_class": "present as URL class 0, but not brand-mapped legitimate domains",
        "evidence_dimensions": ["url_lexical_features_only"],
        "license_documentation": "NOT FOUND locally under datasets/ddi01/ (no manifest); see DDI report",
        "leakage_risks": ["URL overlap with any future web-collected corpus; lexical shortcuts"],
        "suitable_tasks": ["URL lexical classifier benchmarking (not PROTEUS pipeline)"],
        "unsupported_tasks": ["brand-scoped detection", "PROTEUS precision/FPR", "evidence assessment"],
    })
    out["legitphish_v2"] = legit

    phi = csv_inventory("datasets/ddi01/phiusiil_v2.csv", "label")
    phi.update({
        "label_semantics": "label column (URL-feature dataset, not brand-scoped)",
        "brand_identity_available": False,
        "negative_class": "present as URL class, but not brand-mapped legitimate domains "
                          "(Bank/Pay/Crypto columns are category flags, not monitored-brand identity)",
        "evidence_dimensions": ["url_features", "page_features_as_columns (no archived evidence payload)"],
        "license_documentation": "NOT FOUND locally under datasets/ddi01/ (no manifest); see DDI report",
        "leakage_risks": ["duplicate URLs across splits if split naively; lexical shortcuts"],
        "suitable_tasks": ["URL/page-feature classifier benchmarking (not PROTEUS pipeline)"],
        "unsupported_tasks": ["brand-scoped detection", "PROTEUS precision/FPR", "evidence assessment"],
    })
    out["phiusiil_v2"] = phi

    phresh_path = root / "datasets/ddi02/phreshphish_test_0000.jsonl"
    phresh_manifest = {}
    mp = root / "datasets/ddi02/manifest.json"
    if mp.exists():
        phresh_manifest = json.loads(mp.read_text(encoding="utf-8"))
    entry: dict[str, Any] = {"present": phresh_path.exists(),
                             "sha256": sha256_file(phresh_path) if phresh_path.exists() else None,
                             "manifest_sha256_expected": (
                                 phresh_manifest.get("source_files", [[None, None]])[0][1]
                                 if phresh_manifest else None)}
    if phresh_path.exists():
        labels: dict[str, int] = {}
        phish_target = benign_target = 0
        targets: set[str] = set()
        domain_like = 0
        fields: set[str] = set()
        with phresh_path.open(encoding="utf-8") as handle:
            for line in handle:
                rec = json.loads(line)
                fields.update(rec.keys())
                labels[rec.get("label")] = labels.get(rec.get("label"), 0) + 1
                target = (rec.get("target") or "").strip()
                if rec.get("label") == "phish" and target:
                    phish_target += 1
                    targets.add(target)
                    if "." in target:
                        domain_like += 1
                if rec.get("label") == "benign" and target:
                    benign_target += 1
        entry.update({
            "fields": sorted(fields), "label_distribution": labels,
            "phish_with_target": phish_target, "benign_with_target": benign_target,
            "distinct_phish_targets": len(targets), "domain_like_targets": domain_like,
        })
    entry.update({
        "label_semantics": "phish/benign URL records; target is a brand NAME for phish, empty for benign",
        "brand_identity_available": "phish-target names only; no monitored-brand domain mapping, 0 benign with target",
        "negative_class": "547 benign URLs present, but 0 in brand-conditioned eligible population",
        "evidence_dimensions": ["url", "date", "lang only; html excluded; all infra dimensions UNAVAILABLE by adapter design"],
        "license_documentation": phresh_manifest.get("license"),
        "license_evidence": phresh_manifest.get("license_evidence"),
        "leakage_risks": ["same target brand/domain across records; upstream shard split only"],
        "suitable_tasks": phresh_manifest.get("supported_capabilities", []),
        "unsupported_tasks": phresh_manifest.get("unsupported_capabilities", []),
        "sha256_matches_manifest": entry.get("sha256") == entry.get("manifest_sha256_expected"),
    })
    out["phreshphish_test_0000"] = entry

    manifest03a = json.loads((root / "docs/validation/demo-03a/manifest.json").read_text(encoding="utf-8"))
    out["demo03a_controlled_corpus"] = {
        "present": True, "record_count": manifest03a["record_count"],
        "license": manifest03a["license"], "license_evidence": manifest03a["license_evidence"],
        "label_semantics": ("fixture construction classes: synthetic_impersonation / "
                            "legitimate_activity / benign_similarity / insufficient_evidence / "
                            "similarity_without_supporting_evidence"),
        "brand_identity_available": True,
        "negative_class": "legitimate_activity + benign_similarity hard negatives by construction",
        "evidence_dimensions": ["dns", "registration", "tls", "mail", "reputation_fixture_only"],
        "leakage_risks": "family-partitioned; same domain multi-record shares partition (tested)",
        "suitable_tasks": ["pipeline stage accounting", "eligibility/abstention behaviour",
                           "budget/deferral measurement", "triage-tier analysis"],
        "unsupported_tasks": ["real-world effectiveness", "confirmed maliciousness",
                              "live provider validation"],
        "partitions": {k: len(v) for k, v in manifest03a["partitions"].items()},
    }
    out["minimum_requirements_for_new_independent_corpus"] = [
        "brand-mapped records: monitored brand domain + candidate domain per record",
        "both classes brand-mapped (benign/legitimate records with target brand, not only phish)",
        "recorded evidence bundle per dimension with provenance + collection timestamp (offline replayable)",
        "label source independent of PROTEUS predictions, with documented adjudication",
        "license documented in a local manifest with redistribution terms",
        "family/domain-level partition with held-out frozen before tuning; no domain crosses partitions",
        "deduplication and near-duplicate/leakage audit between partitions",
        "negative class includes hard negatives (alt-TLD, geo/service variants, shared infra)",
        "evidence-completeness fields explicit: available / not collected / unavailable / stale / conflicting",
    ]
    return out


def main(out_dir: str | Path = OUT_DIR) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    root = ROOT
    frozen = verify_frozen_artifacts(root)
    records = build_corpus()
    dev = [r for r in records if r.partition == "development"]

    tracemalloc.start()
    t0 = time.monotonic()
    unlimited = profile_development(dev, None)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory = {"tracemalloc_peak_bytes": peak, "tracemalloc_peak_mib": round(peak / 1048576, 3),
              "tracemalloc_current_bytes_at_stop": current,
              "note": "tracemalloc overstates Python-object memory; comparative only"}
    budget8 = profile_development(dev, VERIFICATION_REQUEST_CAP)
    wall_ms = round((time.monotonic() - t0) * 1000, 1)

    corrected_frozen = json.loads(
        (root / "docs/validation/demo-03c/corrected-results.json").read_text(encoding="utf-8"))

    def dev_key_metrics(m: dict[str, Any]) -> dict[str, Any]:
        return {
            "samples": m["samples"], "evaluated": m["evaluated"],
            "deferred_budget": m["deferred_budget"], "not_generated": m["not_generated"],
            "reconciles": m["reconciles"],
            "emission": m["emission"], "assessment_quality": m["assessment_quality"],
            "abstention": m["abstention"],
        }

    reconciliation = {}
    for mode_name, reproduced, frozen_mode in (
        ("unlimited", unlimited["metrics_corrected"], corrected_frozen["modes"]["unlimited"]),
        ("budget8", budget8["metrics_corrected"], corrected_frozen["modes"]["budget8"]),
    ):
        repro_dev = dev_key_metrics(reproduced)
        frozen_dev = dev_key_metrics(frozen_mode["development"])
        # frozen DEMO-03C development aggregates use same corrected_metrics shape
        reconciliation[mode_name] = {
            "reproduced_development": repro_dev,
            "frozen_demo03c_development": frozen_dev,
            "matches_frozen_development": repro_dev == frozen_dev,
        }

    baseline = {
        "checkpoint": CHECKPOINT,
        "expenditure_usd": 0,
        "network_requests": 0,
        "partition_policy": ("development partition profiled; held-out referenced only via "
                             "frozen DEMO-03C aggregates, never tuned or profiled"),
        "frozen_verification": frozen,
        "historical_preserved_from_task_and_demo03c": {
            "unlimited_evaluated": "117/120 (all partitions, DEMO-03C corrected)",
            "budget8_evaluated": "2/120 (all partitions, DEMO-03C corrected)",
            "heldout_budget8_evaluated": "0/40 (all held-out deferred under budget-8)",
            "elevated_priority_negative_class_unlimited": "15/35",
            "source": "docs/validation/demo-03c/corrected-results.json + DEMO_03C report §1",
        },
        "development_reconciliation": reconciliation,
        "development_counts": {
            "records": len(dev),
            "unlimited": {"evaluated": unlimited["totals"]["evaluated"],
                          "emitted": unlimited["totals"]["emitted"],
                          "not_generated": unlimited["totals"]["not_generated"]},
            "budget8": {"evaluated": budget8["totals"]["evaluated"],
                        "emitted": budget8["totals"]["emitted"],
                        "deferred_budget": budget8["totals"]["deferred_budget"],
                        "not_generated": budget8["totals"]["not_generated"]},
        },
        "wall_time_ms_both_dev_modes": wall_ms,
        "memory": memory,
        "metric_definitions": corrected_metrics([])["definitions"],
    }
    (out / "baseline-results.json").write_text(
        json.dumps(baseline, indent=1, sort_keys=True), encoding="utf-8")

    resource = {
        "checkpoint": CHECKPOINT,
        "modes": {
            "unlimited": {"totals": unlimited["totals"], "brands": unlimited["brands"],
                          "stage_timings_ms": unlimited["stage_timings_ms"]},
            "budget8": {"totals": budget8["totals"], "brands": budget8["brands"],
                        "stage_timings_ms": budget8["stage_timings_ms"]},
        },
        "memory": memory,
        "repeated_computation": {
            "diagnostic_calls_unlimited_dev": {
                "analyze_candidate": unlimited["totals"]["analyze_candidate_calls"],
                "assess_verification": unlimited["totals"]["assess_verification_calls"],
                "calculate_risk_extra_for_breakdown": unlimited["totals"]["calculate_risk_breakdown_calls"],
                "calculate_confidence": unlimited["totals"]["calculate_confidence_calls"],
            },
            "production_app_py_per_planned_domain": [
                "analyze_candidate (app.py:1485)",
                "assess_verification initial (app.py:1488)",
                "assess_verification post-inspection (app.py:1555)",
                "assess_domain final -> calculate_risk again (app.py:1560)",
            ],
            "note": "Production re-assesses twice after inspection; the offline "
                    "diagnostic calls each production interface once per record "
                    "plus one explicit calculate_risk breakdown call.",
        },
        "limits_observed": {
            "GLOBAL_CANDIDATE_CAP": 2000, "TECHNIQUE_CANDIDATE_CAP": TECHNIQUE_CANDIDATE_CAP,
            "VERIFICATION_REQUEST_CAP": VERIFICATION_REQUEST_CAP,
            "DISCOVERY_CANDIDATE_CAP_in_app_py": 250,
        },
    }
    (out / "pipeline-resource-profile.json").write_text(
        json.dumps(resource, indent=1, sort_keys=True), encoding="utf-8")

    errors = error_analysis(unlimited["rows"])
    (out / "assessment-error-analysis.json").write_text(
        json.dumps(errors, indent=1, sort_keys=True), encoding="utf-8")

    completeness = {
        "checkpoint": CHECKPOINT,
        "partition": "development",
        "dimensions": DIMENSIONS,
        "unlimited_dev_counts": unlimited["dimension_counts"],
        "budget8_dev_counts": budget8["dimension_counts"],
        "denominator_note": ("unlimited counts sum to evaluated dev records per dimension; "
                             "not-generated records carry no dimension state; budget8 "
                             "deferred records are counted as excluded_by_context_limits"),
        "dev_records_total": len(dev),
        "unlimited_evaluated": unlimited["totals"]["evaluated"],
        "budget8_evaluated": budget8["totals"]["evaluated"],
        "budget8_deferred": budget8["totals"]["deferred_budget"],
        "unlimited_not_generated": unlimited["totals"]["not_generated"],
        "provider_readiness_note": (
            "See DEMO-03C report §2 matrix: credential presence / mocked contract "
            "tests are not live validation; WhoisJSON/IPinfo previously live "
            "validated in PDEI-01 (historical), all others offline-contract or "
            "blocked. PIC-01 made no external requests."),
    }
    (out / "evidence-completeness.json").write_text(
        json.dumps(completeness, indent=1, sort_keys=True), encoding="utf-8")

    suitability = dataset_suitability(root, scan_large=True)
    (out / "dataset-suitability.json").write_text(
        json.dumps(suitability, indent=1, sort_keys=True), encoding="utf-8")

    errors["_unlimited_rows_for_tests_removed"] = True
    del errors["_unlimited_rows_for_tests_removed"]
    return {"baseline": baseline, "resource_totals_unlimited": unlimited["totals"],
            "resource_totals_budget8": budget8["totals"],
            "elevated_negatives_dev": errors["elevated_negative_count"],
            "matches_frozen": {k: v["matches_frozen_development"]
                               for k, v in reconciliation.items()}}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
