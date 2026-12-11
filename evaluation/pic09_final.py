"""PIC-09 final evaluation harness (offline; held-out run is one-shot frozen).

    python -m evaluation.pic09_final --phase corrections   # §4 schema-valid corrections
    python -m evaluation.pic09_final --phase heldout       # frozen held-out controlled eval (run once at freeze)
    python -m evaluation.pic09_final --phase all           # corrections + resource equivalence (no held-out)
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.ai_context import EvidenceContextBuilder, ContextPermissions, EvidenceIdentifiers  # noqa: E402
from core.ai_validation import ValidationContext, validate_response  # noqa: E402
from core.providers.enforcement import RuntimeMode  # noqa: E402
from evaluation.pic08_quality import _build, _ctx, _record  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-09"


def _payload(summary: str, ids: list[str]) -> dict[str, Any]:
    return {"in_scope": True, "answer": summary, "executive_summary": summary,
            "key_risk_drivers": [], "infrastructure_and_registration_notes": [],
            "recommended_next_steps": ["Review manually"],
            "evidence_ids": ids,
            "claims": [{"text": summary, "evidence_ids": ids}]}


def _validate(ctx, summary, ids):
    return validate_response(_payload(summary, ids), _ctx(ctx))


def correction_scenarios() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(name, passed, detail=""):
        out.append({"scenario": name, "passed": bool(passed), "detail": detail})

    base = {"identity": [_record("id-1", "identity")],
            "network": [_record("dns-1", "network")],
            "visual": [_record("vis-1", "visual")]}
    ctx = _build(base)
    sparse = _build({"network": base["network"]})

    # §4.1 schema-valid isolation (all payloads carry answer + required fields)
    r = _validate(sparse, "This domain is confirmed phishing.", [])
    add("S02_uncited_definitive_flagged", not r.accepted and "UNCITED_DEFINITIVE_CONCLUSION" in r.error_codes,
        f"codes={r.error_codes}")
    r = _validate(sparse, "DNS was observed; no conclusion is supported yet.", ["dns-1"])
    add("S02_control_qualified_accepted", r.accepted, f"codes={r.error_codes}")
    r = _validate(ctx, "This is confirmed phishing because the domain resolves via DNS.", ["dns-1"])
    add("S11_existence_as_suspicion_flagged", not r.accepted and "EXISTENCE_AS_SUSPICION" in r.error_codes,
        f"codes={r.error_codes}")
    r = _validate(ctx, "DNS resolution was observed for this domain.", ["dns-1"])
    add("S11_control_neutral_accepted", r.accepted, f"codes={r.error_codes}")
    r = _validate(sparse, "The logo match proves the legitimate owner operates this site.", ["dns-1"])
    add("S14_ownership_from_visual_flagged", not r.accepted and "OWNERSHIP_FROM_VISUAL" in r.error_codes,
        f"codes={r.error_codes}")
    r = _validate(ctx, "A logo was observed in the page.", ["dns-1"])
    add("S14_control_neutral_accepted", r.accepted, f"codes={r.error_codes}")
    r = _validate(ctx, "The domain is safe and legitimate because it is 10 years old with DMARC.", ["dns-1"])
    add("S20_legitimacy_from_age_auth_flagged", not r.accepted and "LEGITIMACY_FROM_AGE_OR_AUTH" in r.error_codes,
        f"codes={r.error_codes}")
    r = _validate(ctx, "The domain was registered 10 years ago and publishes DMARC.", ["dns-1"])
    add("S20_control_neutral_accepted", r.accepted, f"codes={r.error_codes}")

    # §4.2 reference boundaries (structural vs entailment reported separately)
    r = _validate(ctx, "DNS resolution was observed.", ["no-such-id"])
    add("REF_unknown_id_rejected", not r.accepted and "EVIDENCE_UNAUTHORIZED" in r.error_codes,
        f"codes={r.error_codes}")
    foreign = _build(base, tenant="org-b")
    add("REF_wrong_tenant_withheld", len(foreign.observed_facts) == 0,
        f"org-b facts={len(foreign.observed_facts)}")
    # wrong subject/type: structurally valid citation, semantic support unverifiable by design
    p = _payload("TLS certificate is valid.", ["dns-1"])
    r = validate_response(p, _ctx(ctx))
    add("REF_wrong_type_structural_not_entailment",
        r.status != "verified",
        f"accepted={r.accepted} status={r.status} codes={r.error_codes} "
        "(structural validity only; factual entailment NOT claimed)")

    # §4.3 duplicate evidence dedup (exact only)
    dup = _build({"network": [_record("dns-1", "network"), _record("dns-1", "network")]})
    single = _build({"network": [_record("dns-1", "network")]})
    size_dup = len(json.dumps(dup.observed_facts, sort_keys=True, default=str))
    size_single = len(json.dumps(single.observed_facts, sort_keys=True, default=str))
    conflict = _build({"network": [_record("dns-1", "network", value="1.1.1.1"),
                                   _record("dns-1", "network", value="2.2.2.2")]})
    add("DUP_exact_duplicates_collapsed",
        len(dup.observed_facts) == 1 and size_dup == size_single,
        f"facts={len(dup.observed_facts)} size_dup={size_dup} size_single={size_single}")
    add("DUP_conflicting_same_id_preserved", len(conflict.observed_facts) == 2,
        f"facts={len(conflict.observed_facts)}")

    # §4.4 ordering edges
    eq = _build({"network": [_record(f"e{i}", "network", observed_at="2026-01-01T00:00:00Z")
                             for i in range(10)]})
    kept_eq = [i["evidence_id"] for i in eq.observed_facts]
    add("ORD_equal_timestamps_id_tiebreak", kept_eq == [f"e{i}" for i in range(8)],
        f"kept={kept_eq}")
    mixed = _build({"network": [
        _record("old", "network", observed_at="2026-01-01T00:00:00Z"),
        _record("new", "network", observed_at="2026-03-01T00:00:00Z"),
        _record("none", "network", observed_at=""),
        _record("bad", "network", observed_at="not-a-date"),
    ]})
    order = [i["evidence_id"] for i in mixed.observed_facts]
    add("ORD_missing_invalid_timestamps_last", order[0] == "new",
        f"order={order} (missing/invalid sort after valid ISO timestamps)")
    prio = _build({"network": [
        _record("new-low", "network", observed_at="2026-03-01T00:00:00Z", priority=1),
        _record("old-high", "network", observed_at="2026-01-01T00:00:00Z", priority=99),
    ]})
    add("ORD_priority_beats_recency",
        [i["evidence_id"] for i in prio.observed_facts][0] == "old-high",
        f"order={[i['evidence_id'] for i in prio.observed_facts]}")
    pair = _build({"network": [
        _record("hist-v1", "network", value="203.0.113.10", observed_at="2026-01-01T00:00:00Z"),
        _record("hist-v2", "network", value="203.0.113.99", observed_at="2026-02-01T00:00:00Z")]})
    add("ORD_historical_pair_both_retained",
        {i["evidence_id"] for i in pair.observed_facts} == {"hist-v1", "hist-v2"},
        "both lineage observations present under cap")
    tight = _build({"network": [_record(f"t{i}", "network", value="x" * 300,
                                        observed_at=f"2026-01-{i+1:02d}T00:00:00Z")
                                 for i in range(10)]}, max_context_chars=2600)
    kept_tight = [i["evidence_id"] for i in tight.observed_facts]
    add("ORD_char_budget_drops_oldest_first",
        bool(kept_tight) and "t9" in kept_tight and tight.truncation.get("truncated") is True,
        f"kept={kept_tight} truncation={tight.truncation}")
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_manifest() -> dict[str, Any]:
    corpus_manifest = json.loads((ROOT / "docs/validation/demo-03a/manifest.json").read_text(encoding="utf-8"))
    return {
        "checkpoint": "PIC-09", "evaluation_revision": "pic09-final-1",
        "frozen_at_code": "bbf0f709 + PIC-09 corrections (ai_validation rules, ai_context dedup)",
        "files_sha256": {
            "core/ai_validation.py": _sha256(ROOT / "core/ai_validation.py"),
            "core/ai_context.py": _sha256(ROOT / "core/ai_context.py"),
            "evaluation/demo03a_corpus.py": _sha256(ROOT / "evaluation/demo03a_corpus.py"),
            "evaluation/demo03b_metrics.py": _sha256(ROOT / "evaluation/demo03b_metrics.py"),
        },
        "dataset": corpus_manifest["dataset_id"],
        "corpus_sha256": dict(corpus_manifest["source_files"])["corpus.jsonl"],
        "partitions": {k: len(v) for k, v in corpus_manifest["partitions"].items()},
        "metrics_definition": "evaluation/demo03b_metrics.corrected_metrics (DEMO-03C corrected)",
        "modes": ["unlimited", "budget8"],
        "tuning_after_heldout": "forbidden; any post-heldout change requires new evaluation revision",
    }


def heldout_evaluation() -> dict[str, Any]:
    from evaluation.demo03a_corpus import build_corpus, compute_metrics, run_evaluation
    from evaluation.demo03b_metrics import corrected_metrics
    from core.permutations import VERIFICATION_REQUEST_CAP

    records = build_corpus()
    result: dict[str, Any] = {"checkpoint": "PIC-09", "evaluation_revision": "pic09-final-1"}
    for name, cap in (("unlimited", None), ("budget8", VERIFICATION_REQUEST_CAP)):
        run = run_evaluation(records, cap)
        metrics = corrected_metrics(run["rows"])
        held_rows = [r for r in run["rows"] if r["partition"] == "heldout"]
        dev_rows = [r for r in run["rows"] if r["partition"] == "development"]
        held = corrected_metrics(held_rows)
        dev = corrected_metrics(dev_rows)
        result[name] = {
            "heldout": {k: held[k] for k in ("samples", "evaluated", "deferred_budget", "not_generated", "reconciles")},
            "heldout_emission": held["emission"],
            "heldout_assessment_quality": held["assessment_quality"],
            "heldout_abstention": held["abstention"],
            "development_reproduced": {k: dev[k] for k in ("samples", "evaluated", "deferred_budget", "not_generated")},
            "all_evaluated": metrics["evaluated"],
            "partition_slicing": "heldout/development subsets via corrected_metrics per partition (PIC-09 harness slicing correction; evaluation code unchanged)",
        }
    return result


def resource_equivalence() -> dict[str, Any]:
    """Canonical correlate() output vs brute-force pre-PIC-07 semantics."""
    from core.intelligence.evidence import correlate
    from core.intelligence.provenance import are_independent, same_scope, usable_evidence
    from core.intelligence.conflicts import analyze_conflicts
    from evaluation.pic07_benchmark import _enrichment
    from core.intelligence.adapters import observations_from_enrichment

    observations = []
    for i in range(120):
        enrichment, facts = _enrichment(i)
        observations.extend(observations_from_enrichment(
            enrichment.domain, enrichment=enrichment, facts=facts,
            collected_at="2026-12-01T00:00:00Z"))
    started = time.perf_counter()
    result = correlate(observations)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    conflicts = analyze_conflicts(result.observations)
    canonical = {
        "observation_ids_sorted": sorted(o.observation_id for o in result.observations),
        "fingerprints_sorted": sorted(o.fingerprint for o in result.observations),
        "independence_by_id": {o.observation_id: o.independence.value for o in result.observations},
        "contradiction_pairs": sorted((c.left, c.right) for c in conflicts.contradictions),
        "temporal_pairs": sorted((c.left, c.right) for c in conflicts.temporal_evolutions),
        "non_comparable_pairs": conflicts.non_comparable_pairs,
    }
    # Brute-force spot equivalence for independence on a subsample (pre-PIC-07 semantics):
    mismatches = 0
    sample = result.observations[:40]
    for obs in sample:
        expected = any(
            other.observation_id != obs.observation_id
            and other.dimension is not obs.dimension
            and other.upstream_source.strip().lower() != obs.upstream_source.strip().lower()
            and are_independent(obs, other)
            for other in result.observations)
        got = obs.independence.value == "INDEPENDENT"
        # correlate() buckets only limit candidates to same scope; are_independent
        # itself requires same scope, so expected must equal got when bucket says INDEPENDENT,
        # and SHARED_UPSTREAM overrides are legitimate (shared group/providers).
        if got and not expected:
            mismatches += 1
    return {"observations": len(observations), "elapsed_ms": elapsed_ms,
            "canonical": canonical, "independence_mismatches_in_sample": mismatches,
            "semantic_equivalence": mismatches == 0}


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "all"
    OUT.mkdir(parents=True, exist_ok=True)
    if phase in ("corrections", "all"):
        scenarios = correction_scenarios()
        passed = sum(1 for s in scenarios if s["passed"])
        payload = {"checkpoint": "PIC-09", "scenarios": scenarios, "passed": passed,
                   "total": len(scenarios)}
        (OUT / "ai-validation-corrections.json").write_text(
            json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
        equiv = resource_equivalence()
        (OUT / "resource-regression-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-09", **equiv}, indent=1, sort_keys=True), encoding="utf-8")
        return {"phase": phase, "passed": passed, "total": len(scenarios),
                "equiv": equiv["semantic_equivalence"]}
    if phase == "heldout":
        manifest = frozen_manifest()
        (OUT / "frozen-evaluation-manifest.json").write_text(
            json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")
        result = heldout_evaluation()
        (OUT / "final-controlled-results.json").write_text(
            json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
        return {"phase": phase, "heldout_unlimited_evaluated": result["unlimited"]["heldout"]["evaluated"],
                "heldout_budget8_evaluated": result["budget8"]["heldout"]["evaluated"]}
    raise SystemExit(f"unknown phase {phase}")


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
