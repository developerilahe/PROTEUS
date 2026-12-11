"""PIC-02 evidence-interpretation ablations, before/after evaluation, invariants.

Offline, development partition only (held-out never accessed). Reuses PIC-01
profiling (production generate/scheduler/analyze/assess interfaces).

Phases:
  python -m evaluation.pic02_assessment --phase before   # baseline + ablations (pre-fix)
  python -m evaluation.pic02_assessment --phase after    # after + differences + invariants
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.permutations import generate  # noqa: E402
from core.scoring import _tier  # noqa: E402
from core.normalize import registrable_domain  # noqa: E402
from core.models import Candidate, DnsFacts  # noqa: E402
from core.scoring import analyze_candidate  # noqa: E402
from core.verification import assess_verification, should_emit_finding  # noqa: E402
from evaluation.demo03a_corpus import build_corpus, prediction_input  # noqa: E402
from evaluation.pic01_baseline import profile_development  # noqa: E402
from evaluation.demo03b_metrics import corrected_metrics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-02"
BRAND = "acmecorp.com"


def _dev_records():
    return [r for r in build_corpus() if r.partition == "development"]


def _candidates_by_brand() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for brand in sorted({r.monitored_brand for r in _dev_records()}):
        candidates = generate(brand, rank_by_similarity=True)
        by_domain = {c.domain.lower(): c for c in candidates}
        by_reg: dict[str, str] = {}
        for c in candidates:
            by_reg.setdefault(c.registrable.lower(), c.domain.lower())
        out[brand] = {"by_domain": by_domain, "by_reg": by_reg}
    return out


def _locate(brand_maps, brand, domain):
    m = brand_maps[brand]
    found = domain.lower() if domain.lower() in m["by_domain"] else m["by_reg"].get(
        registrable_domain(domain).lower())
    return m["by_domain"].get(found) if found else None


def dev_run_summary(cap: int | None) -> dict[str, Any]:
    """PIC-01 profile of the development partition at the given budget cap."""
    result = profile_development(_dev_records(), cap)
    metrics = result["metrics_corrected"]
    return {
        "cap": cap, "totals": result["totals"],
        "metrics": metrics,
        "priority_by_label": {
            label: metrics["by_label"][label]["tier_distribution_emitted"]
            for label in metrics["by_label"]},
        "rows": result["rows"],
    }


def _summarize(summary: dict[str, Any]) -> dict[str, Any]:
    m = summary["metrics"]
    rows = summary["rows"]
    conf = {}
    for r in rows:
        if r["stage"] in ("emitted", "not_emitted"):
            key = f"{r['label']}|{r.get('confidence_level')}"
            conf[key] = conf.get(key, 0) + 1
    return {
        "cap": summary["cap"],
        "evaluated": m["evaluated"], "deferred_budget": m["deferred_budget"],
        "not_generated": m["not_generated"], "samples": m["samples"],
        "reconciles": m["reconciles"],
        "emission": m["emission"], "assessment_quality": m["assessment_quality"],
        "abstention": m["abstention"],
        "priority_tier_distribution_emitted_by_label": summary["priority_by_label"],
        "confidence_level_counts_by_label": conf,
    }


def ablations() -> dict[str, Any]:
    """One-interpretation-at-a-time signal ablations on evaluated dev rows.

    Scoring is additive over capped signal lists, so removing a signal's
    points is exact (tier recomputed with production _tier). Observations
    themselves are untouched: facts/verification states do not change.
    """
    rows = profile_development(_dev_records(), None)["rows"]
    brand_maps = _candidates_by_brand()
    records = {r.sample_id: r for r in _dev_records()}
    variants = {
        "A0_baseline": (),
        "A1_no_a_record_points": ("a_record",),
        "A2_no_mx_present_points": ("mx_present",),
        "A3_no_existence_points": ("a_record", "mx_present"),  # PIC-02 implemented fix
        "A4_no_fresh_domain_points": ("fresh_domain",),  # research only, NOT implemented
        "A5_no_risky_tld_points": ("risky_tld",),        # research only, NOT implemented
    }
    out: dict[str, Any] = {"variants": {}, "per_record": []}
    evaluated = [r for r in rows if r["stage"] in ("emitted", "not_emitted")]
    base_scores = {r["sample_id"]: (r.get("score") or 0) for r in evaluated}
    for name, drop in variants.items():
        changed_tier = changed_emission = 0
        neg_elevated = pos_elevated = 0
        tier_dist: dict[str, int] = {}
        for r in evaluated:
            signals = r.get("signals") or []
            removed = sum(s["points"] for s in signals if s["key"] in drop)
            score = (r.get("score") or 0) - removed
            record = records[r["sample_id"]]
            candidate = _locate(brand_maps, r["brand"], r["domain"])
            facts, _, _ = prediction_input(record)
            tier = _tier(score, facts, candidate) if signals else None
            tier_dist[tier] = tier_dist.get(tier, 0) + 1
            if r.get("tier") is not None and tier != r.get("tier"):
                changed_tier += 1
            if tier in ("HIGH", "CRITICAL"):
                if r["label"] in ("legitimate_activity", "benign_similarity"):
                    neg_elevated += 1
                elif r["label"] == "synthetic_impersonation":
                    pos_elevated += 1
        out["variants"][name] = {
            "dropped_signal_keys": list(drop),
            "records_with_tier_change_vs_baseline": changed_tier if name != "A0_baseline" else 0,
            "elevated_negatives": neg_elevated,
            "elevated_positives": pos_elevated,
            "tier_distribution_evaluated": tier_dist,
        }
    for r in evaluated:
        signals = r.get("signals") or []
        entry = {"sample_id": r["sample_id"], "label": r["label"], "domain": r["domain"],
                 "baseline_score": r.get("score"), "baseline_tier": r.get("tier")}
        for name, drop in variants.items():
            if name == "A0_baseline":
                continue
            removed = sum(s["points"] for s in signals if s["key"] in drop)
            entry[name] = {"score": (r.get("score") or 0) - removed,
                           "points_removed": removed}
        out["per_record"].append(entry)
    out["note"] = (
        "Ablations isolate causal contribution of each interpretation; they are not "
        "label-optimized. A3 (existence points) is the only variant implemented in "
        "PIC-02 because A/MX existence has no concern-supporting semantics. A4/A5 are "
        "documented research hypotheses (age/TLD context) left unchanged.")
    out["baseline_score_sum"] = sum(base_scores.values())
    return out


def _candidate(domain: str = "acmec0rp.com", weight: int = 70,
               technique: str = "character_substitution", rule: str = "digit_for_letter") -> Candidate:
    return Candidate(domain=domain, ascii_form=domain, registrable=domain,
                     family="substitution", rule=rule, technique=technique,
                     importance="High", weight=weight)


def _assess(candidate, facts, threat_intel=None, enrichment=None):
    finding = analyze_candidate(BRAND, candidate, facts, allowlist={BRAND},
                                threat_intel=threat_intel)
    assessment = assess_verification(BRAND, candidate, facts, enrichment=enrichment,
                                     threat_intel=threat_intel)
    return finding, assessment, should_emit_finding(finding is not None, assessment)


def invariant_checks() -> dict[str, Any]:
    """Executable semantic checks (§7/§9). Each returns passed/detail."""
    checks: dict[str, Any] = {}

    def record(name, passed, detail):
        checks[name] = {"passed": bool(passed), "detail": detail}

    live = DnsFacts(a_records=("203.0.113.21",), mx_records=("mail.acmec0rp.com",),
                    ns_records=("ns1.example",), created_days_ago=2500,
                    registrar="Example Registrar", asn="AS65001",
                    asn_org="Example Hosting", country="US", tls_issuer="Example CA",
                    tls_subject="acmec0rp.com", tls_sans=("acmec0rp.com",),
                    source="LIVE PUBLIC", dns_status="resolved", spf="v=spf1 -all",
                    dmarc="v=DMARC1; p=reject")
    cand = _candidate()
    f_live, a_live, emit_live = _assess(cand, live)
    f_none, a_none, emit_none = _assess(cand, None)
    # 1. Existence alone does not establish suspicion: removing A/MX records
    #    (same everything else) must not change score/tier.
    no_records = DnsFacts(mx_records=(), a_records=(), ns_records=live.ns_records,
                          created_days_ago=2500, registrar=live.registrar,
                          source="LIVE PUBLIC", dns_status="unknown", spf=live.spf,
                          dmarc=live.dmarc)
    f_norec, _, _ = _assess(cand, no_records)
    record("existence_alone_no_suspicion",
           f_live is not None and f_norec is not None and f_live.score == f_norec.score
           and f_live.tier == f_norec.tier,
           f"score with A/MX={f_live.score if f_live else None}, without={f_norec.score if f_norec else None}; "
           "existence signals carry 0 points")
    sig_keys = {s.key: s.points for s in (f_live.signals if f_live else ())}
    record("existence_observations_preserved_zero_points",
           sig_keys.get("a_record") == 0 and sig_keys.get("mx_present") == 0
           and live.a_records and f_live is not None and f_live.facts.a_records == live.a_records,
           f"a_record/mx_present points={sig_keys.get('a_record')}/{sig_keys.get('mx_present')}, facts retained")
    # 2. Missing infrastructure is not safety: no facts still yields heuristic
    #    finding signals and ineligible (not 'safe') verification.
    record("missing_infrastructure_not_safety",
           f_none is not None and not a_none.eligible and a_none.observation.value == "GENERATED_ONLY",
           "no-facts candidate is GENERATED_ONLY/ineligible, never a safety verdict")
    # 3/4/5. SPF/DMARC, age, certificate do not establish legitimacy: an old,
    # authenticated, certificated domain scores >= same domain minus those
    # facts except concern signals actually removed (spf/dmarc absent points).
    young_noauth = DnsFacts(a_records=live.a_records, mx_records=live.mx_records,
                            created_days_ago=3, source="LIVE PUBLIC", dns_status="resolved")
    f_young, _, _ = _assess(cand, young_noauth)
    record("age_spf_dmarc_do_not_establish_legitimacy",
           f_live is not None and f_young is not None and f_live.score <= f_young.score
           and all(s.points >= 0 for s in f_live.signals),
           f"established+authenticated score={f_live.score}, fresh+unauthenticated={f_young.score}; "
           "no negative/safety points are ever awarded")
    # 6. Shared infrastructure != common ownership: relationship surface is
    #    exercised in existing suites; here: same ASN facts alone add no
    #    ownership signal / no points difference.
    shared = DnsFacts(a_records=live.a_records, mx_records=live.mx_records,
                      created_days_ago=2500, asn="AS65001", asn_org="Example Hosting",
                      source="LIVE PUBLIC", dns_status="resolved", spf=live.spf, dmarc=live.dmarc)
    f_shared, _, _ = _assess(cand, shared)
    record("shared_infrastructure_not_ownership",
           f_shared is not None and f_live is not None and f_shared.score == f_live.score
           and not any("owner" in s.key for s in f_shared.signals),
           "identical ASN/org facts add no ownership inference or points")
    # 7/8/9. Conflicting, stale, duplicate threat intel.
    conflict = {"conflicting": True, "blocklists": ["feed-a"], "source": "feed-a",
                "checked_at": "2026-12-01T00:00:00Z"}
    f_conf, a_conf, _ = _assess(cand, live, threat_intel=conflict)
    record("conflicting_visible_no_corroboration",
           a_conf.contradictory and a_conf.intelligence.value == "CONFLICTING"
           and not any(s.provenance == "threat_intel" for s in (f_conf.signals if f_conf else ())),
           "conflict retained in verification, contributes no threat-intel points")
    stale = {"stale": True, "blocklists": ["feed-a"], "source": "feed-a",
             "checked_at": "2026-01-01T00:00:00Z"}
    f_stale, a_stale, _ = _assess(cand, live, threat_intel=stale)
    record("stale_not_fresh",
           not any(s.key == "blocklist_confirmed_hit" for s in (f_stale.signals if f_stale else ())),
           "stale blocklist hit contributes no points")
    dup = {"blocklists": ["feed-a", "feed-a"], "source": "feed-a",
           "checked_at": "2026-12-01T00:00:00Z"}
    f_dup, _, _ = _assess(cand, live, threat_intel=dup)
    hits = [s for s in (f_dup.signals if f_dup else ()) if s.key == "blocklist_confirmed_hit"]
    record("duplicate_no_double_corroboration",
           len(hits) == 1, f"duplicate blocklist entries yield {len(hits)} hit signal(s)")
    # 10. Synthetic cannot become live: fixture provenance preserved.
    fixture_facts = DnsFacts(a_records=("203.0.113.21",), source="CONTROLLED FIXTURE",
                             dns_status="resolved", created_days_ago=2500)
    f_fix, a_fix, _ = _assess(cand, fixture_facts)
    record("synthetic_not_live",
           a_fix.provenance == "fixture"
           and all(s.provenance != "observed" for s in (f_fix.signals if f_fix else ())
                   if s.key in ("a_record", "mx_present", "fresh_domain")),
           f"verification provenance={a_fix.provenance}")
    # 11. AI interpretations are never observed facts: no AI path feeds
    #     scoring inputs in this codebase path; threat_intel/breakdown keys
    #     contain no 'ai' provenance source.
    record("ai_not_observed_fact",
           f_live is not None and all("ai" not in s.provenance.lower() for s in f_live.signals),
           "signal provenances are lexical/heuristic/static/fixture/observed/threat_intel only")
    # 12. Missing evidence gets no fabricated values.
    record("missing_evidence_no_fabrication",
           f_none is not None and f_none.facts is None
           and a_none.registration.value == "UNKNOWN" and a_none.dns.value == "UNKNOWN",
           "absent facts stay None/UNKNOWN end-to-end")
    # §9 controlled counterexamples
    # Established infra + contradictory observations (conflict above) must
    # remain emitted-by-eligibility visible but not threat-scored.
    record("counterexample_established_plus_contradiction",
           a_conf.contradictory and f_conf is not None,
           "established domain with conflicting intel: contradiction visible, no intel points")
    # Email auth present alongside independently recorded concern (blocklist):
    # auth gives no offset, blocklist still scores.
    hit = {"blocklists": ["feed-a"], "source": "feed-a", "checked_at": "2026-12-01T00:00:00Z"}
    f_hit, _, _ = _assess(cand, live, threat_intel=hit)
    f_hit_noauth_facts = DnsFacts(a_records=live.a_records, mx_records=live.mx_records,
                                  created_days_ago=2500, source="LIVE PUBLIC",
                                  dns_status="resolved")
    f_hit2, _, _ = _assess(cand, f_hit_noauth_facts, threat_intel=hit)
    record("counterexample_auth_present_concern_still_scores",
           f_hit is not None and f_hit2 is not None and f_hit2.score >= f_hit.score
           and any(s.key == "blocklist_confirmed_hit" for s in f_hit.signals),
           f"with SPF/DMARC={f_hit.score}, without={f_hit2.score}; blocklist scores either way, auth awards nothing")
    # Recently registered without bearing concern signals beyond age context:
    # low-weight candidate + fresh facts must stay below HIGH.
    weak = _candidate(domain="acme-repl0cement.com", weight=20, technique="character_omission",
                      rule="drop_char")
    fresh = DnsFacts(created_days_ago=2, source="LIVE PUBLIC", dns_status="unknown")
    f_fresh, _, _ = _assess(weak, fresh)
    record("counterexample_fresh_without_concern_not_elevated",
           f_fresh is not None and f_fresh.tier in ("LOW", "WATCH"),
           f"fresh low-pattern candidate tier={f_fresh.tier if f_fresh else None} score={f_fresh.score if f_fresh else None}")
    # Ordinary infra, insufficient behavioral evidence: live facts, no
    # inspection/intel -> branding/form/redirect categories contribute 0.
    from core.analysis.risk import calculate_risk
    risk = calculate_risk(BRAND, cand, live)
    record("counterexample_ordinary_infra_no_behavioral_categories",
           risk.breakdown_by_category["branding"] == 0
           and risk.breakdown_by_category["credential_form"] == 0
           and risk.breakdown_by_category["redirect"] == 0
           and risk.breakdown_by_category["threat_intel"] == 0,
           "unobserved categories contribute zero, not inferred values")
    # Missing + stale observations together (timeout facts): inconclusive.
    timeout_facts = DnsFacts(dns_status="timeout", source="LIVE PUBLIC")
    f_to, a_to, emit_to = _assess(cand, timeout_facts,
                                  threat_intel={"stale": True, "blocklists": ["feed-a"],
                                                "source": "feed-a"})
    record("counterexample_missing_and_stale_inconclusive",
           a_to.observation.value == "HISTORICAL_OBSERVATION"
           and a_to.polarity.value != "POSITIVE"
           and not any(s.provenance == "threat_intel" for s in (f_to.signals if f_to else ())),
           "timeout + stale intel: stale treated as HISTORICAL (never fresh/current, "
           "no points); historical eligibility is pre-existing CP9.1B semantics, unchanged")

    passed = sum(1 for v in checks.values() if v["passed"])
    return {"total": len(checks), "passed": passed, "all_passed": passed == len(checks),
            "checks": checks}


def differences(before_rows, after_rows) -> dict[str, Any]:
    after = {r["sample_id"]: r for r in after_rows}
    diffs = []
    for b in before_rows:
        a = after.get(b["sample_id"])
        if a is None:
            continue
        if (b.get("score"), b.get("tier"), b.get("emitted"), b.get("stage")) != (
                a.get("score"), a.get("tier"), a.get("emitted"), a.get("stage")):
            diffs.append({
                "sample_id": b["sample_id"], "label": b["label"], "domain": b["domain"],
                "stage_before": b.get("stage"), "stage_after": a.get("stage"),
                "score_before": b.get("score"), "score_after": a.get("score"),
                "tier_before": b.get("tier"), "tier_after": a.get("tier"),
                "emitted_before": b.get("emitted"), "emitted_after": a.get("emitted"),
                "confidence_before": b.get("confidence_score"),
                "confidence_after": a.get("confidence_score"),
                "signals_before": b.get("signals"), "signals_after": a.get("signals"),
            })
    return {"changed_records": len(diffs), "unchanged_records": len(before_rows) - len(diffs),
            "records": diffs}


def _write(name: str, payload: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(payload, indent=1, sort_keys=True, default=str),
                            encoding="utf-8")


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = "after"
    if "--phase" in args:
        phase = args[args.index("--phase") + 1]
    if phase == "before":
        unlimited = dev_run_summary(None)
        budget8 = dev_run_summary(8)
        baseline = {"checkpoint": "PIC-02", "phase": "before",
                    "unlimited": _summarize(unlimited), "budget8": _summarize(budget8)}
        _write("baseline-results.json", baseline)
        _write("ablation-results.json", {**ablations(), "checkpoint": "PIC-02"})
        return {"phase": phase, "unlimited_evaluated": baseline["unlimited"]["evaluated"],
                "budget8_evaluated": baseline["budget8"]["evaluated"]}
    unlimited = dev_run_summary(None)
    budget8 = dev_run_summary(8)
    after = {"checkpoint": "PIC-02", "phase": "after",
             "unlimited": _summarize(unlimited), "budget8": _summarize(budget8)}
    _write("after-results.json", after)
    baseline_path = OUT / "baseline-results.json"
    if baseline_path.exists():
        base = json.loads(baseline_path.read_text(encoding="utf-8"))
        # Before-phase row-level detail is regenerated for diffing only via the
        # stored summaries if present; full row diff requires before-rows file.
        before_rows_path = OUT / "_before_rows.json"
        if before_rows_path.exists():
            before_rows = json.loads(before_rows_path.read_text(encoding="utf-8"))
            _write("assessment-differences.json",
                   {"checkpoint": "PIC-02", **differences(before_rows, unlimited["rows"])})
    _write("invariant-results.json", {"checkpoint": "PIC-02", **invariant_checks()})
    return {"phase": phase, "unlimited_evaluated": after["unlimited"]["evaluated"],
            "budget8_evaluated": after["budget8"]["evaluated"]}


if __name__ == "__main__":
    if "--phase" in sys.argv and sys.argv[sys.argv.index("--phase") + 1] == "before":
        # Persist row-level baseline for the after-phase diff (regenerated, not committed as evidence).
        summary = dev_run_summary(None)
        _write("_before_rows.json", summary["rows"])
    print(json.dumps(main(), indent=1, sort_keys=True))
