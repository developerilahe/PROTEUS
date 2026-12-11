"""DEMO-03C corrected assessment metrics (supersedes DEMO-03B definitions).

Corrections over DEMO-03B:
- Abstention is credited ONLY for evaluated records; deferred and
  not-generated records are reported separately and never counted correct.
- "all" aggregates are computed over the full row set (DEMO-03B freeze
  script filtered partition == "all", yielding empty aggregates).
- POSITIVE verification polarity means at least one positive observation
  exists (registered, resolving, active website, certificate observed, or
  non-stale abuse report). It establishes observable infrastructure /
  registration state — NOT suspicious activity. The DEMO-03B metric name
  "evidence_supported_suspicious" overstated this and is renamed.
- Every rate carries both evaluated-only and full-corpus denominators.
"""
from __future__ import annotations

from collections import Counter, defaultdict

POSITIVE = "synthetic_impersonation"
NEGATIVE = ("legitimate_activity", "benign_similarity")
ABSTAIN = ("insufficient_evidence", "similarity_without_supporting_evidence")


def corrected_metrics(rows: list[dict]) -> dict:
    evaluated = [r for r in rows if r["stage"] in ("emitted", "not_emitted")]

    def _elevated(subset):
        return sum(1 for r in subset if r.get("tier") in ("HIGH", "CRITICAL"))

    def _watch(subset):
        return sum(1 for r in subset if r.get("tier") == "WATCH")

    pos_eval = [r for r in evaluated if r["label"] == POSITIVE]
    neg_eval = [r for r in evaluated if r["label"] in NEGATIVE]
    pos_all = [r for r in rows if r["label"] == POSITIVE]
    neg_all = [r for r in rows if r["label"] in NEGATIVE]
    abstain_all = [r for r in rows if r["label"] in ABSTAIN]
    abstain_eval = [r for r in abstain_all if r["stage"] in ("emitted", "not_emitted")]

    by_label = {}
    for label in sorted({r["label"] for r in rows}):
        sub = [r for r in rows if r["label"] == label]
        sub_eval = [r for r in sub if r["stage"] in ("emitted", "not_emitted")]
        sub_emitted = [r for r in sub if r["stage"] == "emitted"]
        by_label[label] = {
            "total": len(sub),
            "not_generated": sum(1 for r in sub if r["stage"] == "not_generated"),
            "deferred_budget": sum(1 for r in sub if r["stage"] == "deferred_budget"),
            "evaluated": len(sub_eval),
            "emitted": len(sub_emitted),
            "emission_rate_evaluated": len(sub_emitted) / len(sub_eval) if sub_eval else None,
            "emission_rate_full_corpus": len(sub_emitted) / len(sub) if sub else None,
            "elevated_priority_emitted": _elevated(sub_emitted),
            "watch_priority_emitted": _watch(sub_emitted),
            "emitted_with_positive_polarity": sum(
                1 for r in sub_emitted if r.get("polarity") == "POSITIVE"),
            "polarity_distribution_evaluated": dict(
                Counter(r.get("polarity") for r in sub_eval)),
            "tier_distribution_emitted": dict(Counter(r.get("tier") for r in sub_emitted)),
            "reconciles": (
                len(sub) == len(sub_eval)
                + sum(1 for r in sub if r["stage"] == "deferred_budget")
                + sum(1 for r in sub if r["stage"] == "not_generated")
            ),
        }

    families: dict[str, dict] = {}
    fam_rows: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        fam_rows[r["family_id"]].append(r)
    for fam, sub in sorted(fam_rows.items()):
        sub_eval = [r for r in sub if r["stage"] in ("emitted", "not_emitted")]
        families[fam] = {
            "records": len(sub),
            "labels": sorted({r["label"] for r in sub}),
            "evaluated": len(sub_eval),
            "emitted": sum(1 for r in sub if r["stage"] == "emitted"),
            "deferred_budget": sum(1 for r in sub if r["stage"] == "deferred_budget"),
            "not_generated": sum(1 for r in sub if r["stage"] == "not_generated"),
        }

    return {
        "definitions": {
            "emission": "stage == emitted (heuristic finding AND eligible); candidate inclusion, not a verdict",
            "elevated_priority": "emitted with tier HIGH or CRITICAL",
            "investigation_priority": "emitted with tier WATCH",
            "positive_polarity": "emitted AND verification polarity POSITIVE = at least one positive observation "
                                 "(registered, resolving, active website, certificate observed, or non-stale abuse "
                                 "report). Establishes observable infrastructure/registration, NOT suspicious activity.",
            "confirmed_maliciousness": "NOT EVALUABLE in this corpus (no independent confirmation scenario)",
            "correct_abstention": "evaluated insufficient-evidence records that were not emitted; "
                                  "deferred/not-generated records are never credited",
        },
        "samples": len(rows),
        "evaluated": len(evaluated),
        "deferred_budget": sum(1 for r in rows if r["stage"] == "deferred_budget"),
        "not_generated": sum(1 for r in rows if r["stage"] == "not_generated"),
        "reconciles": len(rows) == len(evaluated)
        + sum(1 for r in rows if r["stage"] == "deferred_budget")
        + sum(1 for r in rows if r["stage"] == "not_generated"),
        "emission": {
            "positives_emitted_of_evaluated": {
                "numerator": sum(1 for r in pos_eval if r["emitted"]),
                "denominator": len(pos_eval),
            },
            "positives_emitted_of_corpus": {
                "numerator": sum(1 for r in pos_all if r["emitted"]),
                "denominator": len(pos_all),
            },
            "negatives_emitted_of_evaluated": {
                "numerator": sum(1 for r in neg_eval if r["emitted"]),
                "denominator": len(neg_eval),
            },
            "negatives_emitted_of_corpus": {
                "numerator": sum(1 for r in neg_all if r["emitted"]),
                "denominator": len(neg_all),
            },
        },
        "assessment_quality": {
            "positives_elevated_of_emitted": {
                "numerator": _elevated([r for r in pos_eval if r["emitted"]]),
                "denominator": sum(1 for r in pos_eval if r["emitted"]),
            },
            "negatives_elevated_of_emitted": {
                "numerator": _elevated([r for r in neg_eval if r["emitted"]]),
                "denominator": sum(1 for r in neg_eval if r["emitted"]),
            },
            "negatives_elevated_rate_of_evaluated": {
                "numerator": _elevated(neg_eval),
                "denominator": len(neg_eval),
            },
            "positives_emitted_with_positive_polarity": {
                "numerator": sum(1 for r in pos_eval if r["emitted"] and r.get("polarity") == "POSITIVE"),
                "denominator": sum(1 for r in pos_eval if r["emitted"]),
            },
            "negatives_emitted_with_positive_polarity": {
                "numerator": sum(1 for r in neg_eval if r["emitted"] and r.get("polarity") == "POSITIVE"),
                "denominator": sum(1 for r in neg_eval if r["emitted"]),
            },
        },
        "abstention": {
            "evaluated_total": len(abstain_eval),
            "correct": sum(1 for r in abstain_eval if not r["emitted"]),
            "emitted": sum(1 for r in abstain_eval if r["emitted"]),
            "deferred_budget_not_credited": sum(
                1 for r in abstain_all if r["stage"] == "deferred_budget"),
            "not_generated_not_credited": sum(
                1 for r in abstain_all if r["stage"] == "not_generated"),
            "corpus_total": len(abstain_all),
        },
        "by_label": by_label,
        "by_family": families,
    }
