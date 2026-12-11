"""DEMO-03B corrected assessment metrics (emission != verdict).

Definitions (frozen for held-out execution):
- Emission: candidate passed heuristic+eligibility gate (stage == emitted).
  Emission is candidate inclusion for analyst review, never a phishing verdict.
- Elevated priority: emitted with tier HIGH or CRITICAL.
- Investigation priority: tier WATCH.
- Evidence-supported suspicious: emitted AND polarity POSITIVE.
- Confirmed maliciousness: NOT EVALUABLE in this corpus (no scenario supplies
  independent, non-conflicting confirmation evidence such as a clean
  blocklist hit or inspected credential form).
- Correct abstention: insufficient-evidence classes not emitted.
"""
from __future__ import annotations

from collections import Counter, defaultdict

POSITIVE = "synthetic_impersonation"
NEGATIVE = ("legitimate_activity", "benign_similarity")
ABSTAIN = ("insufficient_evidence", "similarity_without_supporting_evidence")


def corrected_metrics(rows: list[dict]) -> dict:
    evaluated = [r for r in rows if r["stage"] in ("emitted", "not_emitted")]
    emitted = [r for r in rows if r["stage"] == "emitted"]

    def _elevated(subset):
        return sum(1 for r in subset if r.get("tier") in ("HIGH", "CRITICAL"))

    def _watch(subset):
        return sum(1 for r in subset if r.get("tier") == "WATCH")

    pos_eval = [r for r in evaluated if r["label"] == POSITIVE]
    neg_eval = [r for r in evaluated if r["label"] in NEGATIVE]
    abstain_rows = [r for r in rows if r["label"] in ABSTAIN]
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
            "elevated_priority_emitted": _elevated(sub_emitted),
            "watch_priority_emitted": _watch(sub_emitted),
            "evidence_supported_positive_polarity_emitted": sum(
                1 for r in sub_emitted if r.get("polarity") == "POSITIVE"),
            "tier_distribution_emitted": dict(Counter(r.get("tier") for r in sub_emitted)),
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
            "evidence_supported_suspicious": "emitted AND verification polarity POSITIVE",
            "confirmed_maliciousness": "NOT EVALUABLE in this corpus (no independent confirmation scenario)",
            "correct_abstention": "insufficient-evidence classes not emitted",
        },
        "samples": len(rows),
        "evaluated": len(evaluated),
        "emission": {
            "positives_emitted_of_evaluated": {
                "numerator": sum(1 for r in pos_eval if r["emitted"]),
                "denominator": len(pos_eval),
            },
            "negatives_emitted_of_evaluated": {
                "numerator": sum(1 for r in neg_eval if r["emitted"]),
                "denominator": len(neg_eval),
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
            "positives_evidence_supported_of_emitted": {
                "numerator": sum(1 for r in pos_eval if r["emitted"] and r.get("polarity") == "POSITIVE"),
                "denominator": sum(1 for r in pos_eval if r["emitted"]),
            },
        },
        "abstention": {
            "total": len(abstain_rows),
            "correct": sum(1 for r in abstain_rows if not r["emitted"]),
            "emitted": sum(1 for r in abstain_rows if r["emitted"]),
        },
        "by_label": by_label,
        "by_family": families,
    }
