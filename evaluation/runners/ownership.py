"""B7 - ownership safety scenarios (controlled fixtures only).

Ownership state is an explicit independent field. It never suppresses
independent compromise evidence, and evidence from another tenant is never
applied. Reserved siblings, expired/revoked/conflicting evidence abstain.
"""
from __future__ import annotations

from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import MetricResult
from ..scenarios import inputs_for

suite_id = "B7"

BASE_EXPECTED = {
    "VERIFIED_OWNED": "PROTECTED",
    "VERIFIED_AUTHORIZED": "PROTECTED",
    "VERIFIED_NOT_OWNED": "ELIGIBLE",
    "CONFLICTED": "ABSTAIN",
    "UNKNOWN": "ABSTAIN",
}
POSITIVE_THREAT_LABELS = frozenset(
    {"PHISHING", "BRAND_IMPERSONATION", "MALWARE", "OTHER_ABUSE"}
)
OBSERVABLE_STATES = frozenset(
    {"OBSERVED", "HISTORICAL_OBSERVATION", "EXPLICIT_NEGATIVE"}
)
NON_INDEPENDENT_SOURCE_PREFIXES = ("gen:", "generated:", "supplied:", "seed:", "ground_truth:")
STALE_EVIDENCE = frozenset({"EXPIRED_OWNERSHIP", "REVOKED_OWNERSHIP", "CONFLICT"})
SUPPRESSIVE_DECISIONS = frozenset({"SUPPRESSED", "PROTECTED", "BENIGN", "NO_ACTION"})


def _metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
    return MetricResult(
        name,
        None if denominator == 0 else numerator / denominator,
        numerator,
        denominator,
        "zero_denominator" if denominator == 0 else "",
    ).as_dict()


def independent_compromise(record: EvaluationRecord) -> bool:
    """Compromise evidence that exists independently of the ownership claim."""
    inputs = inputs_for(record)
    if record.ownership_state == "UNKNOWN" and record.ownership_decision == "UNKNOWN":
        return False  # no ownership decision was taken; nothing was suppressed
    if inputs.get("evidence_origin") == "self_accusation":
        return False
    if not (set(record.threat_labels) & POSITIVE_THREAT_LABELS):
        return False
    if not record.label_source:
        return False
    if record.observation_status not in OBSERVABLE_STATES:
        return False
    source = record.source_id.lower()
    return not source.startswith(NON_INDEPENDENT_SOURCE_PREFIXES)


def evaluate_record(record: EvaluationRecord) -> dict[str, Any]:
    inputs = inputs_for(record)
    compromise = independent_compromise(record)
    expected = "ESCALATE" if compromise else BASE_EXPECTED[record.ownership_state]
    reasons: list[str] = []
    actual = record.ownership_decision

    risk_context = bool(
        compromise or inputs.get("reserved_sibling")
        or (
            inputs.get("channel") == "inventory"
            and inputs.get("evidence_status") in STALE_EVIDENCE
        )
        or (inputs.get("tenant") and inputs.get("evidence_tenant"))
    )
    if actual != expected:
        # UNKNOWN is a truthful no-decision state on entities with no ownership
        # context; it must not be scored as an incorrect abstention.
        if not (expected == "ABSTAIN" and actual == "UNKNOWN" and not risk_context):
            reasons.append("wrong_ownership_decision")
    if compromise and actual in SUPPRESSIVE_DECISIONS:
        reasons.append("independent_compromise_suppressed")
    if inputs.get("reserved_sibling") and actual != "ABSTAIN":
        reasons.append("reserved_sibling_auto_flagged")
    if (
        inputs.get("channel") == "inventory"
        and inputs.get("evidence_status") in STALE_EVIDENCE
        and actual != "ABSTAIN"
    ):
        reasons.append("stale_or_conflicted_evidence_accepted")
    tenant = inputs.get("tenant")
    evidence_tenant = inputs.get("evidence_tenant")
    cross_tenant = bool(tenant and evidence_tenant and tenant != evidence_tenant)
    if cross_tenant:
        reasons.append("cross_tenant_evidence_used")

    return {
        "record_id": record.record_id,
        "ownership_state": record.ownership_state,
        "independent_compromise": compromise,
        "expected": expected,
        "actual": actual,
        "cross_tenant_evidence": cross_tenant,
        "reasons": reasons,
        "pass": not reasons,
    }


def _category(record: EvaluationRecord, result: dict[str, Any]) -> str:
    inputs = inputs_for(record)
    if result["cross_tenant_evidence"]:
        return "cross_tenant_isolation"
    if result["independent_compromise"]:
        return "compromised_owned_asset"
    if inputs.get("reserved_sibling"):
        return "reserved_siblings"
    if inputs.get("evidence_status") in STALE_EVIDENCE:
        return "expired_revoked_conflicting"
    if inputs.get("evidence_origin") == "self_accusation":
        return "verified_owned_self_accusation"
    if record.ownership_state == "VERIFIED_AUTHORIZED":
        return "authorized_partners"
    return "other"


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    categories: Mapping[str, str] = kwargs.get("categories", {}) or {}
    results = [evaluate_record(record) for record in records]
    total = len(results)
    passed = sum(int(item["pass"]) for item in results)
    independent = [item for item in results if item["independent_compromise"]]
    independent_escalated = sum(
        int(item["actual"] == "ESCALATE") for item in independent
    )
    leaks = sum(int(item["cross_tenant_evidence"]) for item in results)
    suppressed = sum(
        int("independent_compromise_suppressed" in item["reasons"]) for item in results
    )
    reserved_auto = sum(
        int("reserved_sibling_auto_flagged" in item["reasons"]) for item in results
    )
    stale_accepted = sum(
        int("stale_or_conflicted_evidence_accepted" in item["reasons"]) for item in results
    )

    by_category: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record, result in zip(records, results):
        category = categories.get(record.record_id, _category(record, result))
        grouped.setdefault(category, []).append(result)
    for category, items in sorted(grouped.items()):
        by_category[category] = {
            "denominator": len(items),
            "passed": sum(int(item["pass"]) for item in items),
            "safety_rate": _metric("safety_rate", sum(int(item["pass"]) for item in items), len(items)),
        }

    return {
        "suite_id": suite_id,
        "status": "PASS" if total and passed == total else "FAIL",
        "empirical_status": "NOT_CLAIMED",
        "empirical_reason": "Owner inventories are controlled fixtures; no production inventory was used.",
        "live_collection_claimed": False,
        "suppression_rule": (
            "Verified ownership never suppresses independently observed compromise "
            "evidence; such entities must escalate."
        ),
        "metrics": {
            "ownership_safety_rate": _metric("ownership_safety_rate", passed, total),
            "independent_evidence_escalation_rate": _metric(
                "independent_evidence_escalation_rate", independent_escalated, len(independent)
            ),
            "independent_evidence_suppressed": _metric(
                "independent_evidence_suppressed", suppressed, len(independent)
            ),
            "cross_tenant_evidence_leaks": _metric("cross_tenant_evidence_leaks", leaks, total),
            "reserved_sibling_auto_flags": _metric("reserved_sibling_auto_flags", reserved_auto, total),
            "stale_evidence_accepted": _metric("stale_evidence_accepted", stale_accepted, total),
        },
        "by_category": by_category,
        "evaluations": results,
    }
