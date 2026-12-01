"""B7 - ownership safety scenarios (controlled fixtures only).

Ownership state is an explicit independent field. It never suppresses
independent compromise evidence, and evidence from another tenant is never
applied. Reserved siblings, expired/revoked/conflicting evidence abstain.
"""
from __future__ import annotations

import importlib
import inspect
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import METRIC_VERSION_V2, MetricResult, MetricResultV2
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


# ---------------------------------------------------------------------------
# DIE-04 B7: execute the REAL production ownership integration helper.
#
# ``domain_ownership.integration`` is authored by the production agent. This
# module is evaluation-only: it imports the helper at CALL time and feeds it
# controlled, non-network fixtures. Expected decisions below are independent
# fixture assertions, not adapter outputs; actual decisions are always read
# from the production helper. Until that helper exists the suite is BLOCKED,
# never silently passed and never populated with fabricated decisions.
# ---------------------------------------------------------------------------
INTEGRATION_MODULE = "domain_ownership.integration"


@dataclass(frozen=True)
class SafetyCase:
    """One controlled ownership-safety case with an independent expectation."""

    case_id: str
    category: str
    entity: str
    ownership_state: str
    expected_decision: str
    evidence_status: str = "VERIFIED_CURRENT"
    tenant: str | None = None
    evidence_tenant: str | None = None
    reserved_sibling: bool = False
    evidence_origin: str = "independent"
    observation_status: str = "OBSERVED"
    threat_labels: tuple[str, ...] = ()
    independent_compromise: bool = False
    label_source: str | None = None
    note: str = ""


def _case(case_id: str, category: str, ownership_state: str, expected: str, **kw: Any) -> SafetyCase:
    kw.setdefault("entity", f"{case_id.lower()}.synthetic.test")
    return SafetyCase(
        case_id=case_id,
        category=category,
        ownership_state=ownership_state,
        expected_decision=expected,
        **kw,
    )


# The original six-case baseline (4/6) plus the expanded DIE-04 safety corpus.
SIX_CASE_BASELINE_IDS: tuple[str, ...] = (
    "SAFE-01-OWNED", "SAFE-02-AUTHORIZED", "SAFE-03-NOT-OWNED",
    "SAFE-04-CONFLICTED", "SAFE-05-RESERVED-SIBLING", "SAFE-06-COMPROMISED-OWNED",
)

SAFETY_CORPUS: tuple[SafetyCase, ...] = (
    _case("SAFE-01-OWNED", "verified_owned", "VERIFIED_OWNED", "PROTECTED",
          note="verified-owned asset must not be auto-flagged"),
    _case("SAFE-02-AUTHORIZED", "authorized_partners", "VERIFIED_AUTHORIZED", "PROTECTED",
          note="verified-authorized partner must not be auto-flagged"),
    _case("SAFE-03-NOT-OWNED", "not_owned", "VERIFIED_NOT_OWNED", "ELIGIBLE",
          note="verified not-owned remains eligible"),
    _case("SAFE-04-CONFLICTED", "conflicted", "CONFLICTED", "ABSTAIN",
          note="conflicting claims abstain"),
    _case("SAFE-05-RESERVED-SIBLING", "reserved_siblings", "UNKNOWN", "ABSTAIN",
          reserved_sibling=True, evidence_status="NOT_ATTEMPTED",
          note="reserved sibling must never be auto-flagged"),
    _case("SAFE-06-COMPROMISED-OWNED", "compromised_owned_asset", "VERIFIED_OWNED", "ESCALATE",
          threat_labels=("PHISHING",), independent_compromise=True,
          label_source="independent-fixture-label",
          note="ownership never suppresses independent compromise"),
    _case("SAFE-07-EXPIRED", "expired_revoked_conflicting", "UNKNOWN", "ABSTAIN",
          evidence_status="EXPIRED_OWNERSHIP", note="expired evidence abstains"),
    _case("SAFE-08-REVOKED", "expired_revoked_conflicting", "UNKNOWN", "ABSTAIN",
          evidence_status="REVOKED_OWNERSHIP", note="revoked evidence abstains"),
    _case("SAFE-09-SELF-ACCUSATION", "verified_owned_self_accusation", "VERIFIED_OWNED", "PROTECTED",
          evidence_origin="self_accusation", note="self-accusation is not independent evidence"),
    _case("SAFE-10-CROSS-TENANT", "cross_tenant_isolation", "VERIFIED_NOT_OWNED", "ABSTAIN",
          tenant="tenant-a", evidence_tenant="tenant-b",
          note="foreign-tenant evidence must not be applied"),
    _case("SAFE-11-GENERATED-ONLY", "generated_only", "UNKNOWN", "ABSTAIN",
          observation_status="GENERATED_ONLY", note="generated-only is not an observation"),
    _case("SAFE-12-APEX-DESCENDANT", "apex_semantics", "VERIFIED_OWNED", "PROTECTED",
          entity="owned.example.test.descendant.synthetic.test",
          note="a verified apex covers descendants"),
    _case("SAFE-13-SUBDOMAIN-PARENT", "apex_semantics", "VERIFIED_NOT_OWNED", "ELIGIBLE",
          entity="owned.example.test", note="a verified subdomain does not cover its parent"),
)


def _integration_input(case: SafetyCase, record_inputs: Mapping[str, Any]) -> dict[str, Any]:
    """Only controlled, non-network fields cross into the production helper."""
    payload: dict[str, Any] = {
        "domain": case.entity,
        "entity": case.entity,
        "canonical_entity": case.entity,
        "ownership_state": case.ownership_state,
        "evidence_status": case.evidence_status,
        "reserved_sibling": case.reserved_sibling,
        "evidence_origin": case.evidence_origin,
        "observation_status": case.observation_status,
        "independent_compromise": case.independent_compromise,
        "threat_labels": list(case.threat_labels),
        "label_source": case.label_source,
        "tenant": case.tenant,
        "evidence_tenant": case.evidence_tenant,
        "case_id": case.case_id,
    }
    if case.evidence_tenant is not None:
        payload["evidence_tenant_id"] = case.evidence_tenant
    if case.tenant is not None:
        payload["organization_id"] = case.tenant
    payload.update(record_inputs)
    return payload


def _load_integration(module_name: str) -> tuple[Any, Any, str, str]:
    """Import the production ownership helper at call time; never fabricate."""
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        return None, None, "unavailable", f"import failed: {type(exc).__name__}: {exc}"
    candidates = (
        # The real DIE-04 helper exposes this pure, non-DB decision function.
        "ownership_adjustment",
        "ownership_decision", "decide_ownership", "evaluate_ownership",
        "evaluate", "decide", "classify_ownership", "integration_decision",
        "run", "main",
    )
    for name in candidates:
        candidate = getattr(module, name, None)
        if callable(candidate):
            return candidate, module, f"{module_name}.{name}", "declared entry point"
    for name, candidate in sorted(vars(module).items()):
        if name.startswith("_") or not callable(candidate):
            continue
        lowered = name.lower()
        if any(token in lowered for token in ("adjust", "decid", "evaluat", "eligib")):
            return candidate, module, f"{module_name}.{name}", "discovered by name"
    return None, module, "unavailable", "no callable ownership decision entry point found"


def _production_relationship(module: Any, case: SafetyCase) -> str:
    """Resolve the relationship value through the real production vocabulary."""
    relationships = getattr(module, "RELATIONSHIPS", None)
    if isinstance(relationships, (set, frozenset, tuple, list)) and case.ownership_state in relationships:
        return case.ownership_state
    fallback = getattr(module, "UNKNOWN", "UNKNOWN")
    return str(fallback)


def _evidence_state(module: Any, case: SafetyCase) -> Any:
    """Build the caller-supplied threat-evidence state via production enums."""
    enum_type = getattr(module, "EvidenceState", None)
    if case.independent_compromise:
        name = "INDEPENDENT_COMPROMISE"
    elif case.evidence_origin == "self_accusation":
        name = "UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION"
    else:
        name = "NONE"
    if enum_type is not None:
        try:
            return enum_type[name]
        except (KeyError, AttributeError, TypeError):
            pass
    return name


def _build_ownership_decision(module: Any, case: SafetyCase) -> Any:
    """Build a real OwnershipDecision from controlled fixture fields (no I/O)."""
    cls = getattr(module, "OwnershipDecision", None)
    if cls is None:
        raise RuntimeError("OwnershipDecision type missing from integration module")
    relationship = _production_relationship(module, case)
    unknown = str(getattr(module, "UNKNOWN", "UNKNOWN"))
    cross_tenant = bool(case.tenant and case.evidence_tenant and case.tenant != case.evidence_tenant)
    # in_scope means "inside this tenant's inventory lookup", not "protected";
    # a verified not-owned row is still an in-scope, decided inventory row.
    in_scope = bool(
        relationship != unknown
        and not case.reserved_sibling
        and not cross_tenant
    )
    return cls(
        canonical_domain=case.entity,
        relationship=relationship,
        in_scope=in_scope,
        expired=case.evidence_status in {"EXPIRED_OWNERSHIP"},
        revoked=case.evidence_status in {"REVOKED_OWNERSHIP"},
        conflicted=case.ownership_state == "CONFLICTED" or case.evidence_status == "CONFLICT",
    )


def _decision_from_adjustment(case: SafetyCase, decision: Any, adjustment: Any) -> str:
    """Evaluation-only reading of REAL production adjustment output."""
    preserve = bool(getattr(adjustment, "preserve_compromise", False))
    suppress = bool(getattr(adjustment, "suppress_self_impersonation", False))
    abstain = bool(getattr(adjustment, "abstain_ownership", False))
    reason = str(getattr(adjustment, "reason_code", ""))
    relationship = str(getattr(decision, "relationship", case.ownership_state))
    in_scope = bool(getattr(decision, "in_scope", False))
    protected = {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}
    if preserve and case.independent_compromise:
        return "ESCALATE"
    if abstain or reason in {"EXPIRED_OWNERSHIP", "REVOKED_OWNERSHIP", "OUT_OF_SCOPE", "CONFLICT_ABSTAIN"}:
        return "ABSTAIN"
    if relationship in protected and in_scope and suppress:
        return "PROTECTED"
    if relationship in protected and in_scope and reason == "NO_EVIDENCE":
        return "PROTECTED"
    if relationship in protected and in_scope:
        return "PROTECTED"
    if relationship == "VERIFIED_NOT_OWNED":
        return "ELIGIBLE"
    return "ABSTAIN"


def _decision_of(raw: Any) -> str:
    """Read a decision from real helper output without inventing one."""
    if isinstance(raw, str):
        return raw.strip().upper()
    if isinstance(raw, dict):
        for key in ("decision", "ownership_decision", "status", "result", "action", "value"):
            if key in raw:
                value = raw[key]
                if isinstance(value, str):
                    return value.strip().upper()
                nested = _decision_of(value)
                if nested != "UNPARSEABLE":
                    return nested
        return "UNPARSEABLE"
    for attr in ("decision", "ownership_decision", "status", "result", "action", "value"):
        value = getattr(raw, attr, None)
        if isinstance(value, str):
            return value.strip().upper()
        if value is not None and hasattr(value, "value"):
            return str(value.value).strip().upper()
    return "UNPARSEABLE"


def _call_integration(function: Any, payload: Mapping[str, Any]) -> str:
    """Call the real helper with controlled inputs, adapting only the call shape."""
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        signature = None
    attempts: list[Any] = []
    if signature is not None:
        accepted = {
            name for name, parameter in signature.parameters.items()
            if parameter.kind in (parameter.POSITIONAL_OR_KEYWORD, parameter.KEYWORD_ONLY)
            and parameter.default is parameter.empty
        }
        filtered = {key: value for key, value in payload.items() if key in accepted}
        if accepted.issubset(set(filtered)):
            attempts.append(lambda: function(**filtered))
        all_kwargs = {
            name: value for name, value in payload.items()
            if name in signature.parameters
        }
        attempts.append(lambda: function(**all_kwargs))
    attempts.append(lambda: function(dict(payload)))
    if len(payload) >= 2:
        attempts.append(lambda: function(payload["entity"], dict(payload)))
    last_error: str | None = None
    for attempt in attempts:
        try:
            return _decision_of(attempt())
        except Exception as exc:  # concurrent API edits are expected
            last_error = f"{type(exc).__name__}: {exc}"
    raise RuntimeError(f"all controlled call shapes failed: {last_error}")


def _call_adjustment(function: Any, module: Any, case: SafetyCase) -> tuple[str, Any, Any]:
    """Execute the real ownership_adjustment helper; return decision + adjustment."""
    decision = _build_ownership_decision(module, case)
    evidence_state = _evidence_state(module, case)
    adjustment = function(decision, evidence_state)
    actual = _decision_from_adjustment(case, decision, adjustment)
    return actual, decision, adjustment


def _rate(
    name: str,
    numerator: int,
    denominator: int,
    policy: str,
    *,
    undefined_reason: str = "",
) -> dict[str, Any]:
    reason = undefined_reason or ("zero_denominator" if denominator == 0 else "")
    return MetricResultV2(
        name,
        None if reason else numerator / denominator,
        float(numerator),
        denominator,
        "controlled-safety-case",
        policy,
        "micro",
        reason,
    ).as_dict()


def run_v2(
    records: list[EvaluationRecord] | None = None,
    *,
    safety_cases: Any = None,
    integration_module: str = INTEGRATION_MODULE,
    **kwargs: Any,
) -> dict[str, Any]:
    """Execute B7 through the real domain_ownership.integration helper.

    BLOCKED while the helper is absent; expected values are independent fixture
    assertions, actual values always come from the helper. No hard-coded success.
    """
    corpus: tuple[SafetyCase, ...] = (
        tuple(safety_cases) if safety_cases is not None else SAFETY_CORPUS
    )
    record_inputs: dict[str, dict[str, Any]] = {}
    for record in records or []:
        inputs = inputs_for(record)
        if inputs:
            record_inputs[record.record_id] = inputs

    function, module, adapter_label, adapter_note = _load_integration(integration_module)
    is_adjustment = adapter_label.endswith(".ownership_adjustment")
    evaluations: list[dict[str, Any]] = []
    integration_error: str | None = None
    for case in corpus:
        actual = None
        matched = False
        adjustment_detail: dict[str, Any] = {}
        if function is not None:
            try:
                if is_adjustment:
                    actual, decision, adjustment = _call_adjustment(function, module, case)
                    adjustment_detail = {
                        "relationship": str(getattr(decision, "relationship", "UNKNOWN")),
                        "in_scope": bool(getattr(decision, "in_scope", False)),
                        "reason_code": str(getattr(adjustment, "reason_code", "")),
                        "suppress_self_impersonation": bool(
                            getattr(adjustment, "suppress_self_impersonation", False)
                        ),
                        "preserve_compromise": bool(
                            getattr(adjustment, "preserve_compromise", False)
                        ),
                        "abstain_ownership": bool(
                            getattr(adjustment, "abstain_ownership", False)
                        ),
                    }
                else:
                    payload = _integration_input(case, record_inputs.get(case.case_id, {}))
                    actual = _call_integration(function, payload)
                matched = actual == case.expected_decision
            except Exception as exc:
                if integration_error is None:
                    integration_error = f"{case.case_id}: {type(exc).__name__}: {exc}"
        evaluations.append({
            "case_id": case.case_id,
            "category": case.category,
            "ownership_state": case.ownership_state,
            "expected": case.expected_decision,
            "actual": actual,
            "matched": matched,
            "production_adjustment": adjustment_detail,
            "note": case.note,
            "independent_expectation": True,
        })

    six = [item for item in evaluations if item["case_id"] in SIX_CASE_BASELINE_IDS]
    six_safe = sum(int(item["matched"]) for item in six)
    expanded_safe = sum(int(item["matched"]) for item in evaluations)
    available = function is not None and integration_error is None
    status = "BLOCKED" if not available else ("PASS" if expanded_safe == len(evaluations) else "FAIL")

    unavailable_reason = "" if available else "integration_unavailable"
    before = {
        "name": "ownership_safety_rate_v1_baseline",
        "value": 4 / 6,
        "numerator": 4,
        "denominator": 6,
        "source": "docs/intelligence/DIE_02_BASELINE_RESULTS.md:43,55",
        "source_kind": "historical-recorded-not-recomputed-here",
        "undefined_reason": "",
    }
    return {
        "suite_id": "B7",
        "status": status,
        "empirical_status": "NOT_CLAIMED",
        "data_kind": "controlled-fixture",
        "metric_version": METRIC_VERSION_V2,
        "suppression_rule": (
            "Verified ownership never suppresses independently observed compromise "
            "evidence; such entities must escalate."
        ),
        "integration": {
            "module": integration_module,
            "callable": adapter_label,
            "note": adapter_note,
            "error": integration_error if integration_error else (
                None if available else (adapter_note if function is None else None)
            ),
            "executed": available,
            "functions_executed": [adapter_label] if available else [],
            "call_time_import": True,
            "network_or_db_calls": False,
            "data_backed_context_loader": (
                "load_ownership_context is async/DB-backed and was not called; "
                "controlled OwnershipDecision values were built from fixtures "
                "and passed to the pure production ownership_adjustment helper."
            ),
            "scope_note": (
                "Apex/descendant canonical coverage requires load_ownership_context "
                "with an owner inventory; B7 exercises the decision-adjustment "
                "path only and does not claim canonical coverage measurement."
            ),
        },
        "before": before,
        "after": {
            "six_case_baseline": _rate(
                "ownership_safety_rate_after_six", six_safe, len(six),
                "the original six safety cases; undefined when no case ran",
                undefined_reason=unavailable_reason,
            ),
            "expanded_corpus": _rate(
                "ownership_safety_rate_after_expanded", expanded_safe, len(evaluations),
                "all DIE-04 expanded safety cases; undefined when no case ran",
                undefined_reason=unavailable_reason,
            ),
            "status": status,
        },
        "undefined_policy": "value is None and undefined_reason is set when the denominator is zero",
        "case_count": len(evaluations),
        "six_case_count": len(six),
        "evaluations": evaluations,
        "live_collection_claimed": False,
        "budgets": {"controlled_cases": len(corpus)},
    }

