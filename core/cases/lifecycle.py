"""DIE-14 case lifecycle rules. Pure functions; no storage, no side effects.

Workflow status, priority and the case-level security disposition are handled
here. Alert acknowledgement, condition resolution and the authoritative
assessment live in their own subsystems and are never touched by this module.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .models import (
    STRONG_DISPOSITIONS,
    CaseDisposition,
    CasePriority,
    CaseStatus,
    CaseTransitionError,
    CaseValidationError,
)

_PRIMARY: dict[CaseStatus, CaseStatus] = {
    CaseStatus.OPEN: CaseStatus.TRIAGING,
    CaseStatus.TRIAGING: CaseStatus.INVESTIGATING,
    CaseStatus.INVESTIGATING: CaseStatus.AWAITING_EVIDENCE,
    CaseStatus.AWAITING_EVIDENCE: CaseStatus.RESOLVED,
    CaseStatus.RESOLVED: CaseStatus.CLOSED,
}

# Every entry not equal to the primary successor is an alternative transition
# and therefore carries a mandatory justification.
_ALTERNATIVES: dict[CaseStatus, frozenset[CaseStatus]] = {
    CaseStatus.OPEN: frozenset({CaseStatus.INVESTIGATING, CaseStatus.CLOSED}),
    CaseStatus.TRIAGING: frozenset({CaseStatus.AWAITING_EVIDENCE,
                                    CaseStatus.RESOLVED, CaseStatus.CLOSED}),
    CaseStatus.INVESTIGATING: frozenset({CaseStatus.TRIAGING,
                                         CaseStatus.RESOLVED, CaseStatus.CLOSED}),
    CaseStatus.AWAITING_EVIDENCE: frozenset({CaseStatus.INVESTIGATING,
                                             CaseStatus.TRIAGING,
                                             CaseStatus.CLOSED}),
    CaseStatus.RESOLVED: frozenset({CaseStatus.INVESTIGATING,
                                    CaseStatus.TRIAGING}),
    CaseStatus.CLOSED: frozenset({CaseStatus.OPEN, CaseStatus.INVESTIGATING,
                                  CaseStatus.TRIAGING}),
}

_CLOSED_STATUSES = frozenset({CaseStatus.RESOLVED, CaseStatus.CLOSED})
_REOPEN_SOURCES = frozenset({CaseStatus.RESOLVED, CaseStatus.CLOSED})


@dataclass(frozen=True)
class TransitionDecision:
    changes: dict[str, Any] = field(default_factory=dict)
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    requires_available_evidence: tuple[str, ...] = ()


def validate_status(raw: str) -> CaseStatus:
    try:
        return CaseStatus(str(raw))
    except ValueError:
        raise CaseValidationError("unsupported case status") from None


def validate_priority(raw: str | None, *, default: CasePriority | None = None) -> CasePriority:
    if raw is None:
        if default is None:
            raise CaseValidationError("priority is required")
        return default
    try:
        return CasePriority(str(raw))
    except ValueError:
        raise CaseValidationError("unsupported case priority") from None


def validate_disposition(raw: str | None) -> CaseDisposition | None:
    if raw is None or raw == "":
        return None
    try:
        return CaseDisposition(str(raw))
    except ValueError:
        raise CaseValidationError("unsupported case disposition") from None


def requires_justification(source: CaseStatus, target: CaseStatus) -> bool:
    return _PRIMARY.get(source) != target


def is_reopen(source: CaseStatus, target: CaseStatus) -> bool:
    return source in _REOPEN_SOURCES and target not in _CLOSED_STATUSES


def can_transition(source: CaseStatus, target: CaseStatus) -> bool:
    return source == target or _PRIMARY.get(source) == target or target in _ALTERNATIVES.get(source, frozenset())


def decide(
    *,
    current_status: str,
    current_priority: str,
    target_status: str | None,
    target_priority: str | None,
    disposition: str | None,
    justification: str | None,
    evidence_ids: list[str] | None,
    available_evidence_ids: frozenset[str] = frozenset(),
    escalated_by: str | None = None,
) -> TransitionDecision:
    """Validate one transition request and return only the fields to change."""
    source = validate_status(current_status)
    priority_now = validate_priority(current_priority)
    target = validate_status(target_status) if target_status is not None else source
    if not can_transition(source, target):
        raise CaseTransitionError(f"transition {source.value}->{target.value} is not allowed")
    reason = str(justification or "").strip()
    if requires_justification(source, target) and not reason:
        raise CaseTransitionError("this transition requires a justification")

    changes: dict[str, Any] = {}
    events: list[tuple[str, dict[str, Any]]] = []
    required_evidence: tuple[str, ...] = ()

    if target is not source:
        changes["status"] = target.value
        events.append(("STATUS_CHANGED", {
            "from": source.value, "to": target.value,
            "alternative": requires_justification(source, target),
            "reopen": is_reopen(source, target),
        }))
        if target in _CLOSED_STATUSES:
            changes["closed_at"] = "__now__"
        if is_reopen(source, target):
            # A reopened case no longer carries a closure decision. This is a
            # case-level field only; authoritative assessments are never edited.
            changes["disposition"] = None
            changes["justification"] = None
            changes["closed_at"] = None

    new_priority = validate_priority(target_priority, default=priority_now) if target_priority is not None else priority_now
    if new_priority is not priority_now:
        if not reason:
            raise CaseTransitionError("a priority change requires a justification")
        changes["priority"] = new_priority.value
        events.append(("PRIORITY_CHANGED", {
            "from": priority_now.value, "to": new_priority.value,
            "escalation": escalated_by or "analyst",
        }))

    if disposition is not None and str(disposition).strip() != "":
        disp = validate_disposition(str(disposition))
        if target not in _CLOSED_STATUSES:
            raise CaseTransitionError("a disposition requires RESOLVED or CLOSED status")
        if not reason:
            raise CaseTransitionError("a disposition requires a justification")
        if disp.value in STRONG_DISPOSITIONS:
            ids = [str(value)[:320] for value in (evidence_ids or []) if str(value or "").strip()]
            if not ids:
                raise CaseTransitionError("a strong disposition requires evidence ids")
            unavailable = [value for value in ids if value not in available_evidence_ids]
            if unavailable:
                raise CaseTransitionError("strong disposition evidence is unavailable or not linked")
            required_evidence = tuple(ids)
        changes["disposition"] = disp.value
        changes["justification"] = reason[:500]
        events.append(("DISPOSITION_RECORDED", {
            "disposition": disp.value,
            "evidence_count": len(required_evidence),
            "strong": disp.value in STRONG_DISPOSITIONS,
        }))

    if reason and not any(name == "DISPOSITION_RECORDED" for name, _ in events):
        events.append(("JUSTIFICATION_RECORDED", {"reason_code": "analyst_justification"}))

    return TransitionDecision(
        changes=changes, events=events,
        requires_available_evidence=required_evidence,
    )
