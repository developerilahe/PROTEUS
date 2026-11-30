"""DIE-12 evidence-backed alert identity and lifecycle.

Alert identity is deterministic and independent of the investigation that
happened to observe a condition and of the moment the collection ran. Repeated
unchanged conditions are deduplicated; only authoritative evidence may resolve
an alert, and a resolved condition that reappears is linked to its predecessor.
No scores, probabilities or threat verdicts are stored here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping

from .schedule import Clock, _aware
from .watchlist import POLICY_VERSION

# Keys that must never influence a condition fingerprint. They describe the
# observation event, not the condition being alerted on.
_FINGERPRINT_EXCLUDED = frozenset({
    "investigation_id", "investigation", "case_id",
    "collected_at", "collection_timestamp", "collection_time",
    "observed_at", "timestamp", "at", "checked_at",
})


class AlertState(str, Enum):
    NEW = "NEW"
    UNCHANGED = "UNCHANGED"
    UPDATED = "UPDATED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"
    RECURRED = "RECURRED"


class SeverityCategory(str, Enum):
    INFORMATIONAL = "informational"
    OPERATIONAL = "operational"
    SECURITY_REVIEW = "security_review"


class AlertFamily(str, Enum):
    DISCOVERY = "DISCOVERY"
    AVAILABILITY = "AVAILABILITY"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    VISUAL = "VISUAL"
    BEHAVIORAL = "BEHAVIORAL"
    RELATIONSHIP = "RELATIONSHIP"
    SECURITY_EVIDENCE = "SECURITY_EVIDENCE"
    OPERATIONAL = "OPERATIONAL"


def _canonical(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return " ".join(value.strip().lower().split())
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, Mapping):
        pairs = []
        for key, item in value.items():
            if str(key).strip().lower() in _FINGERPRINT_EXCLUDED:
                continue
            pairs.append(f"{str(key).strip().lower()}={_canonical(item)}")
        return "{" + ",".join(sorted(pairs)) + "}"
    if isinstance(value, (list, tuple, set, frozenset)):
        return "[" + "|".join(sorted(_canonical(item) for item in value)) + "]"
    return " ".join(str(value).strip().lower().split())


def normalize_condition(condition: Mapping[str, Any] | None) -> dict[str, Any]:
    """Canonical condition projection with volatile event fields removed."""
    if not isinstance(condition, Mapping):
        return {}
    return {
        str(key).strip().lower(): value
        for key, value in condition.items()
        if str(key).strip().lower() not in _FINGERPRINT_EXCLUDED
    }


def condition_fingerprint(
    tenant: str,
    entity: str,
    event_type: str,
    policy_version: str,
    normalized_condition: Mapping[str, Any] | None,
) -> str:
    """Stable identity of a condition, excluding investigation and collection time.

    The caller may pass a condition that still contains ``investigation_id`` or
    ``collected_at``; those keys are stripped before hashing so two runs of the
    same condition always produce the same fingerprint.
    """
    parts = (
        " ".join(str(tenant or "").strip().lower().split()),
        " ".join(str(entity or "").strip().lower().split()),
        " ".join(str(event_type or "").strip().upper().split()),
        str(policy_version or "").strip(),
        _canonical(normalize_condition(normalized_condition)),
    )
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return "ac-" + digest[:24]


@dataclass(frozen=True)
class AlertCondition:
    tenant_id: str
    entity: str
    event_type: str
    policy_version: str = POLICY_VERSION
    condition: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "condition", normalize_condition(self.condition))

    @property
    def fingerprint(self) -> str:
        return condition_fingerprint(
            self.tenant_id, self.entity, self.event_type,
            self.policy_version, self.condition,
        )

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (
            self.tenant_id.strip().lower(),
            self.entity.strip().lower(),
            self.event_type.strip().upper(),
            self.policy_version,
        )


@dataclass(frozen=True)
class AlertOccurrence:
    """One lifecycle transition of one alert condition."""

    occurrence_id: str
    fingerprint: str
    state: AlertState
    tenant_id: str
    entity: str
    event_type: str
    policy_version: str
    observed_at: str
    family: AlertFamily = AlertFamily.DISCOVERY
    severity_category: SeverityCategory = SeverityCategory.INFORMATIONAL
    rule_ids: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    uncertainty: tuple[str, ...] = ()
    summary: str = ""
    previous_fingerprint: str = ""
    recurrence_of: str = ""
    notify: bool = True
    duplicate: bool = False

    def __post_init__(self) -> None:
        for name, enum_type in (
            ("state", AlertState),
            ("severity_category", SeverityCategory),
            ("family", AlertFamily),
        ):
            current = getattr(self, name)
            if not isinstance(current, enum_type):
                object.__setattr__(self, name, enum_type(str(current).split(".")[-1]))
        for name in ("rule_ids", "evidence_refs", "uncertainty"):
            values = getattr(self, name)
            if isinstance(values, str):
                values = (values,)
            object.__setattr__(self, name, tuple(values or ()))

    def to_dict(self) -> dict[str, Any]:
        text = lambda v: str(getattr(v, "value", v))
        return {
            "occurrence_id": self.occurrence_id,
            "fingerprint": self.fingerprint,
            "state": text(self.state),
            "tenant_id": self.tenant_id,
            "entity": self.entity,
            "event_type": self.event_type,
            "policy_version": self.policy_version,
            "observed_at": self.observed_at,
            "family": text(self.family),
            "severity_category": text(self.severity_category),
            "rule_ids": list(self.rule_ids),
            "evidence_refs": list(self.evidence_refs),
            "uncertainty": list(self.uncertainty),
            "summary": self.summary,
            "previous_fingerprint": self.previous_fingerprint,
            "recurrence_of": self.recurrence_of,
            "notify": self.notify,
            "duplicate": self.duplicate,
        }


def _occurrence_id(fingerprint: str, state: AlertState, observed_at: str) -> str:
    raw = f"{fingerprint}|{state.value}|{observed_at}".encode("utf-8")
    return "ao-" + hashlib.sha256(raw).hexdigest()[:20]


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.isoformat() + "Z"
    return "" if value is None else str(value)


class AlertLifecycle:
    """Transition alerts through their lifecycle using an injected store.

    Required store methods: ``get_alert_state(key_hash)``,
    ``save_alert_state(key_hash, state)``, ``append_alert_occurrence(occurrence)``
    and ``list_alert_states()``. A missing store method degrades to a purely
    in-memory lifecycle, which keeps offline tests deterministic.
    """

    OPEN_STATES = frozenset({
        AlertState.NEW, AlertState.UNCHANGED, AlertState.UPDATED,
        AlertState.ACKNOWLEDGED, AlertState.RECURRED,
    })

    def __init__(self, store: Any = None, clock: Clock | None = None) -> None:
        self.store = store
        self.clock = clock or Clock()
        self._memory: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _key_hash(condition: AlertCondition) -> str:
        raw = "|".join(condition.key).encode("utf-8")
        return "ak-" + hashlib.sha256(raw).hexdigest()[:20]

    def _get_state(self, key_hash: str) -> dict[str, Any] | None:
        getter = getattr(self.store, "get_alert_state", None) if self.store else None
        if callable(getter):
            return getter(key_hash)
        return self._memory.get(key_hash)

    def _save_state(self, key_hash: str, state: dict[str, Any]) -> None:
        saver = getattr(self.store, "save_alert_state", None) if self.store else None
        if callable(saver):
            saver(key_hash, state)
        else:
            self._memory[key_hash] = state

    def _append(self, occurrence: AlertOccurrence) -> None:
        appender = getattr(self.store, "append_alert_occurrence", None) if self.store else None
        if callable(appender) and occurrence.notify:
            appender(occurrence)

    @staticmethod
    def _from_candidate(candidate: Any) -> AlertCondition:
        return AlertCondition(
            tenant_id=candidate.tenant_id,
            entity=candidate.entity,
            event_type=candidate.event_type,
            policy_version=candidate.policy_version,
            condition=candidate.condition,
        )

    def record(
        self, candidate: Any, *, context: Mapping[str, Any] | None = None
    ) -> AlertOccurrence:
        ctx = context if isinstance(context, Mapping) else {}
        condition = self._from_candidate(candidate)
        key_hash = self._key_hash(condition)
        fingerprint = condition.fingerprint
        prior = self._get_state(key_hash)
        observed_at = _iso(ctx.get("observed_at") or self.clock.now())

        recurrence_of = ""
        previous_fingerprint = ""
        duplicate = False
        notify = True
        if prior is None:
            state = AlertState.NEW
        else:
            previous_fingerprint = str(prior.get("fingerprint", ""))
            resolved = set(prior.get("resolved_fingerprints") or ())
            prior_state = AlertState(str(prior.get("state", AlertState.NEW.value)).split(".")[-1])
            if prior_state is AlertState.RESOLVED:
                if fingerprint in resolved or fingerprint == previous_fingerprint:
                    state = AlertState.RECURRED
                    recurrence_of = fingerprint
                else:
                    state = AlertState.NEW
            elif fingerprint == previous_fingerprint:
                state = AlertState.UNCHANGED
                duplicate = True
                notify = False
            else:
                state = AlertState.UPDATED

        occurrence = AlertOccurrence(
            occurrence_id=_occurrence_id(fingerprint, state, observed_at),
            fingerprint=fingerprint,
            state=state,
            tenant_id=condition.tenant_id,
            entity=condition.entity,
            event_type=condition.event_type,
            policy_version=condition.policy_version,
            observed_at=observed_at,
            family=getattr(candidate, "family", AlertFamily.DISCOVERY),
            severity_category=getattr(candidate, "severity_category", SeverityCategory.INFORMATIONAL),
            rule_ids=getattr(candidate, "rule_ids", ()),
            evidence_refs=getattr(candidate, "evidence_refs", ()),
            uncertainty=getattr(candidate, "uncertainty", ()),
            summary=str(getattr(candidate, "summary", "")),
            previous_fingerprint=previous_fingerprint,
            recurrence_of=recurrence_of,
            notify=notify,
            duplicate=duplicate,
        )
        history = list(prior.get("history") or ()) if prior else []
        if fingerprint not in history:
            history.append(fingerprint)
        self._save_state(key_hash, {
            "fingerprint": fingerprint,
            "state": state.value,
            "last_seen_at": observed_at,
            "history": history,
            "resolved_fingerprints": list(prior.get("resolved_fingerprints") or ()) if prior else [],
        })
        self._append(occurrence)
        return occurrence

    def _find_by_fingerprint(self, fingerprint: str) -> str | None:
        lister = getattr(self.store, "list_alert_states", None) if self.store else None
        if callable(lister):
            candidates = [(k, self._get_state(k)) for k in lister()]
        else:
            candidates = list(self._memory.items())
        for key_hash, state in candidates:
            if state and state.get("fingerprint") == fingerprint:
                return key_hash
        return None

    def acknowledge(
        self, fingerprint: str, *, context: Mapping[str, Any] | None = None
    ) -> AlertOccurrence | None:
        ctx = context if isinstance(context, Mapping) else {}
        key_hash = self._find_by_fingerprint(fingerprint)
        if key_hash is None:
            return None
        state = self._get_state(key_hash) or {}
        current = AlertState(str(state.get("state", "")).split(".")[-1])
        if current not in self.OPEN_STATES:
            return None
        observed_at = _iso(ctx.get("observed_at") or self.clock.now())
        occurrence = AlertOccurrence(
            occurrence_id=_occurrence_id(fingerprint, AlertState.ACKNOWLEDGED, observed_at),
            fingerprint=fingerprint,
            state=AlertState.ACKNOWLEDGED,
            tenant_id=str(ctx.get("tenant_id", "")),
            entity=str(ctx.get("entity", "")),
            event_type=str(ctx.get("event_type", "")),
            policy_version=str(ctx.get("policy_version", POLICY_VERSION)),
            observed_at=observed_at,
            previous_fingerprint=fingerprint,
            summary="Acknowledged by operator; no threat inference.",
        )
        state["state"] = AlertState.ACKNOWLEDGED.value
        state["last_seen_at"] = observed_at
        self._save_state(key_hash, state)
        self._append(occurrence)
        return occurrence

    def resolve(
        self,
        fingerprint: str,
        *,
        context: Mapping[str, Any] | None = None,
        evidence_refs: Iterable[str] = (),
    ) -> AlertOccurrence | None:
        """Resolve only on authoritative evidence.

        Unavailable or missing evidence can never resolve an alert; doing so
        would silently clear a condition that was simply not observed.
        """
        ctx = context if isinstance(context, Mapping) else {}
        unavailable = bool(ctx.get("unavailable_evidence")) or bool(ctx.get("evidence_unavailable"))
        # Resolution must be explicitly asserted as authoritative. Missing or
        # unavailable evidence can never clear an alert.
        authoritative = bool(ctx.get("authoritative_resolution"))
        if unavailable or not authoritative:
            return None
        key_hash = self._find_by_fingerprint(fingerprint)
        if key_hash is None:
            return None
        state = self._get_state(key_hash) or {}
        observed_at = _iso(ctx.get("observed_at") or self.clock.now())
        refs = tuple(dict.fromkeys(str(ref) for ref in (evidence_refs or ())))
        if not refs:
            return None  # resolution must cite evidence
        occurrence = AlertOccurrence(
            occurrence_id=_occurrence_id(fingerprint, AlertState.RESOLVED, observed_at),
            fingerprint=fingerprint,
            state=AlertState.RESOLVED,
            tenant_id=str(ctx.get("tenant_id", "")),
            entity=str(ctx.get("entity", "")),
            event_type=str(ctx.get("event_type", "")),
            policy_version=str(ctx.get("policy_version", POLICY_VERSION)),
            observed_at=observed_at,
            evidence_refs=refs,
            previous_fingerprint=str(state.get("fingerprint", fingerprint)),
            summary="Resolved on authoritative evidence; no threat inference.",
        )
        resolved = list(state.get("resolved_fingerprints") or ())
        if fingerprint not in resolved:
            resolved.append(fingerprint)
        state["state"] = AlertState.RESOLVED.value
        state["resolved_fingerprints"] = resolved
        state["last_seen_at"] = observed_at
        self._save_state(key_hash, state)
        self._append(occurrence)
        return occurrence


__all__ = [
    "AlertState",
    "SeverityCategory",
    "AlertFamily",
    "AlertCondition",
    "AlertOccurrence",
    "AlertLifecycle",
    "condition_fingerprint",
    "normalize_condition",
]
