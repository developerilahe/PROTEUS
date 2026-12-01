"""DIE-12 evidence-backed alert policy (versioned, qualitative, offline).

The policy converts admissible observations into ``AlertCandidate`` objects.
Every candidate carries evidence references, rule ids, entity scope,
timestamps, uncertainty and a severity category. There are no scores,
probabilities, calibrated weights or machine-generated threat verdicts.
Operational events are kept in a separate family and can never become security
alerts. All forbidden inferences in the DIE-12 contract are enforced here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

from ..temporal import ChangeEngine, ChangeOutcome
from .alerts import (
    AlertFamily,
    SeverityCategory,
    condition_fingerprint,
)
from .watchlist import POLICY_VERSION

R001_DISCOVERY = "R001_DISCOVERY_OBSERVED"
R010_DNS_MEANINGFUL_CHANGE = "R010_DNS_MEANINGFUL_SET_CHANGE"
R011_DNS_TIMEOUT_NOT_REMOVAL = "R011_DNS_TIMEOUT_NOT_REMOVAL"
R012_NS_MX_RELEVANT_CHANGE = "R012_NS_MX_RELEVANT_CHANGE"
R020_SUPPORTED_RDAP_CHANGE = "R020_SUPPORTED_RDAP_CHANGE"
R030_CERT_CHANGE = "R030_CERT_CHANGE_INFORMATIONAL"
R031_NEW_CERT_NOT_SUSPICIOUS = "R031_NEW_CERT_NOT_SUSPICIOUS"
R040_COMPARABLE_SCREENSHOT = "R040_COMPARABLE_SCREENSHOT_CHANGE"
R041_CHANGED_FAVICON_ASSET = "R041_CHANGED_FAVICON_ASSET"
R042_AUTH_FORM_CHANGE = "R042_AUTH_FORM_CHANGE_INFORMATIONAL"
R043_NEW_LOGIN_FORM_NOT_THEFT = "R043_NEW_LOGIN_FORM_NOT_CREDENTIAL_THEFT"
R044_FORM_DESTINATION_CHANGE = "R044_FORM_DESTINATION_CHANGE"
R045_REDIRECT_CHANGE = "R045_REDIRECT_CHANGE"
R050_NEW_ELIGIBLE_EDGE = "R050_NEW_ELIGIBLE_EDGE"
R051_MATERIAL_STRENGTH_CHANGE = "R051_MATERIAL_STRENGTH_CHANGE"
R052_CLUSTER_MEMBERSHIP = "R052_CLUSTER_MEMBERSHIP_INFORMATIONAL"
R053_SHARED_CDN_NOT_CAMPAIGN = "R053_SHARED_CDN_NOT_CAMPAIGN"
R060_INDEPENDENT_SECURITY_EVIDENCE = "R060_INDEPENDENT_SECURITY_EVIDENCE"
R061_OWNERSHIP_NOT_SUPPRESS_COMPROMISE = "R061_OWNERSHIP_DOES_NOT_SUPPRESS_COMPROMISE"
R070_TIMEOUT = "R070_OPERATIONAL_TIMEOUT"
R071_PROVIDER_UNAVAILABLE = "R071_OPERATIONAL_PROVIDER_UNAVAILABLE"
R072_BUDGET_EXHAUSTED = "R072_OPERATIONAL_BUDGET_EXHAUSTED"
R073_JOB_FAILURE = "R073_OPERATIONAL_JOB_FAILURE"
R074_OVERDUE = "R074_OPERATIONAL_OVERDUE"
R075_STORAGE_FAILURE = "R075_OPERATIONAL_STORAGE_FAILURE"
R090_UNSUPPORTED_COMPARISON = "R090_UNSUPPORTED_TEMPORAL_COMPARISON_SUPPRESSED"
R091_OCR_UNAVAILABLE = "R091_UNAVAILABLE_OCR_SUPPRESSED"
R092_FABRICATED_VISUAL = "R092_FABRICATED_VISUAL_SUPPRESSED"
R093_PROHIBITED_DATA = "R093_PROHIBITED_DATA_SUPPRESSED"
R094_GENERATED_CANDIDATE = "R094_GENERATED_CANDIDATE_NOT_OBSERVED_DOMAIN"
R095_LEGACY_SCORE_IGNORED = "R095_UNCALIBRATED_LEGACY_SCORE_IGNORED"
R096_UNCHANGED = "R096_UNCHANGED_CONDITION_SUPPRESSED"
R097_CLUSTER_NO_THREAT = "R097_CLUSTER_MEMBERSHIP_NO_THREAT_INHERITANCE"

POLICY_RULES: tuple[str, ...] = (
    R001_DISCOVERY, R010_DNS_MEANINGFUL_CHANGE, R011_DNS_TIMEOUT_NOT_REMOVAL,
    R012_NS_MX_RELEVANT_CHANGE, R020_SUPPORTED_RDAP_CHANGE, R030_CERT_CHANGE,
    R031_NEW_CERT_NOT_SUSPICIOUS, R040_COMPARABLE_SCREENSHOT,
    R041_CHANGED_FAVICON_ASSET, R042_AUTH_FORM_CHANGE,
    R043_NEW_LOGIN_FORM_NOT_THEFT, R044_FORM_DESTINATION_CHANGE,
    R045_REDIRECT_CHANGE, R050_NEW_ELIGIBLE_EDGE, R051_MATERIAL_STRENGTH_CHANGE,
    R052_CLUSTER_MEMBERSHIP, R053_SHARED_CDN_NOT_CAMPAIGN,
    R060_INDEPENDENT_SECURITY_EVIDENCE, R061_OWNERSHIP_NOT_SUPPRESS_COMPROMISE,
    R070_TIMEOUT, R071_PROVIDER_UNAVAILABLE, R072_BUDGET_EXHAUSTED,
    R073_JOB_FAILURE, R074_OVERDUE, R075_STORAGE_FAILURE,
    R090_UNSUPPORTED_COMPARISON, R091_OCR_UNAVAILABLE, R092_FABRICATED_VISUAL,
    R093_PROHIBITED_DATA, R094_GENERATED_CANDIDATE, R095_LEGACY_SCORE_IGNORED,
    R096_UNCHANGED, R097_CLUSTER_NO_THREAT,
)
ALERT_POLICY_VERSION = POLICY_VERSION

_UNAVAILABLE_TOKENS = (
    "TIMEOUT", "UNAVAILABLE", "OUTAGE", "FAILED", "ERROR", "DENIED",
    "BLOCKED", "NOT COLLECTED", "NOT SUPPLIED",
)
_AUTHORITATIVE_NEGATIVES = frozenset({
    "NXDOMAIN", "AUTHORITATIVE_NXDOMAIN", "AUTHORITATIVE_ABSENT",
    "AUTHORITATIVE_NEGATIVE", "AUTHORITATIVE_NO_RECORDS",
})

_KIND_MAP: dict[str, tuple[str | None, AlertFamily]] = {
    "DNS": ("dns", AlertFamily.INFRASTRUCTURE),
    "DNS_SET": ("dns", AlertFamily.INFRASTRUCTURE),
    "RDAP": ("rdap", AlertFamily.INFRASTRUCTURE),
    "TLS": ("tls", AlertFamily.INFRASTRUCTURE),
    "CERT": ("tls", AlertFamily.INFRASTRUCTURE),
    "VISUAL": ("visual", AlertFamily.VISUAL),
    "SCREENSHOT": ("visual", AlertFamily.VISUAL),
    "FAVICON": ("visual", AlertFamily.VISUAL),
    "ASSET": ("visual", AlertFamily.VISUAL),
    "BEHAVIORAL": ("behavioral", AlertFamily.BEHAVIORAL),
    "FORM": ("behavioral", AlertFamily.BEHAVIORAL),
    "REDIRECT": ("behavioral", AlertFamily.BEHAVIORAL),
    "INFRASTRUCTURE": ("infrastructure", AlertFamily.INFRASTRUCTURE),
    "AVAILABILITY": (None, AlertFamily.AVAILABILITY),
    "DISCOVERY": (None, AlertFamily.DISCOVERY),
    "RELATIONSHIP": (None, AlertFamily.RELATIONSHIP),
    "EDGE": (None, AlertFamily.RELATIONSHIP),
    "CLUSTER": (None, AlertFamily.RELATIONSHIP),
    "INDEPENDENT_ABUSE": (None, AlertFamily.SECURITY_EVIDENCE),
    "INDEPENDENT_SECURITY": (None, AlertFamily.SECURITY_EVIDENCE),
    "OPERATIONAL": (None, AlertFamily.OPERATIONAL),
}


def _get(obs: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in obs:
            return obs[name]
    return default


def _upper(value: Any) -> str:
    return "" if value is None else str(value).strip().upper()


def _text(value: Any) -> str:
    return "" if value is None else " ".join(str(value).strip().split())


def _tuple(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        return (values,) if values else ()
    if isinstance(values, Mapping):
        return tuple(str(item) for item in values.values() if item)
    try:
        return tuple(str(item) for item in values if item)
    except TypeError:
        return (str(values),)


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.isoformat() + "Z"
    return _text(value)


def _status(obs: Mapping[str, Any]) -> str:
    return _upper(_get(obs, "status", "availability", "state"))


def _is_unavailable(status: str) -> bool:
    return any(token in status for token in _UNAVAILABLE_TOKENS)


def _is_authoritative_negative(status: str, obs: Mapping[str, Any]) -> bool:
    return status in _AUTHORITATIVE_NEGATIVES or (
        bool(_get(obs, "authoritative")) and status in {"NODATA", "NO_RECORDS", "ABSENT"}
    )


def _refs(obs: Mapping[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    for value in (
        _get(obs, "observation_id", "id"),
        _tuple(_get(obs, "sources", "source")),
    ):
        refs.extend(_tuple(value))
    artifact = _get(obs, "artifact", "artifact_metadata")
    if isinstance(artifact, Mapping):
        for key in ("sha256", "path", "artifact_id"):
            if artifact.get(key):
                refs.append(str(artifact[key]))
    return tuple(dict.fromkeys(refs))


@dataclass(frozen=True)
class AlertCandidate:
    """A proposed alert with full evidence lineage and no numeric score."""

    tenant_id: str
    entity: str
    event_type: str
    family: AlertFamily
    severity_category: SeverityCategory
    condition: dict[str, Any] = field(default_factory=dict)
    rule_ids: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    uncertainty: tuple[str, ...] = ()
    summary: str = ""
    observed_at: str = ""
    entity_scope: str = "UNKNOWN"
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        for name, enum_type in (
            ("family", AlertFamily), ("severity_category", SeverityCategory)
        ):
            current = getattr(self, name)
            if not isinstance(current, enum_type):
                object.__setattr__(self, name, enum_type(str(current).split(".")[-1]))
        object.__setattr__(self, "condition", normalize(self.condition))
        object.__setattr__(self, "rule_ids", tuple(dict.fromkeys(self.rule_ids or ())))
        object.__setattr__(self, "evidence_refs", tuple(dict.fromkeys(self.evidence_refs or ())))
        object.__setattr__(self, "uncertainty", tuple(dict.fromkeys(self.uncertainty or ())))

    @property
    def condition_fingerprint(self) -> str:
        return condition_fingerprint(
            self.tenant_id, self.entity, self.event_type,
            self.policy_version, self.condition,
        )

    @property
    def candidate_id(self) -> str:
        return "c-" + hashlib.sha256(
            self.condition_fingerprint.encode("utf-8")
        ).hexdigest()[:20]

    def to_dict(self) -> dict[str, Any]:
        text = lambda v: str(getattr(v, "value", v))
        return {
            "candidate_id": self.candidate_id,
            "condition_fingerprint": self.condition_fingerprint,
            "tenant_id": self.tenant_id,
            "entity": self.entity,
            "event_type": self.event_type,
            "family": text(self.family),
            "severity_category": text(self.severity_category),
            "condition": dict(self.condition),
            "rule_ids": list(self.rule_ids),
            "evidence_refs": list(self.evidence_refs),
            "uncertainty": list(self.uncertainty),
            "summary": self.summary,
            "observed_at": self.observed_at,
            "entity_scope": self.entity_scope,
            "policy_version": self.policy_version,
        }


def normalize(condition: Mapping[str, Any] | None) -> dict[str, Any]:
    """Drop volatile event fields from a condition before identity is derived."""
    excluded = {
        "investigation_id", "collected_at", "collection_timestamp",
        "observed_at", "timestamp", "at",
    }
    if not isinstance(condition, Mapping):
        return {}
    return {
        str(key).strip().lower(): value
        for key, value in condition.items()
        if str(key).strip().lower() not in excluded
    }


class AlertPolicy:
    """Translate admissible observations into deterministic alert candidates."""

    def __init__(self, version: str = POLICY_VERSION) -> None:
        self.version = version

    def evaluate(
        self,
        previous_observations: Iterable[Mapping[str, Any]],
        current_observations: Iterable[Mapping[str, Any]],
        *,
        context: Mapping[str, Any],
    ) -> list[AlertCandidate]:
        ctx = context if isinstance(context, Mapping) else {}
        previous = [obs for obs in (previous_observations or ()) if isinstance(obs, Mapping)]
        current = [obs for obs in (current_observations or ()) if isinstance(obs, Mapping)]

        tenant = _text(_get(ctx, "tenant_id", "organization_id", default=""))
        entity = _text(_get(ctx, "entity", "entity_key", "domain", default=""))
        scope = _upper(_get(ctx, "entity_scope", default="UNKNOWN")) or "UNKNOWN"
        observed_at = _iso(_get(ctx, "observed_at", "now", "evaluated_at"))

        # Prohibited data suppresses all alerting; legacy scores are never used.
        if bool(ctx.get("prohibited_data")):
            return []

        generated = bool(ctx.get("generated_candidate") or ctx.get("entity_is_generated_candidate"))
        ocr_unavailable = ctx.get("ocr_available") is False
        score_keys = ("score", "legacy_score", "uncalibrated_score")
        legacy_present = any(key in ctx for key in score_keys) or any(
            key in obs for obs in tuple(previous) + tuple(current) for key in score_keys
        )
        shared_global_rules = (R095_LEGACY_SCORE_IGNORED,) if legacy_present else ()

        index: dict[tuple[str, str], Mapping[str, Any]] = {}
        for obs in previous:
            index[(self._kind(obs), _text(_get(obs, "entity_key", "entity", "domain", default="")).lower())] = obs

        candidates: list[AlertCandidate] = []
        for obs in current:
            kind = self._kind(obs)
            if kind == "OPERATIONAL":
                candidates.extend(self._operational_from_observation(obs, tenant, entity, scope, observed_at))
                continue
            if generated:
                # A generated candidate is not an observed domain; only
                # operational events may still be reported for the job.
                continue
            if kind in {"INDEPENDENT_ABUSE", "INDEPENDENT_SECURITY"}:
                if not generated:
                    candidates.append(self._independent(obs, tenant, entity, scope, observed_at, ctx))
                continue
            if kind in {"RELATIONSHIP", "EDGE", "CLUSTER"}:
                candidates.extend(
                    self._relationship(obs, kind, tenant, entity, scope, observed_at, ctx)
                )
                continue

            temporal_kind, family = _KIND_MAP.get(kind, (None, AlertFamily.DISCOVERY))
            status = _status(obs)
            if _is_unavailable(status):
                # DNS (and any other) timeout is an operational event, never a
                # removal or a threat signal.
                candidates.append(self._operational(
                    R070_TIMEOUT, "TIMEOUT", tenant, entity, scope, observed_at,
                    family=AlertFamily.OPERATIONAL,
                    refs=_refs(obs),
                    detail=_text(_get(obs, "reason", default="collection timed out")),
                ))
                continue
            if kind == "AVAILABILITY":
                if _upper(_get(obs, "availability", "state")) in {"DOWN", "OUTAGE", "UNAVAILABLE"}:
                    candidates.append(self._operational(
                        R070_TIMEOUT, "AVAILABILITY_DOWN", tenant, entity, scope, observed_at,
                        family=AlertFamily.AVAILABILITY, refs=_refs(obs), detail=status,
                    ))
                continue
            if kind == "DISCOVERY" or temporal_kind is None:
                candidates.append(self._discovery(obs, tenant, entity, scope, observed_at))
                continue

            obs_entity = _text(_get(obs, "entity_key", "entity", "domain", default="")).lower()
            before = index.get((kind, obs_entity))
            if before is None:
                candidates.append(self._discovery(obs, tenant, entity, scope, observed_at))
                continue

            if kind in {"VISUAL", "SCREENSHOT", "FAVICON", "ASSET"}:
                if bool(_get(obs, "fabricated", default=False)) or self._artifact_unavailable(obs):
                    continue  # fabricated / unavailable visuals never alert
                if ocr_unavailable and (
                    self._uses_ocr(before, obs)
                    or bool(ctx.get("uses_ocr") or ctx.get("ocr_used"))
                ):
                    continue

            try:
                results = ChangeEngine().compare(before, obs, kind=temporal_kind)
            except (ValueError, TypeError, KeyError):
                continue  # unsupported temporal comparison -> no alert

            for result in results:
                candidate = self._from_change(
                    result, kind, family, tenant, entity, scope, observed_at, obs, before
                )
                if candidate is not None:
                    candidates.append(candidate)

        for event in ctx.get("operational_events") or ():
            if isinstance(event, Mapping):
                candidates.extend(self._operational_from_event(event, tenant, entity, scope, observed_at))

        merged = self._merge(candidates, shared_global_rules, observed_at)
        return merged

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _kind(obs: Mapping[str, Any]) -> str:
        raw = _upper(_get(obs, "kind", "type", "observation_type", "signal", default="DNS"))
        return raw.replace("-", "_").replace(" ", "_")

    @staticmethod
    def _artifact_unavailable(obs: Mapping[str, Any]) -> bool:
        artifact = _get(obs, "artifact", "artifact_metadata")
        if not isinstance(artifact, Mapping):
            return False
        return artifact.get("available") is False or bool(artifact.get("synthetic"))

    @staticmethod
    def _uses_ocr(*observations: Mapping[str, Any]) -> bool:
        for obs in observations:
            if bool(_get(obs, "uses_ocr", "ocr_used", default=False)):
                return True
            method = _upper(_get(obs, "method", "algorithm", default=""))
            if "OCR" in method:
                return True
        return False

    def _base(
        self, *, tenant: str, entity: str, event_type: str,
        family: AlertFamily, severity: SeverityCategory, condition: Mapping[str, Any],
        rules: Sequence[str], refs: Sequence[str], observed_at: str, scope: str,
        uncertainty: Sequence[str] = (), summary: str = "",
    ) -> AlertCandidate:
        return AlertCandidate(
            tenant_id=tenant,
            entity=entity,
            event_type=event_type,
            family=family,
            severity_category=severity,
            condition=dict(condition),
            rule_ids=tuple(rules),
            evidence_refs=tuple(refs),
            uncertainty=tuple(uncertainty),
            summary=summary,
            observed_at=observed_at,
            entity_scope=scope,
            policy_version=self.version,
        )

    def _discovery(
        self, obs: Mapping[str, Any], tenant: str, entity: str, scope: str, observed_at: str
    ) -> AlertCandidate:
        kind = self._kind(obs)
        return self._base(
            tenant=tenant, entity=entity, event_type=f"DISCOVERY::{kind}",
            family=AlertFamily.DISCOVERY, severity=SeverityCategory.INFORMATIONAL,
            condition={"event": "DISCOVERY", "kind": kind, "scope": scope},
            rules=(R001_DISCOVERY,), refs=_refs(obs), observed_at=observed_at,
            scope=scope, uncertainty=_tuple(_get(obs, "uncertainty")),
            summary="Entity observed for the first time; discovery is informational, not a threat.",
        )

    def _independent(
        self, obs: Mapping[str, Any], tenant: str, entity: str, scope: str,
        observed_at: str, ctx: Mapping[str, Any],
    ) -> AlertCandidate:
        rules = [R060_INDEPENDENT_SECURITY_EVIDENCE]
        if _upper(_get(ctx, "ownership_state", default="UNKNOWN")) in {
            "VERIFIED_OWNED", "VERIFIED_AUTHORIZED"
        }:
            rules.append(R061_OWNERSHIP_NOT_SUPPRESS_COMPROMISE)
        return self._base(
            tenant=tenant, entity=entity, event_type="SECURITY::INDEPENDENT_EVIDENCE",
            family=AlertFamily.SECURITY_EVIDENCE, severity=SeverityCategory.SECURITY_REVIEW,
            condition={
                "event": "INDEPENDENT_SECURITY_EVIDENCE",
                "signal": _text(_get(obs, "signal", default="INDEPENDENT_ABUSE")),
                "scope": scope,
            },
            rules=rules, refs=_refs(obs), observed_at=observed_at, scope=scope,
            uncertainty=_tuple(_get(obs, "uncertainty")),
            summary="Independent abuse evidence requires analyst review; ownership never suppresses it.",
        )

    def _relationship(
        self, obs: Mapping[str, Any], kind: str, tenant: str, entity: str,
        scope: str, observed_at: str, ctx: Mapping[str, Any],
    ) -> list[AlertCandidate]:
        out: list[AlertCandidate] = []
        edge_type = _upper(_get(obs, "edge_type", "relationship_type", default=""))
        shared = bool(_get(obs, "shared_resource", "shared_infrastructure", "hub_prone", default=False))
        if "CDN" in edge_type or shared:
            out.append(self._base(
                tenant=tenant, entity=entity, event_type="RELATIONSHIP::SHARED_RESOURCE",
                family=AlertFamily.RELATIONSHIP, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "SHARED_RESOURCE", "edge_type": edge_type, "scope": scope},
                rules=(R053_SHARED_CDN_NOT_CAMPAIGN, R097_CLUSTER_NO_THREAT),
                refs=_refs(obs), observed_at=observed_at, scope=scope,
                summary="Shared infrastructure is not a campaign and implies no common control.",
            ))
            return out
        if kind == "CLUSTER" or bool(_get(obs, "cluster_membership", default=False)):
            out.append(self._base(
                tenant=tenant, entity=entity, event_type="RELATIONSHIP::CLUSTER_MEMBERSHIP",
                family=AlertFamily.RELATIONSHIP, severity=SeverityCategory.INFORMATIONAL,
                condition={
                    "event": "CLUSTER_MEMBERSHIP",
                    "cluster_id": _text(_get(obs, "cluster_id", default="")),
                    "scope": scope,
                },
                rules=(R052_CLUSTER_MEMBERSHIP, R097_CLUSTER_NO_THREAT),
                refs=_refs(obs), observed_at=observed_at, scope=scope,
                summary="Cluster membership is contextual; no threat verdict is inherited.",
            ))
            return out
        state = _upper(_get(obs, "edge_status", "state", default=""))
        if state in {"NEW_ELIGIBLE", "ADDED"} or bool(_get(obs, "is_new_edge", default=False)):
            out.append(self._base(
                tenant=tenant, entity=entity, event_type="RELATIONSHIP::NEW_EDGE",
                family=AlertFamily.RELATIONSHIP, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "NEW_ELIGIBLE_EDGE", "edge_type": edge_type, "scope": scope},
                rules=(R050_NEW_ELIGIBLE_EDGE,), refs=_refs(obs), observed_at=observed_at,
                scope=scope, summary="New eligible edge is an observed relationship, not a campaign.",
            ))
        if bool(_get(obs, "strength_change", default=False)):
            out.append(self._base(
                tenant=tenant, entity=entity, event_type="RELATIONSHIP::STRENGTH_CHANGE",
                family=AlertFamily.RELATIONSHIP, severity=SeverityCategory.INFORMATIONAL,
                condition={
                    "event": "MATERIAL_STRENGTH_CHANGE",
                    "from": _text(_get(obs, "previous_strength", default="")),
                    "to": _text(_get(obs, "current_strength", default="")),
                    "scope": scope,
                },
                rules=(R051_MATERIAL_STRENGTH_CHANGE,), refs=_refs(obs),
                observed_at=observed_at, scope=scope,
                summary="Relationship strength change is contextual; no threat inference.",
            ))
        return out

    @staticmethod
    def _operational_rule(event_type: str) -> str | None:
        return {
            "TIMEOUT": R070_TIMEOUT,
            "PROVIDER_UNAVAILABLE": R071_PROVIDER_UNAVAILABLE,
            "BUDGET_EXHAUSTED": R072_BUDGET_EXHAUSTED,
            "JOB_FAILURE": R073_JOB_FAILURE,
            "OVERDUE": R074_OVERDUE,
            "STORAGE_FAILURE": R075_STORAGE_FAILURE,
        }.get(event_type.upper())

    def _operational(
        self, rule: str, event_type: str, tenant: str, entity: str, scope: str,
        observed_at: str, *, family: AlertFamily = AlertFamily.OPERATIONAL,
        refs: Sequence[str] = (), detail: str = "",
    ) -> AlertCandidate:
        return self._base(
            tenant=tenant, entity=entity, event_type=f"OPERATIONAL::{event_type}",
            family=family, severity=SeverityCategory.OPERATIONAL,
            condition={"event": event_type, "detail": detail, "scope": scope},
            rules=(rule,), refs=refs, observed_at=observed_at, scope=scope,
            summary="Operational condition; not a security alert and not a threat signal.",
        )

    def _operational_from_observation(
        self, obs: Mapping[str, Any], tenant: str, entity: str, scope: str, observed_at: str
    ) -> list[AlertCandidate]:
        event_type = _upper(_get(obs, "event_type", "event", default="TIMEOUT"))
        rule = self._operational_rule(event_type)
        if rule is None:
            return []
        return [self._operational(
            rule, event_type, tenant, entity, scope, observed_at, refs=_refs(obs),
            detail=_text(_get(obs, "reason", default="")),
        )]

    def _operational_from_event(
        self, event: Mapping[str, Any], tenant: str, entity: str, scope: str, observed_at: str
    ) -> list[AlertCandidate]:
        event_type = _upper(_get(event, "event_type", "event", default=""))
        rule = self._operational_rule(event_type)
        if rule is None:
            return []
        return [self._operational(
            rule, event_type, tenant, entity, scope, observed_at,
            refs=_tuple(_get(event, "evidence_refs", "evidence", default=())),
            detail=_text(_get(event, "reason", default="")),
        )]

    def _from_change(
        self, result: Any, kind: str, family: AlertFamily, tenant: str, entity: str,
        scope: str, observed_at: str, current: Mapping[str, Any], previous: Mapping[str, Any],
    ) -> AlertCandidate | None:
        outcome = result.outcome
        if outcome in {
            ChangeOutcome.UNCHANGED, ChangeOutcome.UNAVAILABLE,
            ChangeOutcome.INCOMPARABLE, ChangeOutcome.STALE, ChangeOutcome.CONFLICTED,
        }:
            return None  # no alert from unsupported, unavailable or unchanged comparisons
        if outcome not in {
            ChangeOutcome.ADDED, ChangeOutcome.CHANGED, ChangeOutcome.REMOVED_AUTHORITATIVE
        }:
            return None
        if _is_authoritative_negative(_status(current), current) and outcome is ChangeOutcome.ADDED:
            return None

        field = _text(getattr(result, "field", ""))
        refs = tuple(dict.fromkeys(
            _tuple(getattr(result, "previous_observation_id", ""))
            + _tuple(getattr(result, "current_observation_id", ""))
            + _tuple(getattr(result, "sources", ()))
            + _refs(current)
        ))
        uncertainty = tuple(dict.fromkeys(
            _tuple(getattr(result, "uncertainty", ()))
            + _tuple(_get(current, "uncertainty"))
        ))
        event_type = f"{kind}::{field}::{outcome.value}"

        # Infrastructure family rules ------------------------------------------------
        if kind in {"DNS", "DNS_SET"}:
            rule = (R012_NS_MX_RELEVANT_CHANGE if field.lower() in {"ns", "nameserver", "mx", "mx_records"}
                    else R010_DNS_MEANINGFUL_CHANGE)
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.INFRASTRUCTURE, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "DNS_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=(rule, R011_DNS_TIMEOUT_NOT_REMOVAL), refs=refs, observed_at=observed_at,
                scope=scope, uncertainty=uncertainty,
                summary="Meaningful DNS set change; not a threat verdict and not a timeout removal.",
            )
        if kind == "RDAP":
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.INFRASTRUCTURE, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "RDAP_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=(R020_SUPPORTED_RDAP_CHANGE,), refs=refs, observed_at=observed_at,
                scope=scope, uncertainty=uncertainty,
                summary="Supported RDAP field change; contextual only, not a verdict.",
            )
        if kind in {"TLS", "CERT"}:
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.INFRASTRUCTURE, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "CERT_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=(R030_CERT_CHANGE, R031_NEW_CERT_NOT_SUSPICIOUS), refs=refs,
                observed_at=observed_at, scope=scope, uncertainty=uncertainty,
                summary="Certificate change is informational; a new certificate is never suspicious by itself.",
            )
        if kind == "INFRASTRUCTURE":
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.INFRASTRUCTURE, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "INFRASTRUCTURE_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=(R010_DNS_MEANINGFUL_CHANGE,), refs=refs, observed_at=observed_at,
                scope=scope, uncertainty=uncertainty,
                summary="Infrastructure change is contextual, never a threat verdict.",
            )

        # Visual / behavioral family rules -------------------------------------------
        lower_field = field.lower()
        if kind in {"VISUAL", "SCREENSHOT", "FAVICON", "ASSET"}:
            if lower_field in {"favicon", "logo"}:
                rules = (R041_CHANGED_FAVICON_ASSET,)
                summary = "Changed favicon or asset is an observation; not a campaign or ownership claim."
            else:
                rules = (R040_COMPARABLE_SCREENSHOT,)
                summary = "Comparable screenshot change is an observation, not a verdict."
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.VISUAL, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "VISUAL_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=rules, refs=refs, observed_at=observed_at, scope=scope,
                uncertainty=uncertainty, summary=summary,
            )
        if kind in {"BEHAVIORAL", "FORM", "REDIRECT"}:
            if "destination" in lower_field:
                rules, summary = (R044_FORM_DESTINATION_CHANGE,), "Form destination change needs analyst context."
            elif "redirect" in lower_field:
                rules, summary = (R045_REDIRECT_CHANGE,), "Redirect change needs analyst context."
            else:
                rules = (R042_AUTH_FORM_CHANGE, R043_NEW_LOGIN_FORM_NOT_THEFT)
                summary = "Added or changed auth form is not, by itself, credential theft."
            return self._base(
                tenant=tenant, entity=entity, event_type=event_type,
                family=AlertFamily.BEHAVIORAL, severity=SeverityCategory.INFORMATIONAL,
                condition={"event": "BEHAVIORAL_CHANGE", "field": field, "outcome": outcome.value, "scope": scope},
                rules=rules, refs=refs, observed_at=observed_at, scope=scope,
                uncertainty=uncertainty, summary=summary,
            )
        return None

    def _merge(
        self, candidates: Iterable[AlertCandidate], extra_rules: Sequence[str], observed_at: str
    ) -> list[AlertCandidate]:
        grouped: dict[str, AlertCandidate] = {}
        for candidate in candidates:
            rules = tuple(dict.fromkeys(candidate.rule_ids + tuple(extra_rules)))
            adjusted = AlertCandidate(
                tenant_id=candidate.tenant_id,
                entity=candidate.entity,
                event_type=candidate.event_type,
                family=candidate.family,
                severity_category=candidate.severity_category,
                condition=dict(candidate.condition),
                rule_ids=rules,
                evidence_refs=candidate.evidence_refs,
                uncertainty=candidate.uncertainty,
                summary=candidate.summary,
                observed_at=candidate.observed_at or observed_at,
                entity_scope=candidate.entity_scope,
                policy_version=candidate.policy_version,
            )
            grouped.setdefault(adjusted.condition_fingerprint, adjusted)
        return [grouped[key] for key in sorted(grouped)]


__all__ = [
    "POLICY_VERSION", "ALERT_POLICY_VERSION", "POLICY_RULES",
    "AlertCandidate", "AlertPolicy", "normalize",
]
