"""DIE-13 evidence-grounded AI context builder, extended for DIE-14 cases.

The context handed to an external model is assembled **only** from stored,
authorized evidence. Callers supply opaque lookup selectors (investigation,
entity, cluster, alert and case identifiers); they never supply intelligence,
assessments or evidence content. A caller-supplied assessment or evidence blob
is not a supported input and cannot influence the context.

Case selectors are admitted only through a trusted, tenant-bound loader. Case
comments and investigation notes are carried as explicitly untrusted data and
are never citable as evidence.

Design invariants:
- Permissions are applied when the context is constructed and again immediately
  before the context is transmitted to a model. Unknown permission values fail
  closed.
- Every item keeps its evidence id, source, timestamps, scope, outcome,
  provenance, uncertainty and data-use restrictions.
- Observed facts, derived associations, verdicts and unavailable evidence are
  kept in distinct sections; derived associations and verdicts are never
  promoted to observed facts.
- Raw screenshots, raw HTML, secrets and credential values are never admitted.
- Ordering is deterministic and context is bounded, with explicit truncation
  disclosure.
- This module performs no scoring, ownership, alert, relationship or verdict
  mutation and makes no provider call.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from core.providers.enforcement import (
    DownstreamOperation,
    ProviderPolicyViolation,
    RuntimeMode,
    require_sink,
)

# Section vocabulary. Anything outside this set is an unknown permission and
# fails closed.
OBSERVED_SECTIONS: tuple[str, ...] = (
    "identity", "network", "visual", "behavioral", "historical",
    "monitoring", "ownership",
)
DERIVED_SECTIONS: tuple[str, ...] = ("relationships", "clusters")
VERDICT_SECTIONS: tuple[str, ...] = ("legacy_assessment", "unified_assessment")
# DIE-14: case state is supplied only by the trusted case loader and is indexed
# by an authorized case_id selector. Server-managed case facts stay observed;
# links to other objects stay derived; comments/notes are untrusted data and
# explicitly unavailable/expired/prohibited evidence never becomes a fact.
CASE_OBSERVED_SECTIONS: tuple[str, ...] = (
    "case_metadata", "case_assignment", "case_task", "case_activity",
)
CASE_DERIVED_SECTIONS: tuple[str, ...] = (
    "case_linked_investigation", "case_linked_alert", "case_linked_finding",
    "case_linked_entity", "case_linked_evidence",
)
CASE_UNTRUSTED_SECTIONS: tuple[str, ...] = ("case_comment", "case_investigation_note")
CASE_UNAVAILABLE_SECTIONS: tuple[str, ...] = ("case_unavailable_evidence",)
CASE_SECTIONS: tuple[str, ...] = (
    CASE_OBSERVED_SECTIONS + CASE_DERIVED_SECTIONS
    + CASE_UNTRUSTED_SECTIONS + CASE_UNAVAILABLE_SECTIONS
)
SECTION_KEYS: frozenset[str] = frozenset(
    OBSERVED_SECTIONS + DERIVED_SECTIONS + VERDICT_SECTIONS + CASE_SECTIONS
)

KNOWN_ROLES: frozenset[str] = frozenset({"owner", "admin", "member", "viewer"})
KNOWN_MODES: frozenset[str] = frozenset(mode.value for mode in RuntimeMode)

DEFAULT_MAX_ITEMS_PER_SECTION = 8
DEFAULT_MAX_TOTAL_ITEMS = 40
DEFAULT_MAX_CHARS_PER_FIELD = 240
DEFAULT_MAX_CONTEXT_CHARS = 12000

# Keys whose *values* must never reach an external model. Screenshots and HTML
# are included because they routinely embed credentials, tokens and PII.
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|apikey|credential|authorization"
    r"|auth[_-]?header|cookie|private[_-]?key|session[_-]?id|access[_-]?key"
    r"|client[_-]?secret|raw[_-]?html|full[_-]?html|html|screenshot|image[_-]?bytes"
    r"|page[_-]?source|request[_-]?body|response[_-]?body)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-[A-Za-z0-9]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b"
    r"|\bBearer\s+[A-Za-z0-9._\-]{16,}\b)",
)
_CONTROL_CHARS_RE = re.compile(r"[\u0000-\u001f\u007f]")

_SECTION_PRIORITY: dict[str, int] = {}
for _rank, _names in enumerate(
    (VERDICT_SECTIONS, OBSERVED_SECTIONS + CASE_OBSERVED_SECTIONS,
     DERIVED_SECTIONS + CASE_DERIVED_SECTIONS, CASE_UNTRUSTED_SECTIONS)
):
    for _name in _names:
        _SECTION_PRIORITY[_name] = 10 - _rank
for _name in CASE_UNAVAILABLE_SECTIONS:
    _SECTION_PRIORITY[_name] = 6


def _clean_text(value: Any, limit: int = DEFAULT_MAX_CHARS_PER_FIELD) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _CONTROL_CHARS_RE.sub(" ", value).strip()
    if not cleaned or _SENSITIVE_VALUE_RE.search(cleaned):
        return "[REDACTED]" if _SENSITIVE_VALUE_RE.search(cleaned) else None
    return cleaned[:limit] + "." if len(cleaned) > limit else cleaned


def _redact(value: Any, *, depth: int = 0, limit: int = DEFAULT_MAX_CHARS_PER_FIELD) -> Any:
    """JSON-safe, size-bounded projection with sensitive material removed."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= 2_147_483_647 else None
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else None
    if depth >= 6:
        return "[truncated]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_key, item in list(value.items())[:40]:
            key = str(raw_key)[:80]
            if _SENSITIVE_KEY_RE.search(key) or _SENSITIVE_VALUE_RE.search(key):
                out[key] = "[REDACTED]"
                continue
            out[key] = _redact(item, depth=depth + 1, limit=limit)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact(item, depth=depth + 1, limit=limit) for item in list(value)[:32]]
    if isinstance(value, str):
        cleaned = _clean_text(value, limit)
        return cleaned if cleaned is not None else ""
    return _clean_text(str(value), limit) or ""


def _string_list(value: Any, *, max_items: int = 8, max_len: int = 120) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for item in value[:max_items]:
        text = _clean_text(item if isinstance(item, str) else str(item), max_len)
        if text and text not in out:
            out.append(text)
    return out


def _stable_id(raw: Mapping[str, Any], section: str) -> str:
    for key in ("evidence_id", "observation_id", "artifact_id", "alert_id",
                "cluster_id", "finding_id", "id", "fingerprint"):
        value = raw.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value).strip()[:128]
    canonical = json.dumps(dict(raw), sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"{section}-{digest}"


def _first(raw: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = raw.get(key)
        if value is not None and value != "":
            return value
    return None


_EXPLICIT_UNAVAILABLE = frozenset({"unavailable", "expired", "prohibited"})


def _availability(raw: Mapping[str, Any]) -> str | None:
    """Explicit evidence availability state; never silently treated as a fact."""
    for value in (
        raw.get("availability"), raw.get("availability_state"),
        raw.get("evidence_availability"), raw.get("lifecycle_state"),
    ):
        state = str(value or "").strip().lower()
        if state in _EXPLICIT_UNAVAILABLE:
            return state
    return None


@dataclass(frozen=True)
class ContextPermissions:
    """Authorization facts supplied by the trusted request layer only.

    An unrecognized role, runtime mode or section name makes the whole context
    fail closed rather than silently widening access.
    """

    tenant_id: str
    runtime_mode: Any = None
    role: str | None = None
    allowed_sections: frozenset[str] | None = None

    @property
    def valid(self) -> bool:
        tenant = _clean_text(self.tenant_id, 128)
        if not tenant or tenant == "[REDACTED]":
            return False
        if self.role is not None and str(self.role).strip().lower() not in KNOWN_ROLES:
            return False
        if self.runtime_mode is not None:
            mode = getattr(self.runtime_mode, "value", self.runtime_mode)
            if str(mode).strip().lower() not in KNOWN_MODES:
                return False
        if self.allowed_sections is not None and not set(self.allowed_sections) <= SECTION_KEYS:
            return False
        return True

    def section_allowed(self, section: str) -> bool:
        if not self.valid:
            return False
        if self.allowed_sections is None:
            return section in SECTION_KEYS
        return section in self.allowed_sections


@dataclass(frozen=True)
class EvidenceIdentifiers:
    """Opaque selectors. No evidence or assessment value is accepted here."""

    investigation_id: str | None = None
    entity: str | None = None
    cluster_id: str | None = None
    alert_id: str | None = None
    # DIE-14: an authorized case selector. Existing selectors are unchanged.
    case_id: str | None = None

    @property
    def present(self) -> bool:
        return any(
            isinstance(value, str) and value.strip()
            for value in (
                self.investigation_id, self.entity, self.cluster_id,
                self.alert_id, self.case_id,
            )
        )


@dataclass
class EvidenceContext:
    """Persisted, sanitized and permission-checked evidence for one operation."""

    observed_facts: list[dict[str, Any]] = field(default_factory=list)
    derived_associations: list[dict[str, Any]] = field(default_factory=list)
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    # Explicitly untrusted case comments / investigation notes. Never citable.
    untrusted_user_content: list[dict[str, Any]] = field(default_factory=list)
    unavailable: list[dict[str, Any]] = field(default_factory=list)
    truncation: dict[str, Any] = field(
        default_factory=lambda: {"truncated": False, "dropped": {}, "note": ""}
    )
    identifiers: dict[str, str | None] = field(default_factory=dict)

    @property
    def evidence_ids(self) -> set[str]:
        ids: set[str] = set()
        for item in self.observed_facts + self.derived_associations + self.verdicts:
            if isinstance(item.get("evidence_id"), str):
                ids.add(item["evidence_id"])
        return ids

    @property
    def has_evidence(self) -> bool:
        return bool(self.observed_facts or self.derived_associations or self.verdicts)


class CallableEvidenceSource:
    """Adapts a tenant-scoped async loader closure to the builder interface."""

    def __init__(self, loader: Callable[..., Awaitable[Any]]) -> None:
        self._loader = loader

    async def load(self, **selectors: Any) -> Any:
        return await self._loader(**selectors)


class EvidenceContextBuilder:
    """Build a bounded, permitted, evidence-grounded context.

    ``source`` must be a trusted, tenant-scoped retriever. It is the only place
    that reads persistent storage; the builder never trusts content supplied by
    the HTTP caller.
    """

    def __init__(
        self,
        *,
        source: Any,
        permissions: ContextPermissions,
        identifiers: EvidenceIdentifiers,
        max_items_per_section: int = DEFAULT_MAX_ITEMS_PER_SECTION,
        max_total_items: int = DEFAULT_MAX_TOTAL_ITEMS,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
    ) -> None:
        self._source = source
        self._permissions = permissions
        self._identifiers = identifiers
        self._max_per_section = max(1, min(int(max_items_per_section), 32))
        self._max_total = max(1, min(int(max_total_items), 128))
        self._max_chars = max(512, min(int(max_context_chars), 60000))
        # Construct-time authorization check. An invalid permission set or the
        # absence of any authorized identifier denies the whole context.
        self._deny_all = not permissions.valid or not identifiers.present
        self._raw_by_id: dict[str, Mapping[str, Any]] = {}

    def _permitted(self, raw: Any, section: str) -> bool:
        if self._deny_all or not self._permissions.section_allowed(section):
            return False
        if not isinstance(raw, Mapping):
            return False
        case_selector = (
            self._identifiers.case_id.strip()
            if isinstance(self._identifiers.case_id, str) else ""
        )
        if section in CASE_SECTIONS:
            # Case state must always be reached through an authorized selector;
            # an entity/investigation selector alone cannot unlock it.
            if not case_selector:
                return False
            stored_case = _first(raw, "case_id")
            if stored_case is not None and str(stored_case).strip() != case_selector:
                return False
        if _availability(raw) is not None:
            return False
        stored_tenant = _first(raw, "tenant_id", "organization_id")
        if stored_tenant is not None and str(stored_tenant).strip() != self._permissions.tenant_id:
            return False
        # An explicit restricted flag is authoritative regardless of licence
        # metadata. Never send restricted records to an external model.
        restricted = _first(raw, "restricted", "is_restricted", "external_ai_restricted")
        if str(restricted).strip().lower() in {"true", "1", "yes", "deny", "prohibited"}:
            return False
        # Canonical fail-closed license/provenance gate for an external-model
        # egress. Records without provider identity pass; unknown modes and
        # unlicensed provider records are denied.
        try:
            require_sink(
                dict(raw), DownstreamOperation.EXTERNAL_AI,
                runtime_mode=self._permissions.runtime_mode,
                tenant_id=self._permissions.tenant_id,
            )
        except (ProviderPolicyViolation, PermissionError, ValueError):
            return False
        return True

    def _normalize(self, raw: Mapping[str, Any], section: str) -> dict[str, Any]:
        evidence_id = _stable_id(raw, section)
        self._raw_by_id[evidence_id] = raw
        consumed = {
            "evidence_id", "observation_id", "artifact_id", "alert_id", "cluster_id",
            "finding_id", "id", "fingerprint", "source", "provider_source",
            "observed_at", "source_observed_at", "collected_at", "scope", "domain",
            "entity", "outcome", "status", "disposition", "verdict", "provenance",
            "uncertainty", "confidence", "evidence_confidence_level",
            "data_use_restrictions", "restrictions", "priority", "evidence_type",
            "case_id", "availability", "availability_state", "data_class",
            "data_provenance",
        }
        payload: dict[str, Any] = {}
        for key, value in raw.items():
            name = str(key)[:80]
            if name in consumed:
                continue
            if _SENSITIVE_KEY_RE.search(name) or _SENSITIVE_VALUE_RE.search(name):
                payload[name] = "[REDACTED]"
                continue
            payload[name] = _redact(value)
        explicit_priority = raw.get("priority")
        priority = (
            explicit_priority
            if isinstance(explicit_priority, int) and not isinstance(explicit_priority, bool)
            else _SECTION_PRIORITY.get(section, 0)
        )
        untrusted = section in CASE_UNTRUSTED_SECTIONS
        return {
            "evidence_id": evidence_id,
            "section": section,
            "data_class": "untrusted_user_content" if untrusted else "stored_evidence",
            "trusted": not untrusted,
            "case_id": _clean_text(_first(raw, "case_id"), 128),
            "evidence_type": _clean_text(_first(raw, "evidence_type", "type"), 64) or section.upper(),
            "source": _clean_text(_first(raw, "source", "provider_source"), 80) or "unspecified",
            "observed_at": _clean_text(_first(raw, "observed_at", "source_observed_at"), 60),
            "collected_at": _clean_text(_first(raw, "collected_at"), 60),
            "scope": _clean_text(_first(raw, "scope", "domain", "entity"), 120),
            "outcome": _clean_text(_first(raw, "outcome", "status", "disposition", "verdict"), 80),
            "provenance": _redact(_first(raw, "provenance"), limit=120),
            # Trusted server marker used by the anonymous-demo gate. It must
            # survive normalization; arbitrary provenance text must not.
            "data_provenance": _clean_text(raw.get("data_provenance"), 64) or None,
            "uncertainty": _redact(
                _first(raw, "uncertainty", "confidence", "evidence_confidence_level"),
                limit=80,
            ),
            "restrictions": _string_list(
                _first(raw, "data_use_restrictions", "restrictions"), max_items=8
            ),
            "value": payload,
            "_priority": priority,
        }

    @staticmethod
    def _ordered(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # Deterministic: higher priority first, then newest observation, then id.
        # PIC-08: this was ascending on observed_at (oldest first), so per-section
        # caps and the character budget kept the oldest evidence and dropped the
        # newest. PIC-09: missing/unparseable timestamps sort last (never ahead
        # of parseable ISO timestamps) instead of lexicographic accidents.
        def _ts_key(item: dict[str, Any]) -> tuple[int, str]:
            raw = str(item.get("observed_at") or "").strip()
            if not raw:
                return (1, "")
            try:
                payload = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return (1, raw)
            return (0, payload.astimezone(timezone.utc).isoformat() if payload.tzinfo
                    else payload.isoformat())

        ordered = sorted(items, key=lambda item: item["evidence_id"])
        ordered.sort(key=_ts_key, reverse=False)
        # newest first within the parseable group: stable sort by ts descending
        dated = [i for i in ordered if _ts_key(i)[0] == 0]
        undated = [i for i in ordered if _ts_key(i)[0] != 0]
        dated.sort(key=lambda item: _ts_key(item)[1], reverse=True)
        ordered = dated + undated
        ordered.sort(key=lambda item: -item["_priority"])
        return ordered

    async def build(self) -> EvidenceContext:
        """Retrieve and sanitize permitted stored evidence.

        Retrieval failures are recorded as unavailable evidence; they never
        become facts and never raise into the model prompt.
        """
        context = EvidenceContext(identifiers={
            "investigation_id": self._identifiers.investigation_id,
            "entity": self._identifiers.entity,
            "cluster_id": self._identifiers.cluster_id,
            "alert_id": self._identifiers.alert_id,
            "case_id": self._identifiers.case_id,
        })
        if self._deny_all:
            context.unavailable.append({
                "section": "unavailable",
                "reason": "not_authorized",
                "detail": "No authorized selector or an invalid permission set",
            })
            return context

        try:
            loaded = self._source.load(
                investigation_id=self._identifiers.investigation_id,
                entity=self._identifiers.entity,
                cluster_id=self._identifiers.cluster_id,
                alert_id=self._identifiers.alert_id,
                case_id=self._identifiers.case_id,
                tenant_id=self._permissions.tenant_id,
            )
            if hasattr(loaded, "__await__"):
                loaded = await loaded
        except Exception as exc:  # noqa: BLE001 - storage failure is unavailable evidence
            context.unavailable.append({
                "section": "unavailable", "reason": "evidence_source_error",
                "detail": type(exc).__name__,
            })
            loaded = None
        if not isinstance(loaded, Mapping):
            context.unavailable.append({
                "section": "unavailable", "reason": "no_evidence",
                "detail": "No stored evidence was returned for the selector",
            })
            return context

        grouped: dict[str, list[dict[str, Any]]] = {
            "observed_facts": [], "derived_associations": [], "verdicts": [],
            "untrusted_user_content": [],
        }
        dropped: dict[str, int] = {}
        for section in sorted(SECTION_KEYS):
            raw_items = loaded.get(section)
            if raw_items is None:
                continue
            if not isinstance(raw_items, (list, tuple)):
                context.unavailable.append({
                    "section": section, "reason": "invalid_evidence_shape",
                    "detail": "Expected an array of stored records",
                })
                continue
            permitted: list[dict[str, Any]] = []
            denied = 0
            for raw in raw_items:
                if not self._permitted(raw, section):
                    denied += 1
                    if section in CASE_UNAVAILABLE_SECTIONS or isinstance(raw, Mapping):
                        state = _availability(raw) if isinstance(raw, Mapping) else None
                        context.unavailable.append({
                            "section": section,
                            "reason": state or "permission_denied",
                            "detail": (
                                f"record withheld: {state}" if state
                                else "record withheld by policy"
                            ),
                        })
                    continue
                permitted.append(self._normalize(raw, section))
            if denied:
                context.unavailable.append({
                    "section": section, "reason": "permission_denied",
                    "detail": f"{denied} record(s) withheld by policy",
                })
            # PIC-09: exact-duplicate records (same id + identical normalized
            # content) are repeated verbatim by some loaders; collapse them so
            # context budget is not spent twice. Same id with different content
            # (a genuine conflict) is preserved untouched.
            _seen_exact: set[tuple[str, str]] = set()
            _deduped: list[dict[str, Any]] = []
            for _item in permitted:
                _key = (_item["evidence_id"],
                        json.dumps(_item, sort_keys=True, default=str))
                if _key in _seen_exact:
                    dropped[section] = dropped.get(section, 0) + 1
                    continue
                _seen_exact.add(_key)
                _deduped.append(_item)
            permitted = _deduped
            if len(permitted) > self._max_per_section:
                dropped[section] = dropped.get(section, 0) + (
                    len(permitted) - self._max_per_section)
            target = (
                "verdicts" if section in VERDICT_SECTIONS
                else "derived_associations" if (
                    section in DERIVED_SECTIONS or section in CASE_DERIVED_SECTIONS
                )
                else "untrusted_user_content" if section in CASE_UNTRUSTED_SECTIONS
                else "observed_facts"
            )
            grouped[target].extend(self._ordered(permitted)[: self._max_per_section])

        # Untrusted case text is context, never evidence: it is excluded from
        # the citation pool and dropped first when the character budget binds.
        untrusted = self._ordered(grouped["untrusted_user_content"])[: self._max_per_section]
        context.untrusted_user_content = [
            {key: value for key, value in item.items() if key != "_priority"}
            for item in untrusted
        ]
        chosen: list[dict[str, Any]] = []
        final: dict[str, list[dict[str, Any]]] = {}
        for target in ("verdicts", "observed_facts", "derived_associations"):
            items = self._ordered(grouped[target])
            room = max(0, self._max_total - len(chosen) - len(untrusted))
            if len(items) > room:
                dropped[target] = dropped.get(target, 0) + (len(items) - room)
                items = items[:room]
            final[target] = items
            chosen.extend(items)
        for target, items in final.items():
            setattr(context, target, [
                {key: value for key, value in item.items() if key != "_priority"}
                for item in items
            ])
        if len(context.unavailable) > 32:
            dropped["unavailable"] = len(context.unavailable) - 32
            context.unavailable = context.unavailable[:32]

        def serialized() -> str:
            return json.dumps(
                {
                    "observed_facts": context.observed_facts,
                    "derived_associations": context.derived_associations,
                    "verdicts": context.verdicts,
                    "untrusted_user_content": context.untrusted_user_content,
                },
                sort_keys=True, default=str,
            )

        if len(serialized()) > self._max_chars:
            # Drop lowest-trust/lowest-priority items first: untrusted text,
            # then associations, then observations, then verdicts (authoritative
            # context is kept last).
            for section in ("untrusted_user_content", "derived_associations",
                            "observed_facts", "verdicts"):
                while len(serialized()) > self._max_chars and getattr(context, section):
                    removed = getattr(context, section).pop()
                    dropped[section] = dropped.get(section, 0) + 1
                    self._raw_by_id.pop(removed.get("evidence_id"), None)
            context.truncation["note"] = "context character budget applied"
        if dropped or context.truncation["note"]:
            context.truncation["truncated"] = True
            context.truncation["dropped"] = {
                key: value for key, value in sorted(dropped.items()) if value
            }
            context.truncation["note"] = (
                context.truncation["note"]
                or "some records were omitted by deterministic context limits"
            )
        return context

    def for_transmission(self, context: EvidenceContext) -> dict[str, Any]:
        """Re-apply every permission immediately before the model egress.

        Records that no longer pass are removed from the transmitted sections
        and disclosed in ``unavailable``. The returned mapping is the only
        context representation allowed into a prompt.
        """
        blocked: dict[str, int] = {}
        sections: dict[str, list[dict[str, Any]]] = {
            "observed_facts": [], "derived_associations": [], "verdicts": [],
            "untrusted_user_content": [],
        }
        for target, items in sections.items():
            for item in getattr(context, target):
                section = item.get("section")
                raw = self._raw_by_id.get(item.get("evidence_id"))
                if (
                    self._deny_all
                    or not self._permissions.valid
                    or not self._permissions.section_allowed(section)
                    or not self._permitted(raw, section)
                ):
                    blocked[section] = blocked.get(section, 0) + 1
                    continue
                sections[target].append(dict(item))
        unavailable = [dict(item) for item in context.unavailable]
        for section, count in sorted(blocked.items()):
            unavailable.append({
                "section": section, "reason": "withheld_at_transmission",
                "detail": f"{count} record(s) withheld by policy before transmission",
            })
        return {
            "observed_facts": sections["observed_facts"],
            "derived_associations": sections["derived_associations"],
            "verdicts": sections["verdicts"],
            "untrusted_user_content": sections["untrusted_user_content"],
            "unavailable": unavailable,
            "truncation": dict(context.truncation),
            "identifiers": dict(context.identifiers),
        }
