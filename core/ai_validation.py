"""DIE-13 structured AI response validation and grounding enforcement.

Purely local and deterministic: no network I/O, no provider calls and no quota
consumption. A citation is necessary but never sufficient for a factual claim;
mechanically checkable numeric/categorical assertions must match the authorized
evidence, and every other claim keeps an explicit unverified/inferential status.

Forbidden conclusions (phishing from resemblance, credential theft from a
generic login, common control from shared infrastructure, safety from missing
evidence, removal from a timeout, unbacked financial loss, calibrated threat
probabilities, internet-wide monitoring, and "priority means malicious") are
removed or qualified. Repair is bounded and never invents replacement evidence.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from core.ai_limits import (
    AI_VALIDATION_MAX_CLAIMS,
    AI_VALIDATION_MAX_EVIDENCE_IDS,
    AI_VALIDATION_MAX_LIST_ITEMS,
    AI_VALIDATION_MAX_TEXT,
    AI_MAX_REPAIR_ATTEMPTS,
)

__all__ = [
    "ValidationIssue",
    "ValidationResult",
    "ValidationContext",
    "validate_response",
    "FORBIDDEN_CLAIM_CODES",
]

_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")
_CONTROL_RE = re.compile(r"[\u0000-\u001f\u007f]")
_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_METADATA_KEYS = frozenset({
    "id", "evidence_id", "permitted", "authorized", "tenant_id", "status",
    "provenance", "source", "observed_at", "collected_at", "restricted",
})
_FINANCIAL_FACT_KEYS = frozenset({
    "loss_records", "financial_records", "transaction_records", "loss_evidence",
})


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    severity: str  # "error" | "warning" | "info"
    field: str
    detail: str
    repair: str  # "removed" | "qualified" | "restored" | "rejected" | "bounded"

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code, "severity": self.severity, "field": self.field,
            "detail": self.detail[:240], "repair": self.repair,
        }


@dataclass
class ValidationResult:
    accepted: bool
    payload: dict[str, Any]
    issues: tuple[ValidationIssue, ...]
    repair_attempts: int = 0
    fallback_used: bool = False
    status: str = "unverified"
    authoritative_labels: dict[str, Any] = field(default_factory=dict)
    shadow_labels: dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.accepted

    @property
    def error_codes(self) -> tuple[str, ...]:
        return tuple(i.code for i in self.issues if i.severity == "error")


@dataclass(frozen=True)
class ValidationContext:
    """Trusted evidence and assessment labels supplied by the server."""

    evidence: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    authoritative: Mapping[str, Any] = field(default_factory=dict)
    shadow: Mapping[str, Any] = field(default_factory=dict)
    tenant_id: str | None = None
    operation: str = "unknown"


def _context(value: Any) -> ValidationContext:
    if isinstance(value, ValidationContext):
        return value
    if not isinstance(value, Mapping):
        return ValidationContext()
    evidence = value.get("evidence", value.get("authorized_evidence", value.get("evidence_records", {})))
    section_records: list[Any] = []
    for name in ("observed_facts", "derived_associations", "verdicts"):
        items = value.get(name)
        if isinstance(items, (list, tuple)):
            section_records.extend(items)
    if not isinstance(evidence, Mapping) or section_records:
        # Section-based contexts (from the DIE-13 context builder) carry the
        # same identifiers and facts in flat lists. Normalize them here rather
        # than duplicating authorization logic in the caller.
        records = list(evidence) if isinstance(evidence, (list, tuple)) else []
        records = records + section_records
        evidence = {}
        for record in records:
            if not isinstance(record, Mapping):
                continue
            identifier = str(record.get("evidence_id", record.get("id", "")))[:128]
            if not identifier:
                continue
            normalized = dict(record)
            normalized.setdefault("permitted", True)
            normalized.setdefault("facts", record.get("value", {}))
            evidence[identifier] = normalized
    return ValidationContext(
        evidence=evidence,
        authoritative=value.get("authoritative_labels", value.get("authoritative", {})),
        shadow=value.get("shadow_labels", value.get("shadow", {})),
        tenant_id=value.get("tenant_id"),
        operation=str(value.get("operation") or "unknown"),
    )


# Each rule requires both an over-claim and its weak/insufficient basis in the
# same sentence. This avoids deleting a correctly qualified statement.
_FORBIDDEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHISHING_FROM_RESEMBLANCE", re.compile(
        r"(?is)(?=.*\b(?:confirmed|proven|definitely|verified)\b)(?=.*\bphish)"
        r"(?=.*\b(?:lookalike|resembl|similar|visually|clone|logo|homoglyph)\b)"
    )),
    ("CREDENTIAL_THEFT_FROM_LOGIN", re.compile(
        r"(?is)(?=.*\b(?:credential\s+(?:harvest|theft|steal)|steal\w*\s+"
        r"(?:credentials|passwords))\b)(?=.*\b(?:login\s+form|generic\s+login|"
        r"form\s+field|input\s+field)\b)"
    )),
    ("COMMON_CONTROL_FROM_SHARED_INFRA", re.compile(
        r"(?is)(?=.*\b(?:same\s+(?:actor|threat\s+actor|operator)|common\s+attacker|"
        r"single\s+operator)\b)(?=.*\b(?:shared\s+(?:ip|hosting|infrastructure|asn)|"
        r"same\s+(?:asn|infrastructure|host))\b)"
    )),
    ("SAFETY_FROM_MISSING_EVIDENCE", re.compile(
        r"(?is)(?=.*\b(?:safe|benign|harmless|no\s+threat|not\s+malicious)\b)"
        r"(?=.*\b(?:no\s+evidence|missing|unavailable|nxdomain|no\s+reputation\s+matches?|"
        r"absence|no\s+matches)\b)"
    )),
    ("REMOVAL_FROM_TIMEOUT", re.compile(
        r"(?is)(?=.*\b(?:removed|taken\s+down|takedown\s+(?:complete|confirmed)|site\s+is\s+gone)\b)"
        r"(?=.*\b(?:timeout|timed\s+out|could\s+not\s+inspect|unavailable|"
        r"inspection\s+failed)\b)"
    )),
    ("CALIBRATED_PROBABILITY", re.compile(
        r"(?is)\b(?:\d+(?:\.\d+)?\s*%\s*(?:probability|chance|likelihood)|"
        r"probability\b[^.]{0,60}\d+(?:\.\d+)?\s*%)"
    )),
    ("INTERNET_WIDE_MONITORING", re.compile(
        r"(?is)(?=.*\b(?:monitor\w*|coverage|watch\w*)\b)"
        r"(?=.*\b(?:entire\s+internet|whole\s+internet|internet-wide|all\s+domains|"
        r"every\s+domain|continuous\s+monitoring)\b)"
    )),
    ("PRIORITY_EQUALS_MALICIOUSNESS", re.compile(
        r"(?is)\b(?:high|critical)\s+priority\b[^.]{0,40}"
        r"\b(?:proves|means|therefore|confirms|is)\b[^.]{0,20}"
        r"\b(?:malicious|phishing|threat)\b"
    )),
    # PIC-09 (owner review of PIC-08): schema-valid counterexamples showed
    # these conjunctions were not covered by the original rules.
    ("EXISTENCE_AS_SUSPICION", re.compile(
        r"(?is)(?=.*\b(?:confirmed|proven|definitely|verified)\b)(?=.*\bphish\w*\b|.*\bmalicious\b)"
        r"(?=.*\b(?:resolv\w*|dns|a\s+records?|mx\s+records?|is\s+live|reachable|hosting|ip\s+address)\b)"
    )),
    ("OWNERSHIP_FROM_VISUAL", re.compile(
        r"(?is)(?=.*\b(?:proves?|confirms?|establish\w*|shows?)\b)"
        r"(?=.*\b(?:owner|operates?|ownership|operated\s+by)\b)"
        r"(?=.*\b(?:logo|visual|screenshot|favicon|branding)\b)"
    )),
    ("LEGITIMACY_FROM_AGE_OR_AUTH", re.compile(
        r"(?is)(?=.*\b(?:safe|legitimate|benign|trustworthy|harmless)\b)"
        r"(?=.*\b(?:\d+\s+years?\s+old|old\s+domain|aged\s+domain|dmarc|spf|certificate|\bhttps\b|\bssl\b)\b)"
    )),
)
FORBIDDEN_CLAIM_CODES = tuple(code for code, _ in _FORBIDDEN_RULES)
_FINANCIAL_LOSS_RE = re.compile(
    r"(?is)\b(?:financial\s+loss|monetary\s+loss|lost\s*\$|revenue\s+loss|"
    r"funds\s+stolen|customers\s+lost\s+money)\b"
)
_SAFE_QUALIFICATION = "The available evidence does not support that conclusion."
_TEXT_FIELDS = ("answer", "executive_summary")
_LIST_FIELDS = (
    "key_risk_drivers", "infrastructure_and_registration_notes", "recommended_next_steps",
)
_REQUIRED = ("in_scope", "answer", *_LIST_FIELDS)


def _text(value: Any, limit: int = AI_VALIDATION_MAX_TEXT) -> str:
    cleaned = _CONTROL_RE.sub(" ", str(value or "")).strip()
    return cleaned[:limit]


def _bounded_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in (_text(v, 400) for v in value[:AI_VALIDATION_MAX_LIST_ITEMS]) if item]


def _allowed(record: Any, context: ValidationContext, evidence_id: str) -> bool:
    if not isinstance(record, Mapping):
        return False
    if record.get("permitted") is not True and record.get("authorized") is not True:
        return False
    if record.get("restricted") is True:
        return False
    record_tenant = record.get("tenant_id")
    if context.tenant_id is not None and record_tenant not in (None, ""):
        if str(record_tenant) != str(context.tenant_id):
            return False
    declared = record.get("id", record.get("evidence_id", evidence_id))
    return str(declared) == str(evidence_id)


def _facts(record: Any) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        return {}
    facts = record.get("facts")
    if isinstance(facts, Mapping):
        return dict(facts)
    return {str(key): value for key, value in record.items() if key not in _METADATA_KEYS}


def _claim_status(claim: Mapping[str, Any]) -> str:
    value = str(claim.get("status", claim.get("verification", "unverified"))).strip().lower()
    return value if value in {"verified", "inferential", "unverified"} else "unverified"


def _assertion(claim: Mapping[str, Any]) -> dict[str, Any] | None:
    value = claim.get("assertion")
    if isinstance(value, Mapping):
        return dict(value)
    metric = claim.get("metric", claim.get("label"))
    if metric is None or "value" not in claim:
        return None
    return {"metric": metric, "value": claim["value"], **(
        {"kind": claim["kind"]} if "kind" in claim else {}
    )}


def _compare(assertion: Mapping[str, Any], facts_by_id: dict[str, dict[str, Any]]) -> str:
    """Return 'match', 'mismatch', 'conflict' or 'unverifiable'."""
    metric = str(assertion.get("metric") or "").strip()
    if not metric:
        return "unverifiable"
    expected = assertion.get("value")
    seen: list[Any] = []
    for facts in facts_by_id.values():
        if metric in facts:
            seen.append(facts[metric])
    if not seen:
        return "unverifiable"
    if len(set(map(str, seen))) > 1:
        return "conflict"
    actual = seen[0]
    kind = str(assertion.get("kind") or "").lower()
    op = str(assertion.get("op") or "eq").lower()
    if kind == "numeric" or isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            left, right = float(expected), float(actual)
        except (TypeError, ValueError):
            return "mismatch"
        tolerance = 1e-9
        outcomes = {
            "eq": abs(left - right) <= tolerance, "lt": left < right,
            "lte": left <= right, "gt": left > right, "gte": left >= right,
        }
        return "match" if outcomes.get(op, False) else "mismatch"
    return "match" if str(expected).strip().casefold() == str(actual).strip().casefold() else "mismatch"


_UNCITED_DEFINITIVE_RE = re.compile(
    r"(?is)(?=.*\b(?:confirmed|proven|definitely|verified)\b)"
    r"(?=.*\b(?:phishing|malicious|credential\s+theft)\b)")

def _forbidden_sentences(
    text: str, *, has_financial_records: bool, has_citations: bool = True,
) -> tuple[str, list[str]]:
    kept: list[str] = []
    codes: list[str] = []
    for sentence in _SENTENCE_RE.split(text):
        if not sentence.strip():
            continue
        matched: str | None = None
        for code, pattern in _FORBIDDEN_RULES:
            if pattern.search(sentence):
                matched = code
                break
        if matched is None and not has_citations and _UNCITED_DEFINITIVE_RE.search(sentence):
            matched = "UNCITED_DEFINITIVE_CONCLUSION"
        if matched is None and _FINANCIAL_LOSS_RE.search(sentence) and not has_financial_records:
            matched = "FINANCIAL_LOSS_WITHOUT_RECORDS"
        if matched is None:
            kept.append(sentence.strip())
        else:
            codes.append(matched)
            qualification = _SAFE_QUALIFICATION
            if qualification not in kept:
                kept.append(qualification)
    return " ".join(kept), codes


def _fallback_payload() -> dict[str, Any]:
    return {
        "in_scope": False,
        "answer": "Analysis was limited to the supplied evidence; unsupported claims were withheld.",
        "executive_summary": "",
        "key_risk_drivers": [],
        "infrastructure_and_registration_notes": [],
        "recommended_next_steps": [],
        "claims": [],
    }


def validate_response(
    payload: Any, context: Any, *,
    max_repair_attempts: int = AI_MAX_REPAIR_ATTEMPTS,
) -> ValidationResult:
    """Validate and deterministically repair one structured AI response.

    Repairs are bounded, idempotent and evidence-neutral: they remove or
    qualify unsupported content but never add an evidence ID, a metric or a
    replacement fact. Unmechanically-checkable claims retain their
    ``inferential`` / ``unverified`` status instead of being promoted.
    """
    ctx = _context(context)
    attempts_limit = max(0, min(int(max_repair_attempts), AI_MAX_REPAIR_ATTEMPTS))
    issues: list[ValidationIssue] = []
    if not isinstance(payload, Mapping):
        result = ValidationResult(
            False, _fallback_payload(),
            (ValidationIssue("SCHEMA_INVALID", "error", "payload", "response is not an object", "rejected"),),
            0, True, "rejected", dict(ctx.authoritative), dict(ctx.shadow),
        )
        return result

    working = copy.deepcopy(dict(payload))
    authoritative = dict(ctx.authoritative)
    shadow = dict(ctx.shadow)

    def add(code: str, severity: str, field_name: str, detail: str, repair: str) -> None:
        issues.append(ValidationIssue(code, severity, field_name, detail, repair))

    # Schema normalization -----------------------------------------------------
    if "in_scope" not in working or not isinstance(working["in_scope"], bool):
        if "in_scope" in working:
            add("SCHEMA_TYPE", "warning", "in_scope", "expected boolean", "bounded")
        working["in_scope"] = False
    for name in _TEXT_FIELDS:
        if name not in working or not isinstance(working.get(name), str):
            if name in working:
                add("SCHEMA_TYPE", "warning", name, "expected string", "bounded")
            working[name] = ""
        elif len(working[name]) > AI_VALIDATION_MAX_TEXT:
            working[name] = _text(working[name])
            add("SCHEMA_BOUNDED", "warning", name, "text truncated", "bounded")
    for name in _LIST_FIELDS:
        original = working.get(name)
        if original is not None and not isinstance(original, (list, tuple)):
            add("SCHEMA_TYPE", "warning", name, "expected list of strings", "bounded")
        working[name] = _bounded_list(original)
    if not working["answer"].strip():
        add("SCHEMA_EMPTY", "error", "answer", "no answer supplied", "rejected")

    # Authoritative / shadow assessment labels are preserved verbatim ---------
    supplied_labels = working.get("assessment_labels")
    clean_labels: dict[str, Any] = {}
    if isinstance(supplied_labels, Mapping):
        for key, value in list(supplied_labels.items())[:32]:
            name = str(key)[:80]
            if name in authoritative:
                if str(value).casefold() != str(authoritative[name]).casefold():
                    if str(value).casefold() == str(shadow.get(name, object())).casefold():
                        add("SHADOW_PROMOTION_BLOCKED", "error", f"assessment_labels.{name}",
                            "shadow label cannot override the authoritative label", "restored")
                    else:
                        add("ASSERTED_LABEL_MISMATCH", "error", f"assessment_labels.{name}",
                            "asserted label conflicts with the authoritative label", "restored")
                    clean_labels[name] = authoritative[name]
                else:
                    clean_labels[name] = authoritative[name]
            else:
                add("UNAUTHORITATIVE_LABEL", "warning", f"assessment_labels.{name}",
                    "label has no authoritative source", "removed")
    working["assessment_labels"] = clean_labels

    # Authoritative and shadow maps travel unchanged with the result.
    authoritative.update({k: v for k, v in clean_labels.items() if k in authoritative})

    # Evidence authorization and claim grounding ------------------------------
    raw_ids = working.get("evidence_ids")
    clean_ids: list[str] = []
    if isinstance(raw_ids, (list, tuple)):
        for raw in raw_ids[:AI_VALIDATION_MAX_EVIDENCE_IDS]:
            evidence_id = str(raw)[:128]
            if not _EVIDENCE_ID_RE.fullmatch(evidence_id):
                add("EVIDENCE_ID_MALFORMED", "error", "evidence_ids", "invalid identifier", "removed")
            elif not _allowed(ctx.evidence.get(evidence_id), ctx, evidence_id):
                add("EVIDENCE_UNAUTHORIZED", "error", "evidence_ids",
                    "identifier is unknown, revoked or outside the authorized context", "removed")
            elif evidence_id not in clean_ids:
                clean_ids.append(evidence_id)
    working["evidence_ids"] = clean_ids

    raw_claims = working.get("claims")
    claims: list[dict[str, Any]] = []
    if raw_claims is not None and not isinstance(raw_claims, (list, tuple)):
        add("SCHEMA_TYPE", "warning", "claims", "expected list of claims", "bounded")
        raw_claims = []
    for index, raw in enumerate(list(raw_claims or ())[:AI_VALIDATION_MAX_CLAIMS]):
        if not isinstance(raw, Mapping):
            add("CLAIM_SCHEMA", "error", f"claims[{index}]", "claim is not an object", "removed")
            continue
        claim = copy.deepcopy(dict(raw))
        claim["text"] = _text(claim.get("text"))
        status = _claim_status(claim)
        claim["status"] = status
        cited: list[str] = []
        for raw_id in list(claim.get("evidence_ids") or ())[:AI_VALIDATION_MAX_EVIDENCE_IDS]:
            evidence_id = str(raw_id)[:128]
            if not _EVIDENCE_ID_RE.fullmatch(evidence_id) or not _allowed(
                ctx.evidence.get(evidence_id), ctx, evidence_id
            ):
                add("BAD_CITATION", "error", f"claims[{index}].evidence_ids",
                    "citation is not an authorized permitted evidence identifier", "removed")
            elif evidence_id not in cited:
                cited.append(evidence_id)
        claim["evidence_ids"] = cited
        assertion = _assertion(claim)
        facts_by_id = {eid: _facts(ctx.evidence.get(eid)) for eid in cited}
        has_financial_records = any(
            any(key in facts and bool(facts[key]) for key in _FINANCIAL_FACT_KEYS)
            for facts in facts_by_id.values()
        )
        claim["text"], forbidden = _forbidden_sentences(
            claim["text"], has_financial_records=has_financial_records,
            has_citations=bool(cited),
        )
        for code in forbidden:
            add(code, "error", f"claims[{index}].text", "forbidden conclusion removed", "removed")
            if claim["text"] == _SAFE_QUALIFICATION:
                claim["status"] = "unverified"

        if not cited:
            add("NO_CITATION", "error" if status == "verified" else "info",
                f"claims[{index}]", "claim has no authorized evidence citation",
                "removed" if status == "verified" else "qualified")
            if status == "verified":
                continue
        elif assertion is not None:
            outcome = _compare(assertion, facts_by_id)
            if outcome == "mismatch":
                add("NUMERIC_MISMATCH" if assertion.get("kind") == "numeric"
                    or isinstance(assertion.get("value"), (int, float))
                    else "CATEGORICAL_MISMATCH",
                    "error", f"claims[{index}].assertion",
                    "mechanically checkable claim contradicts the cited evidence", "removed")
                continue
            if outcome == "conflict":
                add("EVIDENCE_CONFLICT", "error", f"claims[{index}].assertion",
                    "cited evidence records disagree", "removed")
                continue
            if outcome == "match":
                claim["status"] = "verified"
                claim["verification_basis"] = "mechanical"
            else:
                if status == "verified":
                    claim["status"] = "inferential"
                    add("CITATION_INSUFFICIENT", "error", f"claims[{index}]",
                        "citation existence does not establish factual support", "qualified")
                else:
                    claim["verification_basis"] = "unverifiable"
                    add("UNVERIFIED_PRESERVED", "info", f"claims[{index}]",
                        "claim preserved with its non-verified status", "qualified")
        else:
            if status == "verified":
                claim["status"] = "inferential"
                claim["verification_basis"] = "unverifiable"
                add("CITATION_INSUFFICIENT", "error", f"claims[{index}]",
                    "uncitable claim cannot be marked verified", "qualified")
            else:
                claim["verification_basis"] = "unverifiable"
                add("UNVERIFIED_PRESERVED", "info", f"claims[{index}]",
                    "claim preserved with its non-verified status", "qualified")
        if claim["text"]:
            claims.append(claim)
    working["claims"] = claims

    # Forbidden conclusions in free text are removed/qualified as well --------
    any_records = any(
        any(key in _facts(record) for key in _FINANCIAL_FACT_KEYS)
        for record in ctx.evidence.values()
    )
    for name in _TEXT_FIELDS:
        cleaned, codes = _forbidden_sentences(
            working[name], has_financial_records=any_records,
            has_citations=bool(clean_ids))
        if codes:
            working[name] = cleaned
            for code in codes:
                add(code, "error", name, "forbidden conclusion removed", "removed")
    for name in _LIST_FIELDS:
        rewritten: list[str] = []
        for item in working[name]:
            cleaned, codes = _forbidden_sentences(
                item, has_financial_records=any_records,
                has_citations=bool(clean_ids))
            if codes:
                for code in codes:
                    add(code, "error", name, "forbidden conclusion removed", "removed")
            if cleaned:
                rewritten.append(cleaned)
        working[name] = rewritten[:AI_VALIDATION_MAX_LIST_ITEMS]

    # Bounded repair passes: re-check the repaired payload, never call a model.
    repair_attempts = 0
    for _ in range(attempts_limit):
        residual = [
            issue for issue in issues
            if issue.severity == "error" and issue.repair not in {"removed", "restored", "bounded"}
        ]
        if not residual:
            break
        repair_attempts += 1
        for issue in residual:
            if issue.field in _TEXT_FIELDS or issue.field in _LIST_FIELDS:
                add("REPAIR_INCOMPLETE", "error", issue.field, "claim could not be repaired", "rejected")

    blocking = tuple(issue for issue in issues if issue.severity == "error")
    fallback_used = bool(blocking) and (
        not working["answer"].strip() or any(i.code == "REPAIR_INCOMPLETE" for i in blocking)
    )
    if fallback_used:
        working = _fallback_payload()
    statuses = {claim["status"] for claim in working["claims"]}
    if working["in_scope"] is False and not working["claims"]:
        status = "rejected" if fallback_used else "unverified"
    elif "verified" in statuses and statuses <= {"verified"}:
        status = "verified"
    elif "inferential" in statuses:
        status = "inferential"
    else:
        status = "unverified"
    return ValidationResult(
        accepted=not blocking, payload=working, issues=tuple(issues),
        repair_attempts=repair_attempts, fallback_used=fallback_used, status=status,
        authoritative_labels=authoritative, shadow_labels=shadow,
    )
