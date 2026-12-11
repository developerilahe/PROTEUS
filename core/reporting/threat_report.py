"""Adaptive threat-intelligence report generator (PEEP-05C-PDF).

Transforms a persisted AiReport (validated narrative + evidence snapshot) into
a professional, structured PDF in one of two presentation modes. No AI calls,
no external resources, no layout generation by a model.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from core.reporting.pdf_design import (
    DocumentRenderer, Table, status_label, RISK_COLORS,
    BODY_BOTTOM,
)

FONT_SIZE_BODY = 9.5
FONT_SIZE_SMALL = 8.5
FONT_SIZE_CAPTION = 8

# Human-readable labels for structured evidence facts. Backend field names are
# never printed verbatim in a customer-facing report.
_FACT_LABELS = {
    "a_record": "A record", "aaaa_record": "AAAA record", "ns": "Nameserver",
    "mx": "MX record", "spf": "SPF", "dmarc": "DMARC",
    "registrar": "Registrar", "created": "Created", "registrant": "Registrant",
    "organization": "Organization", "issuer": "TLS issuer", "san": "SAN",
    "valid": "Certificate valid", "form_action": "Form action", "title": "Page title",
    "forms": "Forms", "ocr": "OCR text", "logo_similarity": "Logo similarity",
    "result": "Result", "note": "Note", "freshness": "Freshness",
    "asn": "ASN / network", "hosting": "Hosting", "redirect": "Redirect",
    "detection_signal": "Detection signal", "detection_explanation": "Explanation",
    "related_domain": "Related domain", "shared_infrastructure": "Shared infrastructure",
    "previous_observation": "Previous observation", "change_summary": "Change summary",
}


def _s(value: Any) -> str:
    return str(value or "").strip()


def _flat(value: Any) -> str:
    if isinstance(value, Mapping):
        if set(value.keys()) == {"value"}:
            return _flat(value["value"])
        return "; ".join(
            f"{_FACT_LABELS.get(k, str(k).replace('_', ' ').title())}: {_flat(v)}"
            for k, v in value.items()
            if str(k) not in _INTERNAL_FACT_KEYS and _flat(v)
        )
    if isinstance(value, (list, tuple)):
        return ", ".join(_flat(v) for v in value if _flat(v))
    return _s(value)


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return "; ".join(_s(v) for v in value if _s(v))
    if isinstance(value, Mapping):
        return _flat(value)
    return _s(value)


def _parse_timestamp(value: Any) -> str:
    text = _s(value)
    if not text:
        return "unknown"
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return text[:26]


_INTERNAL_FACT_KEYS = frozenset({
    "tenant_id", "investigation_id", "evidence_id", "id", "section", "state",
    "provider_id", "upstream_source", "dimension", "evidence_type",
    "collected_at", "fingerprint", "observation_id",
})


def _facts_to_strings(facts: Mapping[str, Any]) -> list[str]:
    out = []
    for k, v in dict(facts or {}).items():
        if str(k) in _INTERNAL_FACT_KEYS:
            continue
        label = _FACT_LABELS.get(k, str(k).replace("_", " ").title())
        text = _flat(v)
        if text:
            out.append(f"{label}: {text}")
    return out


def _bullet_list(items: Sequence[str], prefix: str = "") -> str:
    return "  \n".join(f"{prefix}{item}".strip() for item in items if _s(item))


def build_report_data(
    *,
    title: str,
    domain: str,
    monitored_brand: str,
    investigation_id: str,
    report_id: str,
    version: Any,
    status: str,
    generated_at: Any,
    narrative: Mapping[str, Any] | None,
    evidence: Sequence[Mapping[str, Any]] = (),
    model_id: str = "",
    returned_model: str = "",
    prompt_version: str = "",
    evidence_snapshot_id: str = "",
    provider: str = "Not recorded",
    screenshots: Sequence[Mapping[str, Any]] = (),
    context_truncation: Mapping[str, Any] | None = None,
    confidentiality: str = "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY",
) -> dict:
    """Build a normalized report data structure from persisted report fields.

    Evidence references use a single canonical mapping derived from the
    selected immutable report snapshot. Internal citations use stable
    evidence observation identifiers; human-readable E1, E2, E3 labels are
    presentation aliases only. Evidence is sorted deterministically by
    evidence_id so that E-labels are stable across executive and detailed
    exports of the same report version.
    """
    n = dict(narrative or {})

    # Deterministic ordering by evidence_id ensures stable E-label assignment.
    sorted_evidence = sorted(
        evidence or (),
        key=lambda item: _s(item.get("evidence_id") or item.get("id") or ""),
    )

    # Canonical mapping: E-label -> raw evidence_id (presentation alias -> identity).
    # Reverse mapping: raw evidence_id -> E-label (for resolving narrative references).
    facts: list[dict] = []
    evidence_refs: dict[str, str] = {}
    id_to_ref: dict[str, str] = {}
    for index, item in enumerate(sorted_evidence, 1):
        ref = f"E{index}"
        raw_id = _s(item.get("evidence_id") or item.get("id") or item.get("identity_digest"))
        if not raw_id:
            raw_id = f"observation-{index}"
        evidence_refs[ref] = raw_id
        id_to_ref[raw_id] = ref
        item_facts = item.get("facts") or {}
        if not isinstance(item_facts, Mapping):
            item_facts = {}
        facts.append({
            "ref": ref,
            "id": raw_id,
            "section": _s(item.get("section") or "observation"),
            "state": _s(item.get("state") or item.get("freshness") or "AVAILABLE").upper(),
            "source": _s(item.get("source") or "unknown"),
            "provenance": _s(item.get("provenance") or item.get("data_provenance") or ""),
            "timestamp": _parse_timestamp(item.get("observed_at") or item.get("source_observed_at")),
            "description": _as_text(item_facts or item.get("description") or item.get("value")),
            "fact_lines": _facts_to_strings(item_facts),
        })

    # Resolve narrative evidence_references (raw IDs) to E-labels using the
    # canonical mapping. Unknown references are preserved as-is but flagged.
    raw_refs = [str(r) for r in (n.get("evidence_references") or []) if _s(r)]
    resolved_refs: list[str] = []
    for raw in raw_refs:
        resolved_refs.append(id_to_ref.get(raw, raw))

    classification = _s(n.get("primary_threat_tier") or n.get("tier") or "UNDETERMINED").upper()
    if not classification:
        classification = "UNDETERMINED"
    # DEMO-03: report-schema narratives often omit a tier. When the evidence
    # carries legacy assessments, surface them faithfully: a single distinct
    # tier may be shown, but conflicting tiers are reported as MIXED — never
    # silently reduced to the first or highest-scoring assessment.
    if classification == "UNDETERMINED":
        import re as _re

        _tiers = set()
        for _f in facts:
            for _m in _re.finditer(r"Threat Risk Tier:\s*([A-Z]+)", _f.get("description", "")):
                _tiers.add(_m.group(1))
        if len(_tiers) == 1:
            classification = next(iter(_tiers))
        elif len(_tiers) > 1:
            classification = "MIXED"

    # Key findings derived from narrative, with E-label citations resolved.
    key_findings_raw = n.get("key_findings")
    if not key_findings_raw:
        suspicious = n.get("suspicious_indicators") or []
        if isinstance(suspicious, str):
            suspicious = [x for x in suspicious.split(";") if x.strip()]
        key_findings_raw = [str(x) for x in suspicious if _s(x)][:5] or []
    if not key_findings_raw:
        # DEMO-02: report-schema narratives carry findings in the technical
        # list fields instead; surface their first items as key findings.
        for _field in ("infrastructure_findings", "website_inspection_findings",
                       "threat_intelligence_findings", "visual_brand_evidence"):
            _items = n.get(_field) or []
            if isinstance(_items, str):
                _items = [x for x in _items.split(";") if x.strip()]
            for _item in _items:
                if _s(_item):
                    key_findings_raw.append(str(_item))
                if len(key_findings_raw) >= 5:
                    break
            if len(key_findings_raw) >= 5:
                break

    recommended = n.get("recommended_actions") or n.get("recommended_next_steps") or []
    if isinstance(recommended, str):
        recommended = [x for x in recommended.split(";") if x.strip()]

    # Build recommendation rows with evidence-dependent, specific content.
    # Use pre-computed enriched rows if available (from the fixture generator);
    # otherwise fall back to generic rows built from recommended_actions.
    precomputed_rows = n.get("recommendation_rows")
    if precomputed_rows and isinstance(precomputed_rows, list) and len(precomputed_rows) > 0:
        rec_rows = precomputed_rows
    else:
        rec_rows: list[list[str]] = []
        for index, rec in enumerate(recommended):
            text = _s(rec)
            if not text:
                continue
            # DEMO-04: cite evidence relevant to this action (token overlap
            # with fact descriptions/sources), not the same first three refs
            # for every recommendation.
            action_tokens = {
                tok for tok in re.findall(r"[a-z0-9]+", text.lower())
                if len(tok) > 3
            }
            scored = []
            for fact in facts:
                haystack = f"{fact.get('description', '')} {fact.get('section', '')} {fact.get('source', '')}".lower()
                score = sum(1 for tok in action_tokens if tok in haystack)
                if score:
                    scored.append((score, fact["ref"]))
            scored.sort(key=lambda item: (-item[0], item[1]))
            picked = [ref for _, ref in scored[:2]]
            if not picked and resolved_refs:
                picked = [resolved_refs[index % len(resolved_refs)]]
            rec_refs = ", ".join(picked) if picked else "General guidance"
            rec_rows.append([
                f"P{index + 1}",
                text,
                "Supports investigation decision-making based on the cited evidence.",
                "Threat Intelligence / SOC",
                "Within 5 business days",
                rec_refs,
            ])

    # Build category-specific evidence availability from actual observations.
    # This prevents contradictions between the evidence table and narrative
    # sections that claim a category has no observations.
    # DEMO-02: normalize source section vocabularies (durable observation
    # types, AI-package sections, embedded dimensions) into PDF categories.
    _SECTION_ALIASES = {
        "dns": "network", "dns_a": "network", "dns_aaaa": "network",
        "dns_mx": "email", "mx": "email", "mail": "email",
        "rdap": "identity", "rdap_registration": "identity",
        "registration": "identity", "ownership": "identity",
        "tls": "tls", "certificate": "tls", "certificate_observation": "tls",
        "website": "website", "behavioral": "website",
        "website_inspection": "website", "inspection": "website",
        "visual": "visual", "screenshot": "visual",
        "infrastructure": "network", "ip_infrastructure": "network",
        "threat_report": "historical", "threat": "historical",
    }
    category_evidence: dict[str, list[dict]] = {}
    for f in facts:
        raw_section = f["section"].lower()
        category = _SECTION_ALIASES.get(raw_section, raw_section)
        f["category"] = category
        category_evidence.setdefault(category, []).append(f)

    return {
        "title": _s(title) or "Threat Intelligence Report",
        "domain": _s(domain) or "unknown",
        "brand": _s(monitored_brand) or "Not specified",
        "investigation_id": _s(investigation_id),
        "report_id": _s(report_id),
        "version": _s(version) or "1",
        "status": _s(status) or "draft",
        "generated_at": _parse_timestamp(generated_at),
        "confidentiality": confidentiality,
        "classification": classification,
        "priority": _s(n.get("investigation_priority") or "REVIEW").upper(),
        "confidence": _s(n.get("evidence_confidence_level") or n.get("evidence_confidence") or "LOW").upper(),
        "impact": _as_text(n.get("potential_business_impact") or "Not established"),
        "confirmed": _s(n.get("confirmed_maliciousness") or "NOT ESTABLISHED").upper(),
        "executive_summary": _as_text(n.get("executive_summary") or n.get("summary") or ""),
        "threat_assessment": _as_text(n.get("threat_assessment") or ""),
        "domain_intelligence": _as_text(n.get("domain_intelligence") or ""),
        "infrastructure_findings": _as_text(n.get("infrastructure_findings") or ""),
        "website_findings": _as_text(n.get("website_inspection_findings") or ""),
        "visual_evidence": _as_text(n.get("visual_brand_evidence") or ""),
        "synthetic_evidence": any(
            marker in f"{f.get('source', '')} {f.get('provenance', '')}".lower()
            for f in facts
            for marker in ("synthetic", "fixture", "offline fixture", "controlled")
        ),
        "unavailable_evidence_count": sum(
            1 for f in facts
            if str(f.get("state", "")).upper() in ("UNAVAILABLE", "NOT_COLLECTED", "NOT COLLECTED", "BLOCKED")),
        "limitations": _as_text(n.get("evidence_limitations") or n.get("missing_information") or "")
        + (
            "; Context limits during generation: "
            + ", ".join(
                f"{count} record(s) excluded in section {section}"
                for section, count in sorted((context_truncation or {}).get("dropped", {}).items())
            )
            + ". Excluded by context limits is distinct from not collected."
            if context_truncation and (context_truncation or {}).get("dropped")
            else ""
        )
        + (
            f"; {sum(1 for f in facts if str(f.get('state', '')).upper() in ('UNAVAILABLE', 'NOT_COLLECTED', 'NOT COLLECTED', 'BLOCKED'))}"
            " evidence record(s) were unavailable or not collected for this report. "
            "Unavailable evidence is disclosed as a gap above and is not treated as a negative result "
            "or as evidence of safety."
            if any(str(f.get("state", "")).upper() in ("UNAVAILABLE", "NOT_COLLECTED", "NOT COLLECTED", "BLOCKED") for f in facts)
            else ""
        ),
        "related_domains": _as_text(n.get("related_domains") or n.get("related_infrastructure") or ""),
        "recommendations": [str(x) for x in recommended if _s(x)],
        "recommendation_rows": rec_rows,
        "evidence_references": resolved_refs,
        "raw_evidence_references": raw_refs,
        "key_findings": [str(x) for x in key_findings_raw if _s(x)],
        "facts": facts,
        "evidence_refs": evidence_refs,
        "id_to_ref": id_to_ref,
        "model_id": _s(model_id),
        "returned_model": _s(returned_model) or "Not recorded",
        "prompt_version": _s(prompt_version),
        "evidence_snapshot_id": _s(evidence_snapshot_id),
        "provider": _s(provider),
        "screenshots": list(screenshots or []),
        "context_truncation": dict(context_truncation or {}),
        # Category availability derived from actual evidence observations.
        "category_evidence": {
            section: [f["ref"] for f in items] for section, items in category_evidence.items()
        },
    }


def _render_body(r: DocumentRenderer, data: Mapping[str, Any], mode_exec: bool) -> None:
    """Render all report sections onto the given renderer (shared by both passes)."""
    n = data  # narrative fields live at top level of data

    # ------------------------------------------------------------------ #
    # Header: branding, domain, brand, compact assessment indicators       #
    # ------------------------------------------------------------------ #
    r.primary_title(
        str(data.get("title", "Threat Intelligence Report")),
        f"{'Executive' if mode_exec else 'Detailed'} view · {data.get('domain')} · {data.get('brand')}",
    )

    # REL-01: synthetic/fixture evidence must be prominent, not buried in
    # limitations prose. Controlled fixtures never read as live observations.
    if data.get("synthetic_evidence"):
        r.callout(
            "SYNTHETIC / FIXTURE EVIDENCE — controlled or fixture observations are "
            "presented in this report. They are not live observations of the "
            "investigated domain and must not be read as current real-world evidence.",
            label="Synthetic evidence disclosure",
        )

    # Compact top strip: domain, brand, version, status.
    r.key_value_panel([
        ("Investigated domain", data.get("domain")),
        ("Monitored brand", data.get("brand")),
        ("Report version", data.get("version")),
        ("Review status", f"{data.get('status')}" + (
            " · analyst review pending" if data.get("status") != "finalized" else "")),
        ("Report mode", "Executive" if mode_exec else "Detailed"),
    ], columns=4)

    # ------------------------------------------------------------------ #
    # 1. Executive summary                                                 #
    # ------------------------------------------------------------------ #
    r.section("1. Executive summary")
    summary = _as_text(data.get("executive_summary"))
    if summary:
        for para in [p for p in summary.split("\n") if p.strip()]:
            r.paragraph(para, size=FONT_SIZE_BODY, leading=13)
    else:
        r.callout("No validated executive narrative is available. This report presents only the structured evidence below.", label="Narrative unavailable")
    if _as_text(data.get("threat_assessment")):
        r.subheading("Threat assessment")
        r.paragraph(_as_text(data.get("threat_assessment")), size=FONT_SIZE_BODY, leading=13)

    # ------------------------------------------------------------------ #
    # 2. Assessment indicators                                             #
    # ------------------------------------------------------------------ #
    r.section("2. Assessment indicators")
    r.assessment_panel(
        classification=str(data.get("classification", "UNDETERMINED")),
        priority=str(data.get("priority", "REVIEW")),
        confidence=str(data.get("confidence", "LOW")),
        brand=str(data.get("brand", "")),
        impact=("NOT ESTABLISHED" if _as_text(data.get("impact")).lower().startswith("no business impact")
                else "CONDITIONAL RISK" if _as_text(data.get("impact")) else "NOT ESTABLISHED"),
        confirmed=str(data.get("confirmed", "NOT ESTABLISHED")),
    )
    r.callout(
        "Authoritative detection classification and investigation priority are distinct. "
        "A WATCH tier or shared infrastructure is not proof of malicious activity. Colour is "
        "paired with a text label and is never the sole risk signal.",
        label="Assessment guidance",
    )

    # ------------------------------------------------------------------ #
    # Executive mode: key findings, recommended actions, provenance        #
    # ------------------------------------------------------------------ #
    if mode_exec:
        r.section("3. Key findings")
        findings = data.get("key_findings") or []
        if findings:
            for item in findings:
                r.bullet(item)
        else:
            r.paragraph("No specific key findings were recorded.", size=FONT_SIZE_SMALL)

        r.section("4. Supporting evidence")
        exec_facts = [
            f for f in (data.get("facts") or [])
            if "assessment" not in str(f.get("section", "")).lower()
        ]
        if exec_facts:
            rows = []
            for f in exec_facts:
                desc = " ".join(str(f.get("description", "")).split())
                if len(desc) > 240:
                    desc = desc[:237] + "..."
                rows.append([
                    f.get("ref", "E?"), desc,
                    str(f.get("source", "")).replace("_", " ").replace("-", " ").title(),
                    f.get("timestamp", ""), status_label(f.get("state", "")),
                ])
            r.table(Table(
                headers=["Ref", "Observation", "Source", "Observed", "Status"],
                rows=rows, widths=[34, 238, 84, 74, 62],
            ))
        else:
            r.paragraph("No structured evidence observations were available for this report.", size=FONT_SIZE_SMALL)

        r.section("5. Potential business impact")
        impact_text = _as_text(data.get("impact"))
        if impact_text and not impact_text.lower().startswith("no business impact"):
            r.paragraph(impact_text, size=FONT_SIZE_BODY, leading=13)
        else:
            r.paragraph("No business impact is established from the available evidence.", size=FONT_SIZE_SMALL)

        r.section("6. Priority actions")
        recs = data.get("recommendation_rows") or []
        if recs:
            rows = [[row[0], row[1], row[4], row[5]] for row in recs]
            r.table(Table(
                headers=["Priority", "Recommended action", "Suggested timeframe", "Evidence"],
                rows=rows, widths=[60, 270, 110, 74], keep_rows_together=True,
            ))
        else:
            r.paragraph("No validated recommendations are available.", size=FONT_SIZE_SMALL)

        r.section("7. Evidence limitations and provenance")
        limitations = _as_text(data.get("limitations"))
        if limitations:
            for item in [x for x in limitations.split(";") if x.strip()]:
                r.bullet(item.strip())
        else:
            r.paragraph("No explicit evidence limitations were recorded.", size=FONT_SIZE_SMALL)

        # DEMO-02: complete reference index (appendix): E-label -> original
        # identifier with provenance. Raw identifiers appear only here, never
        # repeated inline in evidence tables or bullets.
        refs = data.get("evidence_references") or []
        if refs:
            r.section("Appendix A. Evidence reference index")
            by_raw = {str(f.get("id")): f for f in (data.get("facts") or [])}
            by_ref = {str(f.get("ref")): f for f in (data.get("facts") or [])}
            for raw in refs:
                # DEMO-04: refs are resolved E-labels for known ids; look up
                # by label first (previously keyed by raw id only, producing
                # "unknown · unknown" metadata for every resolved entry).
                f = by_ref.get(str(raw)) or by_raw.get(str(raw), {})
                r.bullet(
                    f"{f.get('ref', raw)} — {f.get('id', raw)} · "
                    f"{f.get('source', 'unknown')} · {f.get('timestamp', 'unknown')}"
                )
        else:
            r.paragraph("No evidence references recorded.", size=FONT_SIZE_SMALL)

        r.ai_disclosure(
            provider=str(data.get("provider") or "Not recorded"),
            requested=str(data.get("model_id", "")),
            returned=str(data.get("returned_model", "")),
            generated_at=str(data.get("generated_at", "")),
        )
        r.paragraph("Snapshot: " + _s(data.get("evidence_snapshot_id")) + (" | Prompt: " + _s(data.get("prompt_version")) if _s(data.get("prompt_version")) else ""), size=FONT_SIZE_SMALL, leading=11)
        return

    # ================================================================== #
    # DETAILED MODE                                                        #
    # ================================================================== #

    # 3. Technical intelligence / evidence overview
    r.section("3. Technical intelligence")
    facts = list(data.get("facts") or [])
    if facts:
        rows = []
        for f in facts:
            rows.append([
                f.get("ref", "E?"), f.get("section", "").replace("_", " ").replace("-", " ").title(),
                f.get("description", ""), f.get("source", "").replace("_", " ").replace("-", " ").title(),
                f.get("timestamp", ""), status_label(f.get("state", "")),
            ])
        r.table(Table(
            headers=["Evidence", "Section", "Observation", "Source", "Observed", "Status"],
            rows=rows, widths=[38, 78, 196, 68, 62, 60],
        ))
    else:
        r.callout("No structured evidence observations were available for this report.", label="Evidence gap")

    # 4. Domain identity and brand association
    r.section("4. Domain identity and brand association")
    category_refs = data.get("category_evidence", {}).get("identity", [])
    di = _as_text(data.get("domain_intelligence"))
    if di:
        r.paragraph(di, size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not di:
        r.paragraph("No domain identity observations were recorded.", size=FONT_SIZE_SMALL)

    # 4b. Historical observations
    hist_text = _as_text(n.get("historical_observations"))
    if hist_text:
        r.subheading("Historical observations")
        r.paragraph(hist_text, size=FONT_SIZE_BODY, leading=13)
    elif not category_refs and not di:
        r.paragraph("No historical observations were recorded.", size=FONT_SIZE_SMALL)

    # 5. DNS and network infrastructure
    r.section("5. DNS and network infrastructure")
    category_refs = data.get("category_evidence", {}).get("network", [])
    infra = _as_text(data.get("infrastructure_findings"))
    if infra:
        r.paragraph(infra, size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not infra:
        r.paragraph("No DNS or network infrastructure observations were recorded.", size=FONT_SIZE_SMALL)

    # 6. Registration and ownership intelligence
    r.section("6. Registration and ownership intelligence")
    category_refs = data.get("category_evidence", {}).get("identity", [])
    reg_text = n.get("registration_intelligence")
    if reg_text:
        r.paragraph(_as_text(reg_text), size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not reg_text and not category_refs:
        r.paragraph("No registration or ownership observations were recorded. Registrant data is missing; do not infer ownership from absence of data.", size=FONT_SIZE_SMALL)

    # 7. TLS certificate intelligence
    r.section("7. TLS certificate intelligence")
    category_refs = data.get("category_evidence", {}).get("tls", [])
    tls_text = n.get("tls_certificate_intelligence")
    if tls_text:
        r.paragraph(_as_text(tls_text), size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not tls_text and not category_refs:
        r.paragraph("No TLS certificate observations were recorded.", size=FONT_SIZE_SMALL)

    # 8. Email and MX infrastructure
    r.section("8. Email and MX infrastructure")
    category_refs = data.get("category_evidence", {}).get("email", [])
    email_text = n.get("email_infrastructure")
    if email_text:
        r.paragraph(_as_text(email_text), size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not email_text and not category_refs:
        r.paragraph("No email or MX infrastructure observations were recorded.", size=FONT_SIZE_SMALL)

    # 9. Website behavior and inspection
    r.section("9. Website behavior and inspection")
    category_refs = data.get("category_evidence", {}).get("website", [])
    wf = _as_text(data.get("website_findings"))
    if wf:
        r.paragraph(wf, size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not wf and not category_refs:
        r.paragraph("No website inspection observations were recorded.", size=FONT_SIZE_SMALL)

    # 10. Visual brand intelligence
    r.section("10. Visual brand intelligence")
    if data.get("screenshots"):
        r.ensure(300)
    category_refs = data.get("category_evidence", {}).get("visual", [])
    ve = _as_text(data.get("visual_evidence"))
    if ve:
        r.paragraph(ve, size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not ve and not category_refs:
        r.paragraph("No visual brand evidence was collected.", size=FONT_SIZE_SMALL)
    for image in data.get("screenshots") or []:
        r.screenshot(image.get("content"),
                     f"{image.get('caption', 'Stored investigation screenshot')} · "
                     f"Collected {image.get('collected_at', 'Time not recorded')} · "
                     f"Evidence {image.get('evidence_id', 'not recorded')}")
        r.y -= 4

    # 11. External threat intelligence
    r.section("11. External threat intelligence")
    category_refs = data.get("category_evidence", {}).get("threat_intel", [])
    ti_text = n.get("threat_intelligence_findings")
    if ti_text:
        r.paragraph(_as_text(ti_text), size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not ti_text and not category_refs:
        r.paragraph("No threat intelligence feed observations were recorded. A provider no-match is not proof of safety.", size=FONT_SIZE_SMALL)

    # 12. Related infrastructure observations
    r.section("12. Related infrastructure observations")
    category_refs = data.get("category_evidence", {}).get("relationship", [])
    rel = _as_text(data.get("related_domains"))
    if rel:
        r.paragraph(rel, size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not rel and not category_refs:
        r.paragraph("No related infrastructure observations were supplied. Shared hosting or CDN infrastructure, when observed, is an association only and does not establish coordinated control.", size=FONT_SIZE_SMALL)

    # 13. Detection signal explanations
    r.section("13. Detection signal explanations")
    category_refs = data.get("category_evidence", {}).get("detection", [])
    det_text = n.get("detection_signals")
    if det_text:
        r.paragraph(_as_text(det_text), size=FONT_SIZE_BODY, leading=13)
    if category_refs:
        r.subheading("Evidence observations")
        for ref in category_refs:
            f = next((x for x in facts if x.get("ref") == ref), None)
            if f:
                r.bullet(f"{ref}: {f.get('description', '')}",)
    elif not det_text and not category_refs:
        r.paragraph("No detection signal observations were recorded.", size=FONT_SIZE_SMALL)

    # 14. Potential business impact
    r.section("14. Potential business impact")
    r.paragraph(_as_text(data.get("impact")) or "No impact is established from the available evidence.", size=FONT_SIZE_BODY, leading=13)
    r.callout("Potential impacts are conditional risks. No financial loss or active credential theft is established unless independently evidenced.", label="Impact qualification")

    # 15. Recommended actions
    r.section("15. Recommended actions")
    rec_rows = data.get("recommendation_rows") or []
    if rec_rows:
        rows = [[row[0], row[1], row[2], row[3], row[4], row[5]] for row in rec_rows]
        r.table(Table(
            headers=["Priority", "Recommended action", "Reason", "Suggested team", "Suggested timeframe", "Evidence"],
            rows=rows, widths=[55, 125, 100, 80, 78, 76], keep_rows_together=True,
        ))
    else:
        r.paragraph("No validated recommendations are available.", size=FONT_SIZE_SMALL)

    # 16. Evidence limitations and outstanding requirements
    lim_bullets = [x for x in _as_text(data.get("limitations")).split(";") if x.strip()]
    lim_h = 34 + len(lim_bullets) * 13 + 20 if lim_bullets else 34
    if r.y - lim_h < BODY_BOTTOM:
        r._new_page()
    r.section("16. Evidence limitations and outstanding requirements")
    limitations = _as_text(data.get("limitations"))
    if limitations:
        for item in lim_bullets:
            r.bullet(item.strip())
    else:
        r.paragraph("No explicit evidence limitations were recorded.", size=FONT_SIZE_SMALL)

    # 17. Evidence appendix and provenance
    # Ensure enough room for ALL evidence blocks plus AI disclosure to avoid
    # a sparse closing page with only the provenance tail.
    evidence_block_h = 56
    appendix_h = 34 + len(facts) * evidence_block_h + 70 + 11
    if r.y - appendix_h < BODY_BOTTOM and len(facts) > 0:
        r._new_page()
    r.section("17. Evidence appendix and provenance")
    for f in facts:
        r.evidence_block(f"{f.get('ref', 'E?')} · {f.get('section', 'observation')}",
                         f"Original reference: {f.get('id', 'unknown')}. {f.get('description', '')}",
                         f.get("source", "unknown").replace("_", " "), f.get("timestamp", "unknown"),
                         status_label(f.get("state", "")))
    r.ensure(100)
    r.ai_disclosure(
        provider=str(data.get("provider") or "Not recorded"),
        requested=str(data.get("model_id", "")),
        returned=str(data.get("returned_model", "")),
        generated_at=str(data.get("generated_at", "")),
    )
    r.paragraph("Snapshot: " + _s(data.get("evidence_snapshot_id")) + (" | Prompt: " + _s(data.get("prompt_version")) if _s(data.get("prompt_version")) else ""), size=FONT_SIZE_SMALL, leading=11)


def render_report(data: Mapping[str, Any], *, mode: str = "detailed",
                  confidentiality: str | None = None) -> bytes:
    """Render a report in executive or detailed presentation mode."""
    if mode not in ("executive", "detailed"):
        raise ValueError("mode must be 'executive' or 'detailed'")
    data = dict(data)
    from core.reporting.pdf_design import supported_character
    def unsupported(value):
        if isinstance(value, str):
            return any(not supported_character(c) for c in value)
        if isinstance(value, Mapping):
            return any(unsupported(v) for v in value.values())
        if isinstance(value, (list, tuple)):
            return any(unsupported(v) for v in value)
        return False
    if unsupported(data):
        data["limitations"] = str(data.get("limitations") or "") + (
            "; Font/script limitation: unsupported characters and RTL text are printed as Unicode code points [U+XXXX]."
        )
    conf = confidentiality or str(data.get("confidentiality") or "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY")
    mode_exec = mode == "executive"
    # First pass: render to count total pages for "Page X of Y" numbering.
    r = DocumentRenderer(
        title=f"{data.get('title', 'Threat Intelligence Report')} — {mode.title()}",
        confidentiality=conf,
        report_id=str(data.get("report_id", "")),
        version=str(data.get("version", "1")),
        generated_at=str(data.get("generated_at", "")),
    )
    _render_body(r, data, mode_exec)
    first_pass = r.save()
    total_pages = r.page
    # Second pass: render with total page count known.
    r = DocumentRenderer(
        title=f"{data.get('title', 'Threat Intelligence Report')} — {mode.title()}",
        confidentiality=conf,
        report_id=str(data.get("report_id", "")),
        version=str(data.get("version", "1")),
        generated_at=str(data.get("generated_at", "")),
        total_pages=total_pages,
    )
    _render_body(r, data, mode_exec)
    return r.save()
