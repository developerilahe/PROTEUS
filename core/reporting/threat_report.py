"""Adaptive threat-intelligence report generator (PEEP-05C-PDF).

Transforms a persisted AiReport (validated narrative + evidence snapshot) into
a professional, structured PDF in one of two presentation modes. No AI calls,
no external resources, no layout generation by a model.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from core.reporting.pdf_design import (
    DocumentRenderer, Table, status_label, RISK_COLORS,
)


def _s(value: Any) -> str:
    return str(value or "").strip()


# Human-readable labels for structured evidence facts. Backend field names are
# never printed verbatim in a customer-facing report.
_FACT_LABELS = {
    "a_record": "A record", "aaaa_record": "AAAA record", "ns": "Nameserver",
    "registrar": "Registrar", "created": "Created", "registrant": "Registrant",
    "organization": "Organization", "issuer": "TLS issuer", "san": "SAN",
    "valid": "Certificate valid", "form_action": "Form action", "title": "Page title",
    "forms": "Forms", "ocr": "OCR text", "logo_similarity": "Logo similarity",
    "result": "Result", "note": "Note", "freshness": "Freshness",
}


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return "; ".join(_s(v) for v in value if _s(v))
    if isinstance(value, Mapping):
        return "; ".join(
            f"{_FACT_LABELS.get(k, str(k).replace('_', ' ').title())}: {_s(v)}"
            for k, v in value.items() if _s(v)
        )
    return _s(value)


def _parse_timestamp(value: Any) -> str:
    text = _s(value)
    if not text:
        return "unknown"
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return text[:26]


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
    confidentiality: str = "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY",
) -> dict:
    """Build a normalized report data structure from persisted report fields."""
    n = dict(narrative or {})
    facts: list[dict] = []
    for item in evidence:
        facts.append({
            "id": _s(item.get("evidence_id") or item.get("id") or item.get("identity_digest")),
            "section": _s(item.get("section") or "observation"),
            "state": _s(item.get("state") or item.get("freshness") or "AVAILABLE").upper(),
            "source": _s(item.get("source") or "unknown"),
            "timestamp": _parse_timestamp(item.get("observed_at") or item.get("source_observed_at")),
            "description": _as_text(item.get("facts") or item.get("description") or item.get("value")),
        })

    classification = _s(n.get("primary_threat_tier") or n.get("tier") or "UNDETERMINED").upper()
    if not classification:
        classification = "UNDETERMINED"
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
        "limitations": _as_text(n.get("evidence_limitations") or n.get("missing_information") or ""),
        "related_domains": _as_text(n.get("related_domains") or n.get("related_infrastructure") or ""),
        "recommendations": n.get("recommended_actions") or n.get("recommended_next_steps") or [],
        "evidence_references": n.get("evidence_references") or [],
        "facts": facts,
        "model_id": _s(model_id),
        "returned_model": _s(returned_model) or "Not recorded",
        "prompt_version": _s(prompt_version),
        "evidence_snapshot_id": _s(evidence_snapshot_id),
    }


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
    r = DocumentRenderer(
        title=f"{data.get('title', 'Threat Intelligence Report')} — {mode.title()}",
        confidentiality=conf,
        report_id=str(data.get("report_id", "")),
        version=str(data.get("version", "1")),
        generated_at=str(data.get("generated_at", "")),
    )
    mode_exec = mode == "executive"

    # A. Overview integrated on first page.
    r.primary_title(
        str(data.get("title", "Threat Intelligence Report")),
        f"{mode.title()} view · {data.get('domain')} · {data.get('brand')}",
    )
    r.key_value_panel([
        ("Investigated domain", data.get("domain")),
        ("Monitored brand", data.get("brand")),
        ("Investigation ID", data.get("investigation_id") or "—"),
        ("Report ID", data.get("report_id") or "—"),
        ("Report version", data.get("version")),
        ("Generated", data.get("generated_at")),
        ("Review status", f"{data.get('status')}" + (
            " · analyst review pending" if data.get("status") != "finalized" else "")),
        ("Report mode", mode.title()),
    ])

    # B. Executive summary (always included).
    r.section("1. Executive summary")
    summary = _as_text(data.get("executive_summary"))
    if summary:
        for para in [p for p in summary.split("\n") if p.strip()]:
            r.paragraph(para, size=10.5, leading=14)
    else:
        r.callout("No validated executive narrative is available. This report presents only the structured evidence below.", label="Narrative unavailable")
    if _as_text(data.get("threat_assessment")):
        r.subheading("Current threat assessment")
        r.paragraph(_as_text(data.get("threat_assessment")), size=10, leading=13)

    # C. Threat assessment panel.
    r.section("2. Threat assessment")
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

    if mode_exec:
        # Executive mode: key limitations + priority actions + provenance only.
        r.section("3. Key evidence limitations")
        limitations = _as_text(data.get("limitations"))
        if limitations:
            for item in [x for x in limitations.split(";") if x.strip()]:
                r.bullet(item.strip())
        else:
            r.paragraph("No additional evidence limitations were recorded.", size=9.5)
        r.section("4. Priority actions")
        recs = data.get("recommendations") or []
        if isinstance(recs, str):
            recs = [x for x in recs.split(";") if x.strip()]
        rows = [[str(i + 1), _as_text(x), "Unassigned"] for i, x in enumerate(list(recs))]
        if rows:
            r.table(Table(headers=["Priority", "Recommended action", "Owner"], rows=rows,
                          widths=[65, 350, 90]))
        else:
            r.paragraph("No validated recommendations are available.", size=9.5)
        r.section("5. Provenance")
        r.ai_disclosure(provider=str(data.get("provider") or "Not recorded"),
                        requested=str(data.get("model_id", "")),
                        returned=str(data.get("returned_model", "")),
                        generated_at=str(data.get("generated_at", "")))
        return r.save()

    # D. Technical intelligence (detailed).
    r.section("3. Technical intelligence")
    facts = list(data.get("facts") or [])
    if facts:
        rows = []
        for index, f in enumerate(facts, 1):
            rows.append([
                f"E{index}", f.get("section", "").replace("_", " ").title(),
                f.get("description", ""), f.get("source", "").replace("_", " "),
                f.get("timestamp", ""), status_label(f.get("state", "")),
            ])
        r.table(Table(
            headers=["Evidence", "Section", "Observation", "Source", "Observed", "Status"],
            rows=rows, widths=[65, 60, 160, 65, 78, 76],
        ))
    else:
        r.callout("No structured evidence observations were available for this report.", label="Evidence gap")

    if _as_text(data.get("domain_intelligence")):
        r.subheading("Domain intelligence")
        r.paragraph(_as_text(data.get("domain_intelligence")), size=9.5, leading=12)
    if _as_text(data.get("infrastructure_findings")):
        r.subheading("Infrastructure findings")
        r.paragraph(_as_text(data.get("infrastructure_findings")), size=9.5, leading=12)

    # E. Website and visual intelligence.
    if data.get("screenshots"):
        r.ensure(310)
    r.section("4. Website and visual intelligence")
    for image in data.get("screenshots") or []:
        r.screenshot(image.get("content"),
                     f"{image.get('caption', 'Stored screenshot')} · "
                     f"{image.get('collected_at', 'Time not recorded')} · "
                     f"Evidence {image.get('evidence_id', 'not recorded')}")
    for label, key in (("Website inspection", "website_findings"), ("Visual brand evidence", "visual_evidence")):
        text = _as_text(data.get(key))
        if text:
            r.subheading(label)
            r.paragraph(text, size=9.5, leading=12)
        else:
            r.paragraph(f"{label}: no available evidence — do not infer safety or maliciousness.", size=9, color=None, leading=11)

    # F. Related infrastructure.
    r.section("5. Related infrastructure and historical observations")
    rel = _as_text(data.get("related_domains"))
    if rel:
        r.paragraph(rel, size=9.5, leading=12)
    else:
        r.paragraph("No related infrastructure observations were supplied. Shared hosting or CDN infrastructure, when observed, is an association only and does not establish coordinated control.", size=9, leading=12)

    # G. Business impact.
    r.section("6. Potential business impact")
    r.paragraph(_as_text(data.get("impact")) or "No impact is established from the available evidence.", size=10, leading=13)
    r.callout("Potential impacts are conditional risks. No financial loss or active credential theft is established unless independently evidenced.", label="Impact qualification")

    # H. Recommendations.
    r.section("7. Recommended actions")
    recs = data.get("recommendations") or []
    if isinstance(recs, str):
        recs = [x for x in recs.split(";") if x.strip()]
    rows = [[str(i + 1), _as_text(x), "Unassigned", "Not linked"]
            for i, x in enumerate(list(recs))]
    if rows:
        r.table(Table(headers=["Priority", "Recommended action", "Team", "Evidence"], rows=rows,
                      widths=[65, 279, 90, 70]))
    else:
        r.paragraph("No validated recommendations are available.", size=9.5)

    # I. Limitations.
    r.section("8. Evidence limitations and outstanding requirements")
    limitations = _as_text(data.get("limitations"))
    if limitations:
        for item in [x for x in limitations.split(";") if x.strip()]:
            r.bullet(item.strip())
    else:
        r.paragraph("No explicit evidence limitations were recorded.", size=9.5)

    # J. Appendix / provenance.
    r.section("9. Evidence appendix and provenance")
    for index, f in enumerate(facts, 1):
        r.evidence_block(f"E{index} · {f.get('id', 'unknown')}", f.get("description", ""),
                         f.get("source", "unknown").replace("_", " "), f.get("timestamp", "unknown"),
                         status_label(f.get("state", "")))
    r.ensure(100)
    r.ai_disclosure(
        provider=str(data.get("provider") or "Not recorded"),
        requested=str(data.get("model_id", "")),
        returned=str(data.get("returned_model", "")),
        generated_at=str(data.get("generated_at", "")),
    )
    r.paragraph("Snapshot: " + _s(data.get("evidence_snapshot_id")) + " | Prompt: " + _s(data.get("prompt_version")), size=8, leading=11)
    return r.save()
