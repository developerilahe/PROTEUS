from pathlib import Path

assess_path = Path("core/intelligence/assessment.py")
src = assess_path.read_text(encoding="utf-8")

helper = (
    "def _extract_org_context(org_context: Mapping[str, Any] | None, candidate: Mapping[str, Any]) -> dict[str, Any]:\n"
    "    ctx = dict(org_context or {})\n"
    "    domain = str(candidate.get(\"domain\") or \"\").lower().strip()\n"
    "    registrable = str(candidate.get(\"registrable\") or domain).lower().strip()\n"
    "    owned_domains = {\n"
    "        str(d).lower().strip()\n"
    "        for d in (ctx.get(\"owned_domains\") or ())\n"
    "        if str(d).strip()\n"
    "    }\n"
    "    is_owned_asset = bool(\n"
    "        ctx.get(\"is_owned_asset\")\n"
    "        or (domain and domain in owned_domains)\n"
    "        or (registrable and registrable in owned_domains)\n"
    "    )\n"
    "    return {\n"
    "        \"organization_id\": ctx.get(\"organization_id\"),\n"
    "        \"is_owned_asset\": is_owned_asset,\n"
    "        \"high_value_brand\": bool(ctx.get(\"high_value_brand\", True)),\n"
    "    }\n\n\n"
)

if "def _extract_org_context" not in src:
    assert "def assess_evidence(" in src, "assess_evidence not found"
    src = src.replace("def assess_evidence(", helper + "def assess_evidence(", 1)

old_sig = (
    "    threat_intel: Mapping[str, Any] | None = None,\n"
    "    legacy_provenance: bool = False,\n"
    ") -> EvidenceAssessment:"
)
new_sig = (
    "    threat_intel: Mapping[str, Any] | None = None,\n"
    "    org_context: Mapping[str, Any] | None = None,\n"
    "    legacy_provenance: bool = False,\n"
    ") -> EvidenceAssessment:"
)
if new_sig not in src:
    assert old_sig in src, "Expected assess_evidence signature not found"
    src = src.replace(old_sig, new_sig, 1)

old_tier = (
    "    risk_score = min(OVERALL_RISK_CAP, sum(item.points for item in capped))\n"
    "    risk_tier = _risk_tier(\n"
    "        risk_score, behavior_or_abuse=behavior_or_abuse,\n"
    "        has_positive_evidence=has_positive_evidence,\n"
    "    )"
)
new_tier = (
    "    risk_score = min(OVERALL_RISK_CAP, sum(item.points for item in capped))\n"
    "    risk_tier = _risk_tier(\n"
    "        risk_score, behavior_or_abuse=behavior_or_abuse,\n"
    "        has_positive_evidence=has_positive_evidence,\n"
    "    )\n"
    "    org_meta = _extract_org_context(org_context, candidate)\n"
    "    if org_meta[\"is_owned_asset\"]:\n"
    "        capped = []\n"
    "        risk_score = 0\n"
    "        risk_tier = \"LOW\" if has_positive_evidence else \"UNDETERMINED\"\n"
    "    elif org_meta[\"high_value_brand\"] and behavior_or_abuse and risk_score > 0:\n"
    "        risk_score = min(OVERALL_RISK_CAP, risk_score + 5)\n"
    "        risk_tier = _risk_tier(\n"
    "            risk_score, behavior_or_abuse=behavior_or_abuse,\n"
    "            has_positive_evidence=has_positive_evidence,\n"
    "        )"
)
if "org_meta = _extract_org_context" not in src:
    assert old_tier in src, "Expected risk_score block not found"
    src = src.replace(old_tier, new_tier, 1)

assess_path.write_text(src, encoding="utf-8")

app_path = Path("app.py")
app_src = app_path.read_text(encoding="utf-8")

old_ev_fn = (
    "def _evidence_assessment_for(finding: FindingSchema, threat_intel: dict[str, Any] | None):\n"
    "    \"\"\"Build the evidence-aware assessment for one finding schema.\"\"\"\n"
    "    if finding.verification.observation.value == \"LEGACY_UNKNOWN\":\n"
    "        return legacy_assessment()\n"
    "    inspection = finding.inspection\n"
    "    if inspection is not None and hasattr(inspection, \"model_dump\"):\n"
    "        inspection = inspection.model_dump(mode=\"json\")\n"
    "    return assess_evidence(\n"
    "        verification=finding.verification.model_dump(mode=\"json\"),\n"
    "        observations=[\n"
    "            observation.model_dump(mode=\"json\")\n"
    "            for observation in finding.evidence_observations\n"
    "        ],\n"
    "        correlation=(\n"
    "            finding.evidence_correlation.model_dump(mode=\"json\")\n"
    "            if finding.evidence_correlation is not None else None\n"
    "        ),\n"
    "        inspection=inspection,\n"
    "        candidate=finding.candidate.model_dump(mode=\"json\"),\n"
    "        similarity_pct=finding.similarity_pct,\n"
    "        threat_intel=threat_intel,\n"
    "    )"
)
new_ev_fn = (
    "def _evidence_assessment_for(\n"
    "    finding: FindingSchema,\n"
    "    threat_intel: dict[str, Any] | None,\n"
    "    org_context: dict[str, Any] | None = None,\n"
    "):\n"
    "    \"\"\"Build the evidence-aware assessment for one finding schema.\"\"\"\n"
    "    if finding.verification.observation.value == \"LEGACY_UNKNOWN\":\n"
    "        return legacy_assessment()\n"
    "    inspection = finding.inspection\n"
    "    if inspection is not None and hasattr(inspection, \"model_dump\"):\n"
    "        inspection = inspection.model_dump(mode=\"json\")\n"
    "    return assess_evidence(\n"
    "        verification=finding.verification.model_dump(mode=\"json\"),\n"
    "        observations=[\n"
    "            observation.model_dump(mode=\"json\")\n"
    "            for observation in finding.evidence_observations\n"
    "        ],\n"
    "        correlation=(\n"
    "            finding.evidence_correlation.model_dump(mode=\"json\")\n"
    "            if finding.evidence_correlation is not None else None\n"
    "        ),\n"
    "        inspection=inspection,\n"
    "        candidate=finding.candidate.model_dump(mode=\"json\"),\n"
    "        similarity_pct=finding.similarity_pct,\n"
    "        threat_intel=threat_intel,\n"
    "        org_context=org_context,\n"
    "    )"
)
if "org_context: dict[str, Any] | None = None" not in app_src:
    assert old_ev_fn in app_src, "Expected _evidence_assessment_for not found"
    app_src = app_src.replace(old_ev_fn, new_ev_fn, 1)

old_loop = (
    "    evidence_tier_counts: dict[str, int] = {}\n"
    "    for finding in finding_schemas:\n"
    "        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(\n"
    "            _evidence_assessment_for(\n"
    "                finding, threat_intel_by_domain.get(finding.candidate.domain)\n"
    "            )\n"
    "        )"
)
new_loop = (
    "    evidence_tier_counts: dict[str, int] = {}\n"
    "    org_context = {\n"
    "        \"organization_id\": str(organization_id) if organization_id else None,\n"
    "        \"high_value_brand\": bool(req.brand),\n"
    "    }\n"
    "    for finding in finding_schemas:\n"
    "        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(\n"
    "            _evidence_assessment_for(\n"
    "                finding,\n"
    "                threat_intel_by_domain.get(finding.candidate.domain),\n"
    "                org_context=org_context,\n"
    "            )\n"
    "        )"
)
if "org_context = {" not in app_src:
    assert old_loop in app_src, "Expected evidence_tier_counts loop not found"
    app_src = app_src.replace(old_loop, new_loop, 1)

app_path.write_text(app_src, encoding="utf-8")
print("DONE")
