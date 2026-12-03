"""Emit the verified PEEP-03 detection-capability manifest (no execution)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "docs/peep/manifests"

# Every path/function below was verified by source inspection in PEEP-03A.
CAPABILITIES = [
    ("lexical_domain_similarity", "IMPLEMENTED", True,
     ["core/similarity.py::damerau_levenshtein", "core/similarity.py::similarity_ratio",
      "core/discovery/similarity.py::lexical_similarity", "core/scoring.py::compute_similarity_pct",
      "core/scoring.py::_similarity_signals"],
     "candidate domain, independently configured official domain/brand",
     "0-100 similarity, similarity signals", "core.scoring.analyze_candidate -> core.analysis.risk.calculate_risk",
     "none (pure string/skeleton computation)",
     "requires a protected brand input; uncalibrated heuristic weights; target label must never be supplied",
     True, False),
    ("brand_identification", "IMPLEMENTED", True,
     ["experiments/discovery/brand_matching.py::match", "::match_reference", "::explain",
      "experiments/discovery/contracts.py::BrandProfile", "core/visual/reference.py::ReferenceRegistry"],
     "observation/candidate plus frozen independently authored BrandProfile list",
     "brand_id -> relevance score; empty mapping = abstention",
     "experiments.discovery.brand_matching.match (M1-M4)",
     "official-source domains/aliases; no target-derived aliases",
     "ambiguous matches abstain; confusable equality capped at 0.6; no autonomous discovery",
     True, False),
    ("unicode_confusable", "IMPLEMENTED", True,
     ["core/confusables.py::skeleton", "core/identity.py::confusable_skeleton", "::has_mixed_script"],
     "domain/label string", "folded skeleton, mixed-script boolean, similarity",
     "core.discovery.similarity.lexical_similarity / core.scoring._similarity_signals",
     "vendored mapping data present locally",
     "two mappings differ; core.confusables is not a complete UTS #39 table; observational only",
     True, False),
    ("url_structure", "IMPLEMENTED", True,
     ["core/url_risk.py::_prepare", "::evaluate_url_risk", "::_build_signals"],
     "raw URL, optional frozen reference brand, optional injected resolver/inspection",
     "lexical signals (deep subdomain, IDN, risky TLD, userinfo, IP host, port, lures)",
     "POST /api/inspect-url -> evaluate_url_risk (offline via injected resolver)",
     "URL only for lexical signals; DNS/inspection optional additive",
     "default resolver is online and Playwright-based; must inject offline seams for dataset work",
     True, False),
    ("website_inspection", "IMPLEMENTED_NETWORK_ONLY", False,
     ["core/inspection/browser.py::BrowserService", "::inspect", "core/inspection/orchestrator.py::inspect_findings"],
     "URL, brand, Playwright Chromium, network/SSRF preflight",
     "NavigationResult with title, text, forms, redirects, screenshots, HTML",
     "POST /api/scan / /api/inspect-url",
     "live network and browser",
     "must NEVER be used for archived dataset evaluation; archived InspectionResultSchema may be replayed",
     False, False),
    ("static_html", "PARTIALLY_IMPLEMENTED", True,
     ["core/visual/dom.py::form_features", "::destination_features", "::dom_signature",
      "core/visual/analyzer.py::analyze", "scripts/eval/die16c1_detection_eval.py::StaticExtractor (ad-hoc)"],
     "bounded HTML string, optional official domains/brand",
     "credential/OTP/payment/hidden field counts, off-domain destinations, DOM signature",
     "core.visual.dom.form_features + destination_features (offline stdlib HTMLParser)",
     "caller-supplied archived HTML; no network, no script execution",
     "relative/missing action is AMBIGUOUS; counts are not proof of harvesting; no 'suspicious content' detector exists",
     True, False),
    ("visual_similarity", "PARTIALLY_IMPLEMENTED", True,
     ["core/visual/hashing.py::dhash", "::ahash", "::phash", "::hamming", "::normalized_similarity",
      "core/visual/analyzer.py::VisualAnalyzer.analyze"],
     "caller-supplied screenshot bytes plus frozen reference asset hashes",
     "per-method OBSERVED/UNAVAILABLE/BLOCKED + similarity 0-1",
     "core.visual.analyzer.VisualAnalyzer.analyze (offline)",
     "screenshot bytes and reference hashes supplied by caller",
     "logo always UNAVAILABLE; favicon/OCR need injected inputs; NO brand identification from image; "
     "production app path passes no bytes (presentation-only)",
     True, False),
    ("registration_dns_intelligence", "IMPLEMENTED", True,
     ["core/discovery/registration.py::verify_registration", "core/enrichment/rdap.py::collect_domain_evidence",
      "core/enrichment/dns.py::lookup_dns", "core/resolver.py::DynamicResolver(online=False)"],
     "domain, offline flag or injected records",
     "RegistrationResult, DomainRegistrationEvidence, LookupResult, DnsFacts",
     "app scan resolver path; offline via fixtures/injection",
     "injected RDAP/DNS records; live collection requires network",
     "DNS absence is not unregistered; fixtures must never count as live corroboration",
     True, False),
    ("mail_intelligence", "IMPLEMENTED", True,
     ["core/mail_security/audit.py::audit_domain", "core/mail_security/policies.py::assess_mx/assess_dmarc",
      "core/mail_security/spf.py::assess_spf"],
     "domain, archived mail evidence", "MailFinding with status/severity/confidence",
     "POST /api/mail/audit; offline via supplied MailEvidence",
     "archived DNS evidence; live audit requires DNS/HTTPS",
     "SPF ptr/nested includes bounded; mail misconfiguration is not phishing evidence by itself",
     True, False),
    ("threat_associations", "IMPLEMENTED", True,
     ["core/enrichment/reputation.py::lookup_reputation", "core/analysis/risk.py::extract_threat_intel_signals",
      "core/intelligence/evidence.py::correlate"],
     "threat_intel mapping (blocklists, votes, tags, source, checked_at, stale)",
     "risk signals, confidence factors, EvidenceObservations",
     "app scan _evidence_assessment_for",
     "supplied intel dict; live collection needs provider credentials",
     "stale reports ignored; one provider is not independent corroboration; no-match is not benign",
     True, False),
    ("infrastructure_relationships", "IMPLEMENTED", True,
     ["core/relationships/engine.py::RelationshipEngine", "::observe", "core/relationships/correlation.py::detect_contradictions"],
     "canonical tenant-scoped observations with lineage", "typed edges/clusters with strength/status",
     "core.relationships.engine.RelationshipEngine.observe",
     "lineage-complete observations; one upstream group = at most one independent unit",
     "association only; no common control, ownership or maliciousness conclusion",
     True, False),
    ("evidence_confidence", "IMPLEMENTED", True,
     ["core/analysis/confidence.py::calculate_confidence", "core/intelligence/evidence.py::correlate",
      "core/intelligence/provenance.py::are_independent", "core/intelligence/conflicts.py::analyze_conflicts"],
     "Candidate, DnsFacts, inspection/intel dicts, EvidenceObservations",
     "confidence 0-100 with factors/missing/coverage; independence counts; contradictions",
     "core.analysis.assess_domain / core.intelligence.assess_evidence",
     "supplied evidence only",
     "fixtures never count as live corroboration; different provider names are insufficient",
     True, False),
    ("investigation_priority", "SHADOW_ONLY", True,
     ["core/assessment/policy.py::AssessmentPolicy.evaluate", "core/assessment/contract.py::InvestigationPriority"],
     "DIE-10 assessment context and eligible observations", "ROUTINE/REVIEW/PRIORITY/URGENT + actions",
     "core.schemas.build_unified_assessment (SHADOW_EXPERIMENTAL)",
     "eligible observations with lineage/freshness",
     "never feeds the legacy finding gate; uncalibrated; NOT a phishing probability",
     True, False),
    ("legacy_authoritative_assessment", "IMPLEMENTED", True,
     ["core/scoring.py::analyze_candidate", "core/analysis/risk.py::calculate_risk",
      "core/analysis/__init__.py::assess_domain", "app.py::_run_scan_job"],
     "brand, Candidate, optional DnsFacts/inspection/intel", "risk_score, severity tier, signals, confidence",
     "POST /api/scan -> assess_domain -> gating",
     "none required to emit a finding",
     "additive uncalibrated score; with no evidence it degenerates to flag-everything (prior FPR 1.0); "
     "no legitimate binary phishing decision => classification NOT COMPUTABLE for the native policy",
     True, False),
    ("die10_unified_assessment", "IMPLEMENTED_SHADOW", True,
     ["core/assessment/engine.py::UnifiedAssessmentEngine.assess", "core/assessment/eligibility.py::EvidenceEligibilityGate",
      "core/assessment/policy.py::AssessmentPolicy.evaluate", "core/schemas.py::build_unified_assessment"],
     "canonical observations with observation_id/signal/collection_outcome/freshness/scope/tenant/upstream",
     "UnifiedAssessment dimensions (brand relevance, threat, confidence, priority, impacts) + rule IDs",
     "core.schemas.build_unified_assessment -> engine.assess",
     "lineage/freshness/scope required; failures are UNAVAILABLE, not negatives",
     "no numeric score; UNCALIBRATED_POLICY; no binary phishing decision; shadow only, never promoted",
     True, False),
]


def main() -> None:
    rows = []
    missing = []
    for (name, status, executed, sources, inputs, outputs, path, evidence,
         limitations, offline, empirically_evaluated) in CAPABILITIES:
        for source in sources:
            file_part = source.split("::")[0]
            if not (ROOT / file_part).exists():
                missing.append(file_part)
        rows.append({
            "capability": name, "implementation_status": status,
            "source_files_and_functions": sources, "required_inputs": inputs,
            "actual_outputs": outputs, "execution_path": path,
            "evidence_requirements": evidence, "known_limitations": limitations,
            "offline_capable": offline, "actually_executed_in_peep03": executed,
            "empirically_evaluated_prior": empirically_evaluated,
            "ui_field_counted_as_detector": False,
        })
    manifest = {
        "checkpoint": "PEEP-03A", "baseline_sha": "7452be7bbe174ffe1e169b3bc368bfa841c7b428",
        "method": "source inspection of actual code paths; doc-only/simulated/display-only features "
                  "are not counted as working detectors",
        "capabilities": rows, "missing_source_paths": missing,
        "not_implemented": ["suspicious_content_detector", "image_brand_identification",
                            "runtime_behavior_from_archived_html", "logo_detection_in_analyzer",
                            "production_promotion_of_die10"],
        "network_only_paths_excluded": ["core/inspection/browser.py", "core/inspection/orchestrator.py",
                                        "core/enrichment/http.py", "core/enrichment/certificates.py"],
    }
    (MANIFESTS / "peep03_detection_capabilities.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"capabilities": len(rows), "missing_sources": missing,
                      "not_implemented": len(manifest["not_implemented"])}, indent=2))


if __name__ == "__main__":
    main()
