"""PEEP-05F automated operational validation over the frozen corpus.

This is an engineering validation, not a model-accuracy or analyst-productivity
measurement. It loads all 12 cases, builds evidence packages through the real
package builder, generates a deterministic controlled narrative from the frozen
facts, and runs the real report validator. No provider, network or live model is
called.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from core.ai_investigation import build_package, validate_report_narrative

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs/peep/manifests/peep05f_case_manifest.json"
WORKFLOW = ROOT / "docs/peep/manifests/peep05f_workflow_results.json"
METRICS = ROOT / "docs/peep/manifests/peep05f_operational_metrics.json"


def controlled_report(case, package):
    usable = [item for item in package.items if item.state in {"AVAILABLE", "CONTRADICTORY", "NEGATIVE"}]
    refs = [item.evidence_id for item in usable]
    facts = [f"{item.section}: {json.dumps(dict(item.facts), sort_keys=True)}" for item in usable]
    return {
        "executive_summary": case["reference_answer"],
        "threat_assessment": "Advisory assessment only; the evidence does not establish a final verdict.",
        "domain_intelligence": f"Domain {package.domain} was evaluated for brand {package.monitored_brand or 'none'}.",
        "infrastructure_findings": facts,
        "website_inspection_findings": [fact for fact in facts if "visual:" in fact],
        "visual_brand_evidence": [],
        "threat_intelligence_findings": [fact for fact in facts if "threat_intel:" in fact],
        "related_domains_and_historical_observations": [fact for fact in facts if "historical:" in fact or "relationships:" in fact],
        "potential_business_impact": "Not established by the frozen evidence.",
        "evidence_limitations": list(case["expected_uncertainty"]),
        "recommended_actions": list(case["appropriate_investigative_actions"]),
        "evidence_references": refs,
    }


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    started = datetime.now(timezone.utc)
    results = []
    total_latency = 0.0
    citation_checks = 0
    citation_failures = 0
    for case in manifest["cases"]:
        t0 = time.perf_counter()
        package = build_package(
            tenant_id="peep05f-eval-tenant",
            investigation_id=case["case_id"],
            domain=case["selector"]["domain"],
            monitored_brand=case["selector"]["brand"],
            evidence=case["frozen_evidence_package"],
        )
        report = controlled_report(case, package)
        validation = validate_report_narrative(report, package)
        elapsed = (time.perf_counter() - t0) * 1000
        total_latency += elapsed

        states = [item.state for item in package.items]
        refs = report["evidence_references"]
        resolved = [ref for ref in refs if ref in package.by_id]
        citation_checks += len(refs)
        citation_failures += len(refs) - len(resolved)
        result = {
            "case_id": case["case_id"],
            "category": case["category"],
            "status": "PASS" if package.synthetic_only and validation.valid else "FAIL",
            "synthetic_only": package.synthetic_only,
            "evidence_items": len(package.items),
            "available": states.count("AVAILABLE"),
            "contradictory": states.count("CONTRADICTORY"),
            "unavailable": states.count("UNAVAILABLE"),
            "citations": len(refs),
            "citations_resolved": len(resolved),
            "validation_valid": validation.valid,
            "validation_issues": list(validation.issues),
            "missing_evidence_visible": any(item.state == "UNAVAILABLE" for item in package.items),
            "contradictory_evidence_visible": any(item.state == "CONTRADICTORY" for item in package.items),
            "latency_ms": round(elapsed, 3),
            "authoritative_scores_modified": False,
            "live_provider_calls": 0,
        }
        results.append(result)

    passed = sum(1 for item in results if item["status"] == "PASS")
    metrics = {
        "artifact": "peep05f_operational_metrics",
        "schema_version": "peep05f-operational-v1",
        "label": "SYNTHETIC_CONTROLLED",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "started_at": started.isoformat(),
        "human_results_status": "PENDING_HUMAN_PARTICIPATION",
        "measurement_scope": "engineering_workflow_validation_only",
        "cases_total": len(results),
        "cases_passed": passed,
        "cases_failed": len(results) - passed,
        "evidence_items_total": sum(item["evidence_items"] for item in results),
        "unavailable_evidence_cases": sum(1 for item in results if item["missing_evidence_visible"]),
        "contradictory_evidence_cases": sum(1 for item in results if item["contradictory_evidence_visible"]),
        "citations_checked": citation_checks,
        "citation_failures": citation_failures,
        "authoritative_scores_modified": False,
        "live_inference_requests": 0,
        "provider_spend_usd": 0.0,
        "mean_package_and_validation_latency_ms": round(total_latency / len(results), 3),
        "human_metrics": {
            "participants": None,
            "manual_median_investigation_seconds": None,
            "ai_assisted_median_investigation_seconds": None,
            "manual_median_report_seconds": None,
            "ai_assisted_median_report_seconds": None,
            "median_time_reduction_pct": None,
            "usability_median": None,
            "perceived_usefulness_median": None,
            "note": "No human participants were available at this checkpoint; values are intentionally null.",
        },
    }
    WORKFLOW.write_text(json.dumps({
        "artifact": "peep05f_workflow_results",
        "schema_version": "peep05f-workflow-v1",
        "label": "SYNTHETIC_CONTROLLED",
        "generated_at": metrics["generated_at"],
        "cases": results,
        "summary": {
            "passed": passed, "failed": len(results) - passed,
            "human_results": "PENDING_HUMAN_PARTICIPATION",
            "provider_calls": 0,
        },
    }, indent=2) + "\n", encoding="utf-8")
    METRICS.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"{passed}/{len(results)} cases passed; metrics written")


if __name__ == "__main__":
    main()
