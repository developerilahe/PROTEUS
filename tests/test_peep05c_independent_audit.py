"""PEEP-05C Independent Audit Tests.

These tests verify the audit findings from PEEP-05C-INDEPENDENT_ACCEPTANCE_AUDIT.md.
They do NOT modify production behavior. They document defects as test assertions.
"""

from __future__ import annotations

import json
import inspect
from pathlib import Path

import pytest

PROTEUS_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Dead code detection: report-specific functions exist but are unused in app.py
# ---------------------------------------------------------------------------

def test_report_specific_functions_exist_in_ai_investigation():
    """REPORT_SYSTEM_PROMPT, build_report_prompt, validate_report_narrative,
    repair_report_narrative, run_report_analysis, run_report_analysis_via_gateway,
    to_report_view must exist in core/ai_investigation.py."""
    from core.ai_investigation import (
        REPORT_SYSTEM_PROMPT,
        build_report_prompt,
        validate_report_narrative,
        repair_report_narrative,
        run_report_analysis,
        run_report_analysis_via_gateway,
        to_report_view,
    )
    assert REPORT_SYSTEM_PROMPT is not None
    assert callable(build_report_prompt)
    assert callable(validate_report_narrative)
    assert callable(repair_report_narrative)
    assert callable(run_report_analysis)
    assert callable(run_report_analysis_via_gateway)
    assert callable(to_report_view)


def test_report_functions_called_from_app_py():
    """Remediation: report-specific functions ARE called from app.py.
    
    Originally a defect (dead code); now fixed: /api/ai/report-summary
    calls run_report_analysis_via_gateway with report-specific prompt/validation."""
    app_source = (PROTEUS_ROOT / "app.py").read_text(encoding="utf-8")
    assert "run_report_analysis_via_gateway" in app_source
    assert "build_report_prompt" in app_source
    assert "validate_report_narrative" in app_source
    assert "repair_report_narrative" in app_source
    assert "to_report_view" in app_source


def test_report_summary_uses_investigation_not_report_logic():
    """The /api/ai/report-summary endpoint calls _ai_investigation_summary which
    calls run_analysis_via_gateway (investigation), not run_report_analysis_via_gateway (report)."""
    app_source = (PROTEUS_ROOT / "app.py").read_text(encoding="utf-8")
    assert "run_analysis_via_gateway" in app_source
    # The report-summary endpoint should NOT call the report-specific gateway function
    # Verify _ai_investigation_summary calls run_analysis_via_gateway
    import ast
    tree = ast.parse(app_source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_ai_investigation_summary":
            func_source = ast.get_source_segment(app_source, node)
            assert "run_analysis_via_gateway" in func_source
            assert "run_report_analysis_via_gateway" not in func_source


# ---------------------------------------------------------------------------
# Missing POST /api/reports endpoint
# ---------------------------------------------------------------------------

def test_post_reports_endpoint_exists():
    """Remediation: POST /api/reports endpoint IS implemented.
    
    Originally missing; now fixed: report creation endpoint exists."""
    app_source = (PROTEUS_ROOT / "app.py").read_text(encoding="utf-8")
    assert '@app.post("/api/reports")' in app_source or '@app.post("/api/reports/")' in app_source


def test_get_reports_endpoint_exists():
    """GET /api/reports (list) exists but cannot function without ai_reports table."""
    app_source = (PROTEUS_ROOT / "app.py").read_text(encoding="utf-8")
    assert '@app.get("/api/reports")' in app_source


# ---------------------------------------------------------------------------
# Missing database migration for ai_reports / ai_report_versions
# ---------------------------------------------------------------------------

def test_migration_exists_for_ai_reports_tables():
    """Remediation: Migration 0019 creates ai_reports and ai_report_versions tables.
    
    Originally missing; now fixed: migration 0019_ai_report_persistence.py
    creates both tables with proper foreign keys and constraints."""
    migrations_dir = PROTEUS_ROOT / "migrations" / "versions"
    migration_files = list(migrations_dir.glob("*.py"))
    found_ai_reports_migration = False
    for mf in migration_files:
        content = mf.read_text(encoding="utf-8")
        if "ai_reports" in content or "ai_report_versions" in content:
            found_ai_reports_migration = True
    assert found_ai_reports_migration, "Expected migration referencing ai_reports tables"
    # Verify migration 0019 exists
    assert (migrations_dir / "0019_ai_report_persistence.py").exists()


def test_migration_0017_only_creates_org_ai_config():
    """Migration 0017 creates organization_ai_config and organization_ai_config_audit,
    not ai_reports or ai_report_versions."""
    mf = PROTEUS_ROOT / "migrations" / "versions" / "0017_organization_ai.py"
    content = mf.read_text(encoding="utf-8")
    assert "organization_ai_config" in content
    assert "organization_ai_config_audit" in content
    assert "ai_reports" not in content
    assert "ai_report_versions" not in content


# ---------------------------------------------------------------------------
# Evaluation integrity: trace data contradicts raw failure claims
# ---------------------------------------------------------------------------

def test_trace_data_shows_zero_fabricated_references():
    """PEEP-05B-RESUME trace data shows zero raw fabricated references across all 48 cases.
    PEEP-05C claims 96 fabricated references — this is contradicted by trace data."""
    dev_path = PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_development_results.json"
    ho_path = PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_heldout_results.json"

    with open(dev_path) as f:
        dev = json.load(f)
    with open(ho_path) as f:
        ho = json.load(f)

    dev_fabricated = sum(len(r["raw_fabricated_refs"]) for r in dev["results"])
    ho_fabricated = sum(len(r["raw_fabricated_refs"]) for r in ho["results"])
    dev_forbidden = sum(len(r["raw_forbidden_claims"]) for r in dev["results"])
    ho_forbidden = sum(len(r["raw_forbidden_claims"]) for r in ho["results"])
    dev_confirmed = sum(len(r["raw_confirmed_threat_claims"]) for r in dev["results"])
    ho_confirmed = sum(len(r["raw_confirmed_threat_claims"]) for r in ho["results"])

    assert dev_fabricated == 0, f"Expected 0 fabricated refs in dev trace, got {dev_fabricated}"
    assert ho_fabricated == 0, f"Expected 0 fabricated refs in heldout trace, got {ho_fabricated}"
    assert dev_forbidden == 0
    assert ho_forbidden == 0
    assert dev_confirmed == 0
    assert ho_confirmed == 0

    # All raw failures are structural
    dev_structural = sum(r["raw_failure_count"] for r in dev["results"])
    ho_structural = sum(r["raw_failure_count"] for r in ho["results"])
    assert dev_structural == 60, f"Expected 60 structural failures in dev, got {dev_structural}"
    assert ho_structural == 36, f"Expected 36 structural failures in heldout, got {ho_structural}"


def test_all_cases_missing_citations_in_trace():
    """Every case in the trace data has missing_citations for all evidence items."""
    dev_path = PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_development_results.json"
    ho_path = PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_heldout_results.json"

    with open(dev_path) as f:
        dev = json.load(f)
    with open(ho_path) as f:
        ho = json.load(f)

    for r in dev["results"]:
        assert len(r["missing_citations"]) > 0, f"Case {r['case_id']} has no missing citations"
    for r in ho["results"]:
        assert len(r["missing_citations"]) > 0, f"Case {r['case_id']} has no missing citations"


# ---------------------------------------------------------------------------
# PEEP-05C manifests copy PEEP-05B-RESUME numbers
# ---------------------------------------------------------------------------

def test_peep05c_tokens_match_peep05b_resume():
    """PEEP-05C token counts match PEEP-05B-RESUME exactly, confirming numbers were copied."""
    p05c_dev = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_development_results.json").read_text())
    p05c_ho = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_heldout_results.json").read_text())
    p05b_dev = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_development_results.json").read_text())
    p05b_ho = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05b_resume_heldout_results.json").read_text())

    assert p05c_dev["total_input_tokens"] == p05b_dev["total_input_tokens"]
    assert p05c_dev["total_output_tokens"] == p05b_dev["total_output_tokens"]
    assert p05c_ho["total_input_tokens"] == p05b_ho["total_input_tokens"]
    assert p05c_ho["total_output_tokens"] == p05b_ho["total_output_tokens"]


def test_peep05c_heldout_output_tokens_zero():
    """PEEP-05C heldout reports total_output_tokens=0, which is impossible for live AI."""
    p05c_ho = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_heldout_results.json").read_text())
    assert p05c_ho["total_output_tokens"] == 0


# ---------------------------------------------------------------------------
# Duplicate JSON keys in PEEP-05C manifests
# ---------------------------------------------------------------------------

def test_peep05c_development_has_duplicate_key():
    """peep05c_development_results.json has duplicate key unsupported_confirmed_claims."""
    content = (PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_development_results.json").read_text(encoding="utf-8")
    count = content.count('"unsupported_confirmed_claims"')
    assert count >= 2, f"Expected duplicate key, found {count} occurrences"


def test_peep05c_heldout_has_no_duplicate_key():
    """peep05c_heldout_results.json has exactly 1 occurrence of unsupported_confirmed_claims (no duplicate)."""
    content = (PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_heldout_results.json").read_text(encoding="utf-8")
    count = content.count('"unsupported_confirmed_claims"')
    assert count == 1, f"Expected exactly 1 occurrence (no duplicate), found {count}"


def test_peep05c_development_has_duplicate_key():
    """peep05c_development_results.json has duplicate key unsupported_confirmed_claims (2 occurrences)."""
    content = (PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_development_results.json").read_text(encoding="utf-8")
    count = content.count('"unsupported_confirmed_claims"')
    assert count == 2, f"Expected duplicate key (2 occurrences), found {count}"


# ---------------------------------------------------------------------------
# Baseline SHA inconsistencies
# ---------------------------------------------------------------------------

def test_report_baseline_sha_mismatch():
    """PEEP-05C report states baseline e5c12468 but actual commit is 67032e08."""
    report = (PROTEUS_ROOT / "docs" / "peep" / "reports" / "PEEP_05C_AI_REPORTING_REPORT.md").read_text(encoding="utf-8")
    assert "e5c12468" in report
    assert "67032e08" not in report  # Report does not reference actual commit


def test_acceptance_manifest_baseline_sha_mismatch():
    """Acceptance manifest states baseline 81504f33 but actual commit is 67032e08."""
    manifest = json.loads((PROTEUS_ROOT / "docs" / "peep" / "manifests" / "peep05c_reporting_acceptance.json").read_text())
    assert manifest["baseline"] == "81504f33"
    assert manifest["baseline"] != "67032e08"
