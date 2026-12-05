"""Record the completed agent review; scores are judgments, not computed QA."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / "docs/peep/artifacts/peep05c_pdf/final"
manifest = json.loads((out / "manifest.json").read_text())
review = {
    "phase": "PEEP-05C-PDF-FINAL",
    "status": "FAIL",
    "owner_visual_approval": "PENDING",
    "reviewer": "coding agent",
    "method": "Actual visual inspection of all pages on six numbered review sheets; not geometry-only QA",
    "complete_final_visual_review_passes": 2,
    "passes": [
        {"order": [1, 2, 3, 4, 5, 6], "pages": 24,
         "focus": "Text, images, section hierarchy, wrapping, headers and footers"},
        {"order": [6, 5, 4, 3, 2, 1], "pages": 24,
         "focus": "Pagination, whitespace, screenshot captions, technical completeness and provenance"},
    ],
    "pdfs": manifest["pdfs"],
    "critical_clipping_or_overlap_observed": 0,
    "rubric_scores": {
        "branding": 8, "hierarchy": 8, "typography_unicode": 9,
        "spacing_density": 6, "pagination": 7, "tables_wrapping": 8,
        "screenshots": 8, "provenance_presentation": 7,
        "executive_usability": 8, "technical_completeness": 7,
    },
    "remaining_findings": [
        "Sparse closing pages: A detailed p4, B detailed p3, stress p8.",
        "Long stress-table rows continue without repeating the short evidence label on continuation.",
        "Synthetic portfolio provenance is honestly Not recorded but does not demonstrate saved Kilo response replay.",
        "Rich portfolio does not yet demonstrate every requested relationship/assessment/provenance subsection.",
    ],
    "correction_ledger": [
        "Bundled licensed DejaVu fonts and verified Azerbaijani extraction.",
        "Replaced oversized technical-table hash cells with E-number labels; full hashes retained in appendix.",
        "Widened Priority header to prevent word splitting.",
        "Kept small table rows together; permitted oversized-row continuation.",
        "Kept screenshot heading with image and provenance with snapshot identifier.",
        "Wrapped metadata values using measured font widths instead of truncation.",
        "Removed scaffold A/B test evidence from portfolio snapshots.",
        "Rendered unsupported glyphs/RTL text as explicit Unicode code points with a limitation.",
    ],
}
for item in manifest["pdfs"]:
    assert hashlib.sha256((out / item["file"]).read_bytes()).hexdigest() == item["sha256"]
(out / "visual-review.json").write_text(json.dumps(review, indent=2), encoding="utf-8")
acceptance = {
    "phase": "PEEP-05C-PDF-FINAL", "status": "NOT ACCEPTED",
    "baseline": "422b459353ffbc69aad0e5e54f291b48e8712f66",
    "engineering_acceptance": "BLOCKED",
    "visual_qa_acceptance": "FAIL", "owner_visual_approval": "PENDING",
    "commercial_release_readiness": "NOT ESTABLISHED",
    "immutable_versions_postgresql": "PASS", "evidence_A_B_isolation": "PASS",
    "snapshot_integrity_guard": "PASS", "authorized_screenshots": "PASS",
    "browser_workflow_download_bytes_errors": "PASS",
    "portable_fonts_azerbaijani": "PASS", "automated_pdf_geometry": "PASS",
    "all_visual_categories_at_least_8": "FAIL",
    "saved_provider_response_portfolio_replay": "FAIL",
    "all_required_rich_intelligence_sections": "FAIL",
    "hosted_exact_sha_ci": "PENDING",
    "targeted_followup_tests_passed": 49,
    "evaluation_tests_passed": 219,
    "frontend_tests": {"passed": 157, "skipped": 2, "failed": 0},
    "frontend_typecheck": "PASS", "frontend_build": "PASS",
    "broad_backend_initial_run": {"passed": 2720, "failed": 8, "errors": 17, "skipped": 60,
        "note": "Before follow-up corrections; not a final full-suite pass"},
    "additional_live_ai_requests": 0, "additional_provider_spend_usd": 0,
    "deployment": False, "production_scoring_changed": False, "peep05d_started": False,
    "shared_neon_direct_access": False,
    "hosted_proxy_incident": "Initial Vite defaults sent failed auth/me requests to Railway; downstream DB effects unknown",
    "pdf_manifest": "manifest.json", "visual_review": "visual-review.json",
    "browser_evidence": "browser/acceptance.json",
}
(out / "acceptance.json").write_text(json.dumps(acceptance, indent=2), encoding="utf-8")
