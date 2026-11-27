"""Gate A evidence tests: environment, integration conflict and secret hygiene."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_teammate_removal_is_preserved() -> None:
    """We must not silently restore a feature the teammate removed."""
    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "domain_ownership_router" not in app_source
    models = (ROOT / "db" / "models.py").read_text(encoding="utf-8")
    assert "class OrganizationDomain" not in models
    deployment = (ROOT / "core" / "deployment.py").read_text(encoding="utf-8")
    assert "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE" not in deployment


def test_feature_artifacts_are_orphaned() -> None:
    """Left-behind artifacts explain the collection/lint failures."""
    assert (ROOT / "domain_ownership" / "service.py").exists()
    assert (ROOT / "tests" / "test_domain_ownership.py").exists()
    assert (ROOT / "tests" / "cp92h" / "test_readiness.py").exists()
    assert (ROOT / "frontend" / "src" / "app" / "organizations" /
            "DomainManagement.tsx").exists()


def test_staging_template_lacks_verification_key() -> None:
    template = (ROOT / "deploy" / "staging.env.example").read_text(encoding="utf-8")
    assert "PROTEUS_DOMAIN_VERIFICATION_KEY" not in template
    assert "STAGING-HOST" in template  # placeholders only, no real host


def test_no_deployment_workflow() -> None:
    workflows = ROOT / ".github" / "workflows"
    sources = "\n".join(
        path.read_text(encoding="utf-8") for path in workflows.glob("*.yml")
    )
    assert "deploy:" not in sources
    assert "PROTEUS_DATABASE_URL" in sources


def test_owner_checklist_is_pending() -> None:
    checklist = (ROOT / "docs" / "operations" /
                 "CP9_2I_OWNER_APPROVAL_CHECKLIST.md").read_text(encoding="utf-8")
    assert "PENDING" in checklist
    assert "Gate B" in checklist
    assert "DNS TXT modification" in checklist


def test_deliverables_present() -> None:
    for path in (
        "docs/validation/CP9_2I_STAGING_READINESS_REPORT.md",
        "docs/operations/CP9_2I_STAGING_DEPLOYMENT_RUNBOOK.md",
        "docs/operations/CP9_2I_OWNER_APPROVAL_CHECKLIST.md",
    ):
        assert (ROOT / path).exists()
