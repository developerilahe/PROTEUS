"""CP9.2I-R evidence tests: restoration, teammate preservation, secret hygiene."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_domain_ownership_restored() -> None:
    """Option A: the validated feature is wired back into production."""
    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "domain_ownership_router" in app_source
    assert "app.include_router(domain_ownership_router)" in app_source
    models = (ROOT / "db" / "models.py").read_text(encoding="utf-8")
    for model in (
        "class OrganizationDomain(Base):",
        "class DomainVerificationChallenge(Base):",
        "class OwnershipEvidence(Base):",
        "class DomainVerificationAudit(Base):",
    ):
        assert model in models
    deployment = (ROOT / "core" / "deployment.py").read_text(encoding="utf-8")
    assert "from domain_ownership.service import key_issue" in deployment
    assert "DNS verification fixtures are not allowed in production" in deployment


def test_teammate_changes_preserved() -> None:
    """Restoration must not overwrite unrelated teammate work."""
    assert (ROOT / "frontend" / "serve.mjs").exists()
    assert (ROOT / "frontend" / "src" / "proteus" /
            "domainConstellationScene.ts").exists()
    package = (ROOT / "package.json").read_text(encoding="utf-8")
    assert '"preview": "node frontend/serve.mjs"' in package
    assert "-r deploy/requirements.txt" in package
    assert not (ROOT / "requirements.txt").exists()


def test_frontend_api_contract_restored() -> None:
    api = (ROOT / "frontend" / "src" / "api" / "organizations.ts").read_text(
        encoding="utf-8"
    )
    for symbol in (
        "export interface ProtectedDomain {",
        "export interface VerificationChallenge {",
        "export interface VerificationResult {",
        "export interface VerificationAudit {",
        "export function fetchDomains(",
        "export function createDomain(",
        "export function createVerificationChallenge(",
        "export function rotateVerificationChallenge(",
        "export function verifyDomain(",
        "export function revokeDomain(",
        "export function fetchVerificationHistory(",
    ):
        assert symbol in api


def test_staging_template_has_no_real_secrets() -> None:
    template = (ROOT / "deploy" / "staging.env.example").read_text(encoding="utf-8")
    assert "STAGING-HOST" in template
    assert "REPLACE_WITH_A_LONG_RANDOM_VALUE" in template
    assert "neon.tech" not in template.replace("STAGING-HOST.neon.tech", "")


def test_no_deployment_workflow() -> None:
    workflows = ROOT / ".github" / "workflows"
    sources = "\n".join(
        path.read_text(encoding="utf-8") for path in workflows.glob("*.yml")
    )
    assert "deploy:" not in sources
    assert "PROTEUS_DATABASE_URL" in sources


def test_owner_checklist_still_pending() -> None:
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
