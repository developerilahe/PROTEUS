"""CP8: staging manifests are safe to prepare before owner approval."""
from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_fly_manifest_enforces_single_process_and_health_check():
    config = tomllib.loads((ROOT / "fly.toml").read_text(encoding="utf-8"))
    service = config["http_service"]
    assert service["internal_port"] == 8000
    assert service["min_machines_running"] == 1
    assert service["auto_stop_machines"] is False
    assert service["processes"] == ["app"]
    assert config["env"]["PROTEUS_WEB_CONCURRENCY"] == "1"
    assert config["vm"]["memory"] == "1gb"
    assert config["vm"]["cpus"] == 1
    checks = service["checks"]
    assert len(checks) == 1
    assert checks[0]["path"] == "/health/live"
    assert checks[0]["method"] == "GET"


def test_staging_templates_contain_only_placeholders():
    env = (ROOT / "deploy" / "staging.env.example").read_text(encoding="utf-8")
    assert "PROTEUS_ENV=production" in env
    assert "REPLACE_WITH" in env
    assert "STAGING-HOST" in env
    assert "localhost" not in env
    assert "127.0.0.1" not in env.replace("PROTEUS_COOKIE_SAMESITE", "")


def test_staging_template_provisions_domain_verification_keys():
    env = (ROOT / "deploy" / "staging.env.example").read_text(encoding="utf-8")
    for name in (
        "PROTEUS_DOMAIN_VERIFICATION_KEY",
        "PROTEUS_DOMAIN_VERIFICATION_KEY_ID",
        "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY",
        "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY_ID",
        "PROTEUS_STAGING_DB_MARKER",
    ):
        assert name in env
    assert "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE must remain unset" in env


def test_staging_verification_targets_current_migration_head():
    script = (ROOT / "scripts" / "verify_staging.py").read_text(encoding="utf-8")
    assert "0011_domain_ownership" in script
    assert "0010_user_preferences" not in script
    for table in (
        "organization_domains", "domain_verification_challenges",
        "ownership_evidence", "domain_verification_audit",
    ):
        assert table in script


def test_pages_redirect_script_requires_approved_https_origin():
    script = (ROOT / "scripts" / "write_pages_redirects.mjs").read_text(encoding="utf-8")
    assert "PROTEUS_API_ORIGIN" in script
    assert "startsWith('https://')" in script
    assert "/api/*" in script
    assert "/index.html 200" in script
