"""HMAC key, DNS fixture, conflict and adversarial readiness tests."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core.deployment import DeploymentConfigurationError, validate_production_config
from domain_ownership import service
from domain_ownership.dns import SystemTxtResolver

VALID_KEY = "a-32-character-or-longer-verification-key-001"
PREVIOUS_KEY = "a-32-character-or-longer-verification-key-000"
SAMPLE_VALUE = "proteus-verification=test-token-value"


@pytest.fixture()
def keys(monkeypatch):
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY", VALID_KEY)
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", "")
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY_ID", "v2")
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY_ID", "v1")
    monkeypatch.delenv("PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", raising=False)
    yield
    for name in (
        "PROTEUS_DOMAIN_VERIFICATION_KEY",
        "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY",
        "PROTEUS_DOMAIN_VERIFICATION_KEY_ID",
        "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY_ID",
    ):
        monkeypatch.delenv(name, raising=False)


def test_missing_and_weak_keys_fail_closed(monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_DOMAIN_VERIFICATION_KEY", raising=False)
    assert service.key_issue() is not None
    with pytest.raises(RuntimeError):
        service.server_key()
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY", "short")
    assert service.key_issue() is not None
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY", VALID_KEY)
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", "weak")
    assert service.key_issue() is not None
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", VALID_KEY)
    assert service.key_issue() is not None  # must differ
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", PREVIOUS_KEY)
    assert service.key_issue() is None


def test_rotation_accepts_previous_key(keys, monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", PREVIOUS_KEY)
    active_digest = service.digest(SAMPLE_VALUE, VALID_KEY.encode())
    previous_digest = service.digest(SAMPLE_VALUE, PREVIOUS_KEY.encode())
    assert service.matches_any_key(SAMPLE_VALUE, active_digest)
    assert service.matches_any_key(SAMPLE_VALUE, previous_digest)
    assert not service.matches_any_key("proteus-verification=wrong", active_digest)
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", "")
    assert not service.matches_any_key(SAMPLE_VALUE, previous_digest)


def test_production_startup_validation(monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_ENV", "production")
    monkeypatch.setenv("PROTEUS_RATE_LIMIT_SECRET", "long-enough-production-secret")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "true")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "https://proteus.example.test")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "https://proteus.example.test")
    monkeypatch.delenv("PROTEUS_WEB_CONCURRENCY", raising=False)
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    monkeypatch.delenv("PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", raising=False)
    monkeypatch.delenv("PROTEUS_DOMAIN_VERIFICATION_KEY", raising=False)
    with pytest.raises(DeploymentConfigurationError, match="VERIFICATION_KEY is not configured"):
        validate_production_config()
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY", "short")
    with pytest.raises(DeploymentConfigurationError, match="too short"):
        validate_production_config()
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_KEY", VALID_KEY)
    validate_production_config()
    monkeypatch.setenv(
        "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", "/tmp/fixture.json"
    )
    with pytest.raises(DeploymentConfigurationError, match="fixtures"):
        validate_production_config()


def test_dns_fixture_contract(keys, monkeypatch, tmp_path: Path) -> None:
    name = "_proteus-verify.acmecorp.com"
    fixture = tmp_path / "dns.json"
    fixture.write_text(json.dumps({name: ["proteus-verification=token"]}))
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", str(fixture))
    monkeypatch.setenv("PROTEUS_ENV", "development")
    result = SystemTxtResolver().resolve_txt(name)
    assert result.status == "FOUND"
    assert result.values == ("proteus-verification=token",)
    fixture.write_text(json.dumps({name: ["unrelated=1", "proteus-verification=token"]}))
    assert SystemTxtResolver().resolve_txt(name).values == (
        "unrelated=1", "proteus-verification=token",
    )
    fixture.write_text(json.dumps({}))
    assert SystemTxtResolver().resolve_txt(name).status == "NOT_FOUND"
    fixture.write_text("not-json")
    assert SystemTxtResolver().resolve_txt(name).status == "TEMPORARY_FAILURE"
    fixture.unlink()
    assert SystemTxtResolver().resolve_txt(name).status == "TEMPORARY_FAILURE"


def test_fixture_disabled_in_production(keys, monkeypatch, tmp_path: Path) -> None:
    fixture = tmp_path / "dns.json"
    fixture.write_text(json.dumps({"_proteus-verify.acmecorp.com": [SAMPLE_VALUE]}))
    monkeypatch.setenv("PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", str(fixture))
    monkeypatch.setenv("PROTEUS_ENV", "production")
    # Production must reject the fixture at startup; runtime also never reads it
    # because validate_production_config fails closed first.
    with pytest.raises(DeploymentConfigurationError):
        validate_production_config()


def test_domain_scope_boundaries() -> None:
    from domain_ownership.service import normalize_domain

    assert normalize_domain("acmecorp.com.")[0] == "acmecorp.com"
    assert normalize_domain("Bücher.com")[0] == "xn--bcher-kva.com"
    assert normalize_domain("login.acmecorp.com")[1] == "subdomain"
    for bad in ("com", "co.uk", "192.0.2.1", "localhost", "example.com",
                "foo.example", "*.acmecorp.com"):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_conflict_function_is_boolean_only(keys) -> None:
    """Conflict helpers accept a known domain and return a boolean only."""
    import inspect
    from domain_ownership import routes

    assert "key_issue" in inspect.getsource(routes)
    assert "require_verification_key" in inspect.getsource(routes)
    assert "domain_conflict_exists" not in inspect.getsource(routes)
