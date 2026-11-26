"""CP7: production configuration guard and health endpoints."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from core.deployment import DeploymentConfigurationError, validate_production_config


def _production_env(monkeypatch, **overrides):
    values = {
        "PROTEUS_ENV": "production",
        "PROTEUS_RATE_LIMIT_SECRET": "a-very-long-production-secret-value",
        "PROTEUS_ALLOWED_ORIGINS": "https://app.example.com",
        "PROTEUS_PUBLIC_BASE_URL": "https://app.example.com",
        "PROTEUS_COOKIE_SECURE": "true",
        "PROTEUS_WEB_CONCURRENCY": "1",
    }
    values.update(overrides)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)


def test_production_configuration_guard(monkeypatch):
    monkeypatch.delenv("PROTEUS_ENV", raising=False)
    validate_production_config()

    _production_env(monkeypatch)
    validate_production_config()

    _production_env(monkeypatch, PROTEUS_RATE_LIMIT_SECRET="short")
    with pytest.raises(DeploymentConfigurationError) as exc:
        validate_production_config()
    assert "short" not in str(exc.value)

    _production_env(monkeypatch, PROTEUS_ALLOWED_ORIGINS="http://localhost:3000")
    with pytest.raises(DeploymentConfigurationError, match="HTTPS allowlist"):
        validate_production_config()

    _production_env(monkeypatch, PROTEUS_WEB_CONCURRENCY="4")
    with pytest.raises(DeploymentConfigurationError, match="one backend worker"):
        validate_production_config()


def test_health_endpoints():
    state = app_module.app.state
    previous = getattr(state, "db", None)
    client = TestClient(app_module.app)
    try:
        live = client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "ok"

        state.db = SimpleNamespace(available=False)
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert "database" not in ready.json().get("error", "")

        async def ping():
            return True

        state.db = SimpleNamespace(available=True, ping=ping)
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json() == {"status": "ready", "database": "ok"}
    finally:
        state.db = previous
