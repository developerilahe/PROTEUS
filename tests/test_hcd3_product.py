import json
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.experimental.discovery import router
from experiments.hcd import product
from experiments.hcd.acquisition import Acquisition
from experiments.hcd.authenticated import ProviderBlocked
from experiments.hcd.config import load_environment
from experiments.hcd.registry import Attribution


def test_production_flag_cannot_enable_routes(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "production")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY", "1")
    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        assert client.get("/api/experimental/discovery/brands").status_code == 404
        assert client.post("/api/experimental/discovery/run", json={}).status_code == 404


def test_run_readback_cannot_cross_tenants(tmp_path):
    tenant, other, run = str(uuid4()), str(uuid4()), str(uuid4())
    directory = tmp_path / "runs" / tenant
    directory.mkdir(parents=True)
    (directory / f"{run}.json").write_text(json.dumps({
        "run_id": run, "created_at": datetime.now(timezone.utc).isoformat(),
    }))
    assert product.load_run(tmp_path, tenant, run)["run_id"] == run
    with pytest.raises(FileNotFoundError):
        product.load_run(tmp_path, other, run)
    with pytest.raises(ValueError):
        product.load_run(tmp_path, "../", run)


def test_display_restriction_and_retention():
    now = datetime.now(timezone.utc)
    attr = Attribution("OTX", "THREAT_INDICATOR", "ref", None, now.isoformat(),
                       "M4", "score=0.8", "ref", "RESEARCH_ONLY", "UNKNOWN")
    assert product.allowed_attribution(attr, now)
    assert not product.allowed_attribution(replace(attr, display_allowed=False), now)
    assert not product.allowed_attribution(
        replace(attr, acquired_at=(now - timedelta(days=31)).isoformat()), now)


def test_existing_worker_lock_rejects_execution(tmp_path):
    (tmp_path / ".execution-lock").mkdir()
    with pytest.raises(ValueError, match="busy"):
        with product.exclusive_execution(tmp_path):
            pytest.fail("concurrent worker entered")


def test_readback_physically_deletes_run_containing_expired_evidence(tmp_path):
    from experiments.hcd.registry import HCDBrandCandidate
    now = datetime.now(timezone.utc)
    observed = Attribution("OTX", "THREAT_INDICATOR", "ref", None,
                           (now - timedelta(days=31)).isoformat(),
                           "M4", "score=0.8", "ref", "RESEARCH_ONLY", "UNKNOWN")
    predictive = replace(observed, source_id="predictive_generation",
                         source_category="PREDICTIVE_GENERATION")
    candidate = HCDBrandCandidate("paypal", "example.com", "example.com",
                                  [observed, predictive]).as_dict()
    candidate["observed"] = True
    tenant, run = str(uuid4()), str(uuid4())
    directory = tmp_path / "runs" / tenant
    directory.mkdir(parents=True)
    (directory / f"{run}.json").write_text(json.dumps({
        "created_at": now.isoformat(), "candidates": [candidate]}))
    from experiments.hcd.retention import RetentionExpired
    with pytest.raises(RetentionExpired):
        product.load_run(tmp_path, tenant, run)
    assert not (directory / f"{run}.json").exists()


def test_provider_only_loader_does_not_inject_database_configuration(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("WHOISJSON_API_KEY=private-test-value\nNEON_HCD3_TEST=blocked\n")
    monkeypatch.setenv("PROTEUS_ENV_FILE", str(env_file))
    monkeypatch.setenv("WHOISJSON_API_KEY", "")
    monkeypatch.delenv("NEON_HCD3_TEST", raising=False)
    result = load_environment(tmp_path, providers_only=True, override=True)
    import os
    assert "NEON_HCD3_TEST" not in os.environ
    assert result["WHOISJSON_API_KEY"] == "PRESENT"
    assert "private-test-value" not in json.dumps(result)


def test_expired_cache_is_not_served_or_refetched(tmp_path, monkeypatch):
    a = Acquisition(tmp_path / "data", tmp_path / "ledger.json")
    monkeypatch.setattr("experiments.hcd.acquisition.fetch", lambda *args, **kwargs: {"data": []})
    a.request("dnsniffer.public", params={"q": "brand"})
    path, = [
        p for p in (tmp_path / "data").glob("*.json")
        if json.loads(p.read_text()).get("operation") == "dnsniffer.public"
    ]
    cached = json.loads(path.read_text())
    cached["acquired_epoch"] = 0
    path.write_text(json.dumps(cached))
    def forbidden(*args, **kwargs):
        pytest.fail("expired cache triggered a provider request")
    monkeypatch.setattr("experiments.hcd.acquisition.fetch", forbidden)
    with pytest.raises(ProviderBlocked, match="expired"):
        a.request("dnsniffer.public", params={"q": "brand"})


def test_replay_never_calls_provider_and_retains_failure_states(tmp_path, monkeypatch):
    (tmp_path / "dnsniffer-observations.json").write_text("[]")
    ledger = tmp_path / "ledger.json"
    monkeypatch.setattr(product, "Acquisition", lambda external, _: Acquisition(external, ledger))
    def forbidden(*args, **kwargs):
        raise AssertionError("provider access during replay")
    monkeypatch.setattr(Acquisition, "request", forbidden)
    result = product.execute(tmp_path, str(uuid4()), "paypal",
                             ["DNSniffer", "OTX", "Predictive"], "REPLAY", 8)
    assert result["candidates"]
    assert result["sources"][1]["state"] == "UNAVAILABLE"
    assert result["mode"] == "REPLAY"
    assert all(not c["observed"] for c in result["candidates"])


def test_csrf_origin_and_live_role_checks_execute_before_collection(monkeypatch):
    from types import SimpleNamespace
    from auth.deps import get_current_session, get_auth_settings
    from persistence.deps import get_header_tenant_context
    monkeypatch.setenv("PROTEUS_ENV", "development")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY", "1")
    settings = SimpleNamespace(csrf_cookie="proteus_csrf",
                               allowed_origins=("http://127.0.0.1:3000",))
    auth = SimpleNamespace(settings=settings, session=SimpleNamespace(csrf_token_hash="invalid"))
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_auth_settings] = lambda: settings
    app.dependency_overrides[get_current_session] = lambda: auth
    app.dependency_overrides[get_header_tenant_context] = lambda: SimpleNamespace(role="viewer")
    body = {"brand": "paypal", "sources": ["DNSniffer"], "mode": "LIVE"}
    with TestClient(app) as client:
        assert client.post("/api/experimental/discovery/run", json=body).status_code == 403
        response = client.post("/api/experimental/discovery/run", json=body,
                               headers={"Origin": "http://127.0.0.1:3000"})
        assert response.status_code == 403
        assert response.json()["detail"] == "CSRF validation failed"
