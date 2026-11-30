"""DIE-11 integration tests: investigation -> eligibility -> engine -> store -> API.

Only real application functions and controlled transports are used. No new
collection, no relationship-expansion scan, no budget change, no provider or
external AI call, no unified-policy promotion and no campaign/threat verdict is
created. A fake store records calls; the engine itself is the real module.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

import app as app_module
import core.relationships as relationships
import persistence.service as service
from auth.deps import AuthContext, get_current_session
from core import ai_analyst
from core.schemas import (
    CandidateSchema,
    FindingSchema,
    Status,
    Tier,
    UnifiedAssessmentEnvelope,
)
from persistence import routes as routes_module
from persistence.deps import get_header_tenant_context
from tenancy.context import TenantContext

TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
FOREIGN = uuid.UUID("22222222-2222-2222-2222-222222222222")
NOW = "2026-11-30T00:00:00Z"


def _observation(observation_id: str, **overrides):
    record = {
        "observation_id": observation_id,
        "domain": "alpha.example.test",
        "entity_scope": "DOMAIN",
        "tenant_id": str(TENANT),
        "observation_freshness": "CURRENT",
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "status": "OBSERVED",
        "provenance": "OBSERVED",
        "upstream_source": "controlled-source",
        "provider_id": "controlled-source",
        "signal": "DNS_RESOLUTION",
        "evidence_type": "DNS_A",
        "value": "203.0.113.7",
        "observed_at": "2026-01-01T00:00:00Z",
    }
    record.update(overrides)
    return record


def _engine_result():
    engine = relationships.RelationshipEngine(str(TENANT), now=NOW)
    return engine.observe(
        [
            _observation("obs-dns", ip="203.0.113.7"),
            _observation(
                "obs-cert", signal="VALID_TLS",
                evidence_type="CERTIFICATE_OBSERVATION",
                value="beta.example.test",
                certificate_fingerprint="deadbeef",
            ),
            _observation("obs-timeout", collection_outcome="FAILED", status="TIMEOUT"),
        ],
        context={"evaluated_at": NOW},
    )


def test_observation_projection_adds_typed_fields_without_collecting():
    records = service._observed_relationships(
        [_observation("obs-a"), _observation("obs-bad", value="not-an-ip")],
        tenant_id=str(TENANT),
    )
    assert len(records) == 2
    assert records[0]["ip"] == ["203.0.113.7"]
    assert "ip" not in records[1], "ambiguous values must not become typed evidence"


def test_engine_output_is_association_only_with_explicit_restrictions():
    result = _engine_result()
    assert result.enforcement == "SHADOW_EXPERIMENTAL"
    assert result.edges
    assert "obs-timeout" in result.excluded_evidence
    for edge in result.edges:
        data = edge.to_dict()
        assert "ASSOCIATION_ONLY_NO_COMMON_CONTROL" in data["restrictions"]
        assert "NO_THREAT_VERDICT_INHERITANCE" in data["restrictions"]
        assert "%" not in data["explanation"]
        assert "common control" in data["explanation"].lower()
        assert data["status"] in ("OBSERVED", "HISTORICAL", "CONFLICTED", "UNKNOWN")


def test_store_edges_are_reference_only_and_never_carry_raw_bodies():
    result = _engine_result()
    edges = service._store_edges(
        result, tenant_id=str(TENANT), investigation_id=uuid.uuid4()
    )
    assert edges
    for edge in edges:
        assert set(edge) <= {
            "source_entity", "target_entity", "relationship_type",
            "relationship_level", "direction", "first_observed_at",
            "last_observed_at", "metadata", "restrictions", "evidence",
        }
        assert edge["metadata"]["enforcement"] == "SHADOW_EXPERIMENTAL"
        for item in edge["evidence"]:
            assert set(item) <= {"evidence_ref", "source", "restrictions"}
            assert len(item["evidence_ref"]) <= 255


class FakeStore:
    """Records persistence calls; no database is contacted."""

    def __init__(self):
        self.calls: list[tuple[str, tuple, dict]] = []
        self.edge_digests = ["a" * 64, "b" * 64]

    async def put_edges(self, tenant_id, investigation_id, edges, **kwargs):
        self.calls.append(("put_edges", (tenant_id, investigation_id, tuple(edges)), kwargs))
        return {
            "inserted": len(edges), "updated": 0,
            "edge_digests": self.edge_digests[: len(edges)],
        }

    async def put_cluster(self, tenant_id, cluster, **kwargs):
        self.calls.append(("put_cluster", (tenant_id, dict(cluster)), kwargs))
        return {"cluster_id": str(uuid.uuid4()), "version_id": str(uuid.uuid4()),
                "version": 1, "idempotent": False}

    async def get_entity_relationships(self, tenant_id, entity, **kwargs):
        self.calls.append(("get_entity_relationships", (tenant_id, entity), kwargs))
        return {"items": [], "next_cursor": None, "entity": entity}

    async def get_cluster(self, tenant_id, cluster_id, **kwargs):
        self.calls.append(("get_cluster", (tenant_id, cluster_id), kwargs))
        return {
            "cluster_id": str(cluster_id), "cluster_key": "a" * 64,
            "status": "ACTIVE", "current_version": 1,
            "current_version_id": uuid.uuid4(), "created_at": NOW,
            "updated_at": NOW, "version": {"version": 1},
            "members": [], "restrictions": [], "metadata": {"category": "infrastructure"},
        }

    async def get_cluster_members(self, tenant_id, cluster_id, **kwargs):
        self.calls.append(("get_cluster_members", (tenant_id, cluster_id), kwargs))
        return {"items": [], "next_cursor": None}

    async def list_cluster_versions(self, tenant_id, cluster_id, **kwargs):
        self.calls.append(("list_cluster_versions", (tenant_id, cluster_id), kwargs))
        return {"items": [], "next_cursor": None}

    async def cluster_changes(self, tenant_id, cluster_id, **kwargs):
        self.calls.append(("cluster_changes", (tenant_id, cluster_id), kwargs))
        return {"added": [], "removed": [], "from_version": None, "to_version": None}


@pytest.mark.asyncio
async def test_run_observe_reuses_evidence_and_persists_once(monkeypatch):
    fake = FakeStore()
    import persistence.relationship_store as store_module

    monkeypatch.setattr(store_module, "RelationshipStore", lambda manager: fake)
    manager = SimpleNamespace()
    observations = [_observation("obs-dns", ip="203.0.113.7")]
    outcome = await service.run_relationship_observe(
        manager, tenant_id=TENANT, investigation_id=uuid.uuid4(),
        records=observations, context={"evaluated_at": NOW},
    )
    assert outcome["available"] is True
    assert outcome["enforcement"] == "SHADOW_EXPERIMENTAL"
    assert len([call for call in fake.calls if call[0] == "put_edges"]) == 1
    assert all(call[0] != "observations_from_url_evaluation" for call in fake.calls)
    assert outcome["edges_observed"] >= 1


@pytest.mark.asyncio
async def test_relationship_explanations_are_server_generated_only(monkeypatch):
    fake = FakeStore()
    import persistence.relationship_store as store_module

    original_get = fake.get_entity_relationships

    async def with_items(tenant_id, entity, **kwargs):
        await original_get(tenant_id, entity, **kwargs)
        return {
            "entity": entity, "next_cursor": None,
            "items": [{
                "metadata": {
                    "explanation": "RESOLVES_TO: LIMITED_ASSOCIATION. Association only.",
                    "strength": "LIMITED_ASSOCIATION",
                    "enforcement": "SHADOW_EXPERIMENTAL",
                },
                "restrictions": ["NO_THREAT_VERDICT_INHERITANCE"],
            }],
        }

    fake.get_entity_relationships = with_items
    monkeypatch.setattr(store_module, "RelationshipStore", lambda manager: fake)
    explanations = await service.relationship_explanations_for_entity(
        SimpleNamespace(), tenant_id=TENANT, entity="alpha.example.test"
    )
    assert explanations and explanations[0]["source"] == "SERVER_GENERATED"
    assert "ASSOCIATION ONLY" in explanations[0]["explanation"].upper()

    safe = ai_analyst._safe_relationship_explanations([
        {"source": "CALLER_SUPPLIED", "explanation": "FORGED CAMPAIGN CONFIRMED"},
        *explanations,
    ])
    assert len(safe) == 1
    assert "FORGED" not in json.dumps(safe)
    assert "NO_THREAT_VERDICT_INHERITANCE" in safe[0]["restrictions"]


def _api_client(monkeypatch, fake: FakeStore, *, organization_id=TENANT):
    import persistence.relationship_store as store_module

    monkeypatch.setattr(store_module, "RelationshipStore", lambda manager: fake)

    async def fake_auth():
        return AuthContext(
            user=SimpleNamespace(id=uuid.uuid4()),
            session=SimpleNamespace(csrf_token_hash="x"),
            settings=SimpleNamespace(
                csrf_cookie="c", session_cookie="s", allowed_origins=[]
            ),
        )

    async def fake_tenant(request: Request):
        return TenantContext(
            auth=await fake_auth(), db=SimpleNamespace(),
            organization=SimpleNamespace(id=organization_id),
            membership=SimpleNamespace(role="owner"),
        )

    app_module.app.dependency_overrides.update({
        get_current_session: fake_auth,
        get_header_tenant_context: fake_tenant,
    })
    monkeypatch.setattr(
        app_module.app.state, "db", SimpleNamespace(), raising=False
    )
    client = TestClient(app_module.app, raise_server_exceptions=False)
    client.headers.update({"X-Organization-Id": str(organization_id)})
    return client


@pytest.mark.parametrize(
    "path,expected_call",
    [
        ("/api/relationships/entities/alpha.example.test/relationships",
         "get_entity_relationships"),
        (f"/api/relationships/clusters/{uuid.uuid4()}", "get_cluster"),
        (f"/api/relationships/clusters/{uuid.uuid4()}/members",
         "get_cluster_members"),
        (f"/api/relationships/clusters/{uuid.uuid4()}/versions",
         "list_cluster_versions"),
        (f"/api/relationships/clusters/{uuid.uuid4()}/changes",
         "cluster_changes"),
    ],
)
def test_relationship_read_routes_are_authenticated_and_tenant_scoped(
    monkeypatch, path, expected_call
):
    fake = FakeStore()
    client = _api_client(monkeypatch, fake)
    try:
        response = client.get(path)
        assert response.status_code == 200, response.text
        calls = [call for call in fake.calls if call[0] == expected_call]
        assert calls and calls[0][1][0] == TENANT
    finally:
        app_module.app.dependency_overrides.clear()
        client.close()


def test_no_unrestricted_graph_query_route(monkeypatch):
    fake = FakeStore()
    client = _api_client(monkeypatch, fake)
    try:
        assert client.post("/api/relationships/graph/query", json={}).status_code == 404
        paths = [route.path for route in routes_module.router.routes]
        assert "/api/relationships/graph" in paths
        assert not any("query" in path for path in paths if "relationship" in path)
    finally:
        app_module.app.dependency_overrides.clear()
        client.close()


def test_filtered_graph_route_has_bounded_response(monkeypatch):
    fake = FakeStore()
    client = _api_client(monkeypatch, fake)

    async def fake_graph(db, **kwargs):
        assert kwargs["limit"] <= 100
        assert kwargs["tenant_id"] == TENANT
        return {"items": [], "next_offset": None}

    monkeypatch.setattr(service, "list_graph_edges", fake_graph)
    try:
        response = client.get(
            "/api/relationships/graph",
            params={"entity": "alpha.example.test", "limit": 1000},
        )
        # FastAPI's Query(le=100) rejects the oversized limit before the service.
        assert response.status_code == 422
        response = client.get("/api/relationships/graph", params={"limit": 50})
        assert response.status_code == 200
        assert response.json()["enforcement"] == "SHADOW_EXPERIMENTAL"
    finally:
        app_module.app.dependency_overrides.clear()
        client.close()


def test_legacy_shadow_distinctions_survive_report_and_export():
    finding = FindingSchema(
        brand="Example",
        candidate=CandidateSchema(
            domain="alpha.example.test", ascii_form="alpha.example.test",
            registrable="example.test", family="typosquatting", rule="drop_char",
            technique="typo", importance="Medium", weight=10,
        ),
        facts=None, signals=[], tier=Tier.LOW, score=5, status=Status.FIXTURE,
        similarity_pct=90, mutation_type="Character omission",
    )
    finding.unified_assessment = UnifiedAssessmentEnvelope.from_assessment(
        SimpleNamespace(
            policy_version="die10-unified-assessment-policy-v1",
            calibration_status="UNCALIBRATED_POLICY",
            threat_assessment="INSUFFICIENT_EVIDENCE",
            excluded_evidence=("obs-fixture-1",),
        ),
        context={"data_use_restrictions": ["NO_DERIVED_USE"]},
    )
    payload = json.loads(__import__("core.exporters", fromlist=["export_json"]).export_json([finding]))
    envelope = payload["findings"][0]["unified_assessment"]
    assert envelope["enforcement"] == "SHADOW_EXPERIMENTAL"
    assert envelope["calibration_status"] == "UNCALIBRATED_POLICY"
    assert "obs-fixture-1" in envelope["excluded_evidence"]
    assert finding.score == 5 and finding.tier is Tier.LOW
