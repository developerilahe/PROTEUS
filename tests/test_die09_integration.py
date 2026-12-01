"""DIE-09 integration: real app/service functions with controlled seams.

Mode A (no database) exercises the real normalization, policy, durable-store
adapter and app helper functions with in-memory transports. Mode B (verified
disposable PostgreSQL) additionally exercises the authenticated history APIs.
No live network, provider activation, scoring change or Neon access occurs.
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app as app_module
import persistence.service as service
from core.intelligence.adapters import (
    observations_from_url_evaluation,
    temporal_index,
)
from core.providers.enforcement import DownstreamOperation
from core.schemas import (
    ScanRequest,
    Tier,
    UrlInfrastructureSchema,
    UrlInspectionHistoryResponse,
    UrlRegistrationSchema,
    UrlRiskEvaluation,
)
from core.temporal.engine import ChangeEngine


TENANT = "11111111-1111-1111-1111-111111111111"
OTHER_TENANT = "22222222-2222-2222-2222-222222222222"
INVESTIGATION = "33333333-3333-3333-3333-333333333333"


class Manager:
    """No database: durable components are injected explicitly."""


class FakeStore:
    """Duck-typed DurableEvidenceStore transport with no external I/O."""

    def __init__(self):
        self.observations: dict[tuple[str, str], list[dict]] = {}
        self.artifacts: dict[tuple[str, str], bytes] = {}
        self.versions: list[dict] = []
        self.writes: list[dict] = []

    def seed(self, *, tenant_id=TENANT, entity, observation_type,
             source_observed_at, collected_at, fields=None, kinds=None,
             restrictions=None, license_ref=None, provider_id="native-dns"):
        row = {
            "id": f"obs-{len(self.writes) + len(self.observations) + 1}",
            "organization_id": tenant_id,
            "investigation_id": INVESTIGATION,
            "canonical_entity": entity,
            "observation_type": observation_type,
            "source": provider_id,
            "source_record_id": "seed-record",
            "content_fingerprint": "a" * 64,
            "source_observed_at": source_observed_at,
            "collected_at": collected_at,
            "lifecycle_status": "ACTIVE",
            "restrictions": restrictions or [],
            "provenance": {"license_ref": license_ref} if license_ref else {},
            "payload": {
                "comparison_fields": fields or {},
                "comparison_kind": kinds or observation_type.lower(),
            },
        }
        self.observations.setdefault((str(tenant_id), entity), []).append(row)
        return row

    async def put_observation(self, *, tenant_id, investigation_id,
                              canonical_entity, source, source_record_id,
                              content_fingerprint, source_observed_at,
                              payload=None, **kwargs):
        row = {
            "id": f"obs-{len(self.writes) + 1}",
            "organization_id": str(tenant_id),
            "investigation_id": str(investigation_id),
            "canonical_entity": canonical_entity,
            "observation_type": kwargs.get("observation_type", "unknown"),
            "source": source,
            "source_record_id": source_record_id,
            "content_fingerprint": content_fingerprint,
            "source_observed_at": source_observed_at,
            "collected_at": kwargs.get("collected_at"),
            "lifecycle_status": "ACTIVE",
            "restrictions": kwargs.get("restrictions") or [],
            "provenance": kwargs.get("provenance") or {},
            "payload": payload or {},
        }
        key = (str(tenant_id), canonical_entity)
        existing = next(
            (item for item in self.observations.get(key, [])
             if item["content_fingerprint"] == content_fingerprint
             and item["source_record_id"] == source_record_id),
            None,
        )
        if existing is not None:
            return existing["id"]
        self.observations.setdefault(key, []).append(row)
        self.writes.append(row)
        return row["id"]

    async def list_history(self, *, tenant_id, entity_key, limit=100, cursor=None):
        rows = self.observations.get((str(tenant_id), entity_key), [])
        return sorted(
            rows, key=lambda row: (str(row["source_observed_at"]), str(row["id"])),
            reverse=True,
        )[:limit]

    async def put_artifact(self, *, tenant_id, data, media_type="application/octet-stream",
                           purpose="evidence", **kwargs):
        artifact_id = f"art-{len(self.artifacts) + 1}"
        self.artifacts[(str(tenant_id), artifact_id)] = bytes(data)
        return {"artifact_id": artifact_id, "media_type": media_type,
                "byte_length": len(data), "purpose": purpose}

    async def get_artifact(self, *, tenant_id, artifact_id):
        return self.artifacts.get((str(tenant_id), str(artifact_id)))

    async def put_reference_profile(self, *, tenant_id, brand, source, permission, **kwargs):
        return "profile-1"

    async def put_reference_version(self, *, tenant_id, profile_id, source, permission,
                                    asset_metadata, **kwargs):
        self.versions.append({
            "profile_id": profile_id, "brand": kwargs.get("brand"),
            "version": str(asset_metadata.get("version", "1")),
            "status": "ACTIVE", "created_at": "2026-11-29T00:00:00+00:00",
        })
        return "version-1"

    async def list_reference_versions(self, *, tenant_id, profile_id=None, brand=None,
                                      limit=100, cursor=None):
        return self.versions[:limit]

    async def retention_apply(self, *, tenant_id, **kwargs):
        return {"removed": 0}


def _record(*, evidence_type="DNS_A", observed_at="2026-11-29T12:00:00+00:00",
            collected_at="2026-11-29T12:05:00+00:00", fields=None, **extra):
    record = {
        "observation_id": f"obs-{evidence_type}-{collected_at}",
        "domain": "candidate.example",
        "evidence_type": evidence_type,
        "fingerprint": "b" * 64,
        "observed_at": observed_at,
        "collected_at": collected_at,
        "provider_id": "native-dns",
        "upstream_source": "native-dns",
        "status": "OBSERVED",
        "provenance": "DIRECT_OBSERVATION",
        "comparison_kind": "dns" if evidence_type.startswith("DNS_") else None,
        "comparison_fields": fields or {},
    }
    record.update(extra)
    return record


def run(coro):
    return asyncio.run(coro)


# --- normalization / temporal semantics ---------------------------------------

def test_temporal_axes_stay_distinct_and_unknown_times_are_preserved():
    index = temporal_index([{
        "collected_at": "2026-11-29T10:00:00+00:00",
        "observed_at": "2025-01-01T00:00:00+00:00",
        "source_times": {
            "first_seen_at": "2024-06-01T00:00:00+00:00",
            "last_seen_at": "2024-06-02T00:00:00+00:00",
            "registration_date": "2020-01-01T00:00:00+00:00",
        },
        "tenant_id": TENANT,
    }])
    assert index["proteus_first_observed_at"] == "2026-11-29T10:00:00+00:00"
    assert index["proteus_last_observed_at"] == "2026-11-29T10:00:00+00:00"
    assert index["source_reported_first_seen_at"] == "2024-06-01T00:00:00+00:00"
    assert index["source_reported_last_seen_at"] == "2024-06-02T00:00:00+00:00"
    assert index["registration_created_at"] == "2020-01-01T00:00:00+00:00"
    assert index["certificate_issuance_at"] is None
    assert "certificate_issuance_at" in index["unknown_source_times"]


def test_url_evaluation_normalization_uses_only_explicit_source_times():
    evaluation = UrlRiskEvaluation(
        url="https://candidate.example/login",
        final_url="https://candidate.example/login",
        hostname="candidate.example", registrable="candidate.example",
        risk_score=40, severity=Tier.LOW, confidence_score=50,
        confidence_level="LOW",
        registration=UrlRegistrationSchema(
            registrar="Example Registrar", registration_date="2019-02-03",
        ),
        infrastructure=UrlInfrastructureSchema(
            tls_issuer="Example CA", tls_not_before="2025-01-01T00:00:00Z",
        ),
        inspection=app_module.InspectionResultSchema(
            domain="candidate.example", url="https://candidate.example/login",
            final_url="https://candidate.example/login",
            timestamp=datetime(2026, 11, 29, 9, 0, tzinfo=timezone.utc),
            inspection_duration_ms=10,
        ),
        business_impact={}, evaluated_at=datetime(2026, 11, 29, 9, 1, tzinfo=timezone.utc),
    )
    records = observations_from_url_evaluation(evaluation, tenant_id=TENANT)
    types = {record["evidence_type"] for record in records}
    assert {"WEBSITE_INSPECTION", "RDAP_REGISTRATION", "CERTIFICATE_OBSERVATION"} <= types
    registration = next(r for r in records if r["evidence_type"] == "RDAP_REGISTRATION")
    assert registration["source_times"]["registration_created_at"] == "2019-02-03"
    assert registration["observed_at"] is None  # unknown source time not invented
    assert registration["collected_at"].startswith(
        datetime.now(timezone.utc).date().isoformat()
    )
    assert all("path" not in record for record in records)


# --- durable pipeline / change detection --------------------------------------

def test_prepare_durable_evidence_persists_and_compares_with_real_engine():
    store = FakeStore()
    store.seed(
        entity="candidate.example", observation_type="DNS_A",
        source_observed_at="2026-11-28T10:00:00+00:00",
        collected_at="2026-11-28T10:05:00+00:00",
        fields={"A": ["203.0.113.1"]}, kinds="dns",
    )
    outcome = run(service.prepare_durable_evidence(
        Manager(), organization_id=uuid.UUID(TENANT), investigation_id=INVESTIGATION,
        entity="candidate.example",
        records=[_record(fields={"A": ["203.0.113.2"]})],
        store=store, engine=ChangeEngine(), runtime_mode="commercial_production",
        tenant_id=TENANT,
    ))
    assert outcome.available is True
    assert outcome.accepted_observations == 1
    assert outcome.comparison["available"] is True
    assert any(
        change.get("field") == "A" and change.get("outcome") == "CHANGED"
        for change in outcome.comparison["changes"]
    )
    # The investigation index is a lookup key, not a reclassified evidence item.
    assert any(row["canonical_entity"] == INVESTIGATION
               and row["observation_type"] == "INVESTIGATION_INDEX"
               for row in store.writes)


def test_missing_store_and_engine_fail_closed(monkeypatch):
    monkeypatch.setattr(service, "DurableEvidenceStore", None)
    manager = Manager()
    outcome = run(service.prepare_durable_evidence(
        manager, organization_id=uuid.UUID(TENANT), investigation_id=INVESTIGATION,
        entity="candidate.example", records=[_record()], tenant_id=TENANT,
    ))
    assert outcome.available is False
    assert outcome.reason == "durable_store_unavailable"
    assert outcome.accepted_observations == 0
    assert outcome.comparison is None


def test_engine_unavailable_yields_explicit_comparison_unavailable():
    outcome = run(service.prepare_durable_evidence(
        Manager(), organization_id=uuid.UUID(TENANT), investigation_id=INVESTIGATION,
        entity="candidate.example", records=[_record(fields={"A": ["203.0.113.1"]})],
        store=FakeStore(), engine=None, tenant_id=TENANT,
    ))
    assert outcome.comparison["available"] is False
    assert outcome.comparison["reason"] == "change_engine_unavailable"


def test_process_local_screenshot_reference_never_becomes_a_durable_artifact():
    store = FakeStore()
    outcome = run(service.prepare_durable_evidence(
        Manager(), organization_id=uuid.UUID(TENANT), investigation_id=INVESTIGATION,
        entity="candidate.example", records=[_record()],
        artifacts=[{"artifact_id": None, "content_type": "image/png",
                    "status": "PROCESS_LOCAL_ONLY"}],
        store=store, tenant_id=TENANT,
    ))
    assert outcome.artifact_ids == ()
    assert any(item.get("reason") == "artifact_bytes_not_durable"
               for item in outcome.denied)
    assert store.artifacts == {}


# --- provider policy at durable sinks -----------------------------------------

@pytest.mark.parametrize("provider_id,reason", [
    ("dnsniffer", "runtime_mode_denied:dnsniffer"),
    ("whoisds", "provider_blocked:whoisds"),
    ("whoisfreaks", "runtime_mode_denied:whoisfreaks"),
    ("google_web_risk", "provider_blocked:google_web_risk"),
])
def test_restricted_providers_denied_at_persistent_sink(provider_id, reason):
    allowed, actual = service._operation_allowed(
        {"provider_id": provider_id, "evidence_type": "DOMAIN_REGISTRATION",
         "license_ref": f"{provider_id} terms"},
        DownstreamOperation.PERSISTENT_CACHE,
        runtime_mode="commercial_production", tenant_id=TENANT,
    )
    assert allowed is False
    assert actual == reason


def test_whoisfreaks_and_dnsniffer_also_denied_in_experimental_at_durable_sink():
    for provider_id in ("dnsniffer", "whoisfreaks"):
        allowed, _ = service._operation_allowed(
            {"provider_id": provider_id, "evidence_type": "DOMAIN_REGISTRATION"},
            DownstreamOperation.PERSISTENT_CACHE,
            runtime_mode="internal_research", tenant_id=TENANT,
        )
        assert allowed is False


def test_experimental_dataset_restrictions_are_not_laundered():
    allowed, reason = service._operation_allowed(
        {"provider_id": "experiment-dataset", "evidence_type": "DNS_A",
         "data_use_restrictions": ["RESEARCH_ONLY"]},
        DownstreamOperation.DERIVED_INTELLIGENCE,
        runtime_mode="commercial_production", tenant_id=TENANT,
    )
    assert allowed is False
    assert reason == "experimental_dataset_not_durable"


def test_permitted_context_keeps_timestamps_provenance_and_restrictions():
    records = [
        _record(evidence_type="IP_INFRASTRUCTURE",
                observed_at="2025-01-01T00:00:00+00:00",
                data_use_restrictions=["ATTRIBUTION_REQUIRED"],
                provider_id="ipinfo_lite",
                license_ref="ipinfo-lite-cc-by-sa-4.0",
                attribution="IPinfo Lite"),
        {"observation_id": "restricted", "domain": "candidate.example",
         "evidence_type": "DOMAIN_REGISTRATION", "provider_id": "whoisds",
         "license_ref": "whoisds dataset", "collected_at": "2026-11-29T00:00:00+00:00"},
    ]
    context = service.permitted_durable_context(
        records, operation=DownstreamOperation.REPORT_GENERATION,
        tenant_id=TENANT,
    )
    assert len(context) == 1
    assert context[0]["observed_at"] == "2025-01-01T00:00:00+00:00"
    assert context[0]["license_ref"] == "ipinfo-lite-cc-by-sa-4.0"
    assert context[0]["data_use_restrictions"] == ["ATTRIBUTION_REQUIRED"]


def test_ai_context_refuses_findings_with_restricted_provider_nodes():
    payload = {
        "domain": "candidate.example",
        "facts": {"source": "OFFLINE FIXTURE", "a_records": ["203.0.113.1"]},
        "provider_record": {
            "provider_id": "whoisds", "license_ref": "whoisds dataset",
            "value": "restricted source data",
        },
    }
    # One restricted provider node blocks the whole payload: no provider call,
    # therefore no external AI quota is consumed.
    assert service.external_ai_safe_finding(payload, tenant_id=TENANT) is None


def test_app_helper_does_not_forward_restricted_ai_finding():
    finding = {
        "domain": "candidate.example",
        "signals": [{"key": "lexical"}],
        "provider_record": {"provider_id": "dnsniffer", "license_ref": "dnsniffer"},
    }
    assert app_module._external_ai_safe_finding(
        finding, tenant_id=TENANT
    ) is None
    restricted = {"provider_source": "whoisds dataset"}
    assert app_module._external_ai_safe_finding(
        restricted, tenant_id=TENANT
    ) is None


# --- bounded history APIs -----------------------------------------------------

def test_history_is_bounded_stable_and_tenant_scoped():
    store = FakeStore()
    store.seed(entity="candidate.example", observation_type="DNS_A",
               source_observed_at="2026-11-27T00:00:00+00:00",
               collected_at="2026-11-27T00:05:00+00:00",
               license_ref="first-party")
    store.seed(entity="candidate.example", observation_type="DNS_A",
               source_observed_at="2026-11-28T00:00:00+00:00",
               collected_at="2026-11-28T00:05:00+00:00")
    store.seed(entity="candidate.example", observation_type="DNS_A",
               source_observed_at="2026-11-29T00:00:00+00:00",
               collected_at="2026-11-29T00:05:00+00:00",
               tenant_id=OTHER_TENANT)
    first = run(service.entity_observation_history(
        Manager(), organization_id=uuid.UUID(TENANT),
        entity_type="domain", entity="candidate.example",
        limit=1, offset=0, store=store, tenant_id=TENANT,
    ))
    assert first["available"] is True
    assert len(first["items"]) == 1
    assert first["next_offset"] == 1
    assert first["items"][0]["license_ref"] == "first-party"
    second = run(service.entity_observation_history(
        Manager(), organization_id=uuid.UUID(TENANT),
        entity_type="domain", entity="candidate.example",
        limit=10, offset=1, store=store, tenant_id=TENANT,
    ))
    assert len(second["items"]) == 1
    assert all("path" not in item for item in second["items"])


def test_latest_comparable_observation_and_artifact_and_reference_versions():
    store = FakeStore()
    store.seed(entity="candidate.example", observation_type="DNS_A",
               source_observed_at="2026-11-28T00:00:00+00:00",
               collected_at="2026-11-28T00:05:00+00:00")
    latest = run(service.latest_comparable_observation(
        Manager(), organization_id=uuid.UUID(TENANT), entity_type="domain",
        entity="candidate.example", evidence_type="DNS_A", store=store,
        tenant_id=TENANT,
    ))
    assert latest["available"] is True
    assert latest["observation"]["evidence_type"] == "DNS_A"
    missing = run(service.latest_comparable_observation(
        Manager(), organization_id=uuid.UUID(TENANT), entity_type="domain",
        entity="candidate.example", evidence_type="TLS", store=store,
        tenant_id=TENANT,
    ))
    assert missing["available"] is False

    stored = run(store.put_artifact(
        tenant_id=TENANT, data=b"png-bytes", media_type="image/png"
    ))
    artifact = run(service.get_historical_artifact(
        Manager(), organization_id=uuid.UUID(TENANT),
        artifact_id=stored["artifact_id"], store=store, tenant_id=TENANT,
    ))
    assert artifact["available"] is True
    assert base64.b64decode(artifact["content_base64"]) == b"png-bytes"
    assert "path" not in artifact["metadata"]

    run(store.put_reference_profile(
        tenant_id=TENANT, brand="example", source="local reference fixture",
        permission="LOCAL_REGISTERED"
    ))
    run(store.put_reference_version(
        tenant_id=TENANT, profile_id="profile-1", source="local reference fixture",
        permission="LOCAL_REGISTERED", asset_metadata={"version": "3"},
        brand="example"
    ))
    versions = run(service.reference_profile_versions(
        Manager(), organization_id=uuid.UUID(TENANT),
        reference_id="profile-1", store=store, tenant_id=TENANT,
    ))
    assert versions["available"] is True
    assert versions["versions"][0]["version"] == "3"

    retention = run(service.run_durable_retention(
        Manager(), organization_id=uuid.UUID(TENANT), store=store, tenant_id=TENANT
    ))
    assert retention["available"] is True


class _ScalarRows:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self

    def all(self):
        return self.rows


class FakeDb:
    """Authorization lookup only; no database connection."""

    async def execute(self, _statement):
        return _ScalarRows([uuid.UUID(INVESTIGATION)])


def test_durable_outcome_is_readable_only_for_authorized_investigation():
    store = FakeStore()
    run(service.prepare_durable_evidence(
        Manager(), organization_id=uuid.UUID(TENANT), investigation_id=INVESTIGATION,
        entity="candidate.example", records=[_record()], store=store,
        tenant_id=TENANT,
    ))
    status = run(service.investigation_evidence_status(
        Manager(), organization_id=uuid.UUID(TENANT), db=FakeDb(),
        investigation_id=INVESTIGATION, store=store, tenant_id=TENANT,
    ))
    assert status["available"] is True
    assert status["reason"] == "durable_evidence_recorded"
    assert status["accepted_observations"] == 1
    assert status["comparison"] is not None

    denied = run(service.investigation_evidence_status(
        Manager(), organization_id=uuid.UUID(TENANT), db=FakeDb(),
        investigation_id=str(uuid.uuid4()), store=store, tenant_id=TENANT,
    ))
    assert denied["available"] is False
    assert denied["reason"] == "investigation_not_authorized"


def test_app_json_export_helper_preserves_permitted_context():
    payload = json.dumps({"count": 0, "findings": []})
    context = [{"observation_id": "obs-1", "evidence_type": "DNS_A",
                "observed_at": "2025-01-01T00:00:00+00:00",
                "data_use_restrictions": []}]
    result = json.loads(app_module._json_with_durable_context(payload, context))
    assert result["durable_evidence_context"] == context


# --- Mode B: authenticated endpoints on verified disposable PostgreSQL --------

@pytest.fixture
def db_client(monkeypatch):
    """Authenticated client, or skip unless a disposable DB was verified."""
    validation_mode = getattr(sys.modules.get("conftest"), "VALIDATION_MODE", "A")
    if validation_mode != "B":
        pytest.skip("durable history API tests require verified disposable PostgreSQL")
    from alembic import command
    from alembic.config import Config
    from pathlib import Path
    from auth.service import create_user

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))
    config.set_main_option("prepend_sys_path", str(root))
    command.upgrade(config, "head")

    previous = {name: __import__("os").environ.get(name)
                for name in ("PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
                             "PROTEUS_MAILER", "PROTEUS_DB_SSLMODE")}
    monkeypatch.setenv("PROTEUS_DATABASE_URL", __import__("os").environ["PROTEUS_TEST_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", __import__("os").environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_MAILER", "unconfigured")
    monkeypatch.setenv("PROTEUS_DB_SSLMODE", __import__("os").environ.get("PROTEUS_TEST_DB_SSLMODE", "disable"))

    store = FakeStore()
    store.seed(entity="db.example", observation_type="DNS_A",
               source_observed_at="2026-11-28T00:00:00+00:00",
               collected_at="2026-11-28T00:05:00+00:00")
    with TestClient(app_module.app, raise_server_exceptions=False) as client:
        manager = app_module.app.state.db
        manager._die09_components = (store, None, ChangeEngine())
        email = f"die09-{uuid.uuid4().hex[:8]}@example.com"
        async def bootstrap():
            async with manager.session() as db:
                user = await create_user(db, email=email, password="correct horse battery staple")
                await db.commit()
                return str(user.id)
        user_id = client.portal.call(bootstrap)
        login = client.post(
            "/api/auth/login",
            json={"email": email, "password": "correct horse battery staple"},
            headers={"Origin": "http://127.0.0.1:3000"},
        )
        assert login.status_code == 200
        organizations = client.get("/api/organizations").json()
        organization = next(item for item in organizations if item["kind"] == "personal")
        client.headers.update({
            "Origin": "http://127.0.0.1:3000",
            "X-CSRF-Token": login.json()["csrf_token"],
            "X-Organization-Id": organization["id"],
        })
        from tenancy.db_context import set_organization_context, set_user_context

        async def make_scan():
            async with manager.session() as db:
                await set_user_context(db, uuid.UUID(user_id))
                await set_organization_context(db, uuid.UUID(organization["id"]))
                scan = await service.create_scan(
                    db, organization_id=uuid.UUID(organization["id"]),
                    created_by_user_id=uuid.UUID(user_id),
                    request=ScanRequest(brand="db.example"),
                )
                await db.commit()
                return str(scan.id)

        yield client, store, organization["id"], client.portal.call(make_scan)
    for name, value in previous.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def test_durable_history_endpoints_are_authenticated_and_bounded(db_client):
    client, store, organization_id, scan_id = db_client
    response = client.get(
        "/api/durable/observations",
        params={"entity": "db.example", "limit": 1},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["available"] is True
    assert len(body["items"]) <= 1
    assert all("path" not in item for item in body["items"])

    missing_org = client.get(
        "/api/durable/observations",
        params={"entity": "db.example"},
        headers={"X-Organization-Id": str(uuid.uuid4())},
    )
    assert missing_org.status_code in (400, 403, 404)

    artifact = client.get(f"/api/durable/artifacts/{uuid.uuid4()}")
    assert artifact.status_code == 200
    assert artifact.json()["available"] is False

    status = client.get(f"/api/durable/investigations/{scan_id}/evidence")
    assert status.status_code == 200
    assert status.json()["available"] is False
    assert status.json()["reason"] in {
        "durable_evidence_not_recorded", "durable_evidence_unavailable"
    }

    assert UrlInspectionHistoryResponse(items=[]) is not None
