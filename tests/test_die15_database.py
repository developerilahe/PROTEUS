"""Mandatory in Mode B: durable claims, fencing, deduplication and RLS."""
import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy.pool import NullPool

from db_safety import verify_test_database
from tests.die15_receivers import local_webhook  # noqa: F401

MODE = verify_test_database()
pytestmark = pytest.mark.skipif(MODE != "B", reason="Mode B disposable database required")


@pytest.fixture(scope="module", autouse=True)
def migration():
    from alembic import command
    from alembic.config import Config
    assert verify_test_database() == "B"
    command.upgrade(Config("alembic.ini"), "head")


@pytest.fixture
def tenant():
    engine = create_engine(os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"]
                           .replace("+asyncpg", "+psycopg"), poolclass=NullPool)
    org, user = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as db:
        db.execute(text("INSERT INTO users(id,email,email_normalized,password_hash) "
                        "VALUES(:u,:e,:e,'fixture')"), {"u": user, "e": f"{user}@example.com"})
        db.execute(text("INSERT INTO organizations(id,name,slug,kind,owner_user_id,created_by_user_id) "
                        "VALUES(:o,'DIE15',:s,'personal',:u,:u)"),
                   {"o": org, "u": user, "s": f"die15-{org.hex}"})
        db.execute(text("INSERT INTO organization_memberships(organization_id,user_id,role) "
                        "VALUES(:o,:u,'owner')"), {"o": org, "u": user})
    try:
        yield org, user, engine
    finally:
        with engine.begin() as db:
            db.execute(text("DELETE FROM alert_occurrences WHERE organization_id=:o"), {"o": org})
            db.execute(text("DELETE FROM alert_conditions WHERE organization_id=:o"), {"o": org})
            db.execute(text("DELETE FROM scans WHERE organization_id=:o"), {"o": org})
            db.execute(text("DELETE FROM organization_memberships WHERE organization_id=:o"), {"o": org})
            db.execute(text("DELETE FROM organizations WHERE id=:o"), {"o": org})
            db.execute(text("DELETE FROM users WHERE id=:u"), {"u": user})
        engine.dispose()


@pytest.mark.asyncio
async def test_claim_fencing_deduplication_retry_and_revocation(tenant, monkeypatch):
    from persistence.integration_store import IntegrationStore
    from core.integrations.protocol import DeliveryPolicyError
    org, user, su = tenant
    monkeypatch.setenv("PROTEUS_ORG_AI_KEYS", '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}')
    monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v1")
    engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with sessions() as db:
            store = IntegrationStore(db, org, user)
            integration = await store.create("webhook", "https://soc.example/events",
                                             ["monitoring.observation"])
            assert integration["enabled"] is False
            assert not any("cipher" in key or "nonce" in key for key in integration)
            await store.replace_secret(integration["id"], version=1, secret="x" * 32)
            await store.configure(integration["id"], version=2, enabled=True, authorized=True)
            event = {"event_id": str(uuid.uuid4()), "organization_id": str(org),
                     "event_type": "monitoring.observation", "version": 1}
            first = await store.enqueue(event, source_kind="monitoring",
                                        source_id=uuid.uuid4(), evidence_refs=["a" * 64])
            second = await store.enqueue(event, source_kind="monitoring",
                                         source_id=uuid.uuid4(), evidence_refs=["a" * 64])
            assert first == second
            await db.commit()
        async with sessions() as db:
            store = IntegrationStore(db, org, user)
            job = await store.claim()
            assert job["state"] == "claimed"
            assert await store.claim() is None
            await db.commit()
        with su.begin() as db:
            db.execute(text("UPDATE notification_deliveries SET lease_until=now()-interval '1 second' "
                            "WHERE id=:id"), {"id": job["id"]})
        async with sessions() as db:
            store = IntegrationStore(db, org, user)
            reclaimed = await store.claim()
            assert reclaimed["fence"] > job["fence"]
            with pytest.raises(DeliveryPolicyError):
                await store.finish(job["id"], job["fence"], status=202)
            await store.finish(reclaimed["id"], reclaimed["fence"], status=503)
            history = await store.history()
            assert history[0]["state"] == "retry_scheduled"
            await store.revoke(integration["id"], version=3)
            assert (await store.history())[0]["state"] == "cancelled"
            await db.commit()
        async with sessions() as db:
            foreign = IntegrationStore(db, uuid.uuid4(), user)
            with pytest.raises(DeliveryPolicyError):
                await foreign.history()
        with su.begin() as db:
            for table in ("organization_integrations", "security_events",
                          "notification_deliveries", "notification_attempts", "integration_audit"):
                flags = db.execute(text("SELECT relrowsecurity,relforcerowsecurity FROM pg_class "
                                        "WHERE relname=:t"), {"t": table}).one()
                assert flags == (True, True)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_persisted_report_reads_and_permission_recheck(tenant):
    from core.reporting.service import load_report
    from core.integrations.protocol import DeliveryPolicyError
    org, user, su = tenant
    scan = uuid.uuid4()
    with su.begin() as db:
        db.execute(text("INSERT INTO scans(id,organization_id,created_by_user_id,brand,status,"
                        "scan_pass,online_enrich,inspect_websites) "
                        "VALUES(:s,:o,:u,'example.com','completed',1,false,false)"),
                   {"s": scan, "o": org, "u": user})
    engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with sessions() as db:
            report = await load_report(db, org, user, "investigation", scan)
            assert report["source_id"] == str(scan)
            assert report["missing_evidence"] == ["NO_ELIGIBLE_EVIDENCE"]
            with pytest.raises(DeliveryPolicyError):
                await load_report(db, uuid.uuid4(), user, "investigation", scan)
    finally:
        await engine.dispose()
        with su.begin() as db:
            db.execute(text("DELETE FROM scans WHERE id=:s"), {"s": scan})


@pytest.mark.asyncio
async def test_monitoring_transaction_worker_and_revoked_evidence(tenant, monkeypatch, local_webhook):
    from persistence.integration_store import IntegrationStore
    from persistence.monitoring_store import MonitoringStore
    from core.integrations.worker import run_once
    org, user, su = tenant
    monkeypatch.setenv("PROTEUS_ORG_AI_KEYS", '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}')
    monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v1")
    scan = uuid.uuid4()
    with su.begin() as db:
        db.execute(text("INSERT INTO scans(id,organization_id,created_by_user_id,brand,status,"
                        "scan_pass,online_enrich,inspect_websites) "
                        "VALUES(:s,:o,:u,'example.com','completed',1,false,false)"),
                   {"s": scan, "o": org, "u": user})
        db.execute(text("""
            INSERT INTO evidence_observations(organization_id,investigation_id,canonical_entity,
            scope,observation_type,source,source_record_id,content_fingerprint,
            source_observed_at,collected_at,identity_digest,provenance,schema_version,
            transformation_version,algorithm_version,reference_version,payload)
            VALUES(:o,:s,'example.com','domain','DNS','first_party','controlled',
            :digest,now(),now(),:digest,'{"permission":"ALLOWED"}','v1','v1','v1','v1','{"a_record":"192.0.2.1"}')
            """), {"o": org, "s": scan, "digest": "b" * 64})
    engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    calls = local_webhook["requests"]
    try:
        async with sessions() as db:
            store = IntegrationStore(db, org, user)
            config = await store.create("webhook", "https://soc.example/events", ["monitoring.observation"])
            await store.replace_secret(config["id"], version=1, secret="z" * 32)
            await store.configure(config["id"], version=2, enabled=True, authorized=True)
            await db.commit()
        monitoring = MonitoringStore(sessions)
        condition = await monitoring.upsert_alert_condition(org, rule={"changed": True})
        for _ in range(2):
            await monitoring.record_alert_occurrence(
                org, condition_id=condition["condition_id"], entity="example.com",
                occurrence_key="c" * 64, observation_digest="b" * 64)
        async with sessions() as db:
            assert len(await IntegrationStore(db, org, user).history()) == 1
        assert await run_once(sessions, org, user)
        assert len(calls) == 1
        assert not await run_once(sessions, org, user)
        await monitoring.record_alert_occurrence(
            org, condition_id=condition["condition_id"], entity="example.com",
            occurrence_key="d" * 64, observation_digest="b" * 64)
        with su.begin() as db:
            db.execute(text("UPDATE evidence_observations SET lifecycle_status='RETIRED' "
                            "WHERE organization_id=:o"), {"o": org})
        assert await run_once(sessions, org, user)
        assert len(calls) == 1
        async with sessions() as db:
            history = await IntegrationStore(db, org, user).history()
            assert {item["state"] for item in history} == {"acknowledged", "policy_blocked"}
    finally:
        await engine.dispose()
        with su.begin() as db:
            db.execute(text("DELETE FROM alert_occurrences WHERE organization_id=:o"), {"o": org})
            db.execute(text("DELETE FROM scans WHERE id=:s"), {"s": scan})
