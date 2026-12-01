"""Controlled local transport evidence through persisted monitoring and the worker.

Requires an already configured browser fixture organization. Never sends to its
public URL: the test receiver fixture pins exactly soc.example to loopback TLS.
"""
import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from db_safety import verify_test_database


async def run(org):
    import pytest
    from sqlalchemy import create_engine, text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool
    from die15_receivers import local_webhook
    from core.integrations.worker import run_once
    from core.integrations.protocol import verify_signature
    from core.reporting.service import load_report
    from core.reporting.formats import render
    from persistence.monitoring_store import MonitoringStore
    from persistence.integration_store import IntegrationStore

    os.environ["PROTEUS_ORG_AI_KEYS"] = '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}'
    os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "v1"
    su = create_engine(os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"]
                       .replace("+asyncpg", "+psycopg"), poolclass=NullPool)
    scan, digest = uuid.uuid4(), uuid.uuid4().hex * 2
    try:
        with su.begin() as db:
            actor = db.scalar(text("SELECT owner_user_id FROM organizations WHERE id=:o"), {"o": org})
            assert actor
            config = db.execute(text("SELECT destination,enabled FROM organization_integrations "
                                     "WHERE organization_id=:o AND deleted_at IS NULL"), {"o": org}).all()
            assert config and all(row.destination == "https://soc.example/events" for row in config)
            assert any(row.enabled for row in config)
            db.execute(text("INSERT INTO scans(id,organization_id,created_by_user_id,brand,status,"
                            "scan_pass,online_enrich,inspect_websites) "
                            "VALUES(:s,:o,:u,'example.com','completed',1,false,false)"),
                       {"s": scan, "o": org, "u": actor})
            db.execute(text("""
                INSERT INTO evidence_observations(organization_id,investigation_id,canonical_entity,
                scope,observation_type,source,source_record_id,content_fingerprint,
                source_observed_at,collected_at,identity_digest,provenance,schema_version,
                transformation_version,algorithm_version,reference_version,payload)
                VALUES(:o,:s,'example.com','domain','DNS','first_party','controlled',
                :digest,now(),now(),:digest,'{"permission":"ALLOWED"}','v1','v1','v1','v1',
                '{"a_record":"192.0.2.1","label":"SYNTHETIC_CONTROLLED"}')
            """), {"o": org, "s": scan, "digest": digest})
        engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        result = {"label": "SYNTHETIC_CONTROLLED", "organization_id": str(org),
                  "investigation_id": str(scan), "live_external_deliveries": 0,
                  "live_ai_requests": 0, "formats": {}}
        try:
            async with sessions() as db:
                started = time.perf_counter()
                report = await load_report(db, org, actor, "investigation", scan)
                result["report_load_ms"] = round((time.perf_counter() - started) * 1000, 3)
                for kind in ("json", "csv", "pdf", "stix"):
                    started = time.perf_counter()
                    body, media = render(report, kind)
                    result["formats"][kind] = {"bytes": len(body), "media_type": media,
                                              "render_ms": round((time.perf_counter() - started) * 1000, 3)}
            monitoring = MonitoringStore(sessions)
            condition = await monitoring.upsert_alert_condition(org, rule={"controlled_change": True})
            started = time.perf_counter()
            occurrence = None
            for _ in range(2):
                occurrence = await monitoring.record_alert_occurrence(
                    org, condition_id=condition["condition_id"], entity="example.com",
                    observation_digest=digest, occurrence_key=digest)
            result["occurrence_id"] = occurrence["occurrence_id"]
            result["duplicate_enqueue_ms"] = round((time.perf_counter() - started) * 1000, 3)
            with tempfile.TemporaryDirectory(prefix="die15-", dir=str(ROOT.parent)) as directory:
                patch = pytest.MonkeyPatch()
                receiver = local_webhook.__wrapped__(Path(directory), patch)
                local = next(receiver)
                try:
                    local["status"] = 503
                    started = time.perf_counter()
                    assert await run_once(sessions, org, actor)
                    result["first_delivery_ms"] = round((time.perf_counter() - started) * 1000, 3)
                    async with sessions() as db:
                        history = await IntegrationStore(db, org, actor).history()
                        assert history[0]["state"] == "retry_scheduled"
                    # Accelerate only the disposable scheduling clock. Attempt
                    # count, payload, worker and receiver paths remain unchanged.
                    with su.begin() as db:
                        db.execute(text("UPDATE notification_deliveries SET available_at=now() "
                                        "WHERE organization_id=:o AND state='retry_scheduled'"), {"o": org})
                    await engine.dispose()
                    engine = create_async_engine(os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool)
                    sessions = async_sessionmaker(engine, expire_on_commit=False)
                    local["status"] = 202
                    assert await run_once(sessions, org, actor)
                    assert not await run_once(sessions, org, actor)
                    requests = local["requests"]
                    assert len(requests) == 2
                    identities = [item["headers"]["X-Proteus-Delivery-Id"] for item in requests]
                    assert len(set(identities)) == 1
                    for item in requests:
                        headers = item["headers"]
                        assert verify_signature(b"die15-controlled-signing-secret-1234567890",
                            headers["X-Proteus-Delivery-Id"], int(headers["X-Proteus-Timestamp"]),
                            item["body"], headers["X-Proteus-Signature"], now=int(time.time()))
                    result.update(signature="PASS", duplicate_job_suppression="PASS",
                                  retry_recovery="PASS", connection_restart="PASS",
                                  delivery_id=identities[0], transport_requests=len(requests),
                                  event_bytes=len(requests[0]["body"]))
                finally:
                    receiver.close()
                    patch.undo()
            with su.begin() as db:
                result["storage_bytes"] = dict(db.execute(text(
                    "SELECT name,pg_total_relation_size(name::regclass) FROM "
                    "unnest(ARRAY['security_events','notification_deliveries','notification_attempts']) name")).all())
            path = ROOT / "docs/intelligence/benchmarks/artifacts/die15_controlled_delivery.json"
            path.write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
            print(json.dumps(result, indent=2, default=str))
        finally:
            await engine.dispose()
    finally:
        su.dispose()


if __name__ == "__main__":
    assert verify_test_database() == "B"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization", type=uuid.UUID, required=True)
    asyncio.run(run(parser.parse_args().organization))
