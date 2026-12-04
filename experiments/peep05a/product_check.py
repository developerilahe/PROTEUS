"""PEEP-05A controlled PostgreSQL product verification.

Creates one investigation and two tenant-scoped evidence observations, builds
an evidence package, runs the fixture transport, and verifies that evidence
references resolve only within the authorized tenant/investigation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from auth.service import create_user
from core.ai_investigation import build_package, run_analysis, to_investigation_view
from core.experimental.monitoring_postgres import PostgresMonitoringStore
from db.config import DatabaseSettings
from db.engine import DatabaseManager
from persistence.durable_store import DurableEvidenceStore


def _superuser_engine():
    url = os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"].replace("+asyncpg", "+psycopg")
    return create_engine(url, poolclass=NullPool)


def _cleanup(engine, org, user):
    with engine.begin() as db:
        for statement in (
            "DELETE FROM evidence_observations WHERE organization_id=:o",
            "DELETE FROM organization_ai_quotas WHERE organization_id=:o",
            "DELETE FROM scans WHERE organization_id=:o",
            "DELETE FROM organization_memberships WHERE organization_id=:o",
            "DELETE FROM organizations WHERE id=:o",
        ):
            db.execute(text(statement), {"o": org})
        db.execute(text("DELETE FROM users WHERE id=:u"), {"u": user})


def transport(system, user):
    return json.dumps({
        "executive_summary": "Collected evidence requires analyst review.",
        "observed_facts": ["network: a_record 192.0.2.10", "identity: registrar fixture-registrar"],
        "suspicious_indicators": ["Credential form was collected."],
        "legitimate_or_contradictory_indicators": ["Visual similarity is not proof of impersonation."],
        "possible_threat_scenario": "A lookalike scenario remains unverified.",
        "brand_candidates": ["acme"],
        "potential_business_impact": "No financial loss is established.",
        "evidence_gaps": ["Registration evidence is stale."],
        "recommended_analyst_actions": ["Verify current DNS with authorized sources."],
        "evidence_references": ["ev-product-dns", "ev-product-registration"],
    })


async def main_check() -> dict:
    settings = DatabaseSettings.from_env()
    if settings is None:
        return {"status": "SKIPPED", "reason": "PROTEUS_DATABASE_URL not set"}
    manager = DatabaseManager(settings)
    await manager.startup()
    if not manager.available:
        return {"status": "SKIPPED", "reason": "database unavailable"}
    su = _superuser_engine()
    async_engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(async_engine, expire_on_commit=False)
    org = user = None
    try:
        async with manager.session() as db:
            created = await create_user(db, email=f"peep05a-{uuid.uuid4().hex}@example.test",
                                        password="Peep05A-Product-42!")
            await db.commit()
            user = created.id
        with su.begin() as db:
            org = db.scalar(text("SELECT id FROM organizations WHERE owner_user_id=:u"), {"u": user})
        assert org and user
        monitoring = PostgresMonitoringStore(sessions)
        investigation_id = str(uuid.uuid4())
        await monitoring.ensure_investigation(str(org), investigation_id, "brand", created_by_user_id=str(user))
        durable = DurableEvidenceStore(sessions)
        now = datetime.now(timezone.utc)
        for eid, payload in (
            ("ev-product-dns", {"a_record": "192.0.2.10"}),
            ("ev-product-registration", {"registrar": "fixture-registrar", "state": "STALE"}),
        ):
            await durable.put_observation(
                tenant_id=str(org), investigation_id=investigation_id,
                canonical_entity="product.example.test", source="controlled_fixture",
                source_record_id=eid, content_fingerprint=hashlib.sha256(eid.encode()).hexdigest(), source_observed_at=now,
                payload={"evidence_id": eid, "facts": payload},
            )
        rows = await durable.list_investigation_observations(
            tenant_id=str(org), investigation_id=investigation_id, limit=10)
        foreign = await durable.list_investigation_observations(
            tenant_id=str(uuid.uuid4()), investigation_id=investigation_id, limit=10)
        evidence = []
        for row in rows:
            payload = dict(row.get("payload") or {})
            evidence.append({
                "evidence_id": payload.get("evidence_id"),
                "tenant_id": str(org), "investigation_id": investigation_id,
                "section": "network", "state": "STALE" if "registration" in str(payload.get("evidence_id")) else "AVAILABLE",
                "facts": payload.get("facts") or {},
                "observed_at": now.isoformat(), "source": "controlled_fixture",
            })
        package = build_package(
            tenant_id=str(org), investigation_id=investigation_id,
            domain="product.example.test", monitored_brand="acme",
            evidence=evidence, untrusted_content=["Page text mentions password fields."],
        )
        result = run_analysis(package=package, transport=transport)
        view = to_investigation_view(result)
        return {
            "status": "PASS" if result.validation.valid and not foreign else "FAIL",
            "investigation_id": investigation_id,
            "evidence_count": len(rows),
            "foreign_tenant_evidence_count": len(foreign),
            "reference_ids": view["citations"],
            "validation": result.as_dict()["validation"],
            "evidence_snapshot_id": result.evidence_snapshot_id,
            "model_id": result.model_id, "prompt_version": result.prompt_version,
            "generated_at": result.generated_at,
            "frontend_fields": {
                "observed_facts": len(view["observed_facts"]),
                "interpretations": len(view["interpretations"]),
                "recommendations": len(view["recommended_next_steps"]),
                "missing_information": len(view["missing_information"]),
                "citations": len(view["citations"]),
            },
        }
    finally:
        if org and user:
            _cleanup(su, org, user)
        await async_engine.dispose()
        su.dispose()
        await manager.shutdown()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main_check()), indent=2))
