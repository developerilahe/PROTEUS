"""PEEP-04R-D product verification for the frozen URL+HTML detector.

This script is deliberately outside the pytest acceptance suite because it
requires the external frozen model bundle and a disposable PostgreSQL instance.
It verifies the experimental inference interface and one PostgreSQL monitoring
cycle with a controlled capture fixture.  It does not activate production
scoring.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from core.experimental.detection_inference import Detector
from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.monitoring_postgres import PostgresMonitoringStore
from core.experimental.monitoring_scheduler import MonitoringScheduler
from core.experimental.monitoring_workflow import MonitoringWorkflow
from db.config import DatabaseSettings
from db.engine import DatabaseManager
from db.models import Organization
from auth.service import create_user
from persistence.durable_store import DurableEvidenceStore

MODEL_DIR = Path(os.environ.get(
    "PROTEUS_PEEP04_MODEL_DIR",
    r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models",
))
MODEL_SHA = os.environ.get(
    "PROTEUS_PEEP04_MODEL_SHA256",
    "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb",
)
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000000020001e221bc330000000049454e44ae426082"
)


def interface_check() -> dict:
    detector = Detector(MODEL_DIR, MODEL_SHA)
    url = "https://login.example.test/"
    html = "<html><body><h1>Sign in</h1><form><input type=password></form></body></html>"
    present = detector.detect(url, html)
    missing = detector.detect(url, None)
    return {
        "detector_version": present["detector_version"],
        "classification": present["classification"],
        "available_modalities": present["available_modalities"],
        "modality_scores": present["modality_scores"],
        "evidence_reference": present["evidence_reference"],
        "evidence_reference_length": len(present["evidence_reference"] or ""),
        "missing_html_classification": missing["classification"],
        "missing_html_modalities": missing["available_modalities"],
        "missing_html_warnings": missing["missing_evidence_warnings"],
        "visual_available": present["available_modalities"]["visual"],
    }


def _superuser_engine():
    url = os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"].replace("+asyncpg", "+psycopg")
    return create_engine(url, poolclass=NullPool)


def _cleanup(engine, org, user):
    with engine.begin() as db:
        for statement in (
            "DELETE FROM notification_attempts WHERE organization_id=:o",
            "DELETE FROM notification_deliveries WHERE organization_id=:o",
            "DELETE FROM security_events WHERE organization_id=:o",
            "DELETE FROM integration_audit WHERE organization_id=:o",
            "DELETE FROM organization_integrations WHERE organization_id=:o",
            "DELETE FROM alert_occurrences WHERE organization_id=:o",
            "DELETE FROM alert_conditions WHERE organization_id=:o",
            "DELETE FROM monitoring_accounting WHERE organization_id=:o",
            "DELETE FROM monitoring_jobs WHERE organization_id=:o",
            "DELETE FROM monitoring_schedules WHERE organization_id=:o",
            "DELETE FROM watchlist_items WHERE organization_id=:o",
            "DELETE FROM watchlists WHERE organization_id=:o",
            "DELETE FROM monitoring_audit WHERE organization_id=:o",
            "DELETE FROM evidence_observations WHERE organization_id=:o",
            "DELETE FROM scans WHERE organization_id=:o",
            "DELETE FROM organization_ai_quotas WHERE organization_id=:o",
            "DELETE FROM organization_memberships WHERE organization_id=:o",
            "DELETE FROM organizations WHERE id=:o",
        ):
            db.execute(text(statement), {"o": org})
        db.execute(text("DELETE FROM users WHERE id=:u"), {"u": user})


async def monitoring_check() -> dict:
    settings = DatabaseSettings.from_env()
    if settings is None:
        return {"status": "SKIPPED", "reason": "PROTEUS_DATABASE_URL not set"}
    manager = DatabaseManager(settings)
    await manager.startup()
    if not manager.available:
        return {"status": "SKIPPED", "reason": "disposable database unavailable"}
    su = _superuser_engine()
    org = user = None
    root = Path(tempfile.mkdtemp(prefix="peep04r-d-product-"))
    async_engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(async_engine, expire_on_commit=False)
    try:
        async with manager.session() as db:
            created = await create_user(
                db, email=f"peep04rd-{uuid.uuid4().hex}@example.test",
                password="Peep04R-D-Product-42!",
            )
            await db.commit()
            user = created.id
        with su.begin() as db:
            org = db.scalar(
                text("SELECT id FROM organizations WHERE owner_user_id=:u"),
                {"u": user},
            )
        assert org is not None and user is not None
        scope_path = root / "approved-hcd5-inspection-scope.json"
        scope_path.write_text(json.dumps({
            "cohort": "existing-HCD5",
            "targets": [{
                "hostname": "www.example.com",
                "permission": "ordinary-public-viewing",
                "permission_basis": "PEEP-04R-D controlled product fixture",
                "permitted_sources": ["retained-verification"],
            }],
        }), encoding="utf-8")
        store = PostgresMonitoringStore(sessions)
        durable = DurableEvidenceStore(sessions)
        async def capture(entity, tenant_id):
            return {
                "html": "<html><body><h1>Example Brand</h1><form><input type=password></form></body></html>",
                "screenshot": PNG,
                "final_url": f"https://{entity}/",
                "detection_url": f"https://{entity}/",
                "requested_url": f"https://{entity}/",
                "status": 200,
                "capture_method": "CONTROLLED_PRODUCT_FIXTURE",
            }
        def verifier(entity):
            return {
                "verified": True,
                "public_addresses": ["93.184.216.34"],
                "resolved_at": datetime.now(timezone.utc).isoformat(),
                "reason": "controlled_public_resolution",
            }
        workflow = MonitoringWorkflow(
            root=root, models_dir=MODEL_DIR, model_sha256=MODEL_SHA,
            store=store, evidence_root=root / "evidence", capture=capture,
            durable_store=durable, scope_path=scope_path, verifier=verifier,
            ocr_runner=lambda path: {"status": "UNAVAILABLE", "reason": "visual deferred"},
            clip_runner=lambda path, model: {"status": "UNAVAILABLE", "reason": "visual deferred"},
        )
        scheduler = MonitoringScheduler(
            store, workflow, [str(org)], verifier=verifier,
            scope=workflow.scope(), interval_seconds=3600,
        )
        await scheduler.register(
            str(org), ["www.example.com"], created_by_user_id=str(user),
        )
        result = await scheduler.run_cycle(now=datetime.now(timezone.utc))
        execution = result["executions"][0] if result["executions"] else {}
        await scheduler.stop()
        return {
            "status": "PASS" if execution.get("status") == "COMPLETED" else "FAIL",
            "execution": {
                key: execution.get(key) for key in (
                    "status", "escalation", "investigation_id", "evidence_id",
                    "classification", "severity", "ocr_status", "clip_status",
                )
            },
            "detector_version": execution.get("context", {}).get("detector_version"),
        }
    finally:
        if org is not None and user is not None:
            _cleanup(su, org, user)
        await async_engine.dispose()
        su.dispose()
        await manager.shutdown()


def main() -> int:
    payload = {"interface": interface_check(), "monitoring": asyncio.run(monitoring_check())}
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
