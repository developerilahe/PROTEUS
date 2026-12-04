"""Experimental visual/multimodal product compatibility check.

Uses a controlled local screenshot and HTML from eligible trainval evidence,
the frozen URL+HTML detector, the frozen visual model, and one PostgreSQL
scheduled monitoring cycle. No production scoring is activated.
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

from core.experimental.detection_refinement import refine
from core.experimental.inspection_evidence import EvidenceStore
from core.experimental.monitoring_postgres import PostgresMonitoringStore
from core.experimental.monitoring_scheduler import MonitoringScheduler
from core.experimental.monitoring_workflow import MonitoringWorkflow
from db.config import DatabaseSettings
from db.engine import DatabaseManager
from db.models import Organization
from auth.service import create_user
from persistence.durable_store import DurableEvidenceStore
from experiments.detection.visual import ocr_image
from experiments.peep04r_visual.detector import VisualMultimodalDetector

WORK = Path(os.environ.get("PROTEUS_PEEP04R_VISUAL_WORK", r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual"))
B4_DIR = Path(os.environ.get("PROTEUS_PEEP04R_E_PHISH360_MODELS", r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models"))
B4_SHA = "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb"
CLIP_MODEL = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\visual-model\vision_model_quantized.onnx")
KAGGLE = Path(os.environ.get("PROTEUS_PEEP04R_VISUAL_KAGGLE", r"C:\Users\hm\Downloads\archive\phish360-data"))


def choose_fixture() -> dict:
    import pyarrow.parquet as pq
    rows = pq.read_table(WORK / "trainval_images.parquet").to_pylist()
    for row in rows:
        if row["partition"] == "holdout" and row["label"] == 1 and row["brand"] != "unknown" and not row["corrupt"]:
            html = ""
            for name in ("Phish360_phish.parquet", "Phish360_legit.parquet"):
                for item in pq.read_table(KAGGLE / name, columns=["sample_id", "full_html"]).to_pylist():
                    if item["sample_id"] == row["kaggle_id"]:
                        html = str(item["full_html"] or "")
                        break
                if html:
                    break
            return {"path": Path(row["image_path"]), "url": row["url"], "html": html,
                    "brand": row["brand"], "sample_id": row["sample_id"]}
    raise RuntimeError("no eligible holdout screenshot fixture")


def interface_check(detector: VisualMultimodalDetector, fixture: dict) -> dict:
    screenshot = fixture["path"].read_bytes()
    with tempfile.TemporaryDirectory(prefix="peep04r-visual-") as tmp:
        path = Path(tmp) / "fixture.png"
        path.write_bytes(screenshot)
        result = detector.detect(fixture["url"], fixture["html"], path)
        v = result["visual"]
        m = result["multimodal"]
        missing = detector.detect(fixture["url"], fixture["html"], None)
    return {
        "detector_version": result["detector_version"],
        "true_brand": fixture["brand"],
        "brand": v.get("brand"), "brand_status": v.get("brand_status"),
        "visual_score": v.get("visual_score"), "visual_call": v.get("visual_call"),
        "ocr_status": v.get("ocr_status"),
        "multimodal_policy": m.get("policy"), "multimodal_call": m.get("call"),
        "available_modalities": result["available_modalities"],
        "missing_visual_status": missing["visual"]["status"],
        "missing_visual_multimodal": missing["multimodal"]["call"],
        "evidence_reference": result["evidence_reference"],
        "evidence_reference_length": len(result["evidence_reference"] or ""),
        "warning": result["warning"],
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


async def monitoring_check(detector: VisualMultimodalDetector, fixture: dict) -> dict:
    settings = DatabaseSettings.from_env()
    if settings is None:
        return {"status": "SKIPPED", "reason": "PROTEUS_DATABASE_URL not set"}
    manager = DatabaseManager(settings)
    await manager.startup()
    if not manager.available:
        return {"status": "SKIPPED", "reason": "disposable database unavailable"}
    su = _superuser_engine()
    org = user = None
    root = Path(tempfile.mkdtemp(prefix="peep04r-visual-product-"))
    async_engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"], poolclass=NullPool)
    sessions = async_sessionmaker(async_engine, expire_on_commit=False)
    try:
        async with manager.session() as db:
            created = await create_user(db, email=f"peep04rv-{uuid.uuid4().hex}@example.test",
                                        password="Peep04RV-Product-42!")
            await db.commit()
            user = created.id
        with su.begin() as db:
            org = db.scalar(text("SELECT id FROM organizations WHERE owner_user_id=:u"), {"u": user})
        assert org is not None and user is not None
        scope_path = root / "approved-hcd5-inspection-scope.json"
        scope_path.write_text(json.dumps({
            "cohort": "existing-HCD5",
            "targets": [{"hostname": "www.example.com", "permission": "ordinary-public-viewing",
                         "permission_basis": "PEEP-04R-C-VISUAL controlled product fixture",
                         "permitted_sources": ["retained-verification"]}],
        }), encoding="utf-8")
        store = PostgresMonitoringStore(sessions)
        durable = DurableEvidenceStore(sessions)
        screenshot = fixture["path"].read_bytes()
        html = fixture["html"]

        async def capture(entity, tenant_id):
            return {"html": html, "screenshot": screenshot,
                    "final_url": f"https://{entity}/", "detection_url": f"https://{entity}/",
                    "requested_url": f"https://{entity}/", "status": 200,
                    "capture_method": "CONTROLLED_VISUAL_PRODUCT_FIXTURE"}

        def verifier(entity):
            return {"verified": True, "public_addresses": ["93.184.216.34"],
                    "resolved_at": datetime.now(timezone.utc).isoformat(),
                    "reason": "controlled_public_resolution"}

        def clip_runner(path, model):
            visual = detector.visual(path)
            vector = detector.encoder.embed(path, "whole")
            result = dict(visual)
            result.update({
                "status": "AVAILABLE", "dimensions": len(vector),
                "vector_digest": hashlib.sha256("".join(f"{value:.6f}" for value in vector).encode()).hexdigest(),
                "model_sha256": visual.get("model_sha256"),
                "visual_policy": "peep04r-visual-v1",
                "multimodal_call": detector.detect(fixture["url"], html, path)["multimodal"]["call"],
                "multimodal_score": detector.detect(fixture["url"], html, path)["multimodal"]["score"],
            })
            return result

        workflow = MonitoringWorkflow(
            root=root, models_dir=B4_DIR, model_sha256=B4_SHA,
            store=store, evidence_root=root / "evidence", capture=capture,
            durable_store=durable, scope_path=scope_path, verifier=verifier,
            ocr_runner=lambda path: dict(ocr_image(path)), clip_runner=clip_runner,
            vision_model=CLIP_MODEL,
        )
        scheduler = MonitoringScheduler(store, workflow, [str(org)], verifier=verifier,
                                        scope=workflow.scope(), interval_seconds=3600)
        await scheduler.register(str(org), ["www.example.com"], created_by_user_id=str(user))
        result = await scheduler.run_cycle(now=datetime.now(timezone.utc))
        execution = result["executions"][0] if result["executions"] else {}
        await scheduler.stop()
        context = execution.get("context", {})
        observation_rows = await durable.list_investigation_observations(
            tenant_id=str(org), investigation_id=str(execution.get("investigation_id") or ""), limit=1,
        )
        observation = (observation_rows[-1].get("payload") or {}) if observation_rows else {}
        clip = observation.get("clip") or {}
        ocr_summary = observation.get("ocr") or {}
        return {
            "status": "PASS" if execution.get("status") == "COMPLETED" else "FAIL",
            "execution": {key: execution.get(key) for key in
                          ("status", "escalation", "investigation_id", "evidence_id",
                           "classification", "severity")},
            "detector_version": context.get("detector_version"),
            "ocr_status": ocr_summary.get("status"),
            "clip_status": clip.get("status"),
            "clip_brand": clip.get("brand"), "clip_brand_status": clip.get("brand_status"),
            "clip_visual_score": clip.get("visual_score"),
            "clip_multimodal_call": clip.get("multimodal_call"),
            "clip_visual_policy": clip.get("visual_policy"),
        }
    finally:
        if org is not None and user is not None:
            _cleanup(su, org, user)
        await async_engine.dispose()
        su.dispose()
        await manager.shutdown()


def main() -> int:
    fixture = choose_fixture()
    detector = VisualMultimodalDetector(B4_DIR, B4_SHA, WORK, CLIP_MODEL)
    payload = {
        "interface": interface_check(detector, fixture),
        "monitoring": asyncio.run(monitoring_check(detector, fixture)),
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
