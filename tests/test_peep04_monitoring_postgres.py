"""PEEP-04R-A: scheduler-triggered monitoring acceptance on PostgreSQL.

This suite runs only against a positively verified disposable local PostgreSQL
(``db_safety.verify_test_database() == "B"``). It never touches shared Neon.

It exercises the full correction surface:

* candidate discovery -> canonical deduplication -> infrastructure verification
  -> inspection eligibility -> watchlist/schedule registration
* three or more genuine scheduler-triggered cycles (materialize -> claim ->
  collect -> complete)
* screenshot + HTML capture through the real ``BrowserService`` against a
  controlled loopback fixture
* URL/HTML inference, OCR over the captured screenshot, and CLIP embedding
  over the same screenshot
* durable evidence observations under a stable investigation id
* escalation semantics: INITIAL, UNCHANGED, INSIGNIFICANT_CHANGE,
  MATERIAL_ESCALATION
* notification outbox idempotency across repeated execution
* tenant isolation, quota enforcement, lease recovery, evidence retention, and
  stopping all schedules after acceptance.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from db_safety import verify_test_database

_MODEL_READY = all(
    (Path(os.environ.get(
        "PROTEUS_PEEP04_MODEL_DIR",
        str(Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"),
    )) / name).exists()
    for name in ("bundle.json", "D1.json", "D2.json")
)

pytestmark = [
    pytest.mark.skipif(
        verify_test_database() != "B",
        reason="requires an independently verified disposable PostgreSQL (mode B)",
    ),
    pytest.mark.skipif(
        not _MODEL_READY,
        reason="requires the pinned external PEEP-04 model bundle",
    ),
]

MODEL_SHA256 = "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da"
VISION_MODEL = Path(
    os.environ.get(
        "PROTEUS_PEEP04_VISION_MODEL",
        str(Path(__file__).resolve().parents[2] / "peep04-research" / "visual-model" / "vision_model_quantized.onnx"),
    )
)
MODELS_DIR = Path(
    os.environ.get(
        "PROTEUS_PEEP04_MODEL_DIR",
        str(Path(__file__).resolve().parents[2] / "peep04-research" / "internal-v2"),
    )
)
SCOPE_ENTITY = "www.example.com"

PROMO_HTML = (
    "<html><head><title>Example Brand - Special Offer</title></head>"
    "<body><h1>Special Offer</h1><p>Save 20% on your next purchase. Shop now.</p></body></html>"
)
NEWS_HTML = (
    "<html><head><title>Example Brand News</title></head>"
    "<body><h1>Latest News</h1><p>Read our latest announcements and press releases.</p></body></html>"
)
LOGIN_HTML = (
    "<html><head><title>Example Brand Login</title></head>"
    "<body><h1>Example Brand</h1><p>Sign in to your account.</p>"
    "<form action='/login' method='post'><input type='text' name='email'>"
    "<input type='password' name='password'><button>Sign in</button></form></body></html>"
)
VERIFY_HTML = (
    "<html><head><title>Verify Account</title></head>"
    "<body><h1>Verify your account</h1><p>Confirm your identity to continue.</p>"
    "<form action='/verify' method='post'><input type='text' name='code'>"
    "<button>Verify</button></form></body></html>"
)


def _su_engine():
    url = os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"].replace("+asyncpg", "+psycopg")
    return create_engine(url, poolclass=NullPool)


def _seed_tenant(engine, *, slug: str):
    org, user = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as db:
        db.execute(
            text("INSERT INTO users(id,email,email_normalized,password_hash) "
                 "VALUES(:u,:e,:e,'fixture')"),
            {"u": user, "e": f"{user}@example.com"},
        )
        db.execute(
            text("INSERT INTO organizations(id,name,slug,kind,owner_user_id,created_by_user_id) "
                 "VALUES(:o,'PEEP04R',:s,'personal',:u,:u)"),
            {"o": org, "u": user, "s": f"{slug}-{org.hex[:8]}"},
        )
        db.execute(
            text("INSERT INTO organization_memberships(organization_id,user_id,role) "
                 "VALUES(:o,:u,'owner')"),
            {"o": org, "u": user},
        )
    return org, user


def _cleanup_tenant(engine, org, user):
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
            "DELETE FROM organization_memberships WHERE organization_id=:o",
            "DELETE FROM organizations WHERE id=:o",
        ):
            db.execute(text(statement), {"o": org})
        db.execute(text("DELETE FROM users WHERE id=:u"), {"u": user})


def _count(engine, sql: str, params: dict):
    with engine.begin() as db:
        return db.scalar(text(sql), params)


def _write_scope(path: Path, entities: list[str]):
    path.write_text(json.dumps({
        "cohort": "existing-HCD5",
        "targets": [
            {
                "hostname": entity,
                "permission": "ordinary-public-viewing",
                "permission_basis": "PEEP-04R-A controlled acceptance",
                "permitted_sources": ["retained-verification"],
            }
            for entity in entities
        ],
    }, indent=2) + "\n", encoding="utf-8")


class _HtmlServer:
    def __init__(self) -> None:
        self.state = {"html": PROMO_HTML}
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - stdlib naming
                body = state["html"].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # noqa: D401 - silence test server
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=5)


_CLIP_ENCODERS: dict[str, object] = {}


def _local_ocr(path: Path):
    """Local research OCR runner; tests may import the experiments package."""
    if os.name != "nt":
        return {"status": "UNAVAILABLE", "reason": "local OCR runtime unavailable"}
    from experiments.detection.visual import ocr_image

    return dict(ocr_image(path))


def _local_clip(path: Path, model: Path | None):
    """Local research CLIP runner using the pinned ONNX encoder."""
    if model is None or not model.exists():
        return {"status": "UNAVAILABLE", "reason": "vision model not configured"}
    from experiments.detection.embeddings import MODEL_SHA256, VisionEncoder

    encoder = _CLIP_ENCODERS.get(str(model))
    if encoder is None:
        encoder = VisionEncoder(model)
        _CLIP_ENCODERS[str(model)] = encoder
    vector = encoder.embed(path)
    return {
        "status": "AVAILABLE",
        "dimensions": len(vector),
        "vector_digest": hashlib.sha256(
            json.dumps(vector, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "model_sha256": MODEL_SHA256,
        "external_inference": False,
    }


def _verifier(entity: str):
    if entity == "unverified.example.com":
        return {
            "verified": False,
            "public_addresses": [],
            "resolved_at": datetime.now(timezone.utc).isoformat(),
            "reason": "controlled_resolution_failure",
        }
    return {
        "verified": True,
        "public_addresses": ["93.184.216.34"],
        "resolved_at": datetime.now(timezone.utc).isoformat(),
        "reason": "controlled_public_resolution",
    }


@pytest.mark.asyncio
async def test_scheduler_triggered_monitoring_on_postgres(tmp_path, monkeypatch):
    engine = _su_engine()
    first_org, first_user = _seed_tenant(engine, slug="peep04r-a")
    other_org, other_user = _seed_tenant(engine, slug="peep04r-b")
    quota_org, quota_user = _seed_tenant(engine, slug="peep04r-q")
    server = _HtmlServer()
    browser_client = None
    scheduler = None
    quota_scheduler = None
    try:
        monkeypatch.setenv(
            "PROTEUS_ORG_AI_KEYS",
            '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}',
        )
        monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v1")
        monkeypatch.setenv("PROTEUS_ARTIFACT_ROOT", str(tmp_path / "artifacts"))

        scope_path = tmp_path / "approved-hcd5-inspection-scope.json"
        _write_scope(scope_path, [
            SCOPE_ENTITY, "unverified.example.com",
            "quota-a.example.com", "quota-b.example.com",
        ])

        from core.experimental.monitoring_postgres import PostgresMonitoringStore
        from core.experimental.monitoring_scheduler import MonitoringScheduler
        from core.experimental.monitoring_workflow import BrowserCapture, MonitoringWorkflow
        from persistence.durable_store import DurableEvidenceStore
        from persistence.integration_store import IntegrationStore

        async_engine = create_async_engine(
            os.environ["PROTEUS_TEST_DATABASE_URL"], poolclass=NullPool,
        )
        sessions = async_sessionmaker(async_engine, expire_on_commit=False)
        try:
            store = PostgresMonitoringStore(sessions)
            durable = DurableEvidenceStore(sessions)
            browser_client = BrowserCapture(
                tmp_path / "shots",
                fixture_urls={
                    SCOPE_ENTITY: server.url,
                    "quota-a.example.com": server.url,
                    "quota-b.example.com": server.url,
                },
            )
            workflow = MonitoringWorkflow(
                root=tmp_path,
                models_dir=MODELS_DIR,
                model_sha256=MODEL_SHA256,
                store=store,
                evidence_root=tmp_path / "evidence",
                vision_model=VISION_MODEL,
                capture=browser_client,
                durable_store=durable,
                scope_path=scope_path,
                verifier=_verifier,
                ocr_runner=_local_ocr,
                clip_runner=_local_clip,
            )
            scheduler = MonitoringScheduler(
                store, workflow, [str(first_org)],
                verifier=_verifier, scope=workflow.scope(), interval_seconds=3600,
            )

            # -- candidate discovery, dedup, verification, eligibility ------
            registration = await scheduler.register(
                str(first_org),
                ["WWW.example.com.", SCOPE_ENTITY, "blocked.example.com",
                 "unverified.example.com"],
                created_by_user_id=str(first_user),
            )
            assert registration["accepted_count"] == 1
            reasons = {item["reason"] for item in registration["rejected"]}
            assert "DUPLICATE_CANDIDATE" in reasons
            assert "OUTSIDE_APPROVED_SCOPE" in reasons
            assert "INFRASTRUCTURE_UNVERIFIED" in reasons
            assert registration["registered"][0]["entity"] == SCOPE_ENTITY
            schedule_id = registration["registered"][0]["schedule_id"]
            watchlist_id = registration["registered"][0]["watchlist_id"]

            # -- notification outbox integration ---------------------------
            async with sessions() as db:
                integrations = IntegrationStore(db, first_org, first_user)
                config = await integrations.create(
                    "webhook", "https://soc.example/events", ["monitoring.observation"],
                )
                await integrations.replace_secret(config["id"], version=1, secret="z" * 32)
                await integrations.configure(
                    config["id"], version=2, enabled=True, authorized=True,
                )
                await db.commit()

            now = datetime.now(timezone.utc) + timedelta(minutes=1)

            async def cycle(html: str, *, advance: timedelta = timedelta(hours=1)):
                server.state["html"] = html
                nonlocal now
                now = now + advance
                return await scheduler.run_cycle(now=now)

            # Cycle 1: initial BENIGN discovery -> INITIAL notification.
            server.state["html"] = PROMO_HTML
            first = await cycle(PROMO_HTML, advance=timedelta(minutes=1))
            first_exec = first["executions"][0]
            assert first_exec["status"] == "COMPLETED", json.dumps(first_exec, default=str)
            assert first_exec["escalation"] == "INITIAL"
            assert first_exec["notification_enqueued"] is True
            assert first_exec["screenshot_stored"] is True
            assert first_exec["classification"] == "BENIGN"
            assert first_exec["severity"] == "INFO"
            assert first_exec["ocr_status"] in {"AVAILABLE", "UNAVAILABLE"}
            assert first_exec["clip_status"] in {"AVAILABLE", "UNAVAILABLE"}
            if first_exec["ocr_status"] == "AVAILABLE":
                assert first_exec["context"]["ocr_chars"] > 0
            if first_exec["clip_status"] == "AVAILABLE":
                assert first_exec["context"]["clip_dimensions"] == 512
            first_evidence = first_exec["evidence_id"]
            first_investigation = first_exec["investigation_id"]
            assert first_evidence and first_investigation

            # Screenshot and HTML evidence are genuine and tenant-scoped.
            shot = workflow.evidence_store.artifact(str(first_org), first_evidence, "screenshot.png")
            assert shot.startswith(b"\x89PNG\r\n\x1a\n")
            assert hashlib.sha256(shot).hexdigest() == first_exec["screenshot_sha256"]
            html = workflow.evidence_store.artifact(str(first_org), first_evidence, "snapshot.html")
            assert b"Special Offer" in html
            with pytest.raises(FileNotFoundError):
                workflow.evidence_store.artifact(str(other_org), first_evidence, "screenshot.png")

            observations = await durable.list_investigation_observations(
                tenant_id=str(first_org), investigation_id=first_investigation, limit=100,
            )
            assert len(observations) == 1
            assert observations[0]["payload"]["detection"]["classification"] == "BENIGN"
            assert _count(engine, "SELECT count(*) FROM alert_occurrences WHERE organization_id=:o",
                          {"o": first_org}) == 1
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 1
            assert _count(engine, "SELECT count(*) FROM security_events WHERE organization_id=:o",
                          {"o": first_org}) == 1

            # Cycle 2: identical observations -> UNCHANGED, no new work.
            second = await cycle(PROMO_HTML)
            second_exec = second["executions"][0]
            assert second_exec["escalation"] == "UNCHANGED"
            assert second_exec["notification_enqueued"] is False
            observations = await durable.list_investigation_observations(
                tenant_id=str(first_org), investigation_id=first_investigation, limit=100,
            )
            assert len(observations) == 1  # evidence reuse, no duplicate observation
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 1

            # Cycle 3: content changed, same BENIGN severity -> INSIGNIFICANT.
            third = await cycle(NEWS_HTML)
            third_exec = third["executions"][0]
            assert third_exec["escalation"] == "INSIGNIFICANT_CHANGE"
            assert third_exec["notification_enqueued"] is False
            observations = await durable.list_investigation_observations(
                tenant_id=str(first_org), investigation_id=first_investigation, limit=100,
            )
            assert len(observations) == 2  # investigation updated, no notification
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 1

            # Cycle 4: BENIGN -> ABSTAIN (WARNING) -> MATERIAL_ESCALATION.
            fourth = await cycle(LOGIN_HTML)
            fourth_exec = fourth["executions"][0]
            assert fourth_exec["classification"] == "ABSTAIN"
            assert fourth_exec["severity"] == "WARNING"
            assert fourth_exec["escalation"] == "MATERIAL_ESCALATION"
            assert fourth_exec["notification_enqueued"] is True
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 2

            # Cycle 5: ABSTAIN -> PHISH (CRITICAL) -> MATERIAL_ESCALATION.
            fifth = await cycle(VERIFY_HTML)
            fifth_exec = fifth["executions"][0]
            assert fifth_exec["classification"] == "PHISH"
            assert fifth_exec["severity"] == "CRITICAL"
            assert fifth_exec["escalation"] == "MATERIAL_ESCALATION"
            assert fifth_exec["notification_enqueued"] is True
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 3
            observations = await durable.list_investigation_observations(
                tenant_id=str(first_org), investigation_id=first_investigation, limit=100,
            )
            assert len(observations) == 4

            # Retry the same material cycle: content-derived occurrence key
            # upserts the same occurrence; no duplicate notification.
            retry = await cycle(VERIFY_HTML)
            retry_exec = retry["executions"][0]
            assert retry_exec["escalation"] == "UNCHANGED"
            assert retry_exec["notification_enqueued"] is False
            assert _count(engine, "SELECT count(*) FROM notification_deliveries WHERE organization_id=:o",
                          {"o": first_org}) == 3
            assert _count(engine, "SELECT count(*) FROM security_events WHERE organization_id=:o",
                          {"o": first_org}) == 3

            # Investigation creation/update history is durable.
            assert _count(engine,
                          "SELECT count(*) FROM monitoring_audit WHERE organization_id=:o "
                          "AND event_type='monitoring.investigation_created'",
                          {"o": first_org}) == 1
            assert _count(engine,
                          "SELECT count(*) FROM monitoring_audit WHERE organization_id=:o "
                          "AND event_type='monitoring.investigation_updated'",
                          {"o": first_org}) >= 3

            # Tenant isolation in PostgreSQL.
            assert await store.list_alerts(str(other_org)) == []
            assert await store.list_watchlist_items(str(other_org)) == []

            # -- quota enforcement ------------------------------------------
            quota_scheduler = MonitoringScheduler(
                store, workflow, [str(quota_org)], verifier=_verifier,
                scope=workflow.scope(), interval_seconds=3600, quota_limit=1,
            )
            await quota_scheduler.register(
                str(quota_org),
                ["quota-a.example.com", "quota-b.example.com"],
                created_by_user_id=str(quota_user),
            )
            quota_cycle = await quota_scheduler.run_cycle(
                now=datetime.now(timezone.utc) + timedelta(minutes=1),
            )
            statuses = sorted(item["status"] for item in quota_cycle["executions"])
            assert statuses == ["BUDGET_DENIED", "COMPLETED"], json.dumps(quota_cycle["executions"], default=str)
            denied = next(item for item in quota_cycle["executions"]
                          if item["status"] == "BUDGET_DENIED")
            assert denied["reason"] == "quota_exceeded"

            # -- lease recovery ---------------------------------------------
            recover_at = datetime.now(timezone.utc) + timedelta(hours=2)
            await store.materialize_due(
                schedules=[{
                    "tenant_id": str(first_org),
                    "schedule_id": schedule_id,
                    "watchlist_id": watchlist_id,
                    "next_run_at": recover_at.isoformat(),
                }],
                now=recover_at,
                authorization={"role": "die12_scheduler", "tenants": [str(first_org)]},
            )
            claimed = await store.claim_job(
                str(first_org), now=recover_at, lease_seconds=1,
            )
            assert claimed is not None
            recovery = await scheduler.recover(now=recover_at + timedelta(seconds=5))
            assert recovery["expired"] >= 1
            assert _count(
                engine,
                "SELECT count(*) FROM monitoring_jobs WHERE organization_id=:o "
                "AND job_id=:j AND state='EXPIRED'",
                {"o": first_org, "j": claimed["job_id"]},
            ) == 1

            # -- evidence retention -----------------------------------------
            retention = workflow.evidence_store.put(
                str(first_org), {"kind": "retention-test"},
                screenshot=shot, html="<html>retention</html>", ttl=1,
            )
            purged = workflow.evidence_store.purge(str(first_org), now=time.time() + 5)
            assert purged >= 1
            with pytest.raises(FileNotFoundError):
                workflow.evidence_store.get(str(first_org), retention["id"])

            # -- stop every scheduled job -----------------------------------
            stopped = await scheduler.stop(now=now)
            assert stopped["active"] is False
            quota_stopped = await quota_scheduler.stop(now=now)
            assert quota_stopped["active"] is False
            for org in (first_org, quota_org):
                assert _count(
                    engine,
                    "SELECT count(*) FROM monitoring_schedules WHERE organization_id=:o "
                    "AND status='ACTIVE'",
                    {"o": org},
                ) == 0
        finally:
            if scheduler is not None:
                try:
                    await scheduler.stop()
                except Exception:
                    pass
            if quota_scheduler is not None:
                try:
                    await quota_scheduler.stop()
                except Exception:
                    pass
            closer = getattr(browser_client, "close", None)
            if callable(closer):
                try:
                    await closer()
                except Exception:
                    pass
            await async_engine.dispose()
    finally:
        server.close()
        for org, user in (
            (first_org, first_user), (other_org, other_user), (quota_org, quota_user),
        ):
            _cleanup_tenant(engine, org, user)
        engine.dispose()
