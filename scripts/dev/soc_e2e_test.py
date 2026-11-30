"""Autonomous end-to-end SOC delivery test.

Creates a real monitoring event from persisted evidence, delivers it through
the PROTEUS worker to a local HTTPS receiver, and verifies the signature.
No external network access. No live AI. No paid service.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import httpx

SECRET = "die15-autonomous-test-secret-32bytes!!"
ORG_UUID = None
ACTOR_UUID = None
TEST_EMAIL = None
RECEIVER_PORT = 9443
RECEIVER_HOST = "soc.example"
RECEIVER_LOG = ROOT / "soc_receiver_output.jsonl"
BACKEND_URL = "http://127.0.0.1:18177"


def setup_env():
    os.environ["PROTEUS_DATABASE_URL"] = "postgresql+asyncpg://proteus_app:ci-app-password@127.0.0.1:55434/proteus"
    os.environ["PROTEUS_TEST_DATABASE_URL"] = os.environ["PROTEUS_DATABASE_URL"]
    os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"] = "postgresql+asyncpg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus"
    os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"] = "postgresql+asyncpg://postgres:ci-superuser-password@127.0.0.1:55434/proteus"
    os.environ["PROTEUS_TEST_DB_MARKER"] = "die07b-disposable-marker"
    os.environ["PROTEUS_TEST_DB_AUTHORIZATION"] = "disposable-postgresql-authorized"
    os.environ["PROTEUS_TEST_DB_SSLMODE"] = "disable"
    os.environ["PROTEUS_ORG_AI_KEYS"] = '{"v1":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}'
    os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "v1"
    os.environ["PROTEUS_ALLOWED_ORIGINS"] = "http://127.0.0.1:18177"
    os.environ["PROTEUS_COOKIE_SECURE"] = "false"
    os.environ["PROTEUS_ENV"] = "development"
    os.environ["PROTEUS_RATE_LIMIT_SECRET"] = "test-rate-limit-secret"
    os.environ["PROTEUS_DOMAIN_VERIFICATION_KEY"] = "phase-b-test-key-not-for-production"
    os.environ["PYTHONPATH"] = str(ROOT)


async def create_fixtures():
    global ORG_UUID, ACTOR_UUID
    import asyncio
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
    from auth.service import create_user
    from tenancy.service import create_shared_organization
    from db.models import User
    from tenancy.db_context import set_user_context, set_organization_context
    from sqlalchemy import text

    engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"])
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with sessions() as db:
        global TEST_EMAIL
        TEST_EMAIL = f"soc-e2e-{uuid.uuid4().hex[:8]}@example.com"
        user = await create_user(db, email=TEST_EMAIL, password="correct horse battery staple")
        await db.commit()
        ACTOR_UUID = user.id
        await set_user_context(db, user.id)
        user_obj = await db.get(User, user.id)
        org = await create_shared_organization(db, creator=user_obj, name="SOC E2E Test", slug=None)
        await db.commit()
        ORG_UUID = org.id
        print(f"Created user {ACTOR_UUID} and org {ORG_UUID}")
    await engine.dispose()


def login():
    # Email stored during fixture creation; read from a global
    r = httpx.post(f"{BACKEND_URL}/api/auth/login", json={
        "email": TEST_EMAIL, "password": "correct horse battery staple"
    }, headers={"Origin": "http://127.0.0.1:18177"}, timeout=10)
    r.raise_for_status()
    csrf = r.cookies.get("proteus_csrf") or ""
    session = r.cookies.get("proteus_session") or ""
    return csrf, session


def api_call(method, path, csrf, session, body=None, params=None):
    cookies = {"proteus_session": session, "proteus_csrf": csrf}
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": str(ORG_UUID),
               "Origin": "http://127.0.0.1:18177"}
    r = httpx.request(method, f"{BACKEND_URL}{path}", cookies=cookies, headers=headers,
                      json=body, params=params, timeout=10)
    return r


def configure_integration(csrf, session):
    # Create integration
    r = api_call("POST", f"/api/organizations/{ORG_UUID}/integrations", csrf, session, {
        "kind": "webhook", "destination": "https://soc.example/events",
        "event_types": ["monitoring.observation"]
    })
    print(f"Create integration: {r.status_code} {r.text[:200]}")
    r.raise_for_status()
    item = r.json()
    integ_id = item["id"]
    version = item["version"]

    # Replace secret
    r = api_call("POST", f"/api/organizations/{ORG_UUID}/integrations/{integ_id}/credential",
                 csrf, session, {"version": version, "secret": SECRET})
    print(f"Replace secret: {r.status_code}")
    r.raise_for_status()

    # Re-read to get current version
    r = api_call("GET", f"/api/organizations/{ORG_UUID}/integrations", csrf, session)
    r.raise_for_status()
    version = r.json()["items"][0]["version"]

    # Configure (enable + authorize)
    r = api_call("PATCH", f"/api/organizations/{ORG_UUID}/integrations/{integ_id}",
                 csrf, session, {"version": version, "enabled": True, "authorized": True})
    print(f"Configure: {r.status_code} {r.text[:200]}")
    r.raise_for_status()
    return integ_id


def create_monitoring_event():
    """Insert a scan + evidence observation + alert condition + occurrence directly."""
    import asyncio
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
    from sqlalchemy import text

    async def _run():
        engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"])
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        digest = "a" * 64
        scan_id = uuid.uuid4()
        from tenancy.db_context import set_organization_context, set_user_context
        async with sessions() as db:
            await set_user_context(db, ACTOR_UUID)
            await set_organization_context(db, ORG_UUID)
            await db.execute(text(
                "INSERT INTO scans(id,organization_id,created_by_user_id,brand,status,"
                "scan_pass,online_enrich,inspect_websites) VALUES(:s,:o,:u,'example.com','completed',1,false,false)"),
                {"s": scan_id, "o": ORG_UUID, "u": ACTOR_UUID})
            await db.execute(text("""
                INSERT INTO evidence_observations(organization_id,investigation_id,canonical_entity,
                scope,observation_type,source,source_record_id,content_fingerprint,
                source_observed_at,collected_at,identity_digest,provenance,schema_version,
                transformation_version,algorithm_version,reference_version,payload)
                VALUES(:o,:s,'example.com','domain','DNS','first_party','controlled',
                :digest,now(),now(),:digest,'{"permission":"ALLOWED"}','v1','v1','v1','v1',
                '{"a_record":"192.0.2.1","label":"SOC_E2E_TEST"}')
            """), {"o": ORG_UUID, "s": scan_id, "digest": digest})
            await db.commit()
        # Use MonitoringStore
        from persistence.monitoring_store import MonitoringStore
        monitoring = MonitoringStore(sessions)
        condition = await monitoring.upsert_alert_condition(ORG_UUID, rule={"soc_e2e": True})
        occurrence = await monitoring.record_alert_occurrence(
            ORG_UUID, condition_id=condition["condition_id"], entity="example.com",
            occurrence_key=digest, observation_digest=digest)
        print(f"Created occurrence {occurrence['occurrence_id']}")
        await engine.dispose()
        return occurrence["occurrence_id"]

    return asyncio.run(_run())


def run_worker(receiver_port):
    import socket, ssl
    from unittest.mock import patch
    from core.integrations import transport, worker
    from core.integrations.worker import run_once
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

    # Pin soc.example to our local receiver (same as test fixture)
    original_connect = socket.create_connection
    original_context = ssl.create_default_context

    def connect(address, *args, **kwargs):
        assert address == ("93.184.216.34", 443), f"unexpected: {address}"
        return original_connect(("127.0.0.1", receiver_port), *args, **kwargs)

    def resolve(host):
        assert host == "soc.example"
        return [(2, "93.184.216.34", "93.184.216.34")]

    # Generate cert for verification
    import tempfile
    cert_dir = Path(tempfile.gettempdir()) / "proteus-soc"
    cert_path = cert_dir / "soc.example.crt"

    def ctx_factory(cafile=None):
        ctx = original_context(cafile=str(cert_path))
        return ctx

    engine = create_async_engine(os.environ["PROTEUS_DATABASE_URL"])
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    import core.discovery.secure_http as _sh

    cert_dir = Path(tempfile.gettempdir()) / "proteus-soc"
    cert_path = cert_dir / "soc.example.crt"
    os.environ["SSL_CERT_FILE"] = str(cert_path)

    _orig_va = transport.validated_addresses
    _orig_cc = socket.create_connection
    _orig_dc = ssl.create_default_context
    transport.validated_addresses = resolve
    socket.create_connection = connect
    def _ctx_factory(*a, **k):
        ctx = _orig_dc(cafile=str(cert_path))
        return ctx
    ssl.create_default_context = _ctx_factory
    result = asyncio.run(run_once(sessions, ORG_UUID, ACTOR_UUID))
    transport.validated_addresses = _orig_va
    socket.create_connection = _orig_cc
    ssl.create_default_context = _orig_dc
    asyncio.run(engine.dispose())
    print(f"Worker result: {result}")
    return result


def check_receiver():
    if not RECEIVER_LOG.exists():
        print("No receiver log found")
        return False
    lines = RECEIVER_LOG.read_text().strip().splitlines()
    print(f"Receiver received {len(lines)} event(s)")
    for line in lines:
        rec = json.loads(line)
        print(f"  event_id={rec.get('event_id')} verified={rec.get('verified_signature')} "
              f"bytes={rec.get('body_bytes')} entities={rec.get('canonical_entities')}")
    return len(lines) > 0 and json.loads(lines[-1]).get("verified_signature")


def main():
    setup_env()
    # Clear old receiver log
    if RECEIVER_LOG.exists():
        RECEIVER_LOG.unlink()

    # Start receiver in background
    print("Starting SOC receiver...")
    receiver_proc = subprocess.Popen(
        [sys.executable, str(ROOT / "scripts" / "dev" / "soc_receiver.py"),
         "--port", str(RECEIVER_PORT), "--host", RECEIVER_HOST,
         "--secret", SECRET, "--log", str(RECEIVER_LOG)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ}
    )
    time.sleep(2)

    # Start backend in background
    print("Starting PROTEUS backend...")
    backend_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "18177"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=str(ROOT), env={**os.environ}
    )
    time.sleep(10)
    err = backend_proc.stderr.read(4096) if backend_proc.poll() is not None else ""
    if backend_proc.poll() is not None:
        print(f"Backend exited early: {err}")
        raise SystemExit("Backend failed to start")

    try:
        asyncio.run(create_fixtures())
        csrf, session = login()
        print(f"Logged in, CSRF={csrf[:8]}...")

        integ_id = configure_integration(csrf, session)
        print(f"Integration configured: {integ_id}")

        occurrence_id = create_monitoring_event()
        print(f"Monitoring event created: {occurrence_id}")

        # Check delivery history before worker
        r = api_call("GET", f"/api/organizations/{ORG_UUID}/deliveries", csrf, session)
        print(f"Deliveries before worker: {r.status_code} {r.text[:200]}")

        # Run worker
        print("Running worker...")
        run_worker(RECEIVER_PORT)

        # Check delivery history after worker
        r = api_call("GET", f"/api/organizations/{ORG_UUID}/deliveries", csrf, session)
        print(f"Deliveries after worker: {r.status_code}")
        if r.status_code == 200:
            for d in r.json().get("items", []):
                print(f"  {d['id']} state={d['state']} attempts={d['attempt']} code={d['last_code']}")

        # Check receiver
        time.sleep(1)
        success = check_receiver()
        print(f"\n{'='*60}")
        print(f"SOC E2E TEST: {'PASS' if success else 'FAIL'}")
        print(f"{'='*60}")

    finally:
        backend_proc.terminate()
        receiver_proc.terminate()
        backend_proc.wait(timeout=10)
        receiver_proc.wait(timeout=10)
        print("Servers stopped.")


if __name__ == "__main__":
    main()
