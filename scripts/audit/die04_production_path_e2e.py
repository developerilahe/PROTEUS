"""DIE-04 controlled production-path integration (real FastAPI + DB + browser)."""
from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
import http.cookiejar
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

import sys

ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main")
sys.path.insert(0, str(ROOT))
from auth.service import create_user  # noqa: E402
from tenancy.service import create_shared_organization  # noqa: E402
from tenancy.db_context import set_user_context  # noqa: E402

BASE = "http://127.0.0.1:8023"
DB_URL = os.environ["PROTEUS_DATABASE_URL"]
PASSWORD = "CorrectHorseBattery9!"
EMAIL_A = "die04-owner@example.com"
EMAIL_B = "die04-foreign@example.com"


async def seed() -> tuple[str, str]:
    from db.config import DatabaseSettings
    from db.engine import DatabaseManager
    manager = DatabaseManager(DatabaseSettings.from_env())
    await manager.startup()
    async with manager.session() as db:
        from db.models import User
        user_a = (await db.execute(select(User).where(User.email == EMAIL_A))).scalar_one_or_none()
        if user_a is None:
            user_a = await create_user(db, email=EMAIL_A, password=PASSWORD, display_name="DIE04 Owner")
            await db.flush()
        user_b = (await db.execute(select(User).where(User.email == EMAIL_B))).scalar_one_or_none()
        if user_b is None:
            user_b = await create_user(db, email=EMAIL_B, password=PASSWORD, display_name="Foreign")
            await db.flush()
        from db.models import Organization
        org_a = (await db.execute(select(Organization).where(Organization.name == "DIE04 Org"))).scalar_one_or_none()
        if org_a is None:
            await set_user_context(db, user_a.id)
            org_a = await create_shared_organization(db, creator=user_a, name="DIE04 Org", slug=None)
        org_b = (await db.execute(select(Organization).where(Organization.name == "Foreign Org"))).scalar_one_or_none()
        if org_b is None:
            await set_user_context(db, user_b.id)
            org_b = await create_shared_organization(db, creator=user_b, name="Foreign Org", slug=None)
        await db.commit()
        result = str(org_a.id), str(org_b.id)
    await manager.shutdown()
    return result


_COOKIE_JAR = http.cookiejar.CookieJar()
_OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(_COOKIE_JAR))


def request(method: str, path: str, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:3022", **(headers or {})},
    )
    try:
        with _OPENER.open(req, timeout=30) as response:
            raw = response.read()
            if not raw:
                return response.status, None
            content_type = response.headers.get("Content-Type", "")
            if "json" in content_type:
                return response.status, json.loads(raw)
            return response.status, {"_binary": raw, "content_type": content_type}
    except urllib.error.HTTPError as exc:
        return exc.code, None


def main() -> None:
    org_a, org_b = asyncio.run(seed())
    print(f"seeded org_a={org_a} org_b={org_b}")

    status, body = request("POST", "/api/auth/login", {"email": EMAIL_A, "password": PASSWORD})
    assert status == 200, (status, body)
    csrf = body["csrf_token"]
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": org_a}

    status, body = request(
        "POST", "/api/scan",
        {"brand": "acmecorp.com", "scan_pass": 1, "online_enrich": False, "inspect_websites": True},
        headers,
    )
    assert status == 202 or status == 200, (status, body)
    scan_id = body["scan_id"]
    print(f"scan={scan_id}")

    deadline = time.time() + 180
    i_debug = 0
    while time.time() < deadline:
        status, progress = request("GET", f"/api/scan/{scan_id}/status", headers=headers)
        assert status == 200, (status, progress)
        if progress.get("status") not in ("queued", "running", "pending", "PENDING", "RUNNING", "QUEUED"):
            break
        if i_debug == 0:
            print("first_status_payload", json.dumps(progress)[:300])
            i_debug = 1
        time.sleep(1)
    else:
        raise RuntimeError("scan did not complete")

    status, results = request("GET", f"/api/scan/{scan_id}/results", headers=headers)
    assert status == 200, (status, results)
    findings = results.get("findings", [])
    obs = [o for f in findings for o in (f.get("evidence_observations") or [])]
    inspected = [f for f in findings if f.get("inspection")]
    print(f"findings={len(findings)} observations={len(obs)} inspected={len(inspected)}")
    assert findings, "no findings persisted"
    # Offline fixture scans intentionally carry no live provider observations
    # (DIE-03 synthetic containment); evidence adapter fidelity is validated by
    # B4 with controlled observations instead.
    assert inspected, "no website inspection evidence reached findings"
    sample = inspected[0]
    print("inspected_domain", sample["candidate"]["domain"])
    if obs:
        print("evidence_sample_keys", sorted(obs[0].keys())[:30])
    if obs:
        assert obs[0].get("status") is not None
        assert obs[0].get("polarity") is not None

    # Screenshot retrieval with the shared browser service.
    shots = sample.get("inspection", {}).get("screenshots") or {}
    print("screenshots_raw", json.dumps(shots)[:300])
    if shots:
        ref = next(iter(shots.values()))
        if isinstance(ref, dict):
            ref = ref.get("path") or ref.get("reference_id") or ref.get("reference")
        status, shot = request("GET", f"/api/screenshot/{scan_id}/{ref}", headers=headers)
        print(f"screenshot_status={status} bytes={len(shot.get('_binary', b'')) if isinstance(shot, dict) else 0}")
        assert status == 200, status
        assert shot and shot.get("_binary", b"")[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"

    # Foreign tenant denial (fresh session).
    _COOKIE_JAR.clear()
    status, foreign_body = request("POST", "/api/auth/login", {"email": EMAIL_B, "password": PASSWORD})
    assert status == 200
    foreign = {"X-CSRF-Token": foreign_body["csrf_token"], "X-Organization-Id": org_b}
    status, _ = request("GET", f"/api/scan/{scan_id}/results", headers=foreign)
    print(f"foreign_results_status={status}")
    assert status in (403, 404), status
    print("PRODUCTION_PATH_E2E=PASS")


if __name__ == "__main__":
    main()
