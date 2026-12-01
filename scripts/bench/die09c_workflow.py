#!/usr/bin/env python3
"""DIE-09C real-restart / historical-browser workflow helper.

Only controlled local fixtures and a db_safety-verified disposable loopback
PostgreSQL are used. No live provider, Neon endpoint or deployment is contacted.
This module owns no production code: it is imported by the DIE-09C test only.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BENCH_DIR = ROOT / "scripts" / "bench"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die09c-real-restart-browser-v1"
RUN_ID = uuid.uuid4().hex[:12]
PASSWORD = "correct horse battery staple"
BRAND = "acmecorp"
FIXTURE_DOMAIN = "acmecorp-login.com"
NODE_BIN = Path(r"C:\Program Files\nodejs\node.exe")
VITE_BIN = ROOT / "node_modules" / "vite" / "bin" / "vite.js"
TEMP_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode")
DEFAULT_DB = {
    "DIE09_MIGRATION_DATABASE_URL": "postgresql+psycopg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus",
    "DIE09_SUPERUSER_DATABASE_URL": "postgresql+psycopg://postgres:ci-superuser-password@127.0.0.1:55434/proteus",
    "DIE09_APP_DATABASE_URL": "postgresql+psycopg://proteus_app:ci-app-password@127.0.0.1:55434/proteus",
}
OUTPUTS = ("die09c_restart.json", "die09c_browser_e2e.json", "die09c_storage.json")


# ---------------------------------------------------------------------------
# Static seam discovery (imported defensively; parallel seams may be absent)
# ---------------------------------------------------------------------------

def seams() -> dict[str, Any]:
    found: dict[str, Any] = {}
    candidates = {
        "core.artifacts.storage": ("FilesystemArtifactStorage", "artifact_id_for", "sha256_hex"),
        "core.temporal.engine": ("ChangeEngine",),
        "persistence.durable_store": ("DurableEvidenceStore",),
    }
    for name, symbols in candidates.items():
        try:
            module = importlib.import_module(name)
            missing = [symbol for symbol in symbols if getattr(module, symbol, None) is None]
            found[name] = {
                "available": not missing,
                "reason": "" if not missing else "missing symbols: " + ", ".join(missing),
            }
        except Exception as exc:  # noqa: BLE001 - authored in parallel
            found[name] = {
                "available": False,
                "reason": f"{type(exc).__name__}: {str(exc)[:240]}",
            }
    try:
        from scripts.bench.die09_benchmark import discover_seams  # type: ignore
        found["die09_benchmark"] = {"available": True, "reason": "",
                                    "detail": discover_seams()}
    except Exception as exc:  # noqa: BLE001
        found["die09_benchmark"] = {"available": False,
                                    "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
    return found


def urls() -> tuple[str, str, str]:
    return tuple(os.environ.get(key, "").strip() or value
                 for key, value in DEFAULT_DB.items())  # type: ignore[return-value]


def verify_db() -> dict[str, Any] | None:
    migration, _, _ = urls()
    if not migration:
        return None
    try:
        from scripts.bench.die09_benchmark import verify_disposable  # type: ignore
        return verify_disposable(migration, "proteus_owner")
    except Exception:  # noqa: BLE001
        return None


def server_env(frontend_url: str, artifact_root: Path, api_url: str = "") -> dict[str, str]:
    migration, _, app_url = urls()
    env = os.environ.copy()
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PROTEUS_ENV": "test",
        "PROTEUS_MAILER": "unconfigured",
        "PROTEUS_DATABASE_URL": app_url.replace("postgresql+psycopg://", "postgresql+asyncpg://"),
        "PROTEUS_MIGRATION_DATABASE_URL": migration.replace(
            "postgresql+psycopg://", "postgresql+asyncpg://"),
        "PROTEUS_DB_SSLMODE": "disable",
        "PROTEUS_TEST_DB_SSLMODE": "disable",
        "PROTEUS_ALLOWED_ORIGINS": ",".join(
            item for item in (api_url, frontend_url) if item),
        "PROTEUS_PUBLIC_BASE_URL": frontend_url,
        "PROTEUS_RATE_LIMIT_SECRET": f"die09c-{RUN_ID}-rate",
        "PROTEUS_DOMAIN_VERIFICATION_KEY": f"die09c-{RUN_ID}-verify",
        "PROTEUS_COOKIE_SECURE": "false",
        "PROTEUS_ARTIFACT_ROOT": str(artifact_root),
        "PROTEUS_VISUAL_SCREENSHOT_HASH": "1",
        "PROTEUS_VISUAL_STRUCTURAL_SIMILARITY": "1",
        "PROTEUS_VISUAL_LOGO": "1",
        "PROTEUS_VISUAL_FAVICON": "1",
        "PROTEUS_VISUAL_OCR": "1",
        "PROTEUS_VISUAL_DOM_COMPARISON": "1",
        "PROTEUS_VISUAL_BEHAVIORAL_ANALYSIS": "1",
    })
    return env


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def wait_http(url: str, timeout: float = 90.0, proc: Any = None) -> None:
    import urllib.request
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"backend process exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                if response.status < 500:
                    return
        except Exception as exc:  # noqa: BLE001 - readiness polling
            last = type(exc).__name__
        time.sleep(0.3)
    raise RuntimeError(f"server {url} not ready: {last}")


def start_backend(env: dict[str, str], port: int, python: str) -> subprocess.Popen:
    cmd = [python, "-m", "uvicorn", "app:app", "--host", "127.0.0.1",
           "--port", str(port), "--log-level", "warning", "--no-access-log"]
    proc = subprocess.Popen(
        cmd, cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    # Drain continuously: an unread pipe filled by a traceback can block the
    # uvicorn event loop and make every endpoint appear to time out.
    import threading as _threading

    proc._die12_output = []  # type: ignore[attr-defined]

    def _drain() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            buffer = getattr(proc, "_die12_output", None)
            if isinstance(buffer, list):
                buffer.append(line)
                if len(buffer) > 500:
                    del buffer[:-200]

    _threading.Thread(target=_drain, name="die12-backend-drain", daemon=True).start()
    try:
        wait_http(f"http://127.0.0.1:{port}/health/live", proc=proc)
    except Exception as exc:  # noqa: BLE001
        tail = ""
        stop_backend(proc)
        try:
            tail = "".join(getattr(proc, "_die12_output", []) or [])[-2500:]
        except Exception:  # noqa: BLE001
            pass
        raise RuntimeError(f"backend not ready: {exc}; output tail: {tail}") from exc
    return proc


def stop_backend(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=15)
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass


def run_async(coro: Any) -> Any:
    import asyncio
    import selectors
    return asyncio.run(
        coro, loop_factory=lambda: asyncio.SelectorEventLoop(selectors.SelectSelector())
    )


async def _bootstrap(email: str) -> None:
    from auth.service import create_user
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    _, _, app_url = urls()
    engine = create_async_engine(app_url.replace("postgresql+psycopg://", "postgresql+asyncpg://"))
    try:
        async with AsyncSession(engine) as db:
            await create_user(db, email=email, password=PASSWORD)
            await db.commit()
    finally:
        await engine.dispose()


def bootstrap(email: str) -> None:
    run_async(_bootstrap(email))


def client(base: str) -> Any:
    import requests
    session = requests.Session()
    session.headers.update({"Origin": base})
    return session


def login(session: Any, base: str, email: str) -> str:
    response = session.post(base + "/api/auth/login",
                            json={"email": email, "password": PASSWORD}, timeout=30)
    assert response.status_code == 200, response.text[:300]
    session.headers.update({"X-CSRF-Token": response.json()["csrf_token"]})
    orgs = session.get(base + "/api/organizations", timeout=30)
    assert orgs.status_code == 200, orgs.text[:300]
    payload = orgs.json()
    items = payload["organizations"] if isinstance(payload, dict) else payload
    org = next(item for item in items if item["kind"] == "personal")
    session.headers.update({"X-Organization-Id": org["id"]})
    return str(org["id"])


def canonical(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Controlled fixtures (local files only, never transmitted off loopback)
# ---------------------------------------------------------------------------

def fixture_html(version: int, inert_login: bool) -> str:
    accent = "#1f5fbf" if version == 1 else "#b23a48"
    title = f"DIE09C controlled fixture v{version}"
    heading = "Northwind Trust" if version == 1 else "Northwind Trust (changed)"
    icon_href = "/favicon_v1.ico" if version == 1 else "/favicon_v2.ico"
    form = ""
    if inert_login:
        form = (
            '<form id="inert-login" action="javascript:void(0)" method="post">'
            '<input type="email" name="email" autocomplete="off">'
            '<input type="password" name="password" autocomplete="off">'
            '<button type="submit">Sign in</button></form>'
        )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{title}</title><link rel='icon' href='{icon_href}'>"
        f"<style>body{{background:#f5f7fb;color:#1f2937;font-family:sans-serif}}"
        f".brand{{color:{accent};font-size:32px}}.panel{{border:2px solid {accent};"
        "padding:18px;margin:20px;width:70%}}</style></head><body>"
        f"<div class='brand'>{heading}</div><div class='panel' data-version='{version}'>"
        f"Controlled local fixture version {version}."
        f"{form}</div></body></html>"
    )


def favicon_bytes(version: int) -> bytes:
    # Deterministic distinct byte strings; valid enough as a fetchable resource.
    tag = f"die09c-favicon-v{version}".encode()
    return b"\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x20\x00" + tag.ljust(48, b"\x00")


def reference_png(version: int, kind: str) -> bytes:
    """A valid, locally drawn PNG used only as a reference asset."""
    import io
    from PIL import Image, ImageDraw
    colors = {(1, "screenshot"): (31, 95, 191), (2, "screenshot"): (178, 58, 72),
              (1, "logo"): (17, 24, 39), (2, "logo"): (55, 65, 81),
              (1, "favicon"): (200, 150, 50), (2, "favicon"): (90, 160, 90)}
    image = Image.new("RGB", (64, 64), colors[(version, kind)])
    draw = ImageDraw.Draw(image)
    draw.rectangle((8, 8, 56, 56), outline=(255, 255, 255), width=3)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def write_fixtures(directory: Path, v1_login: bool = False) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "v1.html").write_text(fixture_html(1, v1_login), encoding="utf-8")
    (directory / "v2.html").write_text(fixture_html(2, True), encoding="utf-8")
    for version in (1, 2):
        (directory / f"favicon_v{version}.ico").write_bytes(favicon_bytes(version))
    return {
        "v1_html_sha256": hashlib.sha256((directory / "v1.html").read_bytes()).hexdigest(),
        "v2_html_sha256": hashlib.sha256((directory / "v2.html").read_bytes()).hexdigest(),
        "v1_favicon_sha256": hashlib.sha256(favicon_bytes(1)).hexdigest(),
        "v2_favicon_sha256": hashlib.sha256(favicon_bytes(2)).hexdigest(),
        "v1_logo_sha256": hashlib.sha256(favicon_bytes(1) + b"logo").hexdigest(),
        "v2_logo_sha256": hashlib.sha256(favicon_bytes(2) + b"logo").hexdigest(),
    }


def write_inspection_fixture(path: Path, fixture_url: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({FIXTURE_DOMAIN: fixture_url}), encoding="utf-8")


def dns_fixture(version: int) -> dict[str, Any]:
    records = ["198.51.100.10", "198.51.100.11"] if version == 1 else [
        "198.51.100.10", "198.51.100.12", "198.51.100.13"]
    return {
        "domains": {
            FIXTURE_DOMAIN: {
                "a_records": records,
                "ns_records": [f"ns{version}.controlled.example"],
                "registrar": f"Controlled Registrar v{version}",
                "created_days_ago": 30 + version,
                "asn": f"AS{64500 + version}",
                "asn_org": "Controlled Network",
                "country": "US",
                "tls_issuer": f"Controlled CA v{version}",
            }
        }
    }


def write_dns_fixture(path: Path, version: int) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = dns_fixture(version)
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def sitecustomize_source(dns_path: Path) -> str:
    """Transport control: make the offline DNS/RDAP/TLS fixture reloadable."""
    return (
        "import importlib.abc, importlib.machinery, os\n"
        "class _Finder(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname != 'core.resolver':\n"
        "            return None\n"
        "        spec = importlib.machinery.PathFinder.find_spec(fullname, path)\n"
        "        if spec is None or spec.loader is None:\n"
        "            return None\n"
        "        original = spec.loader.exec_module\n"
        "        def patched(module):\n"
        "            original(module)\n"
        "            path = os.environ.get('DIE09C_DNS_FIXTURE', '')\n"
        "            if not path:\n"
        "                return\n"
        "            cls = getattr(module, 'FixtureResolver', None)\n"
        "            if cls is None:\n"
        "                return\n"
        "            def _load(self, _path=path):\n"
        "                with open(_path, encoding='utf-8') as handle:\n"
        "                    raw = json_load(handle.read())\n"
        "                data = raw.get('domains', raw) if isinstance(raw, dict) else {}\n"
        "                self._data = {str(k).lower(): v for k, v in data.items()}\n"
        "            import json as _json\n"
        "            json_load = _json.loads\n"
        "            cls._load = _load\n"
        "            original_lookup = cls.lookup\n"
        "            def lookup(self, registrable, _orig=original_lookup):\n"
        "                self._load()\n"
        "                return _orig(self, registrable)\n"
        "            cls.lookup = lookup\n"
        "        spec.loader.exec_module = patched\n"
        "        return spec\n"
        "import sys\n"
        "sys.meta_path.insert(0, _Finder())\n"
    )


# ---------------------------------------------------------------------------
# HTTP workflow helpers
# ---------------------------------------------------------------------------

def discover_reference_api(session: Any, base: str) -> dict[str, Any]:
    response = session.get(base + "/openapi.json", timeout=30)
    if response.status_code != 200:
        return {"available": False, "reason": f"openapi status {response.status_code}"}
    paths = (response.json().get("paths") or {})
    refs = sorted(
        path for path, methods in paths.items()
        if "reference" in path.lower() and any(
            method in {"post", "put", "patch"} for method in methods
        )
    )
    return {
        "available": bool(refs),
        "reason": "" if refs else "no authenticated reference create/version write endpoint in OpenAPI",
        "write_paths": refs,
        "read_paths": sorted(path for path in paths if "reference" in path.lower()),
    }


def create_reference(session: Any, base: str, *, version: str,
                     reference_id: str = "", brand: str = FIXTURE_DOMAIN,
                     assets: dict[str, bytes] | None = None) -> dict[str, Any]:
    """Create a profile (once), register assets and an immutable version."""
    import base64
    result: dict[str, Any] = {"reference_id": reference_id, "version": version,
                              "created_via_application": False, "assets": {}}
    if not result["reference_id"]:
        response = session.post(base + "/api/durable/references/profiles", json={
            "brand": brand,
            "official_domains": [brand],
            "source": "SYNTHETIC_CONTROLLED local fixture",
            "permission": "LOCAL_REGISTERED",
            "data_use_restrictions": ["NO_THREAT_VERDICT"],
        }, timeout=30)
        result["profile_status"] = response.status_code
        if response.status_code not in (200, 201):
            result["reason"] = response.text[:300]
            return result
        result["reference_id"] = str(response.json()["reference_id"])
    asset_ids: list[str] = []
    for purpose, data in (assets or {}).items():
        response = session.post(base + "/api/durable/references/assets", json={
            "content_base64": base64.b64encode(data).decode("ascii"),
            "media_type": "image/png",
            "purpose": purpose,
            "source": "SYNTHETIC_CONTROLLED local fixture",
            "permission": "LOCAL_REGISTERED",
            "data_use_restrictions": ["NO_THREAT_VERDICT"],
        }, timeout=30)
        result["assets"][purpose] = {"status_code": response.status_code}
        if response.status_code not in (200, 201):
            result["reason"] = response.text[:300]
            return result
        payload = response.json()
        asset_ids.append(str(payload["asset_id"]))
        result["assets"][purpose].update({
            "asset_id": str(payload["asset_id"]),
            "sha256": payload.get("sha256"),
            "byte_length": payload.get("byte_length"),
        })
    if not asset_ids:
        result["reason"] = "no reference assets registered"
        return result
    response = session.post(base + "/api/durable/references/versions", json={
        "reference_id": result["reference_id"],
        "version": version,
        "asset_ids": asset_ids,
        "source": "SYNTHETIC_CONTROLLED local fixture",
        "permission": "LOCAL_REGISTERED",
        "data_use_restrictions": ["NO_THREAT_VERDICT"],
    }, timeout=30)
    result["version_status"] = response.status_code
    if response.status_code not in (200, 201):
        result["reason"] = response.text[:300]
        return result
    payload = response.json()
    result.update({
        "created_via_application": True,
        "version_id": str(payload.get("version_id", "")),
        "asset_hashes": payload.get("asset_hashes") or {},
        "content_fingerprint": payload.get("content_fingerprint"),
    })
    return result


def reference_versions(session: Any, base: str, reference_id: str) -> dict[str, Any]:
    response = session.get(
        base + f"/api/durable/references/{reference_id}/versions?limit=20", timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    return {"available": bool(payload.get("available")), "status_code": 200,
            "versions": payload.get("versions") or [], "reason": payload.get("reason", "")}


def durable_observations(session: Any, base: str, entity: str) -> dict[str, Any]:
    response = session.get(base + "/api/durable/observations",
                           params={"entity": entity, "limit": 100}, timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    return {"available": bool(payload.get("available")), "status_code": 200,
            "count": len(payload.get("items") or []), "items": payload.get("items") or [],
            "reason": payload.get("reason", "")}


def durable_investigations(session: Any, base: str) -> dict[str, Any]:
    response = session.get(base + "/api/durable/investigations?limit=50", timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    return {"available": bool(payload.get("available")), "status_code": 200,
            "items": payload.get("items") or [], "reason": payload.get("reason", "")}


def durable_compare(session: Any, base: str, a: str, b: str) -> dict[str, Any]:
    response = session.get(base + "/api/durable/investigations/compare",
                           params={"a": a, "b": b}, timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    return {"available": bool(payload.get("available")), "status_code": 200,
            "changes": payload.get("changes") or [], "reason": payload.get("reason", "")}


def durable_evidence(session: Any, base: str, scan_id: str) -> dict[str, Any]:
    response = session.get(base + f"/api/durable/investigations/{scan_id}/evidence", timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    return {"available": bool(payload.get("available")), "status_code": 200,
            "artifact_ids": payload.get("artifact_ids") or [],
            "observation_ids": payload.get("observation_ids") or [],
            "reason": payload.get("reason", "")}


def durable_artifact(session: Any, base: str, artifact_id: str) -> dict[str, Any]:
    response = session.get(base + f"/api/durable/artifacts/{artifact_id}", timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    payload = response.json()
    import base64
    content = b""
    if payload.get("content_base64"):
        try:
            content = base64.b64decode(payload["content_base64"])
        except Exception:  # noqa: BLE001
            content = b""
    return {"available": bool(payload.get("available")), "status_code": 200,
            "byte_length": len(content),
            "sha256": hashlib.sha256(content).hexdigest() if content else "",
            "content_type": payload.get("content_type"), "reason": payload.get("reason", "")}


def create_scan(session: Any, base: str, brand: str = BRAND) -> str:
    response = session.post(base + "/api/scan", json={
        "brand": brand, "pass": 1, "online": False, "inspect_websites": True,
    }, timeout=30)
    assert response.status_code == 200, response.text[:300]
    return str(response.json()["scan_id"])


def wait_scan(session: Any, base: str, scan_id: str, timeout: float = 180.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        response = session.get(base + f"/api/scan/{scan_id}/status", timeout=30)
        assert response.status_code == 200, response.text[:300]
        last = response.json()
        if last.get("status") in ("complete", "failed", "cancelled"):
            return last
        time.sleep(0.5)
    return last


def scan_results(session: Any, base: str, scan_id: str) -> dict[str, Any]:
    response = session.get(base + f"/api/scan/{scan_id}/results", timeout=30)
    assert response.status_code == 200, response.text[:300]
    return response.json()


def screenshots_from(results: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in results.get("findings", []):
        candidate = (finding.get("candidate") or {}).get("domain", "")
        inspection = finding.get("inspection") or {}
        for kind, ref in (inspection.get("screenshots") or {}).items():
            if isinstance(ref, dict) and ref.get("path"):
                out.append({"domain": candidate, "kind": kind, "reference_id": ref["path"],
                            "declared_sha256": ref.get("sha256"),
                            "timestamp": ref.get("timestamp")})
    return out


def authorized_screenshot(session: Any, base: str, scan_id: str, reference_id: str) -> dict[str, Any]:
    response = session.get(base + f"/api/screenshot/{scan_id}/{reference_id}", timeout=30)
    if response.status_code != 200:
        return {"available": False, "status_code": response.status_code,
                "reason": response.text[:200]}
    return {"available": str(response.headers.get("content-type", "")).startswith("image/"),
            "status_code": 200, "byte_length": len(response.content),
            "sha256": hashlib.sha256(response.content).hexdigest(),
            "content_type": response.headers.get("content-type")}


# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------

def db_sizes() -> dict[str, Any]:
    migration, _, _ = urls()
    from sqlalchemy import create_engine, text
    engine = create_engine(migration, connect_args={"connect_timeout": 5})
    tables = ("intel_artifacts", "evidence_observations", "reference_profiles",
              "reference_versions")
    try:
        with engine.connect() as connection:
            sizes: dict[str, Any] = {}
            for table in tables:
                row = connection.execute(text(
                    "select pg_relation_size(CAST(:t AS regclass)), "
                    "pg_indexes_size(CAST(:t AS regclass)), "
                    "pg_total_relation_size(CAST(:t AS regclass)), "
                    "count(*) from " + table), {"t": table}).one()
                sizes[table] = {
                    "heap_bytes": int(row[0]), "index_bytes": int(row[1]),
                    "total_bytes": int(row[2]), "rows": int(row[3]),
                }
            return {"available": True, "tables": sizes}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"{type(exc).__name__}: {str(exc)[:300]}"}
    finally:
        engine.dispose()


def filesystem_bytes(root: Path) -> dict[str, Any]:
    if not root.is_dir():
        return {"available": False, "reason": "artifact root absent",
                "file_count": 0, "total_bytes": 0}
    files = [path for path in root.rglob("*") if path.is_file()]
    return {"available": True, "root": str(root), "file_count": len(files),
            "total_bytes": sum(path.stat().st_size for path in files),
            "object_count": sum(1 for path in files if path.suffix == ".bin"),
            "sidecar_count": sum(1 for path in files if path.suffix == ".json")}


def screenshot_dir_bytes(root: Path) -> dict[str, Any]:
    if not root.is_dir():
        return {"available": False, "file_count": 0, "total_bytes": 0}
    files = [path for path in root.rglob("*") if path.is_file()]
    return {"available": True, "root": str(root), "file_count": len(files),
            "total_bytes": sum(path.stat().st_size for path in files)}


# ---------------------------------------------------------------------------
# Artifact writing
# ---------------------------------------------------------------------------

def write_artifact(name: str, payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


def base_state(name: str, identity: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "artifact": name.removesuffix(".json"),
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": "SYNTHETIC_CONTROLLED",
        "run_id": RUN_ID,
        "database_identity": identity,
        "status": "SKIPPED",
        "steps": [], "checks": [], "blockers": [], "timings_ms": {},
        "seams": seams(),
        "network_policy": {
            "live_provider_requests": 0, "neon": False, "deployment": False,
            "controlled_local_fixture": True, "external_browser_requests_aborted": 0,
        },
    }
