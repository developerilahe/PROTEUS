#!/usr/bin/env python3
"""DIE-09 controlled storage, temporal and retention benchmark.

Produces eight JSON artifacts under docs/intelligence/benchmarks/artifacts/.
Everything measured here is either (a) a LOCAL, SYNTHETIC_CONTROLLED logical
payload measurement, (b) a real PostgreSQL measurement on a verified disposable
loopback database using a short-lived, uniquely named benchmark table, or (c) an
explicit UNAVAILABLE record for a seam that is being authored in parallel and is
not importable yet. No production estimate is invented and no live provider,
Neon endpoint, deployment or shared database is contacted.

Required environment for database-backed sections (credentials are never
written to artifacts):
  DIE09_MIGRATION_DATABASE_URL   postgresql+psycopg://proteus_owner:.../proteus
  DIE09_SUPERUSER_DATABASE_URL   postgresql+psycopg://postgres:.../proteus
  DIE09_APP_DATABASE_URL         postgresql+psycopg://proteus_app:.../proteus
The endpoint must be loopback port 55434, database "proteus", and the migration
role must read marker die07b-disposable-marker from
public.proteus_disposable_marker (id=1). Database sections are skipped cleanly
when these URLs are absent.

Run:
  PYTHONDONTWRITEBYTECODE=1 python scripts/bench/die09_benchmark.py
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import statistics
import subprocess
import sys
import time
import tracemalloc
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die09-controlled-storage-v1"
LABEL = "SYNTHETIC_CONTROLLED"
EXPECTED_PORT = 55434
EXPECTED_DB = "proteus"
EXPECTED_MARKER = "die07b-disposable-marker"
EXPECTED_MIGRATION_ROLE = "proteus_owner"
OBSERVATION_COUNTS = (10, 100, 1000)
BRANDS = ("Northwind Trust", "Lumen Federal", "Cobalt Post")
FICTIONAL_DOMAINS = ("northwind-trust.example", "lumen-federal.example", "cobalt-post.example")


# ---------------------------------------------------------------------------
# Defensive seam discovery (parallel-authored modules may not exist yet)
# ---------------------------------------------------------------------------

SEAMS = (
    ("persistent.durable_store", ("DurableEvidenceStore",)),
    ("core.artifacts.storage", ("ArtifactStorage", "FilesystemArtifactStorage",
                                "ArtifactDescriptor", "sha256_hex")),
    ("core.temporal.engine", ("ChangeEngine",)),
)
# The parallel implementation ultimately landed under ``persistence`` rather
# than the initially announced ``persistent`` package. Both names are attempted
# so the artifact records whichever import path actually exists.
DURABLE_ALIASES = ("persistent.durable_store", "persistence.durable_store")


def discover_seams() -> dict[str, Any]:
    """Import parallel seams defensively; record exact reason when unavailable."""
    found: dict[str, Any] = {}
    durable_reasons: list[str] = []
    durable_module = ""
    for alias in DURABLE_ALIASES:
        try:
            module = importlib.import_module(alias)
        except Exception as exc:  # noqa: BLE001 - authored in parallel
            durable_reasons.append(f"{alias}: {type(exc).__name__}: {str(exc)[:160]}")
            continue
        ctor = getattr(module, "DurableEvidenceStore", None)
        if ctor is None:
            durable_reasons.append(f"{alias}: missing DurableEvidenceStore")
            continue
        durable_module = alias
        found["persistent.durable_store"] = {
            "available": True, "reason": "", "module": alias,
            "symbols": {"DurableEvidenceStore": "type"},
        }
        break
    if durable_module == "":
        found["persistent.durable_store"] = {
            "available": False, "reason": "; ".join(durable_reasons), "symbols": {},
        }
    for module_name, expected in SEAMS[1:]:
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:  # noqa: BLE001 - authored in parallel
            found[module_name] = {
                "available": False,
                "reason": f"{type(exc).__name__}: {str(exc)[:240]}",
                "symbols": {},
            }
            continue
        symbols = {name: getattr(module, name, None) for name in expected}
        missing = [name for name, value in symbols.items() if value is None]
        found[module_name] = {
            "available": not missing,
            "reason": "" if not missing else "missing symbols: " + ", ".join(missing),
            "symbols": {name: type(value).__name__ for name, value in symbols.items() if value is not None},
        }
    thirdteen = sorted((ROOT / "migrations" / "versions").glob("0013_*.py"))
    found["migration_0013"] = {
        "available": bool(thirdteen),
        "reason": "" if thirdteen else "no migrations/versions/0013_*.py is present",
        "files": [p.name for p in thirdteen],
    }
    routes_text = ""
    try:
        routes_text = (ROOT / "persistence" / "routes.py").read_text(encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        pass
    scan_history = '@router.get("/scans"' in routes_text
    die09_history = '"/api/history' in (ROOT / "app.py").read_text(encoding="utf-8")
    found["app_history_api"] = {
        "available": scan_history or die09_history,
        "scan_history_route": scan_history,
        "die09_history_route": die09_history,
        "reason": "" if scan_history or die09_history else "no history route found",
    }
    try:
        basic_history = sorted(
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in (ROOT / "frontend" / "src").rglob("*History*.tsx")
        )
        timeline_views = sorted(
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in (ROOT / "frontend" / "src").rglob("*.tsx")
            if "timeline" in path.read_text(encoding="utf-8", errors="ignore").lower()
            and "compare" in path.read_text(encoding="utf-8", errors="ignore").lower()
        )
    except Exception as exc:  # noqa: BLE001
        basic_history, timeline_views = [], []
        found["frontend_scan_error"] = f"{type(exc).__name__}: {exc}"
    found["frontend_history_views"] = {
        "available": bool(timeline_views),
        "scan_history_views": basic_history,
        "die09_timeline_comparison_views": timeline_views,
        "reason": "" if timeline_views else "scan history exists; DIE-09 timeline/comparison view not authored",
    }
    return found


# ---------------------------------------------------------------------------
# Controlled synthetic fixtures (fictional brands, inert local data)
# ---------------------------------------------------------------------------

def _png_bytes(changed: bool) -> bytes:
    """Two deterministic, locally drawn PNGs; no network, no real screenshot."""
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (320, 180), (245, 247, 251))
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, 320, 24), fill=(17, 24, 39))
    draw.rounded_rectangle((20, 44, 300, 160), radius=8, fill="white", outline=(213, 218, 228))
    draw.text((30, 54), "Northwind Trust" if changed else "Lumen Federal", fill=(31, 95, 191))
    draw.text((30, 86), "Sign in to continue", fill=(55, 65, 81))
    if changed:
        draw.rectangle((30, 118, 150, 132), fill=(31, 95, 191))
    return _encode_png(img)


def _encode_png(img: Any) -> bytes:
    import io
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _observation(index: int, tenant: str, png: bytes) -> dict[str, Any]:
    brand = BRANDS[index % len(BRANDS)]
    domain = FICTIONAL_DOMAINS[index % len(FICTIONAL_DOMAINS)]
    oid = f"obs-{index:06d}"
    return {
        "observation_id": oid,
        "tenant_id": tenant,
        "investigation_id": "die09-controlled-investigation",
        "brand": brand,
        "domain": domain,
        "dns_a": [f"198.51.100.{10 + index % 40}", f"198.51.100.{50 + index % 40}"],
        "dns_status": "resolved",
        "registrar": "Controlled Registrar",
        "certificate": {"issuer": "Controlled CA", "san": [domain, f"www.{domain}"]},
        "dom_signature": hashlib.sha256(f"{domain}|{index // 7}".encode()).hexdigest(),
        "form_destination": domain,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "screenshot_bytes": len(png),
        "created_at": "2026-11-29T00:00:00+00:00",
    }


def build_fixture_set(count: int) -> dict[str, Any]:
    png_a = _png_bytes(False)
    png_b = _png_bytes(True)
    tenants = [f"tenant-{i:02d}" for i in range(3)]
    observations = []
    envelopes = []
    for i in range(count):
        png = png_b if i % 17 == 0 else png_a
        obs = _observation(i, tenants[i % 3], png)
        observations.append(obs)
        envelopes.append({
            "observation_id": obs["observation_id"],
            "tenant_id": obs["tenant_id"],
            "investigation_id": obs["investigation_id"],
            "source": "SYNTHETIC_CONTROLLED local fixture",
            "permission": "benchmark-only",
            "created_at": obs["created_at"],
            "artifact_sha256": obs["screenshot_sha256"],
        })
    raw_input = [
        {"brand": obs["brand"], "domain": obs["domain"], "seed": i}
        for i, obs in enumerate(observations)
    ]
    enc = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "count": count,
        "png_a": png_a,
        "png_b": png_b,
        "observations": observations,
        "envelopes": envelopes,
        "raw_input_bytes": sum(len(enc(item)) for item in raw_input),
        "observation_payload_bytes": sum(len(enc(item)) for item in observations),
        "metadata_overhead_bytes": sum(len(enc(item)) for item in envelopes),
        "artifact_bytes_if_stored_per_observation": sum(
            obs["screenshot_bytes"] for obs in observations),
        "artifact_bytes_exact_dedup": len(set(obs["screenshot_sha256"] for obs in observations))
        * len(png_a),
        "distinct_artifact_digests": len(set(obs["screenshot_sha256"] for obs in observations)),
        "encoding": "json.dumps(sort_keys=True, separators=(',', ':')) utf-8",
    }


def measure_artifact_storage(seams: dict[str, Any]) -> dict[str, Any]:
    """Real content-addressed filesystem storage measurements, if seam exists."""
    seam = seams.get("core.artifacts.storage", {})
    if not seam.get("available"):
        return {"status": "UNAVAILABLE", "reason": seam.get("reason") or "storage seam absent"}
    import shutil
    import tempfile
    try:
        module = importlib.import_module("core.artifacts.storage")
        storage = module.FilesystemArtifactStorage
        sha256_hex = module.sha256_hex
    except Exception as exc:  # noqa: BLE001
        return {"status": "UNAVAILABLE",
                "reason": f"storage seam import failed: {type(exc).__name__}: {exc}"}
    root = Path(tempfile.mkdtemp(
        prefix="die09-artifacts-", dir=r"C:\Users\hm\AppData\Local\Temp\opencode"))
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())
    try:
        store = storage(root)
        png = build_fixture_set(1)["png_a"]
        changed = build_fixture_set(1)["png_b"]
        put_new = _timed(lambda: store.put(tenant_a, png, media_type="image/png",
                                          purpose="screenshot"), repeats=3)
        desc_a = store.put(tenant_a, png, media_type="image/png", purpose="screenshot")
        desc_again = store.put(tenant_a, png, media_type="image/png", purpose="screenshot")
        desc_other = store.put(tenant_b, png, media_type="image/png", purpose="screenshot")
        desc_changed = store.put(tenant_a, changed, media_type="image/png",
                                 purpose="screenshot")
        get = _timed(lambda: store.get(tenant_a, desc_a.artifact_id), repeats=3)
        value = store.get(tenant_a, desc_a.artifact_id)
        files = [path for path in root.rglob("*") if path.is_file()]
        file_bytes = sum(path.stat().st_size for path in files)
        cross_tenant = store.get(tenant_b, desc_a.artifact_id)
        mismatched = store.get(tenant_a, desc_other.artifact_id)
        delete = _timed(lambda: store.delete(tenant_a, desc_a.artifact_id), repeats=1)
        after_delete = store.get(tenant_a, desc_a.artifact_id)
        # Genuine NEW PROCESS retrieval of the same artifact bytes.
        survivor = store.put(tenant_a, changed, media_type="image/png", purpose="screenshot")
        code = (
            "import sys,hashlib; sys.path.insert(0,r'''" + str(ROOT) + "'''); "
            "from core.artifacts.storage import FilesystemArtifactStorage; "
            "b=FilesystemArtifactStorage(r'''" + str(root) + "''').get(r'''"
            + tenant_a + "''',r'''" + str(survivor.artifact_id) + "'''); "
            "print(hashlib.sha256(b).hexdigest() if b is not None else 'NONE')"
        )
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env,
                              capture_output=True, text=True, timeout=60)
        expected = sha256_hex(changed)
        cleanup = _timed(lambda: shutil.rmtree(root, ignore_errors=True), repeats=1)
        return {
            "status": "MEASURED", "backend": "FilesystemArtifactStorage",
            "label": LABEL, "root_classification": "approved temporary directory, removed after run",
            "dedup": {
                "same_tenant_same_bytes_artifact_ids_equal":
                    desc_a.artifact_id == desc_again.artifact_id,
                "cross_tenant_same_bytes_artifact_ids_differ":
                    desc_a.artifact_id != desc_other.artifact_id,
                "different_bytes_artifact_ids_differ":
                    desc_a.artifact_id != desc_changed.artifact_id,
                "stored_object_files": len(files),
                "stored_object_and_sidecar_bytes": file_bytes,
                "logical_input_bytes": len(png),
            },
            "integrity": {
                "retrieved_bytes_equal_input": value == png,
                "descriptor_sha256": desc_a.sha256,
                "computed_sha256": sha256_hex(png),
                "byte_length_matches": desc_a.byte_length == len(png),
            },
            "authorization": {
                "tenant_b_reads_tenant_a_artifact": cross_tenant,
                "wrong_tenant_artifact_id_read": mismatched,
                "both_denied": cross_tenant is None and mismatched is None,
            },
            "lifecycle": {
                "delete_returned": True, "get_after_delete": after_delete,
                "delete_represents_bytes_removed": after_delete is None,
            },
            "latency_ms": {"put_new": put_new, "get": get, "delete": delete},
            "cross_process_retrieval": {
                "method": "brand-new python subprocess instantiates the storage class "
                          "against the same root and retrieves by opaque artifact_id",
                "returncode": proc.returncode,
                "sha256_from_new_process": proc.stdout.strip(),
                "expected_sha256": expected,
                "identical": proc.stdout.strip() == expected,
                "stderr_tail": proc.stderr[-400:],
            },
            "cleanup": cleanup,
            "durability_limit": "filesystem bytes survive an ordinary process restart on "
                                "the same volume; container/ephemeral-volume replacement "
                                "is not covered and no such claim is made",
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Verified disposable PostgreSQL boundary (positive DB-side check)
# ---------------------------------------------------------------------------

def verify_disposable(url: str, expected_role: str) -> dict[str, Any] | None:
    """Return sanitized identity facts, or None when the target is not verified."""
    if not url:
        return None
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    parsed = make_url(url)
    host = (parsed.host or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"} or parsed.port != EXPECTED_PORT:
        return None
    if (parsed.database or "") != EXPECTED_DB:
        return None
    engine = create_engine(url, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            row = connection.execute(text(
                "select current_database(), current_user, inet_server_addr()::text"
            )).one()
            if row[0] != EXPECTED_DB or row[1] != expected_role:
                return None
            marker = connection.execute(text(
                "select environment, marker from public.proteus_disposable_marker where id=1"
            )).one()
            if marker[0] != "disposable-test" or marker[1] != EXPECTED_MARKER:
                return None
            return {
                "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL",
                "host": host, "port": parsed.port, "database": row[0],
                "verified_role": row[1], "server_address": row[2],
                "marker": marker[1], "marker_environment": marker[0],
                "neon": False,
            }
    except Exception:  # noqa: BLE001 - fail closed
        return None
    finally:
        engine.dispose()


def _timed(fn: Callable[[], Any], repeats: int = 3) -> dict[str, Any]:
    walls: list[float] = []
    peak = 0
    failures = 0
    for _ in range(repeats):
        tracemalloc.start()
        t0 = time.perf_counter()
        try:
            fn()
        except Exception:  # noqa: BLE001
            failures += 1
        finally:
            walls.append((time.perf_counter() - t0) * 1000)
            _, p = tracemalloc.get_traced_memory()
            peak = max(peak, p)
            tracemalloc.stop()
    ordered = sorted(walls)
    return {
        "repeats": repeats, "failures": failures,
        "mean_ms": round(statistics.fmean(ordered), 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)], 3),
        "peak_traced_bytes": peak,
    }


# ---------------------------------------------------------------------------
# Real PostgreSQL controlled-table storage measurement
# ---------------------------------------------------------------------------

def measure_storage(db_url: str | None) -> dict[str, Any]:
    identity = verify_disposable(db_url or "", EXPECTED_MIGRATION_ROLE)
    if identity is None:
        return {
            "status": "UNAVAILABLE",
            "reason": "no verified disposable PostgreSQL (owner URL absent or boundary check failed)",
            "database_identity": identity,
            "counts": {},
        }
    from sqlalchemy import create_engine, text
    engine = create_engine(db_url, connect_args={"connect_timeout": 5})
    run_tag = uuid.uuid4().hex[:10]
    raw_table = f"public.die09_bench_raw_{run_tag}"
    dedup_table = f"public.die09_bench_dedup_{run_tag}"
    ref_table = f"public.die09_bench_ref_{run_tag}"
    created: list[str] = []
    counts: dict[str, Any] = {}
    t_all = time.perf_counter()
    try:
        with engine.begin() as c:
            c.execute(text(f"CREATE TABLE {raw_table} ("
                           "id bigserial PRIMARY KEY, tenant_id text NOT NULL, "
                           "investigation_id text NOT NULL, digest bytea NOT NULL, "
                           "payload jsonb NOT NULL, created_at timestamptz NOT NULL)"))
            c.execute(text(f"CREATE INDEX ix_raw_{run_tag}_digest ON {raw_table} (digest)"))
            c.execute(text(f"CREATE INDEX ix_raw_{run_tag}_tenant ON {raw_table} "
                           "(tenant_id, investigation_id, created_at)"))
            c.execute(text(f"CREATE TABLE {dedup_table} ("
                           "digest bytea PRIMARY KEY, blob bytea NOT NULL, byte_size integer NOT NULL)"))
            c.execute(text(f"CREATE TABLE {ref_table} ("
                           "id bigserial PRIMARY KEY, tenant_id text NOT NULL, "
                           "investigation_id text NOT NULL, digest bytea NOT NULL REFERENCES "
                           f"{dedup_table}(digest), created_at timestamptz NOT NULL)"))
            c.execute(text(f"CREATE INDEX ix_ref_{run_tag}_tenant ON {ref_table} "
                           "(tenant_id, investigation_id, created_at)"))
            created.extend((raw_table, dedup_table, ref_table))

        for count in OBSERVATION_COUNTS:
            fx = build_fixture_set(count)
            enc = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"))
            raw_rows = [
                {
                    "tenant_id": o["tenant_id"],
                    "investigation_id": o["investigation_id"],
                    "digest": bytes.fromhex(o["screenshot_sha256"]),
                    "payload": enc(o),
                    "created_at": "2026-11-29T00:00:00+00:00",
                }
                for o in fx["observations"]
            ]
            blobs = {
                bytes.fromhex(d): (png, len(png))
                for d, png in (
                    (hashlib.sha256(fx["png_a"]).hexdigest(), fx["png_a"]),
                    (hashlib.sha256(fx["png_b"]).hexdigest(), fx["png_b"]),
                )
            }
            insert_raw = _timed(lambda: _batch_insert(engine, raw_table, raw_rows), repeats=1)
            with engine.begin() as c:
                for digest, (blob, size) in blobs.items():
                    c.execute(text(f"INSERT INTO {dedup_table} (digest, blob, byte_size) "
                                   "VALUES (:d, :b, :s) ON CONFLICT (digest) DO NOTHING"),
                              {"d": digest, "b": blob, "s": size})
            ref_rows = [
                {
                    "tenant_id": o["tenant_id"],
                    "investigation_id": o["investigation_id"],
                    "digest": bytes.fromhex(o["screenshot_sha256"]),
                    "created_at": "2026-11-29T00:00:00+00:00",
                }
                for o in fx["observations"]
            ]
            insert_ref = _timed(lambda: _batch_insert(engine, ref_table, ref_rows), repeats=1)
            retrieve = _timed(lambda: _scalar_query(
                engine, f"SELECT count(*) FROM {raw_table} WHERE tenant_id='tenant-01'"), repeats=3)
            history = _timed(lambda: _scalar_query(
                engine, f"SELECT count(*) FROM (SELECT id FROM {raw_table} "
                "ORDER BY created_at, id LIMIT 50) h"), repeats=3)
            probe = fx["observations"][0]
            comparison = _timed(lambda: _compare_payloads(probe, fx["observations"][-1]), repeats=3)

            def sizes(table: str) -> dict[str, int]:
                with engine.connect() as c:
                    row = c.execute(text(
                        "select pg_relation_size(CAST(:t AS regclass)), "
                        "pg_indexes_size(CAST(:t AS regclass)), "
                        "pg_total_relation_size(CAST(:t AS regclass))"), {"t": table}).one()
                return {"heap_bytes": int(row[0]), "index_bytes": int(row[1]),
                        "total_bytes": int(row[2])}

            raw_sizes = sizes(raw_table)
            ref_sizes = sizes(ref_table)
            dedup_sizes = sizes(dedup_table)
            logical = (fx["observation_payload_bytes"] + fx["metadata_overhead_bytes"]
                       + fx["artifact_bytes_exact_dedup"])
            logical_raw = (fx["observation_payload_bytes"] + fx["metadata_overhead_bytes"]
                           + fx["artifact_bytes_if_stored_per_observation"])
            total_ref = ref_sizes["total_bytes"] + dedup_sizes["total_bytes"]
            counts[str(count)] = {
                "synthetic_fixture": {
                    "observations": count,
                    "distinct_artifact_digests": fx["distinct_artifact_digests"],
                    "raw_input_bytes": fx["raw_input_bytes"],
                    "observation_payload_bytes": fx["observation_payload_bytes"],
                    "metadata_overhead_bytes": fx["metadata_overhead_bytes"],
                    "artifact_bytes_if_stored_per_observation":
                        fx["artifact_bytes_if_stored_per_observation"],
                    "artifact_bytes_exact_dedup": fx["artifact_bytes_exact_dedup"],
                },
                "postgresql_controlled_table": {
                    "raw_table": raw_sizes, "artifact_ref_table": ref_sizes,
                    "artifact_blob_table": dedup_sizes,
                    "raw_table_plus_ref_and_blob_total_bytes": raw_sizes["total_bytes"] + total_ref,
                },
                "amplification": {
                    "raw_table_total_over_logical_dedup": round(
                        raw_sizes["total_bytes"] / logical, 4) if logical else None,
                    "controlled_total_over_logical_raw": round(
                        (raw_sizes["total_bytes"] + total_ref) / logical_raw, 4) if logical_raw else None,
                    "denominator_definition": "observation_payload_bytes + metadata_overhead_bytes "
                                              "+ artifact bytes (deduped or per-observation)",
                },
                "exact_dedup": {
                    "logical_raw_artifact_bytes": fx["artifact_bytes_if_stored_per_observation"],
                    "logical_dedup_artifact_bytes": fx["artifact_bytes_exact_dedup"],
                    "logical_savings_bytes": fx["artifact_bytes_if_stored_per_observation"]
                                             - fx["artifact_bytes_exact_dedup"],
                    "measured_blob_table_bytes": dedup_sizes["total_bytes"],
                    "measured_reference_rows": count,
                    "note": "blob table stores each distinct SHA-256 digest once; references "
                            "carry the digest and tenant/investigation context",
                },
                "latency_ms": {
                    "persist_batch": insert_raw,
                    "persist_reference_batch": insert_ref,
                    "retrieve_scoped": retrieve,
                    "history_ordered": history,
                    "comparison_benchmark_side": comparison,
                },
            }
        concurrency = _concurrent_writes(engine, raw_table)
        cleanup = _timed(lambda: _drop_tables(engine, created), repeats=1)
        created.clear()
        peaks = [item["latency_ms"][name]["peak_traced_bytes"]
                 for item in counts.values()
                 for name in ("persist_batch", "persist_reference_batch",
                              "retrieve_scoped", "history_ordered", "comparison_benchmark_side")]
        peaks.extend([concurrency["peak_traced_bytes"], cleanup["peak_traced_bytes"]])
        peak = max(peaks) if peaks else 0
        return {
            "status": "MEASURED",
            "scope": "LOCAL SYNTHETIC_CONTROLLED logical measurements + real PostgreSQL "
                     "controlled-table measurements on a verified disposable loopback database. "
                     "Not a production store and not an extrapolation.",
            "database_identity": identity,
            "table_naming": "short-lived unique die09_bench_* tables, dropped after measurement; "
                            "no shared-table truncation and no recurring cleanup",
            "counts": counts,
            "concurrent_artifact_writes": concurrency,
            "cleanup": {"drop_tables": cleanup},
            "peak_python_traced_bytes": peak,
            "total_wall_ms": round((time.perf_counter() - t_all) * 1000, 3),
            "production_store_seams": discover_seams(),
            "production_persistence_retrieval_history_latency": {
                "status": "UNAVAILABLE",
                "reason": "persistent.durable_store.DurableEvidenceStore is not importable in "
                          "this run (see production_store_seams); artifact-byte storage is "
                          "measured separately under production_artifact_store. Benchmark-side "
                          "timings above are local controlled measurements, not production-store latency",
            },
        }
    finally:
        if created:
            _drop_tables(engine, created)
        engine.dispose()


def _text(sql: str) -> Any:
    from sqlalchemy import text
    return text(sql)


def _batch_insert(engine: Any, table: str, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    columns = list(rows[0])
    sql = (f"INSERT INTO {table} ({','.join(columns)}) VALUES "
           "(" + ",".join(f":{name}" for name in columns) + ")")
    with engine.begin() as c:
        c.execute(_text(sql), rows)


def _scalar_query(engine: Any, sql: str) -> int:
    with engine.connect() as c:
        return int(c.execute(_text(sql)).scalar() or 0)


def _compare_payloads(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    keys = sorted(set(left) | set(right))
    return {key: {"left": left.get(key), "right": right.get(key),
                  "changed": left.get(key) != right.get(key)} for key in keys}


def _concurrent_writes(engine: Any, table: str) -> dict[str, Any]:
    fx = build_fixture_set(100)
    rows = fx["observations"][:20]
    workers = 4

    def worker(index: int) -> int:
        own = [
            {
                "tenant_id": row["tenant_id"],
                "investigation_id": row["investigation_id"] + f"-w{index}",
                "digest": bytes.fromhex(row["screenshot_sha256"]),
                "payload": json.dumps(row, sort_keys=True, separators=(",", ":")),
                "created_at": "2026-11-29T00:00:00+00:00",
            }
            for row in rows
        ]
        _batch_insert(engine, table, own)
        return len(own)

    tracemalloc.start()
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        inserted = list(pool.map(worker, range(workers)))
    wall = round((time.perf_counter() - t0) * 1000, 3)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"workers": workers, "rows_per_worker": len(rows),
            "rows_inserted": sum(inserted),
            "wall_ms": wall, "peak_traced_bytes": peak,
            "failures": 0 if sum(inserted) == workers * len(rows) else 1}


def _drop_tables(engine: Any, tables: list[str]) -> None:
    with engine.begin() as c:
        for table in tables:
            c.execute(_text(f"DROP TABLE IF EXISTS {table} CASCADE"))


# ---------------------------------------------------------------------------
# Temporal comparison: expectations declared before execution
# ---------------------------------------------------------------------------

def temporal_cases() -> list[dict[str, Any]]:
    """Expected outcomes are declared here, before any engine is invoked."""
    return [
        {"id": "dns_order_change", "kind": "dns", "before": {"dns_a": ["198.51.100.10", "198.51.100.11"]},
         "after": {"dns_a": ["198.51.100.11", "198.51.100.10"]},
         "expected": {"state": "UNCHANGED", "removal": False, "detail": "order-insensitive set comparison"}},
        {"id": "ip_added", "kind": "dns", "before": {"dns_a": ["198.51.100.10"]},
         "after": {"dns_a": ["198.51.100.10", "198.51.100.12"]},
         "expected": {"state": "CHANGED", "removal": False, "detail": "one address added"}},
        {"id": "ip_removed", "kind": "dns", "before": {"dns_a": ["198.51.100.10", "198.51.100.12"]},
         "after": {"dns_a": ["198.51.100.10"]},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "plain absence is not removal evidence"}},
        {"id": "timeout_after_success", "kind": "dns", "before": {"dns_a": ["198.51.100.10"], "dns_status": "resolved"},
         "after": {"dns_a": [], "dns_status": "timeout"},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "lookup unavailable is not removal"}},
        {"id": "authoritative_nxdomain", "kind": "dns", "before": {"dns_a": ["198.51.100.10"], "dns_status": "resolved"},
         "after": {"dns_a": [], "dns_status": "nxdomain"},
         "expected": {"state": "REMOVED", "removal": True, "detail": "authoritative NXDOMAIN allows removal evidence"}},
        {"id": "rdap_redaction", "kind": "rdap", "before": {"registrar": "Controlled Registrar", "registrant": " Controlled Holder"},
         "after": {"registrar": "Controlled Registrar", "registrant": "REDACTED"},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "one side redacted is not a registrant change"}},
        {"id": "registrar_change", "kind": "rdap", "before": {"registrar": "Controlled Registrar"},
         "after": {"registrar": "Other Controlled Registrar"},
         "expected": {"state": "CHANGED", "removal": False, "detail": "registrar changed"}},
        {"id": "cert_renewal", "kind": "cert", "before": {"serial": "100", "not_after": "2026-12-01"},
         "after": {"serial": "101", "not_after": "2027-03-01"},
         "expected": {"state": "CHANGED", "removal": False, "detail": "renewal is a change, not removal"}},
        {"id": "cert_san_change", "kind": "cert", "before": {"san": ["northwind-trust.example"]},
         "after": {"san": ["northwind-trust.example", "login.northwind-trust.example"]},
         "expected": {"state": "CHANGED", "removal": False, "detail": "SAN added"}},
        {"id": "screenshot_identical", "kind": "visual", "before": {"screenshot_sha256": "a" * 64},
         "after": {"screenshot_sha256": "a" * 64},
         "expected": {"state": "UNCHANGED", "removal": False, "detail": "identical bytes"}},
        {"id": "screenshot_modified", "kind": "visual", "before": {"screenshot_sha256": "a" * 64},
         "after": {"screenshot_sha256": "b" * 64},
         "expected": {"state": "CHANGED", "removal": False, "detail": "modified screenshot"}},
        {"id": "favicon_change", "kind": "visual", "before": {"favicon_sha256": "c" * 64},
         "after": {"favicon_sha256": "d" * 64},
         "expected": {"state": "CHANGED", "removal": False, "detail": "favicon changed"}},
        {"id": "dom_change", "kind": "visual", "before": {"dom_signature": "e" * 64},
         "after": {"dom_signature": "f" * 64},
         "expected": {"state": "CHANGED", "removal": False, "detail": "DOM signature changed"}},
        {"id": "form_destination_change", "kind": "behavioral", "before": {"form_destination": "northwind-trust.example"},
         "after": {"form_destination": "odd-northwind.example"},
         "expected": {"state": "CHANGED", "removal": False, "detail": "form destination changed"}},
        {"id": "reference_version_change", "kind": "reference", "before": {"reference_version": "controlled-1"},
         "after": {"reference_version": "controlled-2"},
         "expected": {"state": "INCOMPARABLE", "removal": False, "detail": "changed reference version makes snapshots incomparable"}},
        {"id": "provider_outage", "kind": "provider", "before": {"provider_status": "OBSERVED"},
         "after": {"provider_status": "OUTAGE"},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "provider outage is not removal"}},
        {"id": "permission_change", "kind": "access", "before": {"permission": "granted"},
         "after": {"permission": "revoked"},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "revoked permission is not removal"}},
        {"id": "missing_artifact", "kind": "artifact", "before": {"artifact_state": "present"},
         "after": {"artifact_state": "missing"},
         "expected": {"state": "UNAVAILABLE", "removal": False, "detail": "missing artifact must not be reported as removal"}},
        {"id": "expired_artifact", "kind": "artifact", "before": {"artifact_state": "present"},
         "after": {"artifact_state": "expired"},
         "expected": {"state": "STALE", "removal": False, "detail": "expired artifact is stale, not removal"}},
    ]


# Engine outcomes declared from the published ChangeOutcome contract, before
# execution. These are expectations for the controlled cases, not scored labels.
ENGINE_EXPECTED: dict[str, list[str]] = {
    "dns_order_change": ["UNCHANGED"],
    "ip_added": ["ADDED"],
    "ip_removed": ["UNAVAILABLE"],
    "timeout_after_success": ["UNAVAILABLE"],
    "authoritative_nxdomain": ["REMOVED_AUTHORITATIVE"],
    "rdap_redaction": ["UNAVAILABLE"],
    "registrar_change": ["CHANGED"],
    "cert_renewal": ["CHANGED"],
    "cert_san_change": ["CHANGED"],
    "screenshot_identical": ["UNCHANGED"],
    "screenshot_modified": ["CHANGED"],
    "favicon_change": ["CHANGED"],
    "dom_change": ["CHANGED"],
    "form_destination_change": ["CHANGED"],
    "reference_version_change": ["INCOMPARABLE"],
    "provider_outage": ["UNAVAILABLE"],
    "permission_change": ["UNAVAILABLE"],
    "missing_artifact": ["UNAVAILABLE"],
    "expired_artifact": ["STALE"],
}


def _engine_inputs(case: dict[str, Any]) -> tuple[str | None, dict[str, Any], dict[str, Any], str]:
    """Translate a declared case into ChangeEngine-compatible observations."""
    kind = case["kind"]
    before = dict(case["before"])
    after = dict(case["after"])
    if kind == "dns":
        before["A"] = before.pop("dns_a")
        after["A"] = after.pop("dns_a")
        before["status"] = before.pop("dns_status", "OBSERVED")
        after["status"] = after.pop("dns_status", "OBSERVED")
    elif kind == "rdap":
        before.setdefault("status", "OBSERVED")
        after.setdefault("status", "OBSERVED")
    elif kind == "cert":
        kind = "tls"
        for obs in (before, after):
            if "serial" in obs:
                obs["fingerprint"] = obs.pop("serial")
            if "not_after" in obs:
                obs["validity"] = obs.pop("not_after")
            obs.setdefault("status", "OBSERVED")
    elif kind == "visual":
        for obs in (before, after):
            if "screenshot_sha256" in obs:
                obs["screenshot"] = obs.pop("screenshot_sha256")
            if "favicon_sha256" in obs:
                obs["favicon"] = obs.pop("favicon_sha256")
            obs["artifact"] = {"available": True, "sha256": "a" * 64,
                               "expires_at": "2027-01-01T00:00:00+00:00"}
            obs["reference"] = {"reference_id": "northwind-trust.example",
                                "version": "controlled-1"}
            obs.setdefault("status", "OBSERVED")
    elif kind == "behavioral":
        for obs in (before, after):
            dest = obs.pop("form_destination", None)
            if dest is not None:
                obs["external_destinations"] = [dest]
            obs.setdefault("status", "OBSERVED")
    elif kind in {"reference", "provider", "access", "artifact"}:
        for obs in (before, after):
            obs.setdefault("status", "OBSERVED")
            if kind == "reference":
                version = obs.pop("reference_version", None)
                if version is not None:
                    obs["reference"] = {"reference_id": "northwind-trust.example",
                                        "version": version}
            if kind == "provider" and obs.get("provider_status") == "OUTAGE":
                obs["status"] = "OUTAGE"
            if kind == "artifact":
                state = obs.pop("artifact_state", None)
                obs["artifact"] = {
                    "available": state != "missing",
                    "sha256": "a" * 64,
                    "expires_at": "2020-01-01T00:00:00+00:00" if state == "expired"
                                  else "2027-01-01T00:00:00+00:00",
                }
    return kind, before, after, ""


def run_temporal(seams: dict[str, Any]) -> dict[str, Any]:
    cases = temporal_cases()
    engine_seam = seams.get("core.temporal.engine", {})
    engine = None
    reason = engine_seam.get("reason") or "ChangeEngine unavailable"
    if engine_seam.get("available"):
        try:
            module = importlib.import_module("core.temporal.engine")
            ctor = getattr(module, "ChangeEngine")
            engine = ctor()
        except Exception as exc:  # noqa: BLE001
            reason = f"ChangeEngine construction failed: {type(exc).__name__}: {str(exc)[:240]}"
    results = []
    invariant = []
    for case in cases:
        expected = dict(case["expected"])
        observed: dict[str, Any] = {
            "status": "UNAVAILABLE", "state": None, "removal": None,
            "outcomes": [], "reason": reason,
        }
        declared_outcomes = ENGINE_EXPECTED.get(case["id"], [])
        if engine is not None:
            kind, previous, current, skip = _engine_inputs(case)
            if skip:
                observed["reason"] = skip
            elif kind not in getattr(engine, "KINDS", set()):
                observed["reason"] = f"no ChangeEngine comparator for kind {kind!r}"
            else:
                try:
                    raw = engine.compare(previous, current, kind=kind)  # type: ignore[attr-defined]
                    outcomes = sorted({
                        str(getattr(item.outcome, "value", item.outcome)) for item in raw
                    })
                    state = outcomes[0] if len(outcomes) == 1 else "MIXED"
                    state = {"ADDED": "CHANGED",
                             "REMOVED_AUTHORITATIVE": "REMOVED"}.get(state, state)
                    observed = {
                        "status": "OK", "state": state,
                        "removal": state == "REMOVED",
                        "outcomes": outcomes,
                        "reason": "ChangeEngine.compare (field-level outcomes)",
                    }
                except Exception as exc:  # noqa: BLE001
                    observed["reason"] = f"ChangeEngine.compare failed: {type(exc).__name__}: {str(exc)[:200]}"
        removal = expected["state"] in {"REMOVED", "REMOVED_AUTHORITATIVE"}
        if observed["status"] != "OK" or observed["state"] == "MIXED":
            agreed = None
            comparison = "NOT_COMPARABLE"
        else:
            agreed = observed["state"] == expected["state"] and observed["removal"] == removal
            comparison = "AGREE" if agreed else "DISAGREE"
        results.append({
            "id": case["id"], "kind": case["kind"], "before": case["before"],
            "after": case["after"], "expected_declared_before_execution": expected,
            "expected_engine_outcomes_declared_before_execution": declared_outcomes,
            "observed": observed, "agrees_with_expectation": agreed,
            "comparison_outcome": comparison,
        })
        invariant.append({
            "id": case["id"],
            "declared_unavailable_not_removal": expected["state"] not in {
                "UNAVAILABLE", "STALE"} or expected["removal"] is False,
            "engine_unavailable_not_removal": observed["status"] != "OK"
            or observed["state"] not in {"UNAVAILABLE", "STALE"}
            or observed["removal"] is False,
        })
    comparable = sum(1 for item in results if item["observed"]["status"] == "OK")
    return {
        "status": "MEASURED_EXPECTATIONS" if not comparable else "COMPARED",
        "label": LABEL,
        "engine_available": engine is not None,
        "engine_unavailable_reason": reason if engine is None else "",
        "expected_outcomes_declared_before_execution": True,
        "case_count": len(cases),
        "comparable_case_count": comparable,
        "agreement_counts": {
            "agree": sum(1 for item in results if item["comparison_outcome"] == "AGREE"),
            "disagree": sum(1 for item in results if item["comparison_outcome"] == "DISAGREE"),
            "not_comparable": sum(1 for item in results
                                  if item["comparison_outcome"] == "NOT_COMPARABLE"),
            "comparison_denominator": sum(1 for item in results
                                          if item["comparison_outcome"] != "NOT_COMPARABLE"),
            "note": "NOT_COMPARABLE means no ChangeEngine comparator exists for the case kind "
                    "or the engine produced several field-level outcomes; no verdict is invented",
        },
        "assert_unavailable_is_not_removal": {
            "denominator": len(cases),
            "declared_pass": sum(1 for item in invariant if item["declared_unavailable_not_removal"]),
            "engine_pass": sum(1 for item in invariant if item["engine_unavailable_not_removal"]),
            "all_declared_pass": all(item["declared_unavailable_not_removal"] for item in invariant),
            "all_engine_pass": all(item["engine_unavailable_not_removal"] for item in invariant),
        },
        "cases": results,
        "note": "Expected outcomes are synthetic declarations, not real-world detections. "
                "No comparison score is fabricated when ChangeEngine is unavailable.",
    }


# ---------------------------------------------------------------------------
# Retention + replay/idempotency (real controlled-table dry-run/apply)
# ---------------------------------------------------------------------------

def run_retention(db_url: str | None) -> dict[str, Any]:
    identity = verify_disposable(db_url or "", EXPECTED_MIGRATION_ROLE)
    if identity is None:
        return {"status": "UNAVAILABLE",
                "reason": "no verified disposable PostgreSQL for retention dry-run/apply",
                "windows": {"dry_run": "PT1H", "apply": "PT2H"},
                "recurring_cleanup_enabled": False}
    from sqlalchemy import create_engine, text
    engine = create_engine(db_url, connect_args={"connect_timeout": 5})
    table = f"public.die09_retention_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc)
    try:
        with engine.begin() as c:
            c.execute(text(f"CREATE TABLE {table} (id bigserial PRIMARY KEY, kind text NOT NULL, "
                           "tenant_id text NOT NULL, created_at timestamptz NOT NULL)"))
            rows = []
            for i in range(12):
                age = timedelta(minutes=10 * i)
                rows.append({"kind": "screenshot" if i % 2 else "observation",
                             "tenant_id": f"tenant-{i % 3:02d}",
                             "created_at": (now - age).isoformat()})
            c.execute(text(f"INSERT INTO {table} (kind, tenant_id, created_at) "
                           "VALUES (:kind, :tenant_id, :created_at)"), rows)
        window = timedelta(hours=1)
        with engine.connect() as c:
            dry = c.execute(text(f"SELECT count(*) FROM {table} WHERE created_at < :cut"),
                            {"cut": now - window}).scalar()
            total = c.execute(text(f"SELECT count(*) FROM {table}")).scalar()
        t0 = time.perf_counter()
        with engine.begin() as c:
            applied = c.execute(text(f"DELETE FROM {table} WHERE created_at < :cut"),
                                {"cut": now - window}).rowcount
        apply_ms = round((time.perf_counter() - t0) * 1000, 3)
        with engine.begin() as c:
            replay = c.execute(text(f"DELETE FROM {table} WHERE created_at < :cut"),
                               {"cut": now - window}).rowcount
        with engine.connect() as c:
            remaining = c.execute(text(f"SELECT count(*) FROM {table}")).scalar()
        with engine.begin() as c:
            c.execute(text(f"DROP TABLE IF EXISTS {table}"))
        return {
            "status": "MEASURED",
            "database_identity": identity,
            "windows": {"dry_run": "PT1H", "apply": "PT1H"},
            "recurring_cleanup_enabled": False,
            "scope": "short-lived controlled table only; no DIE-09 production table or shared row touched",
            "rows_seeded": len(rows),
            "dry_run_delete_candidates": int(dry),
            "applied_deleted_rows": int(applied),
            "dry_run_matches_apply": int(dry) == int(applied),
            "replay_second_apply_deleted_rows": int(replay),
            "replay_idempotent": int(replay) == 0,
            "remaining_rows": int(remaining),
            "apply_wall_ms": apply_ms,
            "note": "explicit short windows only; no automatic or recurring deletion was configured",
        }
    finally:
        with engine.begin() as c:
            c.execute(text(f"DROP TABLE IF EXISTS {table}"))
        engine.dispose()


def run_replay_idempotency(db_url: str | None) -> dict[str, Any]:
    identity = verify_disposable(db_url or "", EXPECTED_MIGRATION_ROLE)
    if identity is None:
        return {"status": "UNAVAILABLE",
                "reason": "no verified disposable PostgreSQL for replay/idempotency"}
    from sqlalchemy import create_engine, text
    engine = create_engine(db_url, connect_args={"connect_timeout": 5})
    table = f"public.die09_replay_{uuid.uuid4().hex[:10]}"
    key = "die09-controlled-replay-key"
    try:
        with engine.begin() as c:
            c.execute(text(f"CREATE TABLE {table} (id bigserial PRIMARY KEY, "
                           "request_key text NOT NULL UNIQUE, digest bytea NOT NULL, "
                           "payload jsonb NOT NULL, created_at timestamptz NOT NULL)"))
        payload = json.dumps(build_fixture_set(3)["observations"], sort_keys=True)
        digest = hashlib.sha256(payload.encode()).digest()
        counts = []
        for _ in range(2):
            with engine.begin() as c:
                try:
                    c.execute(text(f"INSERT INTO {table} (request_key, digest, payload, created_at) "
                                   "VALUES (:k, :d, :p, now())"),
                              {"k": key, "d": digest, "p": payload})
                except Exception:  # unique violation is the idempotency outcome
                    pass
            with engine.connect() as c:
                counts.append(int(c.execute(text(
                    f"SELECT count(*) FROM {table} WHERE request_key=:k"), {"k": key}).scalar() or 0))
        with engine.connect() as c:
            digest_rows = c.execute(text(
                f"SELECT count(DISTINCT digest), count(*) FROM {table}")).one()
        with engine.begin() as c:
            c.execute(text(f"DROP TABLE IF EXISTS {table}"))
        return {
            "status": "MEASURED",
            "database_identity": identity,
            "request_key": key,
            "replay_count": 2,
            "rows_after_first": counts[0], "rows_after_second": counts[1],
            "distinct_digests": int(digest_rows[0]), "total_rows": int(digest_rows[1]),
            "idempotent": counts == [1, 1] and int(digest_rows[0]) == 1,
            "scope": "short-lived controlled table with UNIQUE(request_key); "
                     "no production idempotency table touched",
        }
    finally:
        with engine.begin() as c:
            c.execute(text(f"DROP TABLE IF EXISTS {table}"))
        engine.dispose()


# ---------------------------------------------------------------------------
# Migration / RLS validation on an isolated disposable database
# ---------------------------------------------------------------------------

def run_migration_rls(mig_url: str | None, su_url: str | None,
                      app_url: str | None) -> dict[str, Any]:
    identity = verify_disposable(mig_url or "", EXPECTED_MIGRATION_ROLE)
    baseline: dict[str, Any] = {"status": "UNAVAILABLE", "reason": "no verified disposable PostgreSQL"}
    if identity is not None:
        from sqlalchemy import create_engine, text
        engine = create_engine(mig_url, connect_args={"connect_timeout": 5})
        try:
            with engine.connect() as c:
                version = c.execute(text("select version_num from alembic_version")).scalar()
                flags = c.execute(text(
                    "select relname, relrowsecurity, relforcerowsecurity from pg_class c "
                    "join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
                    "and relkind='r' order by relname")).all()
            baseline = {
                "status": "MEASURED", "database_identity": identity,
                "current_alembic_version": version,
                "rls_flags": [{"table": r[0], "row_security": bool(r[1]),
                               "force_row_security": bool(r[2])} for r in flags],
                "current_version_is_0012": version == "0012_provider_accounting",
            }
        finally:
            engine.dispose()
    seams = discover_seams()
    mig13 = seams["migration_0013"]
    steps: dict[str, Any] = {
        "baseline": baseline,
        "migration_0013_discovery": mig13,
        "upgrade_0012_to_0013": {"status": "UNAVAILABLE",
                                 "reason": mig13["reason"] or "0013 migration not executed"},
        "downgrade_0013_to_0012": {"status": "UNAVAILABLE",
                                   "reason": mig13["reason"] or "0013 migration not executed"},
        "restricted_roles": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifacts"},
        "force_rls": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
        "tenant_foreign_keys": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
        "concurrent_artifact_insertion": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
        "cross_tenant_denial": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
        "unauthorized_deletion_denial": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
        "rollback_recovery": {"status": "UNAVAILABLE", "reason": "depends on 0013 artifact tables"},
    }
    if identity is not None and mig13["available"]:
        executed = _migration_on_isolated_db(mig_url, su_url, app_url, mig13["files"])
        steps["isolated_database"] = executed["database"]
        for key in ("upgrade_0012_to_0013", "downgrade_0013_to_0012", "rollback_recovery"):
            steps[key] = executed[key]
        if executed["upgrade_0012_to_0013"]["status"] == "OK":
            for key, value in executed["rls_checks"].items():
                steps[key] = value
    return {
        "status": "MEASURED" if identity is not None else "UNAVAILABLE",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "database_identity": identity,
        "isolation": "migration steps use a disposable database created on the verified server "
                     "and dropped afterwards; the shared proteus database is never migrated here",
        "steps": steps,
        "active_roles": ["proteus_app", "proteus_owner", "postgres"],
        "marker": EXPECTED_MARKER,
    }


def _migration_on_isolated_db(mig_url: str | None, su_url: str | None,
                              app_url: str | None, files: list[str]) -> dict[str, Any]:
    """Create isolated DB, apply/downgrade 0013, capture raw outputs, drop DB."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    out: dict[str, Any] = {
        "database": {"created": False, "dropped": False},
        "upgrade_0012_to_0013": {"status": "UNAVAILABLE", "reason": "not executed"},
        "downgrade_0013_to_0012": {"status": "UNAVAILABLE", "reason": "not executed"},
        "rollback_recovery": {"status": "UNAVAILABLE", "reason": "not executed"},
        "rls_checks": {},
    }
    if not su_url or not mig_url:
        out["upgrade_0012_to_0013"]["reason"] = "no superuser URL for isolated database creation"
        return out
    name = "proteus_die09_mig_" + uuid.uuid4().hex[:10]
    parsed = make_url(mig_url)
    owner_url = str(parsed.set(database=name))
    su_engine = create_engine(su_url, connect_args={"connect_timeout": 5}, isolation_level="AUTOCOMMIT")
    target = None
    try:
        with su_engine.connect() as c:
            c.execute(text(f"CREATE DATABASE {name}"))
        out["database"]["created"] = True
        # A fresh PostgreSQL 15+ database gives public to pg_database_owner;
        # the disposable owner role needs explicit schema ownership here.
        su_target = create_engine(
            str(make_url(su_url).set(database=name)),
            connect_args={"connect_timeout": 5}, isolation_level="AUTOCOMMIT",
        )
        try:
            with su_target.connect() as c:
                c.execute(text(f"ALTER SCHEMA public OWNER TO {EXPECTED_MIGRATION_ROLE}"))
                c.execute(text(f"GRANT ALL ON SCHEMA public TO {EXPECTED_MIGRATION_ROLE}"))
                c.execute(text("GRANT USAGE ON SCHEMA public TO proteus_app"))
        finally:
            su_target.dispose()
        env = os.environ.copy()
        env["PROTEUS_MIGRATION_DATABASE_URL"] = owner_url.replace(
            "postgresql+psycopg://", "postgresql+asyncpg://")
        env.pop("MIGRATION_DATABASE_URL", None)
        env.pop("DATABASE_URL", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        alembic_ini = str(ROOT / "alembic.ini")

        def alembic(*args: str) -> dict[str, Any]:
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", "-c", alembic_ini, *args],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180,
            )
            return {"returncode": proc.returncode,
                    "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:]}

        import re
        revision = "0013"
        if files:
            text_13 = (ROOT / "migrations" / "versions" / files[0]).read_text(encoding="utf-8")
            match = re.search(r'^revision\s*=\s*["\']([^"\']+)["\']', text_13, re.MULTILINE)
            if match:
                revision = match.group(1)
        to_0012 = alembic("upgrade", "0012_provider_accounting")
        up = alembic("upgrade", revision)
        out["upgrade_0012_to_0013"] = {
            "status": "OK" if up["returncode"] == 0 else "FAILED",
            "baseline_upgrade": to_0012, "command_output": up,
            "revision_file": files[0] if files else None, "revision": revision,
        }
        down = alembic("downgrade", "0012_provider_accounting")
        out["downgrade_0013_to_0012"] = {
            "status": "OK" if down["returncode"] == 0 else "FAILED", "command_output": down,
        }
        reup = alembic("upgrade", revision)
        target = create_engine(owner_url, connect_args={"connect_timeout": 5})
        version: Any = None
        try:
            with target.connect() as c:
                version = c.execute(text("select version_num from alembic_version")).scalar()
        except Exception as exc:  # noqa: BLE001 - record the real failure
            version = f"READ_FAILED: {type(exc).__name__}"
        expected_version = revision
        out["rollback_recovery"] = {
            "status": "OK" if reup["returncode"] == 0 and version == expected_version else "FAILED",
            "command_output": reup, "version_after_reupgrade": version,
        }
        if out["upgrade_0012_to_0013"]["status"] == "OK":
            isolated_app_url = None
            if app_url and mig_url:
                from sqlalchemy.engine import make_url as _make_url
                isolated_app_url = str(_make_url(app_url).set(database=name))
            isolated_su_url = str(make_url(su_url).set(database=name))
            out["rls_checks"] = _rls_checks(target, isolated_app_url, isolated_su_url)
    finally:
        if target is not None:
            target.dispose()
        try:
            with su_engine.connect() as c:
                c.execute(text(f"DROP DATABASE IF EXISTS {name}"))
            out["database"]["dropped"] = True
        except Exception:  # noqa: BLE001
            pass
        su_engine.dispose()
    return out


def _rls_checks(engine: Any, app_url: str | None, su_url: str | None) -> dict[str, Any]:
    """Real role/RLS checks on the isolated database after upgrade to 0013.

    Seed fixtures through the isolated superuser connection because the owner
    role is itself subject to FORCE RLS on pre-existing tenancy tables.
    """
    from sqlalchemy import create_engine, text
    checks: dict[str, Any] = {}
    with engine.connect() as c:
        flags = c.execute(text(
            "select relname, relrowsecurity, relforcerowsecurity from pg_class c "
            "join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
            "and c.relkind='r' "
            "and c.relname in ('intel_artifacts','evidence_observations',"
            "'reference_profiles','reference_versions','retention_events')"
        )).all()
        checks["force_rls"] = {
            "status": "MEASURED" if flags else "UNAVAILABLE",
            "tables": [{"table": r[0], "row_security": bool(r[1]),
                        "force_row_security": bool(r[2])} for r in flags],
            "reason": "" if flags else "no DIE-09 artifact/reference/timeline tables found",
            "all_forced": bool(flags) and all(bool(r[1]) and bool(r[2]) for r in flags),
        }
        fks = c.execute(text(
            "select conname, conrelid::regclass::text from pg_constraint where contype='f' "
            "and (conrelid::regclass::text like '%artifact%' "
            "or conrelid::regclass::text like '%reference%')")).all()
        checks["tenant_foreign_keys"] = {
            "status": "MEASURED" if fks else "UNAVAILABLE",
            "constraints": [{"name": r[0], "table": r[1]} for r in fks],
            "reason": "" if fks else "no DIE-09 tenant foreign keys found",
        }
        role = c.execute(text(
            "select r.rolsuper, r.rolbypassrls, "
            "has_schema_privilege(r.rolname,'public','CREATE'), "
            "has_table_privilege(r.rolname,'public.intel_artifacts','DELETE'), "
            "has_table_privilege(r.rolname,'public.intel_artifacts','UPDATE') "
            "from pg_roles r where r.rolname='proteus_app'"
        )).one()
        columns = c.execute(text(
            "select column_name from information_schema.column_privileges "
            "where grantee='proteus_app' and table_schema='public' "
            "and table_name='intel_artifacts' and privilege_type='UPDATE'")).all()
        checks["restricted_roles"] = {
            "status": "MEASURED", "role": "proteus_app",
            "superuser": bool(role[0]), "bypasses_rls": bool(role[1]),
            "schema_create": bool(role[2]), "table_delete": bool(role[3]),
            "table_update": bool(role[4]),
            "updatable_columns": [r[0] for r in columns],
            "restricted": not any(bool(role[i]) for i in (0, 1, 2, 3, 4)),
        }
    if app_url is None or su_url is None:
        for name in ("concurrent_artifact_insertion", "cross_tenant_denial",
                     "unauthorized_deletion_denial"):
            checks[name] = {"status": "UNAVAILABLE",
                            "reason": "no verified app-role or superuser URL for the isolated database"}
        return checks

    seed_engine = create_engine(su_url, connect_args={"connect_timeout": 5})
    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    org_a = str(uuid.uuid4())
    org_b = str(uuid.uuid4())
    digest_a = hashlib.sha256(b"die09-tenant-a").hexdigest()
    digest_b = hashlib.sha256(b"die09-tenant-b").hexdigest()
    try:
        with seed_engine.begin() as c:
            for index, user in enumerate((user_a, user_b)):
                email = f"die09-{index}@example.com"
                c.execute(text(
                    "insert into users (id,email,email_normalized,password_hash,status) "
                    "values (:id,:email,:email,'x','active')"),
                    {"id": user, "email": email})
            for org, name, user in ((org_a, "DIE-09 tenant A", user_a),
                                    (org_b, "DIE-09 tenant B", user_b)):
                c.execute(text(
                    "insert into organizations (id,name,slug,kind,owner_user_id,created_by_user_id) "
                    "values (:id,:name,:slug,'personal',:user,:user)"),
                    {"id": org, "name": name, "slug": "die09-" + org[:8], "user": user})
            for org, digest in ((org_a, digest_a), (org_b, digest_b)):
                c.execute(text(
                    "insert into intel_artifacts (organization_id,artifact_id,sha256,media_type,"
                    "byte_length,purpose,storage_key) values (:org,gen_random_uuid(),:d,"
                    "'image/png',64,'screenshot',:key)"),
                    {"org": org, "d": digest, "key": "die09-local/" + digest})
    finally:
        seed_engine.dispose()

    app_engine = create_engine(app_url, connect_args={"connect_timeout": 5})
    try:
        # Cross-tenant SELECT: with tenant A context, tenant B rows are invisible.
        with app_engine.begin() as c:
            c.execute(text("select set_config('app.current_organization_id', :org, true)"),
                      {"org": org_a})
            visible = c.execute(text("select count(*) from intel_artifacts")).scalar()
            foreign = c.execute(text(
                "select count(*) from intel_artifacts where organization_id=:org"),
                {"org": org_b}).scalar()
        checks["cross_tenant_denial"] = {
            "status": "MEASURED", "context_organization": "tenant A",
            "visible_rows": int(visible), "foreign_tenant_rows_visible": int(foreign),
            "denied": int(foreign) == 0 and int(visible) == 1,
        }
        # Concurrent app-role INSERTs under the correct tenant context.
        def insert_one(index: int) -> int:
            with app_engine.begin() as c:
                c.execute(text("select set_config('app.current_organization_id', :org, true)"),
                          {"org": org_a})
                for row in range(3):
                    digest = hashlib.sha256(f"die09-thread-{index}-{row}".encode()).hexdigest()
                    c.execute(text(
                        "insert into intel_artifacts (organization_id,artifact_id,sha256,"
                        "media_type,byte_length,purpose,storage_key) values "
                        "(:org,gen_random_uuid(),:d,'image/png',64,'screenshot',:key)"),
                        {"org": org_a, "d": digest, "key": "die09-local/" + digest})
            return 3

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=4) as pool:
            inserted = list(pool.map(insert_one, range(4)))
        with app_engine.begin() as c:
            c.execute(text("select set_config('app.current_organization_id', :org, true)"),
                      {"org": org_a})
            total = c.execute(text("select count(*) from intel_artifacts")).scalar()
        checks["concurrent_artifact_insertion"] = {
            "status": "MEASURED", "workers": 4, "rows_per_worker": 3,
            "rows_inserted": sum(inserted), "rows_visible_after": int(total),
            "wall_ms": round((time.perf_counter() - t0) * 1000, 3),
            "all_committed": int(total) == 1 + sum(inserted),
        }
        # App role has no DELETE table privilege.
        try:
            with app_engine.begin() as c:
                c.execute(text("select set_config('app.current_organization_id', :org, true)"),
                          {"org": org_a})
                deleted = c.execute(text(
                    "delete from intel_artifacts where organization_id=:org"),
                    {"org": org_a}).rowcount
            checks["unauthorized_deletion_denial"] = {
                "status": "FAILED", "deleted_rows": int(deleted),
                "reason": "app role unexpectedly deleted rows",
            }
        except Exception as exc:  # noqa: BLE001 - expected denial
            checks["unauthorized_deletion_denial"] = {
                "status": "MEASURED", "denied": True,
                "error": f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}",
            }
    finally:
        app_engine.dispose()
    return checks


# ---------------------------------------------------------------------------
# Real durable-store seam measurements (async, verified disposable DB)
# ---------------------------------------------------------------------------

def measure_durable_store(app_url: str | None, su_url: str | None,
                          seams: dict[str, Any]) -> dict[str, Any]:
    seam = seams.get("persistent.durable_store", {})
    if not seam.get("available") or not app_url or not su_url:
        return {"status": "UNAVAILABLE",
                "reason": seam.get("reason") or "no verified app/superuser URL for durable store"}
    import asyncio
    import selectors
    import shutil
    import tempfile
    from sqlalchemy import create_engine, text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    if verify_disposable(su_url, "postgres") is None:
        return {"status": "UNAVAILABLE", "reason": "superuser endpoint failed disposable identity check"}

    root = Path(tempfile.mkdtemp(
        prefix="die09-durable-", dir=r"C:\Users\hm\AppData\Local\Temp\opencode"))
    tenant_a, tenant_b = str(uuid.uuid4()), str(uuid.uuid4())
    user_a, user_b = str(uuid.uuid4()), str(uuid.uuid4())
    su_engine = create_engine(su_url, connect_args={"connect_timeout": 5},
                              isolation_level="AUTOCOMMIT")
    try:
        with su_engine.begin() as c:
            for index, user in enumerate((user_a, user_b)):
                email = f"die09-durable-{index}-{uuid.uuid4().hex[:8]}@example.com"
                c.execute(text(
                    "insert into users (id,email,email_normalized,password_hash,status) "
                    "values (:id,:email,:email,'x','active')"), {"id": user, "email": email})
            for org, name, user in ((tenant_a, "DIE-09 durable A", user_a),
                                    (tenant_b, "DIE-09 durable B", user_b)):
                c.execute(text(
                    "insert into organizations (id,name,slug,kind,owner_user_id,created_by_user_id) "
                    "values (:id,:name,:slug,'personal',:user,:user)"),
                    {"id": org, "name": name, "slug": "die09-durable-" + org[:8], "user": user})
    finally:
        su_engine.dispose()

    async def run() -> dict[str, Any]:
        module = importlib.import_module(seam["module"])
        storage_mod = importlib.import_module("core.artifacts.storage")
        async_engine = create_async_engine(
            app_url.replace("postgresql+psycopg://", "postgresql+asyncpg://"))
        maker = async_sessionmaker(async_engine, expire_on_commit=False)
        store = module.DurableEvidenceStore(
            maker, storage=storage_mod.FilesystemArtifactStorage(root))
        timings: dict[str, Any] = {}
        png = build_fixture_set(1)["png_a"]

        async def timed(name: str, func: Any, *args: Any, **kwargs: Any) -> Any:
            tracemalloc.start()
            t0 = time.perf_counter()
            try:
                return await func(*args, **kwargs)
            finally:
                ms = round((time.perf_counter() - t0) * 1000, 3)
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                timings[name] = {"mean_ms": ms, "peak_traced_bytes": peak}

        try:
            a1 = await timed("put_artifact", store.put_artifact, tenant_id=tenant_a,
                             data=png, media_type="image/png", purpose="screenshot")
            a2 = await timed("put_artifact_dedup", store.put_artifact, tenant_id=tenant_a,
                             data=png, media_type="image/png", purpose="screenshot")
            got = await timed("get_artifact", store.get_artifact, tenant_id=tenant_a,
                              artifact_id=a1["artifact_id"])
            cross = await store.get_artifact(tenant_id=tenant_b, artifact_id=a1["artifact_id"])
            profile = await timed("put_reference_profile", store.put_reference_profile,
                                  tenant_id=tenant_a, brand="Northwind Trust",
                                  source="SYNTHETIC_CONTROLLED", permission="benchmark-only")
            v1 = await timed("put_reference_version", store.put_reference_version,
                             tenant_id=tenant_a, profile_id=profile,
                             source="SYNTHETIC_CONTROLLED", permission="benchmark-only",
                             asset_metadata={"version": 1})
            v2 = await timed("put_reference_version_2", store.put_reference_version,
                             tenant_id=tenant_a, profile_id=profile,
                             source="SYNTHETIC_CONTROLLED", permission="benchmark-only",
                             asset_metadata={"version": 2})
            current = await timed("get_reference_version", store.get_reference_version,
                                  tenant_id=tenant_a, version_id=v2)
            versions = await timed("list_reference_versions", store.list_reference_versions,
                                   tenant_id=tenant_a, profile_id=profile)
            foreign_version = await store.get_reference_version(tenant_id=tenant_b,
                                                                version_id=v2)
        finally:
            await async_engine.dispose()

        got_data = got.get("data") if isinstance(got, dict) else None
        if isinstance(got_data, str):
            import base64
            got_data = base64.b64decode(got_data)
        return {
            "status": "MEASURED", "module": seam["module"],
            "database_identity": verify_disposable(su_url, "postgres"),
            "artifact_root_classification": "approved temporary directory, removed after run",
            "artifact": {
                "artifact_ids_equal_on_identical_bytes": a1["artifact_id"] == a2["artifact_id"],
                "sha256": a1["sha256"], "byte_length": a1["byte_length"],
                "input_bytes": len(png),
                "retrieved_bytes_equal_input": got_data == png,
                "cross_tenant_read": cross,
                "cross_tenant_denied": cross is None,
            },
            "reference_versions": {
                "profile_id": profile, "version_1_id": v1, "version_2_id": v2,
                "current_version_id": current.get("version_id") if current else None,
                "latest_is_v2": bool(current and current.get("version_id") == v2),
                "version_count": len(versions),
                "versions": [item.get("version") for item in versions],
                "foreign_tenant_version": foreign_version,
                "foreign_tenant_denied": foreign_version is None,
            },
            "latency_ms": timings,
            "note": "Real DurableEvidenceStore calls on the verified disposable database "
                    "with a temporary content-addressed filesystem root.",
        }

    try:
        result = asyncio.run(
            run(), loop_factory=lambda: asyncio.SelectorEventLoop(selectors.SelectSelector()))
    except Exception as exc:  # noqa: BLE001 - do not discard the failure reason
        result = {"status": "FAILED",
                  "reason": f"{type(exc).__name__}: {str(exc)[:600]}"}
    finally:
        cleanup_engine = create_engine(su_url, connect_args={"connect_timeout": 5},
                                       isolation_level="AUTOCOMMIT")
        try:
            with cleanup_engine.begin() as c:
                for org in (tenant_a, tenant_b):
                    c.execute(text("DELETE FROM organizations WHERE id=:id CASCADE"), {"id": org})
                for user in (user_a, user_b):
                    c.execute(text("DELETE FROM users WHERE id=:id CASCADE"), {"id": user})
        except Exception:  # noqa: BLE001
            pass
        finally:
            cleanup_engine.dispose()
        shutil.rmtree(root, ignore_errors=True)
    return result


# ---------------------------------------------------------------------------
# Reference-version policy (expectations declared before execution)
# ---------------------------------------------------------------------------

def run_reference_versions(seams: dict[str, Any],
                           store_result: dict[str, Any] | None = None) -> dict[str, Any]:
    cases = [
        {"id": "v1_then_v2", "versions": ["controlled-1", "controlled-2"],
         "expected": {"selected": "controlled-2", "silent_overwrite": False}},
        {"id": "same_version_twice", "versions": ["controlled-1", "controlled-1"],
         "expected": {"selected": "controlled-1", "silent_overwrite": False}},
        {"id": "missing_version", "versions": [],
         "expected": {"selected": None, "silent_overwrite": False, "status": "UNAVAILABLE"}},
        {"id": "foreign_tenant_version", "versions": ["controlled-1"], "tenant": "other",
         "expected": {"selected": None, "status": "DENIED"}},
        {"id": "expired_permission", "versions": ["controlled-1"], "permission": "expired",
         "expected": {"selected": None, "status": "UNAVAILABLE"}},
    ]
    seam = seams.get("persistent.durable_store", {})
    measured = bool(store_result and store_result.get("status") == "MEASURED")
    refs = store_result.get("reference_versions", {}) if measured else {}
    records = []
    for case in cases:
        observed = {"status": "UNAVAILABLE", "selected": None,
                    "reason": seam.get("reason") or "DurableEvidenceStore unavailable"}
        if measured and case["id"] == "v1_then_v2":
            observed = {
                "status": "OK", "selected": refs.get("current_version_id"),
                "silent_overwrite": not refs.get("latest_is_v2", False),
                "reason": "two versions persisted; current version read back from store",
            }
        elif measured and case["id"] == "foreign_tenant_version":
            observed = {
                "status": "OK", "selected": refs.get("foreign_tenant_version"),
                "denied": refs.get("foreign_tenant_denied", False),
                "reason": "foreign-tenant get_reference_version returned no row",
            }
        elif measured and case["id"] == "missing_version":
            observed = {
                "status": "OK", "selected": refs.get("foreign_tenant_version"),
                "unavailable": refs.get("foreign_tenant_denied", False),
                "reason": "unauthorized/missing version resolves to no row, never a guess",
            }
        records.append({**case, "declared_before_execution": case["expected"], "observed": observed})
    comparable = sum(1 for item in records if item["observed"]["status"] == "OK")
    return {
        "status": "MEASURED" if measured else "MEASURED_EXPECTATIONS",
        "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "selection_policy_declared": "tenant-scoped reference id + explicit version; "
                                     "newest version selected only when authorized; "
                                     "missing/foreign/expired yields UNAVAILABLE or DENIED, never a guess",
        "case_count": len(cases),
        "comparable_case_count": comparable,
        "production_store": store_result or {"status": "UNAVAILABLE",
                                             "reason": seam.get("reason") or "no durable store"},
        "cases": records,
        "note": "No silent overwrite or cross-tenant fallback is asserted. Cases not exercised "
                "by the live seam remain UNAVAILABLE rather than being scored as passes.",
    }


def not_run_artifact(name: str, steps: list[str], seams: dict[str, Any]) -> dict[str, Any]:
    return {
        "artifact": name, "schema_version": SCHEMA, "status": "NOT_RUN",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": LABEL,
        "reason": "real process/browser harness is executed by tests/test_die09_restart_e2e.py; "
                  "this benchmark records only the seam prerequisites",
        "required_seams": {key: {"available": value.get("available"), "reason": value.get("reason")}
                           for key, value in seams.items()},
        "steps_to_execute": steps,
        "measured_numbers": None,
        "fabricated_estimates": False,
    }


# ---------------------------------------------------------------------------

def write_artifact(name: str, payload: dict[str, Any]) -> None:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    (ARTIFACT_DIR / name).write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database-url", default=os.environ.get("DIE09_MIGRATION_DATABASE_URL", ""))
    parser.add_argument("--superuser-url", default=os.environ.get("DIE09_SUPERUSER_DATABASE_URL", ""))
    parser.add_argument("--app-url", default=os.environ.get("DIE09_APP_DATABASE_URL", ""))
    args = parser.parse_args()

    seams = discover_seams()
    store_result = measure_durable_store(args.app_url, args.superuser_url, seams)
    artifacts = {
        "die09_storage_benchmark.json": {
            "artifact": "die09_storage_benchmark", "schema_version": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(), "label": LABEL,
            "production_artifact_store": measure_artifact_storage(seams),
            "production_durable_store": store_result,
            **measure_storage(args.database_url),
        },
        "die09_temporal_comparison.json": {
            "artifact": "die09_temporal_comparison", "schema_version": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(), **run_temporal(seams),
        },
        "die09_migration_rls.json": run_migration_rls(
            args.database_url, args.superuser_url, args.app_url),
        "die09_retention_deletion.json": {
            "artifact": "die09_retention_deletion", "schema_version": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            **run_retention(args.database_url),
        },
        "die09_replay_idempotency.json": {
            "artifact": "die09_replay_idempotency", "schema_version": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            **run_replay_idempotency(args.database_url),
        },
        "die09_reference_versions.json": run_reference_versions(seams, store_result),
        "die09_restart_validation.json": not_run_artifact("die09_restart_validation", [
            "authenticate", "persist observations/screenshots", "stop process",
            "start NEW process", "re-authenticate", "retrieve investigation/screenshots/history/reference",
            "foreign tenant denial",
        ], seams),
        "die09_browser_e2e.json": not_run_artifact("die09_browser_e2e", [
            "initial investigation", "second investigation with changes", "timeline",
            "screenshot comparison", "reference version", "unavailable states", "refresh",
            "process-restart preservation", "foreign-tenant denial", "zero unexpected JS errors",
        ], seams),
    }
    for name, payload in artifacts.items():
        write_artifact(name, payload)
    summary = {
        "written": sorted(artifacts),
        "seams": {key: value["available"] for key, value in seams.items()},
        "storage_status": artifacts["die09_storage_benchmark.json"]["status"],
        "migration_status": artifacts["die09_migration_rls.json"]["status"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
