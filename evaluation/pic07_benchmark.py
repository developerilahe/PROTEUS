"""PIC-07 resource benchmark: local evidence-processing workloads (offline/DB-disposable).

    python -m evaluation.pic07_benchmark --phase before
    python -m evaluation.pic07_benchmark --phase after
Pure path always runs; DB path runs when PROTEUS_TEST_* env is configured.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import statistics
import sys
import time
import tracemalloc
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.enrichment.models import (  # noqa: E402
    DomainEnrichment, DnsEnrichment, LookupResult, LookupStatus, Registration,
)
from core.intelligence.adapters import observations_from_enrichment  # noqa: E402
from core.intelligence.evidence import correlate  # noqa: E402
from core.models import Candidate, DnsFacts  # noqa: E402
from core.scoring import analyze_candidate  # noqa: E402
from core.verification import assess_verification  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-07"
NOW = "2026-12-01T00:00:00Z"
SIZES = [10, 50, 100, 250, 500]
REPEATS = 5


def _enrichment(i: int):
    domain = f"host-{i}.pic07.example"
    return DomainEnrichment(
        domain=domain, registrable=domain,
        rdap=LookupResult(status=LookupStatus.FOUND, source="RDAP",
                          checked_at=NOW,
                          data=Registration(registration_date="2019-04-02T00:00:00Z",
                                            registrar="Example Registrar")),
        dns=DnsEnrichment(a=LookupResult(status=LookupStatus.FOUND, source="System DNS",
                                         checked_at=NOW, data=(f"203.0.113.{i % 250}",))),
    ), DnsFacts(a_records=(f"203.0.113.{i % 250}",), created_days_ago=2500,
                registrar="Example Registrar", source="LIVE PUBLIC", dns_status="resolved")


def _candidate(i: int) -> Candidate:
    domain = f"acmec0rp-{i}.example"
    return Candidate(domain=domain, ascii_form=domain, registrable=domain,
                     family="substitution", rule="digit_for_letter",
                     technique="character_substitution", importance="High", weight=70)


def pure_workload(n: int) -> dict[str, Any]:
    """Normalize + correlate + assess n records; count operations (no DB)."""
    enrichments = [_enrichment(i) for i in range(n)]
    started = time.perf_counter()
    all_obs = []
    for enrichment, facts in enrichments:
        all_obs.extend(observations_from_enrichment(
            enrichment.domain, enrichment=enrichment, facts=facts, collected_at=NOW))
    t_norm = time.perf_counter()
    corr = correlate(all_obs)
    t_corr = time.perf_counter()
    assessed = 0
    for i, (enrichment, facts) in enumerate(enrichments):
        candidate = _candidate(i)
        finding = analyze_candidate("acmecorp.example", candidate, facts,
                                    allowlist={"acmecorp.example"})
        assessment = assess_verification("acmecorp.example", candidate, facts,
                                         enrichment=enrichment)
        assessed += int(finding is not None and assessment.eligible)
    t_assess = time.perf_counter()
    return {
        "records": n,
        "observations_emitted": len(all_obs),
        "observations_after_correlation": len(corr.observations),
        "duplicates_collapsed": corr.duplicates_collapsed,
        "assessed_eligible": assessed,
        "ms_normalize": round((t_norm - started) * 1000, 2),
        "ms_correlate": round((t_corr - t_norm) * 1000, 2),
        "ms_assess": round((t_assess - t_corr) * 1000, 2),
        "ms_total": round((t_assess - started) * 1000, 2),
    }


def benchmark_pure() -> dict[str, Any]:
    results = {}
    for n in SIZES:
        runs = [pure_workload(n) for _ in range(REPEATS)]
        results[str(n)] = {
            "median_ms_total": round(statistics.median(r["ms_total"] for r in runs), 2),
            "min_ms_total": min(r["ms_total"] for r in runs),
            "max_ms_total": max(r["ms_total"] for r in runs),
            "median_ms_normalize": round(statistics.median(r["ms_normalize"] for r in runs), 2),
            "median_ms_correlate": round(statistics.median(r["ms_correlate"] for r in runs), 2),
            "median_ms_assess": round(statistics.median(r["ms_assess"] for r in runs), 2),
            "observations": runs[0]["observations_emitted"],
            "after_correlation": runs[0]["observations_after_correlation"],
            "assessed_eligible": runs[0]["assessed_eligible"],
        }
    tracemalloc.start()
    pure_workload(500)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    results["peak_memory_500"] = {"tracemalloc_peak_mib": round(peak / 1048576, 3)}
    return results


def _record(i: int, entity: str) -> dict[str, Any]:
    seed = f"pic07-{entity}-{i}"
    return {
        "observation_id": f"pic07-obs-{i}", "domain": entity, "evidence_type": "DNS_A",
        "fingerprint": hashlib.sha256(seed.encode()).hexdigest(),
        "observed_at": NOW, "collected_at": "2026-12-01T00:05:00+00:00",
        "provider_id": "native-dns", "upstream_source": "native-dns",
        "status": "OBSERVED", "provenance": "DIRECT_OBSERVATION",
        "comparison_kind": "dns",
        "comparison_fields": {"A": [f"203.0.113.{i % 250}"]},
    }


async def db_workload(n: int, org: uuid.UUID, user: uuid.UUID, store, inv: str) -> dict[str, Any]:
    import persistence.service as service
    from core.temporal.engine import ChangeEngine

    entity = f"pic07-{org.hex[:8]}.example"
    records = [_record(i, entity) for i in range(n)]
    started = time.perf_counter()
    outcome = await service.prepare_durable_evidence(
        object(), organization_id=org, investigation_id=inv, entity=entity,
        records=records, store=store, engine=ChangeEngine(), tenant_id=str(org))
    t_persist = time.perf_counter()
    hist = await service.entity_observation_history(
        object(), organization_id=org, entity_type="domain", entity=entity,
        store=store, tenant_id=str(org), limit=500)
    t_hist = time.perf_counter()
    # duplicate replay of the same batch: persistence must dedup, not duplicate rows
    outcome2 = await service.prepare_durable_evidence(
        object(), organization_id=org, investigation_id=inv, entity=entity,
        records=records, store=store, engine=ChangeEngine(), tenant_id=str(org))
    hist2 = await service.entity_observation_history(
        object(), organization_id=org, entity_type="domain", entity=entity,
        store=store, tenant_id=str(org), limit=500)
    return {
        "records_submitted": n,
        "first_accepted": outcome.accepted_observations,
        "history_after_first": len(hist.get("items", [])),
        "history_after_duplicate_replay": len(hist2.get("items", [])),
        "duplicate_replay_accepted_reported": outcome2.accepted_observations,
        "ms_persist": round((t_persist - started) * 1000, 2),
        "ms_retrieve": round((t_hist - t_persist) * 1000, 2),
        "available": outcome.available,
    }


async def benchmark_db() -> dict[str, Any]:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool
    from persistence.durable_store import DurableEvidenceStore

    app_url = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
    su_url = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
    if not app_url or not su_url:
        return {"skipped": True, "reason": "disposable PostgreSQL env not configured"}
    org, user, inv = uuid.uuid4(), uuid.uuid4(), str(uuid.uuid4())
    su = create_async_engine(su_url, poolclass=NullPool)
    try:
        async with su.begin() as conn:
            await conn.execute(text(
                "INSERT INTO public.users (id,email,email_normalized,password_hash) "
                "VALUES (:i,:e,:e,'pic07-fixture') ON CONFLICT (id) DO NOTHING"),
                {"i": user, "e": f"{user.hex}@pic07.example"})
            await conn.execute(text(
                "INSERT INTO public.organizations (id,name,slug,kind,owner_user_id,created_by_user_id) "
                "VALUES (:o,:n,:s,'personal',:u,:u) ON CONFLICT (id) DO NOTHING"),
                {"o": org, "n": "pic07", "s": f"pic07-{org.hex[:8]}", "u": user})
            await conn.execute(text(
                "INSERT INTO public.scans (id,organization_id,created_by_user_id,brand,"
                "scan_pass,online_enrich,inspect_websites) "
                "VALUES (:id,:o,:u,'pic07.example',1,false,false) ON CONFLICT (id) DO NOTHING"),
                {"id": inv, "o": org, "u": user})
    finally:
        await su.dispose()
    engine = create_async_engine(app_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    store = DurableEvidenceStore(factory)
    results: dict[str, Any] = {}
    try:
        for n in SIZES:
            runs = []
            for _ in range(3):
                runs.append(await db_workload(n, org, user, store, inv))
            results[str(n)] = {
                "median_ms_persist": round(statistics.median(r["ms_persist"] for r in runs), 2),
                "median_ms_retrieve": round(statistics.median(r["ms_retrieve"] for r in runs), 2),
                "history_after_first": runs[0]["history_after_first"],
                "history_after_duplicate_replay": runs[0]["history_after_duplicate_replay"],
            }
    finally:
        await engine.dispose()
    return results


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "after"
    OUT.mkdir(parents=True, exist_ok=True)
    pure = benchmark_pure()
    db = asyncio.run(benchmark_db())
    payload = {"checkpoint": "PIC-07", "phase": phase, "pure": pure, "db": db,
               "environment": {"python": sys.version.split()[0], "platform": sys.platform,
                               "repeats_pure": REPEATS}}
    fname = "baseline-resource-profile.json" if phase == "before" else "after-resource-profile.json"
    (OUT / fname).write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    return {"phase": phase, "pure_500_median_ms": pure["500"]["median_ms_total"],
            "db_skipped": db.get("skipped", False) if isinstance(db, dict) else False}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
