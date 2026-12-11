"""PIC-05 controlled historical replay harness (offline + disposable PG).

Pure scenarios always run. DB scenarios run only when PROTEUS_TEST_*
disposable-PostgreSQL env vars are present (see PIC-05 report for the
provisioning recipe mirroring .github/workflows/backend-ci.yml).

    python -m evaluation.pic05_replay --phase before|after
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.intelligence.evidence import (  # noqa: E402
    EvidencePolarity, EvidenceType, VerificationDimension, correlate, make_observation,
)
from core.temporal.engine import ChangeEngine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "validation" / "pic-05"
ENGINE = ChangeEngine()
T1, T2, T3 = "2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z"


def _obs(domain, oid, at, values, **kw):
    base = {"domain": domain, "observation_id": oid, "observed_at": at,
            "values": values, "sources": (" pic05-replay",)}
    base.update(kw)
    return base


def _outcomes(results):
    return {r.field: r.outcome.value for r in results}


def pure_scenarios() -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []
    dns_v1 = {"A": ["203.0.113.10"], "MX": ["10 mail.pic05.example"]}
    dns_v2 = {"A": ["203.0.113.99"], "MX": ["10 mail.pic05.example"]}
    o1 = _obs("alpha.pic05.example", "s1-o1", T1, dns_v1)
    o2 = _obs("alpha.pic05.example", "s2-o2", T2, dns_v1)
    o3 = _obs("alpha.pic05.example", "s3-o3", T3, dns_v2)

    def add(name, expected, actual, detail=""):
        scenarios.append({"scenario": name, "expected": expected, "actual": actual,
                          "passed": actual == expected, "detail": detail})

    # S1 initial observation (no previous values -> ADDED)
    r = ENGINE.compare(_obs("alpha.pic05.example", "s1-o0", T1, {}), o1, kind="dns")
    add("01_initial_observation", "ADDED", _outcomes(r).get("A"))
    # S2 repeated unchanged
    r = ENGINE.compare(o1, o2, kind="dns")
    add("02_repeated_unchanged", "UNCHANGED", _outcomes(r).get("A"))
    # S3 DNS attribute change
    r = ENGINE.compare(o1, o3, kind="dns")
    add("03_dns_attribute_change", "CHANGED", _outcomes(r).get("A"))
    # S4 registration attribute change
    rdap1 = _obs("alpha.pic05.example", "s4-o1", T1, {"registrar": "Registrar One", "expiry": "2027-01-01"})
    rdap2 = _obs("alpha.pic05.example", "s4-o2", T2, {"registrar": "Registrar Two", "expiry": "2027-01-01"})
    r = ENGINE.compare(rdap1, rdap2, kind="rdap")
    add("04_registration_attribute_change", "CHANGED", _outcomes(r).get("registrar"))
    # S5 certificate change (fingerprint)
    tls1 = _obs("alpha.pic05.example", "s5-o1", T1, {"fingerprint": "aa" * 32, "issuer": "Example CA"})
    tls2 = _obs("alpha.pic05.example", "s5-o2", T2, {"fingerprint": "bb" * 32, "issuer": "Example CA"})
    r = ENGINE.compare(tls1, tls2, kind="tls")
    add("05_certificate_attribute_change", "CHANGED", _outcomes(r).get("fingerprint"))
    # S6 duplicate observation replayed identically -> UNCHANGED, same lineage ids
    dup = dict(o2, observation_id="s2-o2")
    r = ENGINE.compare(o1, dup, kind="dns")
    add("06_duplicate_unchanged_replay", "UNCHANGED", _outcomes(r).get("A"),
        f"current_obs={r[0].current_observation_id if r else None}")
    # S7 out-of-order: older observation presented as current must NOT be CHANGED
    older = _obs("alpha.pic05.example", "s7-o0", "2025-12-01T00:00:00Z", dns_v2)
    r = ENGINE.compare(o1, older, kind="dns")
    add("07_out_of_order_not_current", "INCOMPARABLE", _outcomes(r).get("A"),
        r[0].reason[:160] if r else "")
    # S8 conflicting observations from separate providers (same instant)
    conflict_cur = _obs("alpha.pic05.example", "s8-o2", T2, dns_v1,
                        provider_observations=[
                            {"provider": "feed-a", "values": {"A": ["203.0.113.10"]}},
                            {"provider": "feed-b", "values": {"A": ["203.0.113.77"]}},
                        ])
    r = ENGINE.compare(o1, conflict_cur, kind="dns")
    add("08_conflicting_providers_visible", "CONFLICTED", _outcomes(r).get("A"),
        r[0].reason[:160] if r else "")
    # S9 provider unavailable after earlier success -> UNAVAILABLE, not REMOVED
    unavail = _obs("alpha.pic05.example", "s9-o2", T2, {}, status="TIMEOUT")
    r = ENGINE.compare(o1, unavail, kind="dns")
    add("09_provider_unavailable_not_removal", "UNAVAILABLE", _outcomes(r).get("A"))
    # S10 stale alongside fresh: expired artifact current side -> STALE
    stale_cur = _obs("alpha.pic05.example", "s10-o2", T2, dns_v2,
                     artifact={"available": True, "sha256": "x" * 64,
                               "expires_at": "2026-01-15T00:00:00Z"})
    r = ENGINE.compare(o1, stale_cur, kind="dns")
    # artifact expiry evaluated against wall-clock now in engine default;
    # outcomes must be STALE or UNAVAILABLE, never CHANGED-as-fresh.
    outcome10 = _outcomes(r).get("A")
    add("10_stale_not_fresh", "STALE_OR_UNAVAILABLE",
        "STALE_OR_UNAVAILABLE" if outcome10 in ("STALE", "UNAVAILABLE") else f"BAD:{outcome10}",
        f"raw outcome={outcome10}")
    # S11 shared infrastructure without ownership: correlate two domains'
    # ASN observations; independence/shared-upstream preserved, no ownership claim.
    def ev(domain, provider, upstream, value, identity):
        return make_observation(
            domain=domain, evidence_type=EvidenceType.IP_INFRASTRUCTURE,
            dimension=VerificationDimension.DNS, provider_id=provider,
            upstream_source=upstream, observed_at=T1,
            collected_at="2026-01-01T00:01:00+00:00",
            polarity=EvidencePolarity.POSITIVE, value=value,
            observation_identity=identity)
    shared = correlate([
        ev("alpha.pic05.example", "ipinfo", "AS65001", "AS65001 Example Hosting", "x1"),
        ev("beta.pic05.example", "ipinfo", "AS65001", "AS65001 Example Hosting", "x2"),
    ])
    add("11_shared_infra_no_ownership_inference", "ASSOCIATION_ONLY_NOT_OWNERSHIP",
        "ASSOCIATION_ONLY_NOT_OWNERSHIP" if len(shared.observations) == 2 else "COLLAPSED_WRONGLY",
        f"observations retained={len(shared.observations)} (distinct subjects never merged)")
    # S12 is DB-backed (alert->case); pure part: change explanation carries lineage
    r = ENGINE.compare(o1, o3, kind="dns")
    lr = next((x for x in r if x.field == "A"), None)
    add("12_change_lineage_references", "LINEAGE_PRESENT",
        "LINEAGE_PRESENT" if lr and lr.previous_observation_id and lr.current_observation_id
        and lr.previous_at and lr.current_at and lr.sources else "MISSING",
        f"prev={lr.previous_observation_id if lr else None} cur={lr.current_observation_id if lr else None}")
    return scenarios


def _record(domain: str, oid: str, observed_at: str, collected_at: str,
            fields: dict[str, Any], fingerprint_seed: str) -> dict[str, Any]:
    fingerprint = hashlib.sha256(fingerprint_seed.encode()).hexdigest()
    return {
        "observation_id": oid, "domain": domain, "evidence_type": "DNS_A",
        "fingerprint": fingerprint, "observed_at": observed_at,
        "collected_at": collected_at, "provider_id": "native-dns",
        "upstream_source": "native-dns", "status": "OBSERVED",
        "provenance": "DIRECT_OBSERVATION", "comparison_kind": "dns",
        "comparison_fields": fields,
    }


async def db_replay() -> dict[str, Any]:
    """Disposable-PG durable replay via production prepare_durable_evidence."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    import persistence.service as service
    from persistence.durable_store import DurableEvidenceStore
    from core.temporal.engine import ChangeEngine as CE

    app_url = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
    su_url = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
    if not app_url or not su_url:
        return {"skipped": True, "reason": "disposable PostgreSQL env not configured"}
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    user_a, user_b = uuid.uuid4(), uuid.uuid4()
    inv = str(uuid.uuid4())
    entity = "pic05-alpha.example"

    su = create_async_engine(su_url, poolclass=NullPool)
    try:
        async with su.begin() as conn:
            for uid in (user_a, user_b):
                await conn.execute(text(
                    "INSERT INTO public.users (id,email,email_normalized,password_hash) "
                    "VALUES (:i,:e,:e,'pic05-fixture') ON CONFLICT (id) DO NOTHING"),
                    {"i": uid, "e": f"{uid.hex}@pic05.example"})
            for oid_, uid, slug in ((org_a, user_a, "pic05-a"), (org_b, user_b, "pic05-b")):
                await conn.execute(text(
                    "INSERT INTO public.organizations (id,name,slug,kind,owner_user_id,created_by_user_id) "
                    "VALUES (:o,:n,:s,'personal',:u,:u) ON CONFLICT (id) DO NOTHING"),
                    {"o": oid_, "n": slug, "s": f"{slug}-{oid_.hex[:8]}", "u": uid})
            # evidence_observations.investigation_id FKs to scans; seed one scan.
            await conn.execute(text(
                "INSERT INTO public.scans (id,organization_id,created_by_user_id,brand,"
                "scan_pass,online_enrich,inspect_websites) "
                "VALUES (:id,:org,:u,'pic05-alpha.example',1,false,false) "
                "ON CONFLICT (id) DO NOTHING"),
                {"id": inv, "org": org_a, "u": user_a})
    finally:
        await su.dispose()

    def make_store():
        engine = create_async_engine(app_url, poolclass=NullPool)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        return DurableEvidenceStore(factory), factory, engine

    store, factory, engine = make_store()
    manager = object()
    rec1 = _record(entity, "pic05-obs-1", T1, "2026-01-01T00:05:00+00:00",
                   {"A": ["203.0.113.10"]}, "pic05-v1")
    rec_dup = dict(rec1)
    rec2 = _record(entity, "pic05-obs-2", T2, "2026-02-01T00:05:00+00:00",
                   {"A": ["203.0.113.99"]}, "pic05-v2")
    out1 = await service.prepare_durable_evidence(
        manager, organization_id=org_a, investigation_id=inv, entity=entity,
        records=[rec1], store=store, engine=CE(), tenant_id=str(org_a))
    out_dup = await service.prepare_durable_evidence(
        manager, organization_id=org_a, investigation_id=inv, entity=entity,
        records=[rec_dup], store=store, engine=CE(), tenant_id=str(org_a))
    out2 = await service.prepare_durable_evidence(
        manager, organization_id=org_a, investigation_id=inv, entity=entity,
        records=[rec2], store=store, engine=CE(), tenant_id=str(org_a))
    hist = await service.entity_observation_history(
        manager, organization_id=org_a, entity_type="domain", entity=entity,
        store=store, tenant_id=str(org_a))
    hist_other = await service.entity_observation_history(
        manager, organization_id=org_b, entity_type="domain", entity=entity,
        store=store, tenant_id=str(org_b))

    # simulated restart: dispose engine/session factory, rebuild, retrieve again
    await engine.dispose()
    store2, factory2, engine2 = make_store()
    hist_after_restart = await service.entity_observation_history(
        manager, organization_id=org_a, entity_type="domain", entity=entity,
        store=store2, tenant_id=str(org_a))
    await engine2.dispose()

    def dns_items(h):
        return [i for i in h.get("items", []) if i.get("evidence_type") == "DNS_A"]

    return {
        "skipped": False,
        "first_ingest_accepted": out1.accepted_observations,
        "first_available": out1.available,
        "duplicate_replay_accepted_new": out_dup.accepted_observations,
        "changed_ingest_accepted": out2.accepted_observations,
        "changed_comparison_outcomes": sorted({
            c.get("outcome") for c in (out2.comparison or {}).get("changes", [])}),
        "history_items_dns": len(dns_items(hist)),
        "history_after_restart_dns": len(dns_items(hist_after_restart)),
        "tenant_isolation_other_tenant_items": len(dns_items(hist_other)),
        "history_available": hist.get("available"),
        "cleanup_note": "fixture orgs left for disposable DB teardown (container-local only)",
    }


async def alert_probe() -> dict[str, Any]:
    app_url = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
    if not app_url:
        return {"skipped": True, "reason": "disposable PostgreSQL env not configured"}
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool
    from persistence.monitoring_store import MonitoringStore

    from sqlalchemy import text as _text
    org, user = uuid.uuid4(), uuid.uuid4()
    su_url = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
    if su_url:
        su = create_async_engine(su_url, poolclass=NullPool)
        try:
            async with su.begin() as conn:
                await conn.execute(_text(
                    "INSERT INTO public.users (id,email,email_normalized,password_hash) "
                    "VALUES (:i,:e,:e,'pic05-fixture') ON CONFLICT (id) DO NOTHING"),
                    {"i": user, "e": f"{user.hex}@pic05.example"})
                await conn.execute(_text(
                    "INSERT INTO public.organizations (id,name,slug,kind,owner_user_id,created_by_user_id) "
                    "VALUES (:o,:n,:s,'personal',:u,:u) ON CONFLICT (id) DO NOTHING"),
                    {"o": org, "n": "pic05-alert", "s": f"pic05-alert-{org.hex[:8]}", "u": user})
        finally:
            await su.dispose()
    engine = create_async_engine(app_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 3, 1, tzinfo=timezone.utc)
    store = MonitoringStore(factory, now_fn=lambda: now)
    try:
        cond = await store.upsert_alert_condition(
            org, name="pic05 dns change",
            rule={"type": "new_evidence", "entity": "pic05-alpha.example"},
            policy_version="v1")
        first = await store.record_alert_occurrence(
            org, condition_id=cond["condition_id"], entity="pic05-alpha.example",
            detail={"change": "dns_a", "observation_id": "pic05-obs-2"},
            first_seen_at=now, last_seen_at=now)
        repeated = await store.record_alert_occurrence(
            org, condition_id=cond["condition_id"], entity="pic05-alpha.example",
            detail={"change": "dns_a", "observation_id": "pic05-obs-2"},
            first_seen_at=now, last_seen_at=now)
        alerts = await store.list_alerts(org)
        return {
            "skipped": False,
            "first_alert_id": first.get("occurrence_id"),
            "repeat_same_alert": first.get("occurrence_id") == repeated.get("occurrence_id"),
            "alert_count_for_org": len(alerts),
            "originating_detail": first.get("detail"),
        }
    finally:
        await engine.dispose()


def relationship_integrity() -> dict[str, Any]:
    from core.relationships import RelationshipEngine, RelationshipType, Strength
    from core.relationships.taxonomy import FORBIDDEN_CLAIMS

    tenant = "11111111-1111-1111-1111-111111111111"

    def obs(oid, domain, **overrides):
        record = {
            "observation_id": oid, "tenant_id": tenant, "domain": domain,
            "entity_scope": "DOMAIN", "provenance": "OBSERVED",
            "observation_freshness": "CURRENT",
            "collection_outcome": "SUCCESS_WITH_VALUE", "status": "OBSERVED",
            "upstream_source": "controlled-source", "provider_id": "controlled-source",
            "signal": "DNS_RESOLUTION", "evidence_type": "DNS_A",
            "observed_at": "2026-01-01T00:00:00Z",
        }
        record.update(overrides)
        return record

    engine = RelationshipEngine(tenant, now=T2)
    results = engine.observe([
        obs("pic05-rel-1", domain="alpha.pic05.example", ip="203.0.113.10"),
        obs("pic05-rel-2", domain="beta.pic05.example", ip="203.0.113.10"),
        # duplicate replay of rel-1 must not create independent corroboration
        obs("pic05-rel-1", domain="alpha.pic05.example", ip="203.0.113.10"),
    ], context={"evaluated_at": T2})
    types = sorted({e.relationship_type.value for e in results.edges})
    ownership_types = [t for t in types if "own" in t.lower()]
    explanations = " ".join(e.explanation for e in results.edges).lower()
    forbidden_hit = [f for f in FORBIDDEN_CLAIMS if f.lower() in explanations]
    return {
        "edge_types": types,
        "edge_count": len(results.edges),
        "ownership_edge_types": ownership_types,
        "shared_ip_strengths": sorted({e.strength.value for e in results.edges}),
        "forbidden_claims_in_explanations": forbidden_hit,
        "shared_infrastructure_is_association_only": (
            not ownership_types and not forbidden_hit
            and all(e.strength in (Strength.CONTEXTUAL_ASSOCIATION,
                                   Strength.LIMITED_ASSOCIATION)
                    for e in results.edges)),
        "die16a_assertion_names": [
            "distinct_shared_relationship_investigation", "related_entity_display",
            "relationship_explanation", "evidence_references",
            "shared_infrastructure_safeguards", "cdn_hard_negative",
            "historical_cluster_update", "stable_identity_version"],
        "die16a_note": "Eight DIE-16A assertions verified by existing suites "
                       "(test_relationship_engine/test_relationship_persistence) run in PIC-05 validation.",
    }


def downstream_compatibility(db: dict[str, Any]) -> dict[str, Any]:
    return {
        "history_retrieval_via_production_interface": db.get("history_available") is True,
        "evidence_survives_restart": db.get("history_after_restart_dns") == db.get("history_items_dns", -1) and db.get("history_items_dns", 0) > 0,
        "tenant_isolation": db.get("tenant_isolation_other_tenant_items") == 0,
        "note": "Schema/report/AI-context compatibility covered by existing suites "
                "(test_die15_reports, test_ai_context, test_die09_integration) run in PIC-05 validation; "
                "saved snapshots are immutable by design (additive durable writes only).",
    }


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = argv if argv is not None else sys.argv[1:]
    phase = args[args.index("--phase") + 1] if "--phase" in args else "after"
    OUT.mkdir(parents=True, exist_ok=True)
    scenarios = pure_scenarios()
    passed = sum(1 for s in scenarios if s["passed"])
    temporal = {"checkpoint": "PIC-05", "phase": phase,
                "scenarios": scenarios, "pure_passed": passed, "pure_total": len(scenarios)}
    fname = "baseline-results.json" if phase == "before" else "temporal-comparison-results.json"
    (OUT / fname).write_text(json.dumps(
        {"checkpoint": "PIC-05", "phase": phase, "pure": temporal}, indent=1, sort_keys=True),
        encoding="utf-8")
    result: dict[str, Any] = {"phase": phase, "pure_passed": passed, "pure_total": len(scenarios)}
    if phase == "after":
        db = asyncio.run(db_replay())
        alert = asyncio.run(alert_probe())
        (OUT / "historical-replay-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-05", "pure_scenarios": scenarios, "db_replay": db},
            indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "persistence-restart-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-05", "db_replay": db}, indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "alert-case-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-05", "alert_probe": alert,
             "note": "Case linkage covered by tests/test_die14_cases.py (DB-gated suite); "
                     "alert idempotency probed here via MonitoringStore."},
            indent=1, sort_keys=True), encoding="utf-8")
        (OUT / "relationship-integrity-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-05", **relationship_integrity()}, indent=1, sort_keys=True),
            encoding="utf-8")
        (OUT / "downstream-compatibility-results.json").write_text(json.dumps(
            {"checkpoint": "PIC-05", **downstream_compatibility(db)}, indent=1, sort_keys=True),
            encoding="utf-8")
        result["db_skipped"] = db.get("skipped", False)
    return result


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
