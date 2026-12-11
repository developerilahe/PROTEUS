#!/usr/bin/env python3
"""DEMO-02 synthetic demonstration scenario (disposable PostgreSQL only).

Creates a clearly-labelled synthetic organization with one investigation
containing four DISTINCT candidate domains with controlled fixture evidence:
legitimate/low-concern, analyst-review, synthetic impersonation, and
insufficient-evidence examples. All observations carry synthetic provenance.
Also records one controlled alert through the supported MonitoringStore API.

Guard: refuses to run unless the target DB is the local disposable cluster.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy import text

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"
assert "127.0.0.1:55440" in DB_URL, "DEMO-02 fixture is disposable-localhost only"

BRAND = "acmecorp.example.test"
ORG_SLUG = "demo02-synthetic"
ORG_NAME = "DEMO-02 Synthetic Demonstration"
USER_EMAIL = "demo02-analyst@example.test"
SCAN_ID = uuid.uuid5(uuid.NAMESPACE_URL, "demo02-acmecorp-scan")
SEED_PASSWORD = "Demo02Fixture!LocalOnly1"


def make_obs(obs_id: str, domain: str, section: str, state: str, facts: dict,
             observed_at: str, source: str = "collected") -> dict:
    return {
        "observation_id": obs_id,
        "domain": domain,
        "evidence_type": section,
        "dimension": section,
        "provider_id": "synthetic",
        "upstream_source": source,
        "observed_at": observed_at,
        "collected_at": observed_at,
        "polarity": "NEUTRAL",
        "value": json.dumps(facts)[:400],
        "status": state,
        "fingerprint": f"fp-{obs_id}",
        "source": source,
        "data_provenance": "synthetic_fixture",
        "provenance": "synthetic:controlled-fixture",
    }


def make_assessment(tier: str, score: int, explanation: str) -> dict:
    return {
        "assessment_version": "legacy",
        "threat_risk_score": score,
        "threat_risk_tier": tier,
        "evidence_confidence_score": 65,
        "evidence_confidence_level": "MEDIUM",
        "evidence_completeness": {},
        "limitations": ["Synthetic fixture evidence; verify with authorized live sources before acting."],
        "contributions": [],
        "explanation": {"summary": explanation, "factors": []},
    }


FINDINGS = [
    # 1. Legitimate / low-concern reference domain.
    {
        "domain": "acmecorp.example.test", "tier": "LOW", "score": 12, "sim": 100,
        "technique": "original", "status": "LIVE INFRA",
        "facts": {
            "a_records": ["203.0.113.10"], "aaaa_records": [], "mx_records": ["mail.acmecorp.example.test"],
            "ns_records": ["ns1.synthetic-registrar.example"], "spf": "v=spf1 include:_spf.synthetic.example ~all",
            "dmarc": "v=DMARC1; p=quarantine; rua=mailto:dmarc@acmecorp.example.test",
            "registrar": "Synthetic Registrar Inc.", "asn": "AS65001", "asn_org": "Synthetic Hosting AS",
            "country": "US", "region": "California", "netblock": "203.0.113.8/29", "infra_role": "hosting",
            "rdns": "host-203-0-113-10.synthetic.example", "abuse_contact": "abuse@synthetic.example",
            "tls_issuer": "Synthetic CA", "tls_subject": "acmecorp.example.test",
            "tls_sans": ["acmecorp.example.test", "www.acmecorp.example.test"],
            "tls_not_before": "2026-01-01T00:00:00Z", "tls_not_after": "2027-01-01T00:00:00Z",
            "tls_fingerprint": "SHA256:demo02legit", "source": "synthetic", "dns_status": "resolved",
            "observed_at": "2026-12-01T08:00:00Z",
        },
        "assessment": make_assessment("LOW", 12, "Reference domain with long-standing registration and consistent DNS/TLS. No impersonation indicators in fixture evidence."),
        "observations": [
            make_obs("demo02-legit-dns", "acmecorp.example.test", "network", "AVAILABLE",
                     {"a_record": "203.0.113.10", "ttl": 3600}, "2026-12-01T08:00:00Z"),
            make_obs("demo02-legit-reg", "acmecorp.example.test", "ownership", "AVAILABLE",
                     {"registrar": "Synthetic Registrar Inc.", "registered_at": "2019-04-02T00:00:00Z", "registrant": "redacted"},
                     "2026-12-01T08:05:00Z"),
            make_obs("demo02-legit-web", "acmecorp.example.test", "behavioral", "AVAILABLE",
                     {"page_title": "Acme Corp", "has_login_form": False, "external_form": False},
                     "2026-12-01T08:10:00Z"),
        ],
        "historical": {
            "observations": [
                make_obs("demo02-legit-hist-1", "acmecorp.example.test", "historical", "AVAILABLE",
                         {"a_record": "203.0.113.10"}, "2026-11-01T08:00:00Z"),
                make_obs("demo02-legit-hist-2", "acmecorp.example.test", "historical", "AVAILABLE",
                         {"a_record": "203.0.113.10"}, "2026-12-01T08:00:00Z"),
            ],
            "changes": [],
        },
    },
    # 2. Analyst review: combosquat, recently registered, resolving.
    {
        "domain": "acmecorp-login.example.test", "tier": "WATCH", "score": 58, "sim": 81,
        "technique": "combosquatting", "status": "LIVE INFRA",
        "facts": {
            "a_records": ["203.0.113.20"], "aaaa_records": [], "mx_records": [],
            "ns_records": ["ns1.synthetic-registrar.example"], "spf": None, "dmarc": None,
            "registrar": "Synthetic Registrar Inc.", "asn": "AS65001", "asn_org": "Synthetic Hosting AS",
            "country": "US", "region": "California", "netblock": "203.0.113.8/29", "infra_role": "hosting",
            "rdns": "host-203-0-113-20.synthetic.example", "abuse_contact": "abuse@synthetic.example",
            "tls_issuer": "Synthetic CA", "tls_subject": "acmecorp-login.example.test",
            "tls_sans": ["acmecorp-login.example.test"], "tls_not_before": "2026-11-28T00:00:00Z",
            "tls_not_after": "2027-11-28T00:00:00Z", "tls_fingerprint": "SHA256:demo02login",
            "source": "synthetic", "dns_status": "resolved", "observed_at": "2026-12-01T09:00:00Z",
            "shared_asn": "AS65001", "shared_netblock": "203.0.113.8/29",
        },
        "assessment": make_assessment("WATCH", 58, "Combosquatting login-themed domain, recently registered in fixture evidence and resolving. Requires analyst review; not confirmed impersonation."),
        "observations": [
            make_obs("demo02-login-dns", "acmecorp-login.example.test", "network", "AVAILABLE",
                     {"a_record": "203.0.113.20", "ttl": 300}, "2026-12-01T09:00:00Z"),
            make_obs("demo02-login-reg", "acmecorp-login.example.test", "ownership", "AVAILABLE",
                     {"registrar": "Synthetic Registrar Inc.", "registered_at": "2026-11-28T00:00:00Z", "registrant": "redacted"},
                     "2026-12-01T09:05:00Z"),
            make_obs("demo02-login-shared", "acmecorp-login.example.test", "relationship", "AVAILABLE",
                     {"shared_asn": "AS65001", "shared_netblock": "203.0.113.8/29", "note": "shared hosting association only"},
                     "2026-12-01T09:10:00Z"),
        ],
        "historical": {"observations": [], "changes": []},
    },
    # 3. Synthetic impersonation example with supporting evidence.
    {
        "domain": "acmec0rp.example.test", "tier": "WATCH", "score": 74, "sim": 96,
        "technique": "character_substitution", "status": "LIVE INFRA",
        "facts": {
            "a_records": ["203.0.113.21"], "aaaa_records": [], "mx_records": [],
            "ns_records": ["ns2.synthetic-registrar.example"], "spf": None, "dmarc": None,
            "registrar": "Synthetic Registrar Inc.", "asn": "AS65001", "asn_org": "Synthetic Hosting AS",
            "country": "US", "region": "California", "netblock": "203.0.113.8/29", "infra_role": "hosting",
            "rdns": "host-203-0-113-21.synthetic.example", "abuse_contact": "abuse@synthetic.example",
            "tls_issuer": "Synthetic CA", "tls_subject": "acmec0rp.example.test",
            "tls_sans": ["acmec0rp.example.test"], "tls_not_before": "2026-11-25T00:00:00Z",
            "tls_not_after": "2027-11-25T00:00:00Z", "tls_fingerprint": "SHA256:demo02imp",
            "source": "synthetic", "dns_status": "resolved", "observed_at": "2026-12-01T10:00:00Z",
            "external_form": True, "form_action": "https://acmec0rp.example.test/collect",
            "page_title": "Acme Account Verification", "has_login_form": True,
            "logo_similarity": 0.91, "shared_asn": "AS65001", "shared_netblock": "203.0.113.8/29",
        },
        "assessment": make_assessment("WATCH", 74, "Single-character substitution impersonation pattern with external credential form and visual similarity in fixture evidence. Analyst action recommended; confirmed phishing is not established by fixtures."),
        "observations": [
            make_obs("demo02-imp-dns", "acmec0rp.example.test", "network", "AVAILABLE",
                     {"a_record": "203.0.113.21", "ttl": 300}, "2026-12-01T10:00:00Z"),
            make_obs("demo02-imp-reg", "acmec0rp.example.test", "ownership", "AVAILABLE",
                     {"registrar": "Synthetic Registrar Inc.", "registered_at": "2026-11-25T00:00:00Z", "registrant": "redacted"},
                     "2026-12-01T10:05:00Z"),
            make_obs("demo02-imp-web", "acmec0rp.example.test", "behavioral", "AVAILABLE",
                     {"external_form": True, "form_action": "https://acmec0rp.example.test/collect", "has_login_form": True},
                     "2026-12-01T10:10:00Z"),
            make_obs("demo02-imp-visual", "acmec0rp.example.test", "visual", "AVAILABLE",
                     {"logo_similarity": 0.91, "ocr_text": "acme"}, "2026-12-01T10:15:00Z"),
            make_obs("demo02-imp-tls", "acmec0rp.example.test", "network", "AVAILABLE",
                     {"tls_issuer": "Synthetic CA", "tls_subject": "acmec0rp.example.test", "tls_sans": ["acmec0rp.example.test"]},
                     "2026-12-01T10:20:00Z"),
        ],
        "historical": {
            "observations": [
                make_obs("demo02-imp-hist-1", "acmec0rp.example.test", "historical", "AVAILABLE",
                         {"a_record": "203.0.113.21"}, "2026-11-25T10:00:00Z"),
            ],
            "changes": [{"field": "a_record", "old_value": "203.0.113.20", "new_value": "203.0.113.21",
                         "changed_at": "2026-12-01T10:00:00Z"}],
        },
    },
    # 4. Insufficient / unavailable evidence.
    {
        "domain": "acmecorp-verify.example.test", "tier": "LOW", "score": 18, "sim": 77,
        "technique": "brand_typo_keyword", "status": "UNRESOLVED",
        "facts": {
            "a_records": [], "aaaa_records": [], "mx_records": [], "ns_records": [],
            "spf": None, "dmarc": None, "registrar": None, "asn": None, "asn_org": None,
            "country": None, "source": "synthetic", "dns_status": "timeout",
            "observed_at": "2026-12-01T11:00:00Z",
        },
        "assessment": make_assessment("LOW", 18, "Name-pattern candidate only. DNS collection timed out and no registration evidence was collected in fixture evidence; insufficient evidence for conclusions."),
        "observations": [
            make_obs("demo02-verify-dns-timeout", "acmecorp-verify.example.test", "network", "ERROR",
                     {"error": "fixture timeout"}, "2026-12-01T11:00:00Z"),
        ],
        "historical": {"observations": [], "changes": []},
    },
]


async def main() -> None:
    engine = create_async_engine(DB_URL)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        async with session.begin():
            from auth.service import create_user
            from tenancy.service import create_shared_organization

            row = (await session.execute(text(
                "SELECT id FROM public.organizations WHERE slug = :slug"), {"slug": ORG_SLUG})).fetchone()
            if row:
                org_id = uuid.UUID(str(row[0]))
                user_row = (await session.execute(text(
                    "SELECT id FROM public.users WHERE email = :email"), {"email": USER_EMAIL})).fetchone()
                user_id = uuid.UUID(str(user_row[0]))
                print("existing org/user reused")
            else:
                user = await create_user(session, email=USER_EMAIL, password=SEED_PASSWORD,
                                         display_name="Demo02 Analyst", email_verified=True)
                org = await create_shared_organization(session, creator=user, name=ORG_NAME, slug=ORG_SLUG)
                org_id, user_id = org.id, user.id
                print(f"created org {org_id} user {user_id}")

            existing = (await session.execute(text(
                "SELECT id FROM public.scans WHERE id = :id"), {"id": str(SCAN_ID)})).fetchone()
            if not existing:
                tier_counts: dict[str, int] = {}
                for f in FINDINGS:
                    tier_counts[f["tier"]] = tier_counts.get(f["tier"], 0) + 1
                await session.execute(text("""
                    INSERT INTO public.scans
                    (id, organization_id, created_by_user_id, brand, scan_pass, online_enrich,
                     inspect_websites, allowlist, status, progress_pct, current_step,
                     domains_total, domains_processed, findings_so_far, created_at, updated_at)
                    VALUES (:id, :org, :user, :brand, 1, false, false,
                            '[]'::jsonb, 'completed', 100, 'completed',
                            :dt, :dt, :fc, now(), now())
                """), {"id": str(SCAN_ID), "org": str(org_id), "user": str(user_id), "brand": BRAND,
                       "dt": len(FINDINGS), "fc": len(FINDINGS)})
                await session.execute(text("""
                    INSERT INTO public.scan_summaries
                    (scan_id, organization_id, generated_count, tier_counts, impact, geo,
                     payload_version, created_at)
                    VALUES (:sid, :org, :gc, CAST(:tc AS jsonb),
                            '{"business_impact": "synthetic demonstration"}'::jsonb,
                            '[]'::jsonb, 1, now())
                """), {"sid": str(SCAN_ID), "org": str(org_id), "gc": len(FINDINGS),
                       "tc": json.dumps(tier_counts)})
                for pos, f in enumerate(FINDINGS, 1):
                    domain = f["domain"]
                    payload = {
                        "brand": BRAND,
                        "candidate": {
                            "domain": domain, "ascii_form": domain,
                            "registrable": ".".join(domain.split(".")[-2:]),
                            "family": "acmecorp", "rule": "demo02-fixture",
                            "technique": f["technique"], "importance": "high", "weight": 85,
                            "provenance": {"source": "synthetic", "method": "controlled-fixture",
                                           "data_provenance": "synthetic_fixture"},
                        },
                        "facts": f["facts"], "signals": [], "tier": f["tier"], "score": f["score"],
                        "similarity_pct": f["sim"], "mutation_type": f["technique"], "status": f["status"],
                        "verification": {"dns_verified": f["status"] == "LIVE INFRA",
                                         "tls_verified": True, "website_inspected": True,
                                         "visual_compared": True},
                        "evidence_observations": f["observations"],
                        "threat_assessment": f["assessment"],
                        "unified_assessment": {"status": "SHADOW_EXPERIMENTAL", "concern": "SUSPICIOUS",
                                               "concern_score": 2, "reason": "shadow engine unavailable"},
                        "historical_intelligence": f["historical"],
                        "payload_version": 1,
                    }
                    await session.execute(text("""
                        INSERT INTO public.scan_findings
                        (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                         tier, score, similarity_pct, status, payload_version, payload, created_at)
                        VALUES (:id, :scan, :org, :pos, :dom, :dom, :reg, :tier, :score, :sim,
                                :status, 1, :payload, now())
                    """), {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"demo02-finding-{domain}")),
                           "scan": str(SCAN_ID), "org": str(org_id), "pos": pos, "dom": domain,
                           "reg": ".".join(domain.split(".")[-2:]), "tier": f["tier"],
                           "score": f["score"], "sim": f["sim"], "status": f["status"],
                           "payload": json.dumps(payload)})
                print(f"created scan {SCAN_ID} with {len(FINDINGS)} findings")
            else:
                print("scan already exists, reusing")

    # Controlled alert through the supported monitoring store (synthetic).
    from persistence.monitoring_store import MonitoringStore
    store = MonitoringStore(factory)
    condition = await store.upsert_alert_condition(
        tenant_id=str(org_id),
        rule={"kind": "SECURITY", "event_type": "SECURITY_DNS_CHANGE",
              "explanation": "Synthetic fixture: DNS A record changed for a monitored demonstration entity."},
        name="SECURITY_DNS_CHANGE synthetic demo", severity="WARNING", status="ACTIVE",
        metadata={"synthetic": True, "data_provenance": "synthetic_fixture"},
        restrictions=[],
    )
    occurrence = await store.record_alert_occurrence(
        tenant_id=str(org_id), condition_id=str(condition["condition_id"]),
        entity="acmecorp-login.example.test", severity="WARNING",
        evidence_ref="obs:acmecorp-login.example.test:demo02-login-dns",
        detail={
            "evidence_explanation": "Synthetic fixture alert: DNS A record for acmecorp-login.example.test changed between controlled observations (203.0.113.20 -> 203.0.113.21). Monitoring auto-execution is disabled; recorded via the monitoring store for demonstration.",
            "related_investigation_id": str(SCAN_ID),
            "uncertainty": "Synthetic fixture evidence; not a live observation.",
            "event_type": "SECURITY_DNS_CHANGE", "kind": "SECURITY",
        },
    )
    print(json.dumps({"org_id": str(org_id), "user_id": str(user_id), "scan_id": str(SCAN_ID),
                      "brand": BRAND, "condition_id": str(condition["condition_id"]),
                      "alert_id": str(occurrence.get("occurrence_id"))}, indent=1))
    await engine.dispose()


asyncio.run(main())
