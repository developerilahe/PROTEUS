"""Create synthetic investigation data for PEEP-05D-LIVE demonstration.
Uses existing org/user from previous setup run."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy import text

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"

ORG_ID = uuid.UUID("e472aa97-26b9-4aa8-bed5-8ad366bf83f6")
USER_ID = uuid.UUID("1749b3f3-d86d-49a5-9be7-9f0400f5b062")
SCAN_ID = uuid.uuid4()
DEMO_DOMAIN = "acme-updates.example.test"


def make_evidence_observation(evidence_id: str, section: str, state: str,
                               facts: dict, observed_at: str, source: str) -> dict:
    return {
        "observation_id": evidence_id,
        "domain": DEMO_DOMAIN,
        "evidence_type": section,
        "dimension": section,
        "provider_id": "synthetic",
        "upstream_source": source,
        "observed_at": observed_at,
        "collected_at": observed_at,
        "polarity": "NEUTRAL",
        "value": json.dumps(facts)[:200],
        "status": state,
        "fingerprint": f"fp-{evidence_id}",
        "source": source,
    }


def make_threat_assessment(
    tier: str = "WATCH", score: int = 45, explanation: str = ""
) -> dict:
    return {
        "assessment_version": "legacy",
        "threat_risk_score": score,
        "threat_risk_tier": tier,
        "evidence_confidence_score": 60,
        "evidence_confidence_level": "MEDIUM",
        "evidence_completeness": {},
        "limitations": ["Registration evidence is stale."],
        "contributions": [],
        "explanation": {
            "summary": explanation or "Domain shows brand-similar characteristics requiring analyst review.",
            "factors": [],
        },
    }


async def main():
    engine = create_async_engine(DB_URL)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    
    async with session_factory() as session:
        async with session.begin():
            # Check if scan already exists
            result = await session.execute(
                text("SELECT id FROM public.scans WHERE id = :id"),
                {"id": str(SCAN_ID)}
            )
            if result.fetchone():
                print(f"Scan {SCAN_ID} already exists, skipping creation")
                return
            
            # Create scan
            await session.execute(
                text("""
                    INSERT INTO public.scans
                    (id, organization_id, created_by_user_id, brand, scan_pass, online_enrich,
                     inspect_websites, allowlist, status, progress_pct, current_step,
                     domains_total, domains_processed, findings_so_far, created_at, updated_at)
                    VALUES (:id, :org, :user, :brand, 1, false, false,
                            '[]'::jsonb, 'completed', 100, 'completed', 1, 1, 1, now(), now())
                """),
                {
                    "id": str(SCAN_ID), "org": str(ORG_ID), "user": str(USER_ID),
                    "brand": DEMO_DOMAIN,
                },
            )
            
            # Create scan summary
            await session.execute(
                text("""
                    INSERT INTO public.scan_summaries
                    (scan_id, organization_id, generated_count, tier_counts, impact, geo,
                     payload_version, created_at)
                    VALUES (:scan_id, :org, 1, '{"WATCH": 1}'::jsonb,
                            '{"business_impact": "potential brand confusion"}'::jsonb,
                            '[]'::jsonb, 1, now())
                """),
                {"scan_id": str(SCAN_ID), "org": str(ORG_ID)},
            )
            
            findings = [
                (
                    1,
                    "acme-updates.example.test",
                    "WATCH", 65, 92, "homoglyph", "LIVE INFRA",
                    {
                        "a_records": ["203.0.113.42"],
                        "aaaa_records": [],
                        "mx_records": ["mail.acme-updates.example.test"],
                        "ns_records": ["ns1.synthetic-registrar.example"],
                        "spf": "v=spf1 include:_spf.synthetic.example ~all",
                        "dmarc": "v=DMARC1; p=quarantine; rua=mailto:dmarc@acme-updates.example.test",
                        "registrar": "Synthetic Registrar Inc.",
                        "asn": "AS65001",
                        "asn_org": "Synthetic Hosting AS",
                        "country": "US",
                        "region": "California",
                        "netblock": "203.0.113.40/29",
                        "infra_role": "hosting",
                        "rdns": "host-203-0-113-42.synthetic.example",
                        "abuse_contact": "abuse@synthetic.example",
                        "past_ips": [{"ip": "203.0.113.42", "seen_at": "2026-11-20T00:00:00Z"}],
                        "tls_issuer": "Synthetic CA",
                        "tls_subject": "acme-updates.example.test",
                        "tls_sans": ["acme-updates.example.test", "www.acme-updates.example.test"],
                        "tls_not_before": "2026-11-01T00:00:00Z",
                        "tls_not_after": "2026-12-01T00:00:00Z",
                        "tls_fingerprint": "SHA256:ab12cd34ef56",
                        "tls_observed_at": "2026-11-20T08:00:00Z",
                        "source": "synthetic",
                        "dns_status": "resolved",
                        "observed_at": "2026-11-20T08:00:00Z",
                    },
                    make_threat_assessment("WATCH", 65, "Brand-similar domain with resolved DNS. No confirmed phishing."),
                    [
                        make_evidence_observation("ev-dns-1", "network", "AVAILABLE",
                            {"a_record": "203.0.113.42", "ttl": 3600},
                            "2026-11-20T08:00:00Z", "collected"),
                        make_evidence_observation("ev-registrar-1", "ownership", "STALE",
                            {"registrar": "Synthetic Registrar Inc.", "registrant": "redacted"},
                            "2026-11-01T00:00:00Z", "collected"),
                    ],
                    {
                        "observations": [
                            make_evidence_observation("ev-hist-dns-1", "historical", "STALE",
                                {"a_record": "203.0.113.42", "observed_at": "2026-11-20T00:00:00Z"},
                                "2026-11-20T00:00:00Z", "collected"),
                            make_evidence_observation("ev-hist-dns-2", "historical", "AVAILABLE",
                                {"a_record": "198.51.100.7", "observed_at": "2026-12-04T08:15:00Z"},
                                "2026-12-04T08:15:00Z", "collected"),
                        ],
                        "changes": [
                            {
                                "field": "a_record",
                                "old_value": "203.0.113.42",
                                "new_value": "198.51.100.7",
                                "changed_at": "2026-12-04T08:15:00Z",
                            }
                        ],
                    },
                ),
                (
                    2,
                    DEMO_DOMAIN,
                    "WATCH", 70, 88, "homoglyph", "LIVE INFRA",
                    {
                        "external_form": True,
                        "form_action": "https://login-verify.example.net/submit",
                        "page_title": "Acme Account Verification",
                        "forms_count": 1,
                        "has_login_form": True,
                        "external_destinations": ["login-verify.example.net"],
                        "observed_at": "2026-11-20T09:00:00Z",
                    },
                    make_threat_assessment("WATCH", 70, "External login form destination detected. Not confirmed phishing."),
                    [
                        make_evidence_observation("ev-website-1", "behavioral", "AVAILABLE",
                            {"external_form": True, "form_action": "https://login-verify.example.net/submit"},
                            "2026-11-20T09:00:00Z", "collected"),
                    ],
                    None,
                ),
                (
                    3,
                    DEMO_DOMAIN,
                    "WATCH", 55, 75, "visual-similarity", "LIVE INFRA",
                    {
                        "logo_similarity": 0.85,
                        "ocr_text": "acme",
                        "color_scheme_match": 0.78,
                        "layout_similarity": 0.72,
                        "observed_at": "2026-11-20T09:30:00Z",
                    },
                    make_threat_assessment("WATCH", 55, "Visual similarity to Acme brand observed. Not proof of impersonation."),
                    [
                        make_evidence_observation("ev-visual-1", "visual", "AVAILABLE",
                            {"logo_similarity": 0.85, "ocr_text": "acme"},
                            "2026-11-20T09:30:00Z", "collected"),
                    ],
                    None,
                ),
                (
                    4,
                    DEMO_DOMAIN,
                    "LOW", 20, 0, "none", "LIVE INFRA",
                    {
                        "feed_match": False,
                        "sources": [],
                        "threat_intel_queried": ["synthetic-threat-feed-1", "synthetic-threat-feed-2"],
                        "observed_at": "2026-11-20T10:00:00Z",
                    },
                    make_threat_assessment("LOW", 20, "No threat intelligence matches found. Cannot confirm malicious activity."),
                    [
                        make_evidence_observation("ev-threat-1", "historical", "AVAILABLE",
                            {"feed_match": False, "sources": []},
                            "2026-11-20T10:00:00Z", "collected"),
                    ],
                    None,
                ),
            ]
            
            for pos, domain, tier, score, sim, mut, stat, facts, ta, obs, hist in findings:
                payload = {
                    "brand": "acme",
                    "candidate": {
                        "domain": domain,
                        "ascii_form": domain,
                        "registrable": domain.split(".")[-2] + "." + domain.split(".")[-1],
                        "family": "acme",
                        "rule": "brand-similar-naming",
                        "technique": mut,
                        "importance": "high",
                        "weight": 85,
                        "provenance": {"source": "synthetic", "method": "controlled-fixture"},
                    },
                    "facts": facts,
                    "signals": [],
                    "tier": tier,
                    "score": score,
                    "similarity_pct": sim,
                    "mutation_type": mut,
                    "status": stat,
                    "verification": {
                        "dns_verified": True,
                        "tls_verified": True,
                        "website_inspected": True,
                        "visual_compared": True,
                    },
                    "evidence_observations": obs,
                    "threat_assessment": ta,
                    "unified_assessment": {
                        "status": "SHADOW_EXPERIMENTAL",
                        "concern": "SUSPICIOUS",
                        "concern_score": 2,
                        "reason": "shadow engine unavailable",
                    },
                    "historical_intelligence": hist or {
                        "observations": [],
                        "changes": [],
                    },
                    "payload_version": 1,
                }
                finding_id = uuid.uuid4()
                await session.execute(
                    text("""
                        INSERT INTO public.scan_findings
                        (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                         tier, score, similarity_pct, status, payload_version, payload, created_at)
                        VALUES (:id, :scan, :org, :pos, :domain, :domain, :reg, :tier, :score, :sim,
                                :status, 1, :payload, now())
                    """),
                    {
                        "id": str(finding_id), "scan": str(SCAN_ID), "org": str(ORG_ID),
                        "pos": pos, "domain": domain,
                        "reg": domain.split(".")[-2] + "." + domain.split(".")[-1],
                        "tier": tier, "score": score, "sim": sim,
                        "status": stat, "payload": json.dumps(payload),
                    },
                )
    
    await engine.dispose()
    
    print("\n" + "=" * 60)
    print("PEEP-05D-LIVE DEMO DATA COMPLETE")
    print("=" * 60)
    print(f"Org ID:   {ORG_ID}")
    print(f"User ID:  {USER_ID}")
    print(f"Scan ID:  {SCAN_ID}")
    print(f"Domain:   {DEMO_DOMAIN}")
    print("=" * 60)


asyncio.run(main())
