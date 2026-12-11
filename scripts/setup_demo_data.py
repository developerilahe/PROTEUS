"""Create synthetic investigation data for PEEP-05D-LIVE demonstration."""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import text

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"

ORG_ID = uuid.UUID("4779b6c2-f1ec-44a2-b5d6-caa28ed8fea0")
USER_ID = uuid.UUID("9f2ed4ef-35fc-4cd2-96ab-89992713dbca")

SCAN_ID = uuid.uuid4()


def make_finding_payload(
    position: int,
    domain: str,
    tier: str,
    score: int,
    similarity_pct: int,
    mutation_type: str,
    status: str,
    facts: dict,
    threat_assessment: dict,
    evidence_observations: list,
    historical_intelligence: dict | None = None,
) -> dict:
    return {
        "brand": "acme",
        "candidate": {
            "domain": domain,
            "ascii_form": domain,
            "registrable": domain.split(".")[-2] + "." + domain.split(".")[-1],
            "family": "acme",
            "rule": "brand-similar-naming",
            "technique": "homoglyph",
            "importance": "high",
            "weight": 85,
            "provenance": {"source": "synthetic", "method": "controlled-fixture"},
        },
        "facts": facts,
        "signals": [],
        "tier": tier,
        "score": score,
        "similarity_pct": similarity_pct,
        "mutation_type": mutation_type,
        "status": status,
        "verification": {
            "dns_verified": True,
            "tls_verified": True,
            "website_inspected": True,
            "visual_compared": True,
        },
        "evidence_observations": evidence_observations,
        "threat_assessment": threat_assessment,
        "unified_assessment": {
            "status": "SHADOW_EXPERIMENTAL",
            "concern": "SUSPICIOUS",
            "concern_score": 2,
            "reason": "shadow engine unavailable",
        },
        "historical_intelligence": historical_intelligence or {
            "observations": [],
            "changes": [],
        },
        "payload_version": 1,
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
    
    async with engine.begin() as conn:
        # Create scan
        await conn.execute(
            text("""
                INSERT INTO public.scans
                (id, organization_id, created_by_user_id, brand, scan_pass, online_enrich,
                 inspect_websites, allowlist, status, progress_pct, current_step,
                 domains_total, domains_processed, findings_so_far, created_at, updated_at)
                VALUES (:id, :org, :user, 'acme-updates.example.test', 1, false, false,
                        '[]'::jsonb, 'completed', 100, 'completed', 1, 1, 1, now(), now())
            """),
            {"id": str(SCAN_ID), "org": str(ORG_ID), "user": str(USER_ID)},
        )
        
        # Create scan summary
        await conn.execute(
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
        
        # Finding 1: DNS observation (brand-similar domain)
        finding1_id = uuid.uuid4()
        payload1 = make_finding_payload(
            position=1,
            domain="acme-updates.example.test",
            tier="WATCH",
            score=65,
            similarity_pct=92,
            mutation_type="homoglyph",
            status="LIVE_INFRA",
            facts={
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
            threat_assessment=make_threat_assessment("WATCH", 65, "Brand-similar domain with resolved DNS. No confirmed phishing."),
            evidence_observations=[
                {
                    "evidence_id": "ev-dns-1",
                    "section": "network",
                    "state": "AVAILABLE",
                    "facts": {"a_record": "203.0.113.42", "ttl": 3600},
                    "observed_at": "2026-11-20T08:00:00Z",
                    "source": "collected",
                },
                {
                    "evidence_id": "ev-registrar-1",
                    "section": "ownership",
                    "state": "STALE",
                    "facts": {"registrar": "Synthetic Registrar Inc.", "registrant": "redacted"},
                    "observed_at": "2026-11-01T00:00:00Z",
                    "source": "collected",
                },
            ],
            historical_intelligence={
                "observations": [
                    {
                        "evidence_id": "ev-hist-dns-1",
                        "section": "historical",
                        "state": "STALE",
                        "facts": {"a_record": "203.0.113.42", "observed_at": "2026-11-20T00:00:00Z"},
                        "observed_at": "2026-11-20T00:00:00Z",
                        "source": "collected",
                    },
                    {
                        "evidence_id": "ev-hist-dns-2",
                        "section": "historical",
                        "state": "AVAILABLE",
                        "facts": {"a_record": "198.51.100.7", "observed_at": "2026-12-04T08:15:00Z"},
                        "observed_at": "2026-12-04T08:15:00Z",
                        "source": "collected",
                    },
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
        )
        
        await conn.execute(
            text("""
                INSERT INTO public.scan_findings
                (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                 tier, score, similarity_pct, status, payload_version, payload, created_at)
                VALUES (:id, :scan, :org, :pos, :domain, :domain, :reg, :tier, :score, :sim,
                        :status, 1, :payload, now())
            """),
            {
                "id": str(finding1_id), "scan": str(SCAN_ID), "org": str(ORG_ID),
                "pos": 1, "domain": "acme-updates.example.test",
                "reg": "example.test", "tier": "WATCH", "score": 65, "sim": 92,
                "status": "LIVE_INFRA", "payload": json.dumps(payload1),
            },
        )
        
        # Finding 2: Website observation with external form
        finding2_id = uuid.uuid4()
        payload2 = make_finding_payload(
            position=2,
            domain="acme-updates.example.test",
            tier="WATCH",
            score=70,
            similarity_pct=88,
            mutation_type="homoglyph",
            status="LIVE_INFRA",
            facts={
                "external_form": True,
                "form_action": "https://login-verify.example.net/submit",
                "page_title": "Acme Account Verification",
                "forms_count": 1,
                "has_login_form": True,
                "external_destinations": ["login-verify.example.net"],
                "observed_at": "2026-11-20T09:00:00Z",
            },
            threat_assessment=make_threat_assessment("WATCH", 70, "External login form destination detected. Not confirmed phishing."),
            evidence_observations=[
                {
                    "evidence_id": "ev-website-1",
                    "section": "behavioral",
                    "state": "AVAILABLE",
                    "facts": {"external_form": True, "form_action": "https://login-verify.example.net/submit"},
                    "observed_at": "2026-11-20T09:00:00Z",
                    "source": "collected",
                },
            ],
        )
        
        await conn.execute(
            text("""
                INSERT INTO public.scan_findings
                (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                 tier, score, similarity_pct, status, payload_version, payload, created_at)
                VALUES (:id, :scan, :org, :pos, :domain, :domain, :reg, :tier, :score, :sim,
                        :status, 1, :payload, now())
            """),
            {
                "id": str(finding2_id), "scan": str(SCAN_ID), "org": str(ORG_ID),
                "pos": 2, "domain": "acme-updates.example.test",
                "reg": "example.test", "tier": "WATCH", "score": 70, "sim": 88,
                "status": "LIVE_INFRA", "payload": json.dumps(payload2),
            },
        )
        
        # Finding 3: Visual brand observation
        finding3_id = uuid.uuid4()
        payload3 = make_finding_payload(
            position=3,
            domain="acme-updates.example.test",
            tier="WATCH",
            score=55,
            similarity_pct=75,
            mutation_type="visual-similarity",
            status="LIVE_INFRA",
            facts={
                "logo_similarity": 0.85,
                "ocr_text": "acme",
                "color_scheme_match": 0.78,
                "layout_similarity": 0.72,
                "observed_at": "2026-11-20T09:30:00Z",
            },
            threat_assessment=make_threat_assessment("WATCH", 55, "Visual similarity to Acme brand observed. Not proof of impersonation."),
            evidence_observations=[
                {
                    "evidence_id": "ev-visual-1",
                    "section": "visual",
                    "state": "AVAILABLE",
                    "facts": {"logo_similarity": 0.85, "ocr_text": "acme"},
                    "observed_at": "2026-11-20T09:30:00Z",
                    "source": "collected",
                },
            ],
        )
        
        await conn.execute(
            text("""
                INSERT INTO public.scan_findings
                (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                 tier, score, similarity_pct, status, payload_version, payload, created_at)
                VALUES (:id, :scan, :org, :pos, :domain, :domain, :reg, :tier, :score, :sim,
                        :status, 1, :payload, now())
            """),
            {
                "id": str(finding3_id), "scan": str(SCAN_ID), "org": str(ORG_ID),
                "pos": 3, "domain": "acme-updates.example.test",
                "reg": "example.test", "tier": "WATCH", "score": 55, "sim": 75,
                "status": "LIVE_INFRA", "payload": json.dumps(payload3),
            },
        )
        
        # Finding 4: Threat intelligence no-match
        finding4_id = uuid.uuid4()
        payload4 = make_finding_payload(
            position=4,
            domain="acme-updates.example.test",
            tier="LOW",
            score=20,
            similarity_pct=0,
            mutation_type="none",
            status="LIVE_INFRA",
            facts={
                "feed_match": False,
                "sources": [],
                "threat_intel_queried": ["synthetic-threat-feed-1", "synthetic-threat-feed-2"],
                "observed_at": "2026-11-20T10:00:00Z",
            },
            threat_assessment=make_threat_assessment("LOW", 20, "No threat intelligence matches found. Cannot confirm malicious activity."),
            evidence_observations=[
                {
                    "evidence_id": "ev-threat-1",
                    "section": "historical",
                    "state": "AVAILABLE",
                    "facts": {"feed_match": False, "sources": []},
                    "observed_at": "2026-11-20T10:00:00Z",
                    "source": "collected",
                },
            ],
        )
        
        await conn.execute(
            text("""
                INSERT INTO public.scan_findings
                (id, scan_id, organization_id, position, domain, ascii_form, registrable,
                 tier, score, similarity_pct, status, payload_version, payload, created_at)
                VALUES (:id, :scan, :org, :pos, :domain, :domain, :reg, :tier, :score, :sim,
                        :status, 1, :payload, now())
            """),
            {
                "id": str(finding4_id), "scan": str(SCAN_ID), "org": str(ORG_ID),
                "pos": 4, "domain": "acme-updates.example.test",
                "reg": "example.test", "tier": "LOW", "score": 20, "sim": 0,
                "status": "LIVE_INFRA", "payload": json.dumps(payload4),
            },
        )
        
        # Canonical aggregates (UIX-03): recompute scan/summary counters from
        # the inserted finding rows instead of the hardcoded 1s above.
        _agg = (await conn.execute(
            text("""
                SELECT tier, COUNT(*) AS n FROM public.scan_findings
                WHERE scan_id = :id GROUP BY tier
            """),
            {"id": str(SCAN_ID)},
        )).fetchall()
        _tier_counts = {row[0]: int(row[1]) for row in _agg}
        _total = sum(_tier_counts.values())
        _distinct = (await conn.execute(
            text("""
                SELECT COUNT(DISTINCT domain) FROM public.scan_findings WHERE scan_id = :id
            """),
            {"id": str(SCAN_ID)},
        )).scalar_one()
        await conn.execute(
            text("""
                UPDATE public.scans
                SET findings_so_far=:n, domains_total=:d, domains_processed=:d
                WHERE id=:id
            """),
            {"n": _total, "d": int(_distinct), "id": str(SCAN_ID)},
        )
        await conn.execute(
            text("""
                UPDATE public.scan_summaries
                SET generated_count=:n, tier_counts=CAST(:t AS jsonb)
                WHERE scan_id=:id
            """),
            {"n": _total, "t": json.dumps(_tier_counts), "id": str(SCAN_ID)},
        )

        await conn.commit()
    
    await engine.dispose()
    print("Synthetic investigation data created successfully!")
    print(f"Scan ID: {SCAN_ID}")
    print(f"Org ID: {ORG_ID}")
    print(f"User ID: {USER_ID}")
    print(f"Domain: acme-updates.example.test")


asyncio.run(main())
