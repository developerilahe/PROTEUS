"""Complete setup for PEEP-05D-LIVE demonstration."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["PROTEUS_ORG_AI_KEYS"] = json.dumps({
    "kilo-demo-key-1": "tTbxiyfe1RQuVIR/UsYjIIvC8in3cuMpa+qCLFGGps0="
})
os.environ["PROTEUS_ORG_AI_ACTIVE_KEY_ID"] = "kilo-demo-key-1"

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy import text
from core.org_ai.crypto import CredentialCrypto
from auth.service import create_user
from tenancy.service import create_shared_organization

DB_URL = "postgresql+asyncpg://proteus_owner:peep05a-local-super@127.0.0.1:55440/proteus"

DEMO_EMAIL = "demo-analyst@example.test"
DEMO_PASSWORD = "DemoPassword123!"
DEMO_ORG_NAME = "Demo Analyst Org"
DEMO_DOMAIN = "acme-updates.example.test"


def make_evidence_observation(evidence_id: str, section: str, state: str,
                               facts: dict, observed_at: str, source: str) -> dict:
    """Create a properly formed EvidenceObservationSchema-compliant observation."""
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
            # 1. Create user with known password
            user = await create_user(
                session,
                email=DEMO_EMAIL,
                password=DEMO_PASSWORD,
                display_name="Demo Analyst",
                email_verified=True,
            )
            print(f"Created user: {user.id} ({user.email})")
            
            # 2. Create shared org
            org = await create_shared_organization(
                session, creator=user, name=DEMO_ORG_NAME, slug="demo-analyst-org"
            )
            print(f"Created org: {org.id} ({org.name})")
            
            org_id = org.id
            user_id = user.id
            
            # 3. Set up org AI config with Kilo BYOK credentials
            crypto = CredentialCrypto.from_env()
            KILO_API_KEY = os.environ.get("KILO_API_KEY", "")
            if not KILO_API_KEY:
                print("WARNING: KILO_API_KEY not set - using placeholder")
                nonce, ciphertext, key_id = crypto.encrypt(
                    organization_id=org_id,
                    provider_id="kilo",
                    credential_ref="kilo-cred-1",
                    plaintext="demo-placeholder-key",
                )
            else:
                nonce, ciphertext, key_id = crypto.encrypt(
                    organization_id=org_id,
                    provider_id="kilo",
                    credential_ref="kilo-cred-1",
                    plaintext=KILO_API_KEY,
                )
            
            await session.execute(
                text("""
                    INSERT INTO public.organization_ai_config
                    (id, organization_id, mode, provider_id, model_id, credential_ref,
                     credential_status, credential_key_id, credential_nonce,
                     credential_ciphertext, external_ai_authorized, version,
                     created_by_user_id, updated_by_user_id, created_at, updated_at,
                     credential_created_at)
                    VALUES (:id, :org, 'BYOK', 'kilo', 'nvidia/nemotron-3.5-super-vl:free',
                            'kilo-cred-1', 'ACTIVE', :key_id, :nonce,
                            :ciphertext, true, 1, :user_id, :user_id, now(), now(), now())
                """),
                {
                    "id": str(uuid.uuid4()),
                    "org": str(org_id),
                    "key_id": key_id,
                    "nonce": nonce,
                    "ciphertext": ciphertext,
                    "user_id": str(user_id),
                },
            )
            print(f"Set up org AI config: kilo / nvidia/nemotron-3.5-super-vl:free")
            
            # 4. Create scan
            scan_id = uuid.uuid4()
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
                    "id": str(scan_id), "org": str(org_id), "user": str(user_id),
                    "brand": DEMO_DOMAIN,
                },
            )
            
            # 5. Create scan summary
            await session.execute(
                text("""
                    INSERT INTO public.scan_summaries
                    (scan_id, organization_id, generated_count, tier_counts, impact, geo,
                     payload_version, created_at)
                    VALUES (:scan_id, :org, 1, '{"WATCH": 1}'::jsonb,
                            '{"business_impact": "potential brand confusion"}'::jsonb,
                            '[]'::jsonb, 1, now())
                """),
                {"scan_id": str(scan_id), "org": str(org_id)},
            )
            
            # 6-9. Create four findings
            findings = [
                # Finding 1: DNS observation
                (
                    1,
                    "acme-updates.example.test",
                    "WATCH", 65, 92, "homoglyph", "LIVE_INFRA",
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
                # Finding 2: Website observation
                (
                    2,
                    DEMO_DOMAIN,
                    "WATCH", 70, 88, "homoglyph", "LIVE_INFRA",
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
                # Finding 3: Visual brand observation
                (
                    3,
                    DEMO_DOMAIN,
                    "WATCH", 55, 75, "visual-similarity", "LIVE_INFRA",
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
                # Finding 4: Threat intel no-match
                (
                    4,
                    DEMO_DOMAIN,
                    "LOW", 20, 0, "none", "LIVE_INFRA",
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
                        "id": str(finding_id), "scan": str(scan_id), "org": str(org_id),
                        "pos": pos, "domain": domain,
                        "reg": domain.split(".")[-2] + "." + domain.split(".")[-1],
                        "tier": tier, "score": score, "sim": sim,
                        "status": stat, "payload": json.dumps(payload),
                    },
                )

            # Canonical aggregates (UIX-03): counts derive from the inserted
            # finding rows, mirroring persistence.service (len(findings)).
            _tier_counts: dict[str, int] = {}
            for _row in findings:
                _tier_counts[_row[1]] = _tier_counts.get(_row[1], 0) + 1
            _distinct = len({r[0] for r in findings})
            await session.execute(
                text("""
                    UPDATE public.scans
                    SET findings_so_far=:n, domains_total=:d, domains_processed=:d
                    WHERE id=:scan
                """),
                {"n": len(findings), "d": _distinct, "scan": str(scan_id)},
            )
            await session.execute(
                text("""
                    UPDATE public.scan_summaries
                    SET generated_count=:n, tier_counts=CAST(:t AS jsonb)
                    WHERE scan_id=:scan
                """),
                {"n": len(findings), "t": json.dumps(_tier_counts), "scan": str(scan_id)},
            )

    await engine.dispose()
    
    print("\n" + "=" * 60)
    print("PEEP-05D-LIVE DEMO SETUP COMPLETE")
    print("=" * 60)
    print(f"Email:    {DEMO_EMAIL}")
    print(f"Password: {DEMO_PASSWORD}")
    print(f"Org ID:   {org_id}")
    print(f"User ID:  {user_id}")
    print(f"Scan ID:  {scan_id}")
    print(f"Domain:   {DEMO_DOMAIN}")
    print(f"Backend:  http://127.0.0.1:8080")
    print("=" * 60)


asyncio.run(main())
