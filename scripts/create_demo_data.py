"""Complete setup for PEEP-05-DEMO demonstration.

Creates demo organizations, sets up org AI config, and creates synthetic
investigation data for Investigation A (brand impersonation) and Investigation B
(ambiguous investigation).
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

DEMO_DOMAIN = "acme-updates.example.test"
DEMO_EMAIL_A = "demo-analyst-a@example.test"
DEMO_EMAIL_B = "demo-analyst-b@example.test"
DEMO_PASSWORD = "DemoPassword123!"


def make_evidence_observation(evidence_id: str, domain: str, section: str, state: str,
                               facts: dict, observed_at: str, source: str) -> dict:
    return {
        "observation_id": evidence_id,
        "domain": domain,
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
        # Explicit synthetic/fixture provenance. Anonymous demo inference
        # fails closed unless every evidence item carries an approved marker.
        "data_provenance": "synthetic_fixture",
        "provenance": {"source": "synthetic", "method": "controlled-fixture"},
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


async def create_org_and_user(session, org_name: str, org_slug: str,
                               user_email: str, user_password: str):
    """Find or create user, organization, and org AI config."""
    from auth.service import create_user
    from tenancy.service import create_shared_organization
    from core.org_ai.crypto import CredentialCrypto

    # Check if user already exists
    result = await session.execute(
        text("SELECT id FROM public.users WHERE email = :email"),
        {"email": user_email}
    )
    row = result.fetchone()
    if row:
        user_id = uuid.UUID(str(row[0]))
        print(f"  Found existing user: {user_id} ({user_email})")
        # Get their org
        result = await session.execute(
            text("SELECT id FROM public.organizations WHERE created_by_user_id = :uid ORDER BY created_at DESC LIMIT 1"),
            {"uid": str(user_id)}
        )
        row = result.fetchone()
        if row:
            org_id = uuid.UUID(str(row[0]))
            print(f"  Found existing org: {org_id}")
            return org_id, user_id

    # Create new user
    user = await create_user(
        session,
        email=user_email,
        password=user_password,
        display_name=user_email.split("@")[0].title(),
        email_verified=True,
    )
    print(f"  Created user: {user.id} ({user.email})")

    # Create shared org
    org = await create_shared_organization(
        session, creator=user, name=org_name, slug=org_slug
    )
    print(f"  Created org: {org.id} ({org.name})")

    # Set up org AI config with Kilo BYOK credentials
    crypto = CredentialCrypto.from_env()
    KILO_API_KEY = os.environ.get("KILO_API_KEY", "")
    if KILO_API_KEY:
        nonce, ciphertext, key_id = crypto.encrypt(
            organization_id=org.id,
            provider_id="kilo",
            credential_ref="kilo-cred-1",
            plaintext=KILO_API_KEY,
        )
    else:
        nonce, ciphertext, key_id = crypto.encrypt(
            organization_id=org.id,
            provider_id="kilo",
            credential_ref="kilo-cred-1",
            plaintext="demo-placeholder-key",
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
            "org": str(org.id),
            "key_id": key_id,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "user_id": str(user.id),
        },
    )
    print(f"  Set up org AI config: kilo / nvidia/nemotron-3.5-super-vl:free")

    return org.id, user.id


async def create_scan_and_findings(session, org_id: uuid.UUID, user_id: uuid.UUID,
                                    scan_id: uuid.UUID, domain: str,
                                    findings_data: list):
    """Create a scan with findings and evidence observations."""
    # Check if scan already exists
    result = await session.execute(
        text("SELECT id FROM public.scans WHERE id = :id"),
        {"id": str(scan_id)}
    )
    if result.fetchone():
        print(f"  Scan {scan_id} already exists, skipping")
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
            "id": str(scan_id), "org": str(org_id), "user": str(user_id),
            "brand": domain,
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
        {"scan_id": str(scan_id), "org": str(org_id)},
    )

    # Create findings
    for pos, (domain_val, tier, score, sim, mut, stat, facts, ta, obs, hist) in enumerate(findings_data, 1):
        payload = {
            "brand": "acme",
            "candidate": {
                "domain": domain_val,
                "ascii_form": domain_val,
                "registrable": domain_val.split(".")[-2] + "." + domain_val.split(".")[-1],
                "family": "acme",
                "rule": "brand-similar-naming",
                "technique": mut,
                "importance": "high",
                "weight": 85,
                "provenance": {
                    "source": "synthetic",
                    "method": "controlled-fixture",
                    "data_provenance": "synthetic_fixture",
                },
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
                VALUES (:id, :scan, :org, :pos, :domain_val, :domain_val, :reg, :tier, :score, :sim,
                        :status, 1, :payload, now())
            """),
            {
                "id": str(finding_id), "scan": str(scan_id), "org": str(org_id),
                "pos": pos, "domain_val": domain_val,
                "reg": domain_val.split(".")[-2] + "." + domain_val.split(".")[-1],
                "tier": tier, "score": score, "sim": sim,
                "status": stat, "payload": json.dumps(payload),
            },
        )


async def main():
    engine = create_async_engine(DB_URL)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as session:
        async with session.begin():
            # 1. Create or find Demo Organization A (Brand Impersonation)
            org_a_id, user_a_id = await create_org_and_user(
                session,
                org_name="Demo Analyst Org A",
                org_slug="demo-org-a",
                user_email=DEMO_EMAIL_A,
                user_password=DEMO_PASSWORD,
            )

            # 2. Create or find Demo Organization B (Ambiguous Investigation)
            org_b_id, user_b_id = await create_org_and_user(
                session,
                org_name="Demo Analyst Org B",
                org_slug="demo-org-b",
                user_email=DEMO_EMAIL_B,
                user_password=DEMO_PASSWORD,
            )

            scan_a_id = uuid.uuid4()
            scan_b_id = uuid.uuid4()

            # Investigation A: Rich brand impersonation
            print("\n=== Creating Investigation A: Brand Impersonation ===")
            findings_a = [
                (
                    DEMO_DOMAIN,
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
                        make_evidence_observation("ev-dns-1", DEMO_DOMAIN, "network", "AVAILABLE",
                            {"a_record": "203.0.113.42", "ttl": 3600},
                            "2026-11-20T08:00:00Z", "collected"),
                        make_evidence_observation("ev-registrar-1", DEMO_DOMAIN, "ownership", "STALE",
                            {"registrar": "Synthetic Registrar Inc.", "registrant": "redacted"},
                            "2026-11-01T00:00:00Z", "collected"),
                    ],
                    {
                        "observations": [
                            make_evidence_observation("ev-hist-dns-1", DEMO_DOMAIN, "historical", "STALE",
                                {"a_record": "203.0.113.42", "observed_at": "2026-11-20T00:00:00Z"},
                                "2026-11-20T00:00:00Z", "collected"),
                            make_evidence_observation("ev-hist-dns-2", DEMO_DOMAIN, "historical", "AVAILABLE",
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
                        make_evidence_observation("ev-website-1", DEMO_DOMAIN, "behavioral", "AVAILABLE",
                            {"external_form": True, "form_action": "https://login-verify.example.net/submit"},
                            "2026-11-20T09:00:00Z", "collected"),
                    ],
                    None,
                ),
                (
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
                        make_evidence_observation("ev-visual-1", DEMO_DOMAIN, "visual", "AVAILABLE",
                            {"logo_similarity": 0.85, "ocr_text": "acme"},
                            "2026-11-20T09:30:00Z", "collected"),
                    ],
                    None,
                ),
                (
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
                        make_evidence_observation("ev-threat-1", DEMO_DOMAIN, "historical", "AVAILABLE",
                            {"feed_match": False, "sources": []},
                            "2026-11-20T10:00:00Z", "collected"),
                    ],
                    None,
                ),
            ]
            await create_scan_and_findings(session, org_a_id, user_a_id, scan_a_id,
                                           DEMO_DOMAIN, findings_a)
            print(f"  Created scan: {scan_a_id}")

            # Investigation B: Ambiguous investigation
            print("\n=== Creating Investigation B: Ambiguous Investigation ===")
            findings_b = [
                (
                    DEMO_DOMAIN,
                    "WATCH", 45, 60, "homoglyph", "LIVE INFRA",
                    {
                        "a_records": ["198.51.100.50"],
                        "aaaa_records": [],
                        "mx_records": [],
                        "ns_records": ["ns1.old-registrar.example"],
                        "spf": None,
                        "dmarc": None,
                        "registrar": "Expired Registrar Inc.",
                        "asn": "AS65002",
                        "asn_org": "Old Hosting AS",
                        "country": "US",
                        "region": "Texas",
                        "netblock": "198.51.100.48/29",
                        "infra_role": "hosting",
                        "rdns": "host-198-51-100-50.old.example",
                        "abuse_contact": "abuse@old.example",
                        "past_ips": [{"ip": "198.51.100.50", "seen_at": "2026-10-01T00:00:00Z"}],
                        "tls_issuer": None,
                        "tls_subject": None,
                        "tls_sans": [],
                        "tls_not_before": None,
                        "tls_not_after": None,
                        "tls_fingerprint": None,
                        "tls_observed_at": None,
                        "source": "synthetic",
                        "dns_status": "stale",
                        "observed_at": "2026-10-01T00:00:00Z",
                    },
                    make_threat_assessment("WATCH", 45, "Ambiguous domain with stale DNS. Insufficient evidence for conclusions."),
                    [
                        make_evidence_observation("ev-b-dns-1", DEMO_DOMAIN, "network", "STALE",
                            {"a_record": "198.51.100.50", "ttl": 3600},
                            "2026-10-01T00:00:00Z", "collected"),
                        make_evidence_observation("ev-b-reg-1", DEMO_DOMAIN, "ownership", "STALE",
                            {"registrar": "Expired Registrar Inc.", "registrant": "redacted"},
                            "2026-09-01T00:00:00Z", "collected"),
                    ],
                    {
                        "observations": [],
                        "changes": [],
                    },
                ),
                (
                    DEMO_DOMAIN,
                    "LOW", 30, 40, "shared-infra", "LIVE INFRA",
                    {
                        "shared_asn": "AS65001",
                        "shared_netblock": "203.0.113.40/29",
                        "shared_with": ["acme-updates.example.test"],
                        "observed_at": "2026-11-15T00:00:00Z",
                    },
                    make_threat_assessment("LOW", 30, "Shared infrastructure observed. Does not establish common ownership."),
                    [
                        make_evidence_observation("ev-b-shared-1", DEMO_DOMAIN, "relationship", "AVAILABLE",
                            {"shared_asn": "AS65001", "shared_with": "acme-updates.example.test"},
                            "2026-11-15T00:00:00Z", "collected"),
                    ],
                    None,
                ),
                (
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
                        make_evidence_observation("ev-b-threat-1", DEMO_DOMAIN, "historical", "AVAILABLE",
                            {"feed_match": False, "sources": []},
                            "2026-11-20T10:00:00Z", "collected"),
                    ],
                    None,
                ),
            ]
            await create_scan_and_findings(session, org_b_id, user_b_id, scan_b_id,
                                           DEMO_DOMAIN, findings_b)
            print(f"  Created scan: {scan_b_id}")

        await session.commit()

    await engine.dispose()

    print("\n=== DEMO SETUP COMPLETE ===")
    print(f"Org A ID: {org_a_id}")
    print(f"Org A User ID: {user_a_id}")
    print(f"Org A Scan ID: {scan_a_id}")
    print(f"Org B ID: {org_b_id}")
    print(f"Org B User ID: {user_b_id}")
    print(f"Org B Scan ID: {scan_b_id}")
    print("\nDemo org IDs for PROTEUS_AI_DEMO_ORGANIZATIONS:")
    print(f"  {org_a_id},{org_b_id}")


asyncio.run(main())
