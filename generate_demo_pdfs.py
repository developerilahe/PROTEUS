"""Generate PEEP-05C-PDF demonstration portfolio via the actual report renderer.

Six PDFs: 3 synthetic scenarios x (executive + detailed), plus a long-content
stress PDF. Uses only the reusable render_report() path. No AI requests.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from core.reporting.threat_report import build_report_data, render_report

ROOT = Path(__file__).parent
OUT = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf"
OUT.mkdir(parents=True, exist_ok=True)
NOW = "2026-12-05T09:00:00Z"

SCENARIOS = {
    "A_brand_impersonation": {
        "title": "Suspected Brand Impersonation",
        "domain": "acme-secure-login.example", "brand": "ACME Corporation",
        "investigation_id": "INV-2026-0142", "report_id": "RPT-2026-0142",
        "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
        "returned_model": "nvidia/nemotron-3.5-super-vl:free",
        "prompt_version": "peep05a-investigation-v1",
        "evidence_snapshot_id": "snap-a1b2c3d4",
        "narrative": {
            "domain": "acme-secure-login.example", "brand": "ACME Corporation",
            "primary_threat_tier": "WATCH", "investigation_priority": "HIGH",
            "evidence_confidence_level": "MEDIUM",
            "executive_summary": (
                "The domain acme-secure-login.example was flagged because its name closely "
                "resembles the monitored ACME brand and it exposes an external login form. "
                "DNS, registration, TLS and website inspection observations were collected. "
                "The domain currently presents a WATCH-level investigation lead; no confirmed "
                "phishing or credential theft is established. Potential relevance includes brand "
                "impersonation and customer deception if the site is operated without authorization. "
                "Key limitations are unverified ownership and stale registration evidence. "
                "Immediate actions: verify ownership, preserve evidence and escalate to the brand team."
            ),
            "threat_assessment": (
                "The combination of brand-similar naming and an external credential form is a "
                "suspicious indicator, not proof of malicious activity. No authoritative detection "
                "verdict, confirmed attack or malicious attribution is available. Investigation "
                "priority is HIGH pending ownership verification and content review."
            ),
            "domain_intelligence": "Domain registered 2026-11-20 through a synthetic registrar; registrant data is redacted and ownership is unverified.",
            "infrastructure_findings": "A record 203.0.113.42 observed via synthetic resolver; NS records point to synthetic DNS provider. Hosting ASN is an unattributed network label.",
            "website_inspection_findings": "Login form with external destination login-verify.example.net observed; page title references ACME; no credential submission was performed.",
            "visual_brand_evidence": "Synthetic screenshot shows an ACME-like wordmark; visual similarity is an indicator, not proof of impersonation.",
            "potential_business_impact": "If unauthorized, possible brand impersonation, customer confusion and credential exposure. No financial loss established.",
            "evidence_limitations": "Registration evidence is STALE; WHOIS registrant unavailable; no authoritative detection verdict; brand ownership not verified; visual match is synthetic.",
            "recommended_actions": [
                "Verify domain ownership through authorized registration records.",
                "Preserve the synthetic screenshot and HTML evidence with hashes.",
                "Escalate to brand protection for authorization check.",
                "Submit an abuse report only after ownership is disproven.",
                "Re-scan DNS and TLS within 24 hours for freshness.",
            ],
            "evidence_references": ["ev-a-dns", "ev-a-reg", "ev-a-tls", "ev-a-web", "ev-a-visual"],
        },
        "evidence": [
            {"evidence_id": "ev-a-dns", "section": "network", "state": "AVAILABLE", "source": "synthetic-dns", "observed_at": "2026-12-04T08:10:00Z", "facts": {"a_record": "203.0.113.42", "ns": "ns1.syntheticdns.test"}},
            {"evidence_id": "ev-a-reg", "section": "identity", "state": "STALE", "source": "synthetic-rdap", "observed_at": "2026-11-20T10:00:00Z", "facts": {"registrar": "synthetic-registrar", "created": "2026-11-20", "registrant": "redacted"}},
            {"evidence_id": "ev-a-tls", "section": "tls", "state": "AVAILABLE", "source": "synthetic-ct", "observed_at": "2026-12-04T08:12:00Z", "facts": {"issuer": "Synthetic CA", "san": "acme-secure-login.example"}},
            {"evidence_id": "ev-a-web", "section": "website", "state": "AVAILABLE", "source": "synthetic-browser", "observed_at": "2026-12-04T08:15:00Z", "facts": {"form_action": "login-verify.example.net", "title": "ACME Secure Login"}},
            {"evidence_id": "ev-a-visual", "section": "visual", "state": "AVAILABLE", "source": "synthetic-ocr", "observed_at": "2026-12-04T08:15:00Z", "facts": {"ocr": "ACME Secure Login", "logo_similarity": "indicator only"}},
        ],
    },
    "B_incomplete_investigation": {
        "title": "Incomplete Investigation — example.test",
        "domain": "example.test", "brand": "acme",
        "investigation_id": "INV-2026-0143", "report_id": "RPT-2026-0143",
        "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
        "returned_model": "nvidia/nemotron-3.5-super-vl:free",
        "prompt_version": "peep05a-investigation-v1",
        "evidence_snapshot_id": "snap-e5f6g7h8",
        "narrative": {
            "domain": "example.test", "brand": "acme", "primary_threat_tier": "UNDETERMINED",
            "investigation_priority": "REVIEW", "evidence_confidence_level": "LOW",
            "executive_summary": (
                "A single DNS A record was observed for example.test against the monitored brand "
                "acme. No registration, TLS, website, visual or threat-intelligence evidence was "
                "available. The .test domain is commonly used for documentation and testing, which "
                "reduces but does not eliminate concern. No malicious activity is established. "
                "The report remains useful by documenting exactly what is known and what is missing. "
                "Immediate action is limited to gathering additional evidence before conclusions."
            ),
            "threat_assessment": "A single DNS observation cannot establish malicious activity. Confidence is LOW and the investigation lead is UNDETERMINED.",
            "domain_intelligence": "No registration or WHOIS observations were supplied.",
            "infrastructure_findings": "A record 192.0.2.10 observed from a synthetic resolver.",
            "website_inspection_findings": "No website inspection was performed; absence of data is not evidence of safety.",
            "visual_brand_evidence": "No visual evidence was collected.",
            "potential_business_impact": "No business impact is established from the available evidence.",
            "evidence_limitations": "Only one DNS observation available; no WHOIS, TLS, website, visual or threat-feed data; no authoritative detection verdict; registrant unverified.",
            "recommended_actions": [
                "Verify current DNS with authorized sources.",
                "Collect registration and TLS evidence before assessment.",
                "Perform website inspection if an authorized target exists.",
                "Treat as an unresolved monitoring lead.",
            ],
            "evidence_references": ["ev-b-dns"],
        },
        "evidence": [
            {"evidence_id": "ev-b-dns", "section": "network", "state": "AVAILABLE", "source": "synthetic-dns", "observed_at": "2026-12-04T08:00:00Z", "facts": {"a_record": "192.0.2.10"}},
        ],
    },
    "C_legitimate_ambiguous": {
        "title": "Ambiguous Domain — Conflicting Signals",
        "domain": "acme-updates.example", "brand": "ACME Corporation",
        "investigation_id": "INV-2026-0144", "report_id": "RPT-2026-0144",
        "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
        "returned_model": "nvidia/nemotron-3.1-flash-lite",
        "prompt_version": "peep05a-investigation-v1",
        "evidence_snapshot_id": "snap-i9j0k1l2",
        "narrative": {
            "domain": "acme-updates.example", "brand": "ACME Corporation",
            "primary_threat_tier": "UNDETERMINED", "investigation_priority": "WATCH",
            "evidence_confidence_level": "MEDIUM",
            "executive_summary": (
                "The domain acme-updates.example contains the monitored ACME brand and hosts a "
                "software-update information page. Evidence includes a valid TLS certificate and "
                "registration data consistent with a long-standing domain, but the registrant is "
                "redacted and a threat-feed provider returned no match. These signals conflict: the "
                "page presentation appears legitimate while ownership remains unverified. PROTEUS "
                "does not claim malicious activity or safety. Investigative follow-up is recommended "
                "before any enforcement action."
            ),
            "threat_assessment": "Conflicting signals: legitimate-looking content and valid TLS versus redacted ownership and an unverified brand association. No confirmed threat and no safety conclusion.",
            "domain_intelligence": "Registration dates back multiple years in synthetic RDAP data; registrant is redacted; organization field is not verified.",
            "infrastructure_findings": "TLS certificate is valid for the exact domain; hosting ASN is associated with a synthetic cloud provider; shared CDN infrastructure does not imply common ownership.",
            "website_inspection_findings": "Page describes ACME software updates and links to the official synthetic ACME domain; no credential form observed.",
            "visual_brand_evidence": "Synthetic visualization uses ACME-like colors; no deceptive login prompt observed.",
            "potential_business_impact": "If unauthorized, brand confusion is possible. No fraud, credential theft or financial loss is established.",
            "evidence_limitations": "Threat provider no-match is not proof of safety; registrant redacted; ownership unverified; historical TLS records unavailable.",
            "recommended_actions": [
                "Verify ownership through authorized channels.",
                "Compare content signatures with the official ACME site.",
                "Re-check threat intelligence with an authorized provider.",
                "Close the investigation as benign only after ownership is confirmed.",
            ],
            "evidence_references": ["ev-c-dns", "ev-c-reg", "ev-c-tls", "ev-c-web", "ev-c-ti"],
        },
        "evidence": [
            {"evidence_id": "ev-c-dns", "section": "network", "state": "AVAILABLE", "source": "synthetic-dns", "observed_at": "2026-12-04T08:20:00Z", "facts": {"a_record": "198.51.100.7"}},
            {"evidence_id": "ev-c-reg", "section": "identity", "state": "AVAILABLE", "source": "synthetic-rdap", "observed_at": "2026-12-03T09:00:00Z", "facts": {"created": "2021-04-10", "registrant": "redacted", "organization": "synthetic"}},
            {"evidence_id": "ev-c-tls", "section": "tls", "state": "AVAILABLE", "source": "synthetic-ct", "observed_at": "2026-12-04T08:22:00Z", "facts": {"issuer": "Synthetic Trust CA", "valid": True}},
            {"evidence_id": "ev-c-web", "section": "website", "state": "AVAILABLE", "source": "synthetic-browser", "observed_at": "2026-12-04T08:25:00Z", "facts": {"title": "ACME Software Updates", "forms": 0}},
            {"evidence_id": "ev-c-ti", "section": "threat_intel", "state": "NEGATIVE", "source": "synthetic-threat-feed", "observed_at": "2026-12-04T08:26:00Z", "facts": {"result": "no match", "note": "no match is not proof of safety"}},
        ],
    },
}


def make_pdf(scenario: dict, mode: str, *, stress: bool = False) -> bytes:
    data = build_report_data(
        title=scenario["title"], domain=scenario["domain"],
        monitored_brand=scenario["brand"], investigation_id=scenario["investigation_id"],
        report_id=scenario["report_id"], version=1, status=scenario["status"],
        generated_at=NOW, narrative=scenario["narrative"],
        evidence=scenario["evidence"], model_id=scenario["model_id"],
        returned_model=scenario["returned_model"],
        prompt_version=scenario["prompt_version"],
        evidence_snapshot_id=scenario["evidence_snapshot_id"],
        confidentiality="SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA",
    )
    data["provider"] = "Hand-authored synthetic fixture; model identifiers illustrative"
    if stress:
        # Extend narrative and evidence to exercise multi-page pagination.
        data["executive_summary"] = (data["executive_summary"] + " ") * 12
        data["limitations"] = (data["limitations"] + "; ") * 8
        data["recommendations"] = list(data["recommendations"]) * 6
        data["facts"] = [
            {**f, "id": f"{f['id']}-{i}"}
            for i, f in enumerate(data["facts"] * 12)
        ]
    return render_report(data, mode=mode)


def main():
    manifest = {"generated_at": datetime.now(timezone.utc).isoformat(),
                "renderer": "core.reporting.threat_report.render_report",
                "pdfs": []}
    for key, scenario in SCENARIOS.items():
        for mode in ("executive", "detailed"):
            content = make_pdf(scenario, mode)
            path = OUT / f"{key}_{mode}.pdf"
            path.write_bytes(content)
            manifest["pdfs"].append({"scenario": key, "mode": mode,
                                     "path": str(path.relative_to(ROOT)),
                                     "bytes": len(content), "pages": "TBD"})
            print(f"{path.name}: {len(content)} bytes")
    # stress test
    stress = make_pdf(SCENARIOS["A_brand_impersonation"], "detailed", stress=True)
    sp = OUT / "D_long_content_stress_detailed.pdf"
    sp.write_bytes(stress)
    manifest["pdfs"].append({"scenario": "D_long_content_stress", "mode": "detailed",
                             "path": str(sp.relative_to(ROOT)), "bytes": len(stress), "pages": "TBD"})
    print(f"{sp.name}: {len(stress)} bytes")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
