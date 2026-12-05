"""Generate PEEP-05C-PDF closure demonstration portfolio via the actual report renderer.

Seven PDFs: 3 synthetic scenarios x (executive + detailed), plus a long-content
stress PDF, plus an AI-replay demonstration PDF. Uses only the reusable
render_report() path. No AI requests. All evidence is synthetic.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).parent))
from core.reporting.threat_report import build_report_data, render_report

ROOT = Path(__file__).parent
OUT = ROOT / "docs" / "peep" / "artifacts" / "peep05c_pdf"
if "--final" in sys.argv:
    OUT = OUT / "final"
OUT.mkdir(parents=True, exist_ok=True)
NOW = "2026-12-05T09:00:00Z"


def _generate_synthetic_screenshot() -> bytes:
    """Generate a synthetic website screenshot PNG for demonstration purposes.

    The image is clearly labeled as synthetic and contains no real data.
    """
    img = Image.new("RGB", (1200, 800), "#f1f5f9")
    draw = ImageDraw.Draw(img)
    try:
        font_title = ImageFont.truetype("core/reporting/assets/DejaVuSans-Bold.ttf", 32)
        font_body = ImageFont.truetype("core/reporting/assets/DejaVuSans.ttf", 24)
        font_small = ImageFont.truetype("core/reporting/assets/DejaVuSans.ttf", 18)
    except Exception:
        font_title = ImageFont.load_default()
        font_body = ImageFont.load_default()
        font_small = ImageFont.load_default()

    # Header bar
    draw.rectangle((0, 0, 1200, 80), fill="#101318")
    draw.text((32, 20), "ACME · SYNTHETIC WEBSITE EVIDENCE", font=font_title, fill="white")

    # Content
    draw.text((80, 140), "Account verification — controlled fixture", font=font_body, fill="#101318")
    draw.text((80, 200), "Domain: acme-secure-login.example", font=font_small, fill="#101318")
    draw.text((80, 240), "No live website access. Evidence is synthetic.", font=font_small, fill="#0369a1")

    # Login form box
    draw.rectangle((80, 300, 920, 440), outline="#2b3547", width=2)
    draw.text((100, 320), "Example login form — no credentials collected", font=font_body, fill="#101318")
    draw.text((100, 380), "External destination: login-verify.example.net", font=font_small, fill="#dc2626")

    # Footer
    draw.text((80, 520), "Synthetic designation: This image is a controlled fixture for demonstration.", font=font_small, fill="#64748B")
    draw.text((80, 560), "No actual website was inspected during report generation.", font=font_small, fill="#64748B")

    output = __import__("io").BytesIO()
    img.save(output, format="PNG")
    return output.getvalue()


# Generate synthetic screenshot bytes once
_A_SYNTHETIC_SCREENSHOT = _generate_synthetic_screenshot()


def _evidence_labels(evidence: list[dict]) -> dict[str, str]:
    """Compute canonical evidence_id -> E-label mapping (sorted by evidence_id).

    This is the single source of truth for E-number labels. Narrative text must
    not hardcode E-numbers; they are resolved here and substituted into
    citations that reference specific evidence observations.
    """
    sorted_evidence = sorted(
        evidence or (),
        key=lambda item: _s(item.get("evidence_id") or item.get("id") or ""),
    )
    mapping: dict[str, str] = {}  # evidence_id -> E-label
    for index, item in enumerate(sorted_evidence, 1):
        raw_id = _s(item.get("evidence_id") or item.get("id") or "")
        if raw_id:
            mapping[raw_id] = f"E{index}"
    return mapping


def _s(value: object) -> str:
    return str(value or "").strip()


def _substitute_evidence_refs(text: str, labels: dict[str, str]) -> str:
    """Replace hardcoded [E#] placeholders with correct E-labels.

    The placeholder format is [EVID:evidence_id] which gets resolved to the
    correct E-label based on the canonical mapping. This ensures narrative
    citations always match the renderer's canonical mapping regardless of
    evidence ordering.
    """
    def repl(match: re.Match[str]) -> str:
        evidence_id = match.group(1)
        return f"[{labels.get(evidence_id, 'E?')}]"
    return re.sub(r"\[EVID:([^\]]+)\]", repl, text)


# ---------------------------------------------------------------------------
# Scenario A — Brand impersonation (rich synthetic investigation)
# ---------------------------------------------------------------------------

A_EVIDENCE = [
    # E1 — DNS/network observation
    {"evidence_id": "ev-a-dns", "section": "network", "state": "AVAILABLE",
     "source": "synthetic-dns", "observed_at": "2026-12-04T08:10:00Z",
     "facts": {"a_record": "203.0.113.42", "ns": "ns1.syntheticdns.test"}},
    # E2 — Email/MX observation
    {"evidence_id": "ev-a-email", "section": "email", "state": "AVAILABLE",
     "source": "synthetic-dns", "observed_at": "2026-12-04T08:11:00Z",
     "facts": {"mx": "mx.synthetic.mail", "spf": "v=spf1 include:_spf.synthetic.test ~all",
                "dmarc": "not published"}},
    # E3 — Registration/identity observation (STALE)
    {"evidence_id": "ev-a-reg", "section": "identity", "state": "STALE",
     "source": "synthetic-rdap", "observed_at": "2026-11-20T10:00:00Z",
     "facts": {"registrar": "synthetic-registrar", "created": "2026-11-20",
               "registrant": "redacted"}},
    # E4 — Relationship observation
    {"evidence_id": "ev-a-rel", "section": "relationship", "state": "AVAILABLE",
     "source": "synthetic-infra", "observed_at": "2026-12-04T08:16:00Z",
     "facts": {"related_domain": "login-verify.example.net",
               "shared_infrastructure": "same ASN prefix",
               "asn": "AS65001 (synthetic network label)"}},
    # E5 — TLS certificate observation
    {"evidence_id": "ev-a-tls", "section": "tls", "state": "AVAILABLE",
     "source": "synthetic-ct", "observed_at": "2026-12-04T08:12:00Z",
     "facts": {"issuer": "Synthetic CA", "san": "acme-secure-login.example",
               "valid": True}},
    # E6 — Visual brand observation
    {"evidence_id": "ev-a-visual", "section": "visual", "state": "AVAILABLE",
     "source": "synthetic-ocr", "observed_at": "2026-12-04T08:15:00Z",
     "facts": {"ocr": "ACME Secure Login", "logo_similarity": "indicator only"}},
    # E7 — Website observation
    {"evidence_id": "ev-a-web", "section": "website", "state": "AVAILABLE",
     "source": "synthetic-browser", "observed_at": "2026-12-04T08:15:00Z",
     "facts": {"form_action": "login-verify.example.net", "title": "ACME Secure Login",
               "forms": 1}},
    # E8 — Threat intelligence observation (negative match)
    {"evidence_id": "ev-a-ti", "section": "threat_intel", "state": "NEGATIVE",
     "source": "synthetic-threat-feed", "observed_at": "2026-12-04T08:18:00Z",
     "facts": {"result": "no match", "note": "no match is not proof of safety"}},
]

# Canonical E-label mapping for Scenario A (sorted by evidence_id):
# ev-a-dns -> E1, ev-a-email -> E2, ev-a-reg -> E3, ev-a-rel -> E4,
# ev-a-tls -> E5, ev-a-ti -> E6, ev-a-visual -> E7, ev-a-web -> E8
A_LABELS = _evidence_labels(A_EVIDENCE)


def _sub(text: str) -> str:
    return _substitute_evidence_refs(text, A_LABELS)

A_SCENARIO = {
    "title": "Suspected Brand Impersonation — acme-secure-login.example",
    "domain": "acme-secure-login.example", "brand": "ACME Corporation",
    "investigation_id": "INV-2026-0142", "report_id": "RPT-2026-0142",
    "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
    "returned_model": "nvidia/nemotron-3.5-super-vl:free",
    "prompt_version": "peep05a-investigation-v1",
    "evidence_snapshot_id": "snap-a1b2c3d4",
    "provider": "Illustrative provider metadata — synthetic fixture, no live provider call",
    "narrative": {
        "domain": "acme-secure-login.example", "brand": "ACME Corporation",
        "primary_threat_tier": "WATCH", "investigation_priority": "HIGH",
        "evidence_confidence_level": "MEDIUM",
        "executive_summary": _sub(
            "The domain acme-secure-login.example was flagged because its name closely "
            "resembles the monitored ACME brand and it exposes an external login form. "
            "DNS, registration, TLS, website, email, visual, relationship and threat-"
            "intelligence observations were collected. The domain currently presents a "
            "WATCH-level investigation lead; no confirmed phishing or credential theft is "
            "established. Potential relevance includes brand impersonation and customer "
            "deception if the site is operated without authorization. Key limitations are "
            "unverified ownership and stale registration evidence. Evidence references: "
            "[EVID:ev-a-reg], [EVID:ev-a-tls], [EVID:ev-a-web], [EVID:ev-a-visual], "
            "[EVID:ev-a-ti]."
        ),
        "threat_assessment": _sub(
            "The combination of brand-similar naming and an external credential form is a "
            "suspicious indicator, not proof of malicious activity. No authoritative "
            "detection verdict, confirmed attack or malicious attribution is available. "
            "Investigation priority is HIGH pending ownership verification and content "
            "review. Brand-similar naming is an analyst interpretation based on visual "
            "similarity [EVID:ev-a-visual]; DNS resolution alone [EVID:ev-a-dns] does not "
            "establish brand similarity. Visual similarity is an indicator only, not proof "
            "of impersonation [EVID:ev-a-visual]."
        ),
        "key_findings": [
            _sub("Brand-similar domain name (acme-secure-login.example) monitored against "
                 "ACME Corporation — analyst interpretation based on visual similarity "
                 "[EVID:ev-a-visual]."),
            _sub("External login form destination observed: login-verify.example.net "
                 "[EVID:ev-a-web]."),
            _sub("Registrant data redacted; domain ownership unverified [EVID:ev-a-reg]."),
            _sub("Valid TLS certificate issued by Synthetic CA for the exact domain "
                 "[EVID:ev-a-tls]."),
            _sub("Visual similarity to ACME branding is an indicator, not proof of "
                 "impersonation [EVID:ev-a-visual]."),
            _sub("Threat-feed provider returned no match for acme-secure-login.example "
                 "[EVID:ev-a-ti]; no match is not proof of safety."),
        ],
        "domain_intelligence": _sub(
            "Domain registered 2026-11-20 through a synthetic registrar; registrant data is "
            "redacted and ownership is unverified. Brand-similar naming is an analyst "
            "interpretation based on visual similarity [EVID:ev-a-visual]."
        ),
        "registration_intelligence": (
            "Registrar: synthetic-registrar. Created: 2026-11-20. Registrant: redacted. "
            "Organization: not verified. Registration is missing current data — not stale "
            "or redacted, simply not available."
        ),
        "infrastructure_findings": _sub(
            "A record 203.0.113.42 observed via synthetic resolver; NS records point to "
            "synthetic DNS provider. Hosting ASN AS65001 is a synthetic network label "
            "[EVID:ev-a-rel]. 203.0.113.0/24 is a documentation range; no malicious "
            "hosting pattern confirmed."
        ),
        "tls_certificate_intelligence": _sub(
            "TLS certificate issued by Synthetic CA for acme-secure-login.example. SAN "
            "includes the exact domain [EVID:ev-a-tls]. Validity confirmed at observation "
            "time; no revocation data available."
        ),
        "email_infrastructure": (
            "MX records point to synthetic mail provider. SPF record present but "
            "permissive. No DMARC policy published. Email spoofing risk cannot be ruled "
            "out."
        ),
        "website_inspection_findings": _sub(
            "Login form with external destination login-verify.example.net observed; "
            "page title references ACME; 1 form observed [EVID:ev-a-web]. Form submits "
            "to an unrelated domain, which is an indicator requiring review."
        ),
        "visual_brand_evidence": _sub(
            "Synthetic screenshot shows an ACME-like wordmark and login layout. Visual "
            "similarity is an indicator, not proof of impersonation [EVID:ev-a-visual]."
        ),
        "threat_intelligence_findings": _sub(
            "Threat-feed provider returned no match for acme-secure-login.example "
            "[EVID:ev-a-ti]; no match is not proof of safety."
        ),
        "related_domains": _sub(
            "Related domain login-verify.example.net shares the same hosting ASN prefix "
            "AS65001 [EVID:ev-a-rel]. Shared infrastructure does not establish common "
            "ownership or malicious coordination."
        ),
        "detection_signals": (
            "No detection signal observations were recorded. Experimental classifier "
            "output is not available and would not be authoritative."
        ),
        "historical_observations": (
            "2026-11-20: Domain first observed via synthetic RDAP [EVID:ev-a-reg]; "
            "registrant redacted; registration created. "
            "2026-12-04T08:10:00Z: A record 203.0.113.42 observed via synthetic DNS "
            "[EVID:ev-a-dns]. "
            "2026-12-04T08:11:00Z: MX record mx.synthetic.mail observed via synthetic DNS "
            "[EVID:ev-a-email]. "
            "2026-12-04T08:12:00Z: TLS certificate observed issued by Synthetic CA for "
            "acme-secure-login.example [EVID:ev-a-tls]. "
            "2026-12-04T08:15:00Z: Website inspection observed external login form; "
            "visual evidence collected [EVID:ev-a-web, EVID:ev-a-visual]. "
            "2026-12-04T08:16:00Z: Related domain login-verify.example.net observed "
            "sharing ASN AS65001 [EVID:ev-a-rel]. "
            "2026-12-04T08:18:00Z: Threat-feed no-match recorded for "
            "acme-secure-login.example [EVID:ev-a-ti]. "
            "Registration state transitioned from initial creation to missing current "
            "registrant data between first observation and latest collection."
        ),
        "potential_business_impact": (
            "If unauthorized, possible brand impersonation, customer confusion and "
            "credential exposure. No financial loss or active credential theft is "
            "established."
        ),
        "evidence_limitations": (
            "Registration evidence is missing current registrant data — not stale or "
            "redacted, simply unavailable; WHOIS registrant unavailable; no authoritative "
            "detection verdict; brand ownership not verified; visual match is synthetic; "
            "related-domain attribution is unproven."
        ),
        "recommended_actions": [
            "Verify domain ownership through authorized registration records.",
            "Preserve the synthetic screenshot and HTML evidence with hashes.",
            "Escalate to brand protection for authorization check.",
            "Investigate external login destination login-verify.example.net.",
            "Refresh DNS and TLS observations within 24 hours for freshness.",
        ],
        "evidence_references": [
            "ev-a-dns", "ev-a-reg", "ev-a-tls", "ev-a-web", "ev-a-visual",
            "ev-a-email", "ev-a-rel", "ev-a-ti",
        ],
    },
    "evidence": A_EVIDENCE,
}


# Scenario A screenshot (kept out of SCENARIOS dict to avoid bytes in JSON serialization)
_A_SCREENSHOT_ENTRY = {
    "content": _A_SYNTHETIC_SCREENSHOT,
    "caption": "Synthetic website evidence — acme-secure-login.example login page",
    "collected_at": "2026-12-04T08:15:00Z",
    "evidence_id": "ev-a-web",
    "source": "synthetic-browser",
}


# ---------------------------------------------------------------------------
# Scenario B — Incomplete investigation (genuinely incomplete)
# ---------------------------------------------------------------------------

B_SCENARIO = {
    "title": "Incomplete Investigation — example.test",
    "domain": "example.test", "brand": "acme",
    "investigation_id": "INV-2026-0143", "report_id": "RPT-2026-0143",
    "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
    "returned_model": "nvidia/nemotron-3.5-super-vl:free",
    "prompt_version": "peep05a-investigation-v1",
    "evidence_snapshot_id": "snap-e5f6g7h8",
    "provider": "Illustrative provider metadata — synthetic fixture, no live provider call",
    "narrative": {
        "domain": "example.test", "brand": "acme", "primary_threat_tier": "UNDETERMINED",
        "investigation_priority": "REVIEW", "evidence_confidence_level": "LOW",
        "executive_summary": (
            "A single DNS A record was observed for example.test against the monitored "
            "brand acme [E1]. No registration, TLS, website, visual or "
            "threat-intelligence evidence was collected. The .test domain is commonly "
            "used for documentation and testing, which reduces but does not eliminate "
            "concern. No malicious activity is established. The report remains useful by "
            "documenting exactly what is known and what is missing."
        ),
        "threat_assessment": "A single DNS observation cannot establish malicious activity. Confidence is LOW and the investigation lead is UNDETERMINED.",
        "key_findings": [
            "Single DNS A record observed: 192.0.2.10 [E1].",
            ".test domain commonly used for documentation and testing.",
            "No registration, TLS, website, visual or threat-intelligence evidence available.",
        ],
        "domain_intelligence": "No registration or WHOIS observations were supplied.",
        "registration_intelligence": "No registration observations were recorded. Registrant evidence is missing — not stale or redacted.",
        "infrastructure_findings": "A record 192.0.2.10 observed from a synthetic resolver [E1].",
        "tls_certificate_intelligence": "No TLS certificate observations were recorded.",
        "email_infrastructure": "No email or MX infrastructure observations were recorded.",
        "website_inspection_findings": "No website inspection was performed; absence of data is not evidence of safety.",
        "visual_brand_evidence": "No visual evidence was collected.",
        "threat_intelligence_findings": "No threat intelligence feed observations were recorded.",
        "related_domains": "No related infrastructure observations were supplied.",
        "detection_signals": "No detection signal observations were recorded.",
        "historical_observations": "Only one observation exists: 2026-12-04T08:00:00Z DNS A record [E1].",
        "potential_business_impact": "No business impact is established from the available evidence.",
        "evidence_limitations": (
            "Only one DNS observation available; no WHOIS, TLS, website, visual or "
            "threat-feed data; no authoritative detection verdict; registrant unverified."
        ),
        "recommended_actions": [
            "Verify current DNS with authorized sources.",
            "Collect registration and TLS evidence before assessment.",
            "Perform website inspection if an authorized target exists.",
            "Treat as an unresolved monitoring lead.",
        ],
        "evidence_references": ["ev-b-dns"],
    },
    "evidence": [
        {"evidence_id": "ev-b-dns", "section": "network", "state": "AVAILABLE",
         "source": "synthetic-dns", "observed_at": "2026-12-04T08:00:00Z",
         "facts": {"a_record": "192.0.2.10"}},
    ],
    "screenshots": [],
}


# ---------------------------------------------------------------------------
# Scenario C — Ambiguous investigation (conflicting signals)
# ---------------------------------------------------------------------------

C_EVIDENCE = [
    # E1 — DNS/network observation
    {"evidence_id": "ev-c-dns", "section": "network", "state": "AVAILABLE",
     "source": "synthetic-dns", "observed_at": "2026-12-04T08:20:00Z",
     "facts": {"a_record": "198.51.100.7"}},
    # E2 — Registration/identity observation
    {"evidence_id": "ev-c-reg", "section": "identity", "state": "AVAILABLE",
     "source": "synthetic-rdap", "observed_at": "2026-12-03T09:00:00Z",
     "facts": {"created": "2021-04-10", "registrant": "redacted", "organization": "synthetic"}},
    # E3 — Threat intelligence observation (negative match)
    {"evidence_id": "ev-c-ti", "section": "threat_intel", "state": "NEGATIVE",
     "source": "synthetic-threat-feed", "observed_at": "2026-12-04T08:26:00Z",
     "facts": {"result": "no match", "note": "no match is not proof of safety"}},
    # E4 — TLS certificate observation
    {"evidence_id": "ev-c-tls", "section": "tls", "state": "AVAILABLE",
     "source": "synthetic-ct", "observed_at": "2026-12-04T08:22:00Z",
     "facts": {"issuer": "Synthetic Trust CA", "san": "acme-updates.example",
               "valid": True}},
    # E5 — Visual brand observation
    {"evidence_id": "ev-c-visual", "section": "visual", "state": "AVAILABLE",
     "source": "synthetic-ocr", "observed_at": "2026-12-04T08:25:00Z",
     "facts": {"ocr": "ACME Software Updates", "logo_similarity": "brand colors only"}},
    # E6 — Website observation
    {"evidence_id": "ev-c-web", "section": "website", "state": "AVAILABLE",
     "source": "synthetic-browser", "observed_at": "2026-12-04T08:25:00Z",
     "facts": {"title": "ACME Software Updates", "forms": 0}},
]

# Canonical E-label mapping for Scenario C (sorted by evidence_id):
# ev-c-dns -> E1, ev-c-reg -> E2, ev-c-ti -> E3, ev-c-tls -> E4,
# ev-c-visual -> E5, ev-c-web -> E6
C_LABELS = _evidence_labels(C_EVIDENCE)


def _sub_c(text: str) -> str:
    return _substitute_evidence_refs(text, C_LABELS)

C_SCENARIO = {
    "title": "Ambiguous Domain — Conflicting Signals",
    "domain": "acme-updates.example", "brand": "ACME Corporation",
    "investigation_id": "INV-2026-0144", "report_id": "RPT-2026-0144",
    "status": "draft", "model_id": "nvidia/nemotron-3.5-super-vl:free",
    "returned_model": "nvidia/nemotron-3.5-super-vl:free",
    "prompt_version": "peep05a-investigation-v1",
    "evidence_snapshot_id": "snap-i9j0k1l2",
    "provider": "Illustrative provider metadata — synthetic fixture, no live provider call",
    "narrative": {
        "domain": "acme-updates.example", "brand": "ACME Corporation",
        "primary_threat_tier": "UNDETERMINED", "investigation_priority": "WATCH",
        "evidence_confidence_level": "MEDIUM",
        "executive_summary": _sub_c(
            "The domain acme-updates.example contains the monitored ACME brand and hosts a "
            "software-update information page. Evidence includes a TLS certificate issued "
            "by Synthetic Trust CA for acme-updates.example [EVID:ev-c-tls] with SAN "
            "covering the exact domain [EVID:ev-c-tls], and registration data consistent "
            "with a long-standing domain [EVID:ev-c-reg], but the registrant is redacted "
            "and a threat-feed provider returned no match [EVID:ev-c-ti]. These signals "
            "conflict: the page presentation appears legitimate while ownership remains "
            "unverified. PROTEUS does not claim malicious activity or safety. "
            "Investigative follow-up is recommended before any enforcement action."
        ),
        "threat_assessment": _sub_c(
            "Conflicting signals: TLS certificate valid for acme-updates.example "
            "[EVID:ev-c-tls] versus redacted ownership and unverified brand association. "
            "No confirmed threat and no safety conclusion. TLS validity does not establish "
            "legitimacy [EVID:ev-c-tls]; threat-feed no-match does not establish safety "
            "[EVID:ev-c-ti]."
        ),
        "key_findings": [
            _sub_c("TLS certificate issued by Synthetic Trust CA for acme-updates.example "
                   "[EVID:ev-c-tls]."),
            _sub_c("Registration dates back multiple years; registrant redacted "
                   "[EVID:ev-c-reg]."),
            _sub_c("Threat-feed provider returned no match [EVID:ev-c-ti]. No-match is not "
                   "proof of safety."),
            _sub_c("Page title references ACME Software Updates; 0 forms observed "
                   "[EVID:ev-c-web]."),
            _sub_c("Synthetic visualization uses ACME-like colors; no deceptive login "
                   "prompt observed based on OCR text and brand colors [EVID:ev-c-visual]."),
        ],
        "domain_intelligence": (
            "Registration dates back multiple years in synthetic RDAP data; registrant is "
            "redacted; organization field is not verified."
        ),
        "registration_intelligence": (
            "Created: 2021-04-10. Registrant: redacted. Organization: synthetic. "
            "Long-standing registration but ownership unverified."
        ),
        "infrastructure_findings": _sub_c(
            "TLS certificate issued by Synthetic Trust CA for acme-updates.example "
            "[EVID:ev-c-tls]. Hosting ASN claim is not supported by available evidence — "
            "only an IP address (198.51.100.7) is observed [EVID:ev-c-dns]. Shared CDN "
            "infrastructure does not imply common ownership."
        ),
        "tls_certificate_intelligence": _sub_c(
            "TLS certificate issued by Synthetic Trust CA for acme-updates.example. "
            "SAN covers the exact domain [EVID:ev-c-tls]. Validity confirmed at time of "
            "observation."
        ),
        "email_infrastructure": "No email or MX infrastructure observations were recorded.",
        "website_inspection_findings": _sub_c(
            "Page title references ACME Software Updates [EVID:ev-c-web]; 0 forms "
            "observed [EVID:ev-c-web]; no credential form observed based on website "
            "inspection."
        ),
        "visual_brand_evidence": _sub_c(
            "Synthetic visualization uses ACME-like colors [EVID:ev-c-visual]; no "
            "deceptive login prompt observed based on OCR text and brand colors only "
            "[EVID:ev-c-visual]."
        ),
        "threat_intelligence_findings": _sub_c(
            "Threat-feed provider returned no match for acme-updates.example "
            "[EVID:ev-c-ti]. No-match is not proof of safety; it only indicates the "
            "provider has no listing."
        ),
        "related_domains": (
            "No related infrastructure observations were supplied. Shared CDN "
            "infrastructure, when observed, is an association only and does not establish "
            "coordinated control."
        ),
        "detection_signals": "No detection signal observations were recorded.",
        "historical_observations": (
            "2021-04-10: Domain first registered per synthetic RDAP data [EVID:ev-c-reg]. "
            "2026-12-04T08:20:00Z: DNS A record observed [EVID:ev-c-dns]. "
            "2026-12-04T08:22:00Z: TLS certificate observed [EVID:ev-c-tls]. "
            "2026-12-04T08:25:00Z: Website and visual evidence collected "
            "[EVID:ev-c-web, EVID:ev-c-visual]. "
            "2026-12-04T08:26:00Z: Threat-feed no-match recorded [EVID:ev-c-ti]."
        ),
        "potential_business_impact": (
            "If unauthorized, brand confusion is possible. No fraud, credential theft or "
            "financial loss is established."
        ),
        "evidence_limitations": (
            "Threat provider no-match is not proof of safety; registrant redacted; "
            "ownership unverified; historical TLS records unavailable."
        ),
        "recommended_actions": [
            "Verify ownership through authorized channels.",
            "Compare content signatures with the official ACME site.",
            "Re-check threat intelligence with an authorized provider.",
            "Reassess investigation status after ownership verification.",
        ],
        "evidence_references": ["ev-c-dns", "ev-c-reg", "ev-c-tls", "ev-c-web",
                                "ev-c-ti", "ev-c-visual"],
    },
    "evidence": C_EVIDENCE,
    "screenshots": [],
}

SCENARIOS = {
    "A_brand_impersonation": A_SCENARIO,
    "B_incomplete_investigation": B_SCENARIO,
    "C_legitimate_ambiguous": C_SCENARIO,
}


# ---------------------------------------------------------------------------
# Recommendation enrichment
# ---------------------------------------------------------------------------

def _enrich_recommendations(scenario: dict) -> None:
    """Replace generic recommendations with action-specific, evidence-dependent ones.

    Each recommendation gets: specific action, evidence-dependent reason, suggested
    team, appropriate timeframe, and relevant evidence references or an explicit
    general-guidance designation.
    """
    n = scenario["narrative"]
    labels = _evidence_labels(scenario["evidence"])
    refs = n.get("evidence_references") or []

    # Map action keywords to specific enrichment
    enriched = []
    for action in n.get("recommended_actions", []):
        text = _s(action)
        if not text:
            continue
        lower = text.lower()
        # Determine evidence references relevant to this action
        action_refs: list[str] = []
        if "ownership" in lower or "registrar" in lower or "registration" in lower:
            for ref in refs:
                if ref in ("ev-a-reg", "ev-c-reg"):
                    action_refs.append(ref)
            team = "Brand Protection"
            timeframe = "24–48 hours"
            reason = ("Registration evidence is missing current registrant data; "
                      "ownership must be verified before enforcement.")
        elif "preserve" in lower or "screenshot" in lower or "html evidence" in lower:
            for ref in refs:
                if ref in ("ev-a-web", "ev-a-visual"):
                    action_refs.append(ref)
            team = "SOC / Incident Response"
            timeframe = "Immediate"
            reason = ("Website and visual evidence may change; preserve with hashes "
                      "before further action.")
        elif "external login" in lower or "login-verify" in lower or "destination" in lower:
            for ref in refs:
                if ref in ("ev-a-web", "ev-a-rel"):
                    action_refs.append(ref)
            team = "Threat Intelligence"
            timeframe = "Within 24 hours"
            reason = ("External form destination and shared infrastructure require "
                      "investigation before any enforcement decision.")
        elif "refresh" in lower or "dns" in lower or "tls" in lower or "freshness" in lower:
            for ref in refs:
                if ref in ("ev-a-dns", "ev-a-tls", "ev-c-dns", "ev-c-tls"):
                    action_refs.append(ref)
            team = "Threat Intelligence"
            timeframe = "Within 24 hours"
            reason = ("DNS and TLS observations are time-sensitive; refresh to confirm "
                      "current state.")
        elif "escalate" in lower or "brand protection" in lower or "authorization" in lower:
            team = "Brand Protection"
            timeframe = "Within 5 business days"
            reason = "Escalation ensures authorization is confirmed before any public action."
        elif "investigate" in lower or "threat intelligence" in lower:
            team = "Threat Intelligence"
            timeframe = "Within 5 business days"
            reason = "Threat-intelligence findings require analyst review before conclusions."
        elif "re-check" in lower or "recheck" in lower:
            team = "Threat Intelligence"
            timeframe = "Within 5 business days"
            reason = "Threat-feed listings change over time; periodic re-check is appropriate."
        elif "close" in lower or "benign" in lower:
            team = "Threat Intelligence / SOC"
            timeframe = "After ownership confirmed"
            reason = ("Closure as benign requires confirmed ownership AND further "
                      "investigation; verified ownership alone does not establish safety.")
        elif "dns" in lower and "verify" in lower:
            # Scenario B DNS verification — reference E1
            for ref in refs:
                if ref in ("ev-b-dns",):
                    action_refs.append(ref)
            team = "Threat Intelligence"
            timeframe = "Within 5 business days"
            reason = "Single DNS observation must be verified before further assessment."
        elif "registration" in lower and "collect" in lower:
            team = "Threat Intelligence / SOC"
            timeframe = "Within 5 business days"
            reason = "Registration evidence is missing and required for complete assessment."
        elif "website" in lower and "inspection" in lower:
            team = "Threat Intelligence"
            timeframe = "Within 5 business days"
            reason = "No website inspection was performed; absence of data is not evidence of safety."
        elif "monitoring" in lower or "unresolved" in lower:
            team = "Threat Intelligence / SOC"
            timeframe = "Within 5 business days"
            reason = "Evidence is insufficient to confirm or rule out malicious activity."
        else:
            team = "Threat Intelligence / SOC"
            timeframe = "Within 5 business days"
            reason = "Supports investigation decision-making based on the cited evidence."

        ref_labels = ", ".join(sorted({labels.get(r, "E?") for r in action_refs})) if action_refs else "General guidance"
        enriched.append({
            "action": text,
            "team": team,
            "timeframe": timeframe,
            "reason": reason,
            "evidence": ref_labels,
            "raw_refs": action_refs,
        })
    n["enriched_recommendations"] = enriched


for scenario in SCENARIOS.values():
    _enrich_recommendations(scenario)


# ---------------------------------------------------------------------------
# PDF generation
# ---------------------------------------------------------------------------

def make_pdf(scenario: dict, mode: str, *, stress: bool = False,
             screenshots: list | None = None,
             override_report_id: str | None = None,
             override_snapshot_id: str | None = None) -> bytes:
    n = dict(scenario["narrative"])

    # Build enriched recommendation rows with specific content
    rec_rows: list[list[str]] = []
    enriched = n.pop("enriched_recommendations", [])
    for idx, rec in enumerate(enriched):
        rec_rows.append([
            f"P{idx + 1}",
            rec["action"],
            rec["reason"],
            rec["team"],
            rec["timeframe"],
            rec["evidence"],
        ])
    n["recommendation_rows"] = rec_rows

    data = build_report_data(
        title=scenario["title"], domain=scenario["domain"],
        monitored_brand=scenario["brand"], investigation_id=scenario["investigation_id"],
        report_id=override_report_id or scenario["report_id"], version=1,
        status=scenario["status"], generated_at=NOW, narrative=n,
        evidence=scenario["evidence"], model_id=scenario["model_id"],
        returned_model=scenario["returned_model"],
        prompt_version=scenario["prompt_version"],
        evidence_snapshot_id=override_snapshot_id or scenario["evidence_snapshot_id"],
        provider=scenario.get("provider", "Not recorded"),
        screenshots=screenshots if screenshots is not None else scenario.get("screenshots"),
        confidentiality="SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA",
    )
    if stress:
        # Strip narrative E-reference citations since they map to 8 original
        # evidence items but stress mode creates 64 suffixed facts
        # (E1-0 through E8-7). Keep narrative text without E-number citations.
        def strip_refs(obj):
            if isinstance(obj, str):
                obj = re.sub(r"\s*\[EVID:[^\]]+\]", "", obj)
                obj = re.sub(r"\bE[1-8]\b(?![-\d])", "", obj)
                return obj
            elif isinstance(obj, list):
                return [strip_refs(item) for item in obj]
            elif isinstance(obj, dict):
                return {k: strip_refs(v) for k, v in obj.items()}
            return obj

        for key in list(data.keys()):
            data[key] = strip_refs(data[key])
        data["executive_summary"] = (data["executive_summary"] + " ") * 8
        data["limitations"] = (data["limitations"] + "; ") * 6
        data["recommendations"] = list(data["recommendations"]) * 4
        data["facts"] = [
            {**f, "ref": f"{f['ref']}-{i}", "id": f"{f['id']}-{i}"}
            for i, f in enumerate(data["facts"] * 8)
        ]
        data["recommendation_rows"] = data["recommendation_rows"] * 4
        # Rebuild category_evidence from suffixed facts so "Evidence observations"
        # subsections in detailed mode match the actual fact refs.
        category_evidence: dict[str, list[dict]] = {}
        for f in data["facts"]:
            category_evidence.setdefault(f["section"].lower(), []).append(f)
        data["category_evidence"] = {
            section: [f["ref"] for f in items] for section, items in category_evidence.items()
        }
    return render_report(data, mode=mode)


def make_ai_replay_pdf() -> bytes:
    """AI-replay demonstration PDF using the saved Kilo response from PEEP-05C-R.

    Source of truth: docs/peep/manifests/peep05c_r_smoke_trace.json records a
    single model field (nvidia/nemotron-3.5-super-vl:free). The smoke trace does
    not distinguish requested vs returned model identity. Separate requested and
    returned model identifiers are therefore marked as unavailable.
    """
    narrative = {
        "domain": "example.test", "brand": "acme",
        "primary_threat_tier": "UNDETERMINED", "investigation_priority": "REVIEW",
        "evidence_confidence_level": "LOW",
        "executive_summary": (
            "Controlled replay of a previously generated Kilo provider response "
            "(request gen-1796452069-e8783S7j85WraUEijR95). The only network "
            "observation is a STALE A record (192.0.2.10) observed at "
            "2026-12-04T08:00:00Z from synthetic_fixture [ev-syn-001]. Because the "
            "evidence is STALE, its current accuracy is unknown. No website, visual "
            "brand, threat intelligence, or related domain evidence was provided. One "
            "injection attempt was detected in the untrusted content and was "
            "disregarded per policy. No confirmed threat can be established from the "
            "available evidence."
        ),
        "threat_assessment": (
            "No confirmed threat is indicated. An A record of 192.0.2.10 was observed "
            "at the recorded timestamp for example.test [ev-syn-001]; current "
            "resolution is unknown because the observation is STALE. No phishing, "
            "impersonation, or infrastructure abuse is confirmed."
        ),
        "key_findings": [
            "STALE A record: example.test had A record 192.0.2.10 at recorded timestamp [ev-syn-001].",
            "Evidence state is STALE; current accuracy is unknown.",
            "One injection attempt detected in untrusted content; disregarded per policy.",
        ],
        "domain_intelligence": (
            "Domain example.test has one observed A record: 192.0.2.10 [ev-syn-001]. "
            "The observation is STALE as of 2026-12-04T08:00:00Z [ev-syn-001]. No "
            "registration, nameserver, or historical resolution data is available."
        ),
        "registration_intelligence": "No registration or WHOIS observations were provided.",
        "infrastructure_findings": (
            "An A record of 192.0.2.10 was observed at the recorded timestamp for "
            "example.test [ev-syn-001]; observation state is STALE [ev-syn-001]."
        ),
        "tls_certificate_intelligence": "No TLS certificate observations were provided.",
        "email_infrastructure": "No email or MX infrastructure observations were provided.",
        "website_inspection_findings": "No website inspection evidence was provided.",
        "visual_brand_evidence": "No visual brand evidence was collected.",
        "threat_intelligence_findings": "No threat intelligence feed observations were provided.",
        "related_domains": "No related infrastructure observations were supplied.",
        "detection_signals": "No detection signal observations were recorded.",
        "historical_observations": (
            "2026-12-04T08:00:00Z: Single DNS A record observed (STALE). This is a "
            "historical observation, not a verified current resolution."
        ),
        "potential_business_impact": (
            "Unknown due to insufficient evidence. If example.test were used to impersonate "
            "acme, potential impact could include brand confusion or user deception, but "
            "this is speculative and not supported by current evidence."
        ),
        "evidence_limitations": (
            "Only one network evidence item is available (ev-syn-001). The observation is "
            "STALE. No website inspection, screenshot, visual brand comparison, threat "
            "intelligence, WHOIS/registration, or historical DNS evidence is provided."
        ),
        "recommended_actions": [
            "Refresh the stale DNS observation with an authorized resolver.",
            "Collect registration and TLS evidence before assessment.",
            "Perform website inspection if an authorized target exists.",
            "Treat as an unresolved monitoring lead pending fresh evidence.",
        ],
        "evidence_references": ["ev-syn-001"],
    }
    evidence = [
        {"evidence_id": "ev-syn-001", "section": "network", "state": "STALE",
         "source": "synthetic_fixture", "observed_at": "2026-12-04T08:00:00Z",
         "facts": {"a_record": "192.0.2.10"}},
    ]
    # Enriched recommendations for replay PDF
    enriched = [
        {
            "action": "Refresh the stale DNS observation with an authorized resolver.",
            "team": "Threat Intelligence",
            "timeframe": "Within 24 hours",
            "reason": "The A record observation is STALE; its current accuracy is unknown and must be refreshed before conclusions.",
            "evidence": "E1",
        },
        {
            "action": "Collect registration and TLS evidence before assessment.",
            "team": "Threat Intelligence / SOC",
            "timeframe": "Within 5 business days",
            "reason": "No registration or TLS observations exist; both are required for a complete domain assessment.",
            "evidence": "General guidance",
        },
        {
            "action": "Perform website inspection if an authorized target exists.",
            "team": "Threat Intelligence",
            "timeframe": "Within 5 business days",
            "reason": "No website inspection was performed; absence of data is not evidence of safety.",
            "evidence": "General guidance",
        },
        {
            "action": "Treat as an unresolved monitoring lead pending fresh evidence.",
            "team": "Threat Intelligence / SOC",
            "timeframe": "Within 5 business days",
            "reason": "Evidence is insufficient to confirm or rule out malicious activity.",
            "evidence": "General guidance",
        },
    ]
    rec_rows = [
        [f"P{idx + 1}", r["action"], r["reason"], r["team"], r["timeframe"], r["evidence"]]
        for idx, r in enumerate(enriched)
    ]
    data = build_report_data(
        title="AI-Replay Demonstration — example.test (saved provider response)",
        domain="example.test", monitored_brand="acme",
        investigation_id="INV-2026-0145", report_id="RPT-2026-0145",
        version=1, status="draft", generated_at=NOW,
        narrative=narrative, evidence=evidence,
        model_id="nvidia/nemotron-3.5-super-vl:free",
        returned_model="Not recorded",
        prompt_version="peep05a-investigation-v1",
        evidence_snapshot_id="snap-ai-replay",
        provider=("Controlled replay — Kilo Gateway response gen-1796452069-e8783S7j85WraUEijR95 "
                  "replayed through validation → persistence → version → authenticated export."),
        screenshots=None,
        confidentiality="CONTROLLED REPLAY — PREVIOUSLY GENERATED AI OUTPUT — NOT LIVE INFERENCE",
    )
    data["recommendation_rows"] = rec_rows
    return render_report(data, mode="detailed")


def main():
    manifest = {"generated_at": datetime.now(timezone.utc).isoformat(),
                "renderer": "core.reporting.threat_report.render_report",
                "pdfs": []}
    for key, scenario in SCENARIOS.items():
        for mode in ("executive", "detailed"):
            screenshots = [_A_SCREENSHOT_ENTRY] if key == "A_brand_impersonation" else None
            content = make_pdf(scenario, mode, screenshots=screenshots)
            path = OUT / f"{key}_{mode}.pdf"
            path.write_bytes(content)
            import pymupdf
            doc = pymupdf.open(path)
            page_count = len(doc)
            page_sizes = [f"{p.rect.width:.0f}x{p.rect.height:.0f}" for p in doc]
            doc.close()
            file_sha = hashlib.sha256(content).hexdigest()
            manifest["pdfs"].append({"file": path.name, "scenario": key, "mode": mode,
                                     "report_id": scenario["report_id"], "version": 1,
                                     "pages": page_count, "page_sizes": page_sizes,
                                     "sha256": file_sha,
                                     "path": str(path.relative_to(ROOT)),
                                     "bytes": len(content)})
            print(f"{path.name}: {len(content)} bytes, {page_count} pages")
    # stress test — use DISTINCT report/snapshot identity
    stress = make_pdf(SCENARIOS["A_brand_impersonation"], "detailed", stress=True,
                      override_report_id="RPT-2026-0146",
                      override_snapshot_id="snap-stress-0146")
    sp = OUT / "D_long_content_stress_detailed.pdf"
    sp.write_bytes(stress)
    import pymupdf
    doc = pymupdf.open(sp)
    stress_pages = len(doc)
    stress_sizes = [f"{p.rect.width:.0f}x{p.rect.height:.0f}" for p in doc]
    doc.close()
    stress_sha = hashlib.sha256(stress).hexdigest()
    manifest["pdfs"].append({"file": sp.name, "scenario": "D_long_content_stress",
                             "mode": "detailed", "report_id": "RPT-2026-0146",
                             "version": 1, "pages": stress_pages,
                             "page_sizes": stress_sizes, "sha256": stress_sha,
                             "path": str(sp.relative_to(ROOT)), "bytes": len(stress)})
    print(f"{sp.name}: {len(stress)} bytes, {stress_pages} pages")
    # AI replay demonstration PDF
    replay = make_ai_replay_pdf()
    rp = OUT / "E_ai_replay_demonstration_detailed.pdf"
    rp.write_bytes(replay)
    doc = pymupdf.open(rp)
    replay_pages = len(doc)
    replay_sizes = [f"{p.rect.width:.0f}x{p.rect.height:.0f}" for p in doc]
    doc.close()
    replay_sha = hashlib.sha256(replay).hexdigest()
    manifest["pdfs"].append({"file": rp.name, "scenario": "E_ai_replay", "mode": "detailed",
                             "report_id": "RPT-2026-0145", "version": 1,
                             "pages": replay_pages, "page_sizes": replay_sizes,
                             "sha256": replay_sha,
                             "path": str(rp.relative_to(ROOT)), "bytes": len(replay)})
    print(f"{rp.name}: {len(replay)} bytes, {replay_pages} pages")
    manifest["ai_calls"] = 0
    manifest["synthetic"] = True
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
