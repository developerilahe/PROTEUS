"""Explainable multi-dimensional risk scoring for PROTEUS.

Combines:
- Domain similarity & mutation heuristics.
- Impersonation technique classification.
- Registration & RDAP indicators.
- DNS infrastructure & mail safety observations.
- Threat intelligence / blocklist results.
- Website branding evidence.
- Login / credential / payment form evidence.
- Redirect behavior.

All scoring weights are documented, strictly capped by category to prevent
double-counting, and produce granular explainable signals.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence
from dataclasses import dataclass, field

from core.confusables import skeleton
from core.lures import RISKY_TLDS, TYPO_TLDS, lures_in, tld_of
from core.models import Candidate, DnsFacts, Signal
from core.normalize import (
    brand_in_subdomain_only,
    has_mixed_script,
    normalize,
    to_ascii,
)
from core.similarity import damerau_levenshtein

# ============================================================================
# CATEGORY CAPS & SCORE CEILINGS (Strictly preventing double-counting)
# Total theoretical maximum = 100
# ============================================================================
CATEGORY_CAPS = {
    "technique": 50,       # Technique baseline
    "similarity": 25,      # Lexical / homoglyph similarity
    "lure": 10,            # Brand-lure tokens
    "infra": 15,           # DNS, mail, TLD, age
    # Caps for the standalone extractors retained below. They are not part of
    # calculate_risk's active categories, but must exist so those helpers do
    # not raise KeyError when called directly (CP9.1C-1 Defect A).
    "registration": 15,
    "dns_infra": 15,
    "threat_intel": 20,    # Provider hits / tags
    "branding": 15,        # Observed page branding
    "credential_form": 25, # Observed forms
    "redirect": 10,        # Observed redirects
}

OVERALL_SCORE_CAP = 100

SEVERITY_THRESHOLDS = {
    "CRITICAL": 75,
    "HIGH": 55,
    "WATCH": 35,
    "LOW": 0,
}


def _with_provenance(signal: Signal, provenance: str) -> Signal:
    return Signal(
        key=signal.key, label=signal.label, points=signal.points,
        evidence=signal.evidence, provenance=provenance,
    )


def create_signal(key: str, label: str, points: int, evidence: str = "") -> Signal:
    """Helper to instantiate an immutable Signal."""
    return Signal(key=key, label=label, points=points, evidence=str(evidence))


def _cap_category_signals(signals: list[Signal], cap: int) -> list[Signal]:
    """Ensure sum of signals within a category does not exceed its assigned cap."""
    capped: list[Signal] = []
    accumulated = 0
    for s in signals:
        if accumulated >= cap:
            break
        allowed = min(s.points, cap - accumulated)
        if allowed > 0:
            capped.append(Signal(key=s.key, label=s.label, points=allowed, evidence=s.evidence))
            accumulated += allowed
    return capped


def _get_brand_label(brand: str) -> str:
    return normalize(brand).split(".")[0].lower()


def compute_domain_similarity(brand_label: str, reg_label: str) -> int:
    """Calculates normalized 0-100 similarity using skeleton and Damerau-Levenshtein."""
    if not reg_label:
        return 0
    if reg_label == brand_label:
        return 100
    brand_sk = skeleton(brand_label)
    reg_sk = skeleton(reg_label)
    if reg_sk == brand_sk and reg_label != brand_label:
        return 96
    if brand_sk and brand_sk in reg_sk:
        extra = max(0, len(reg_sk) - len(brand_sk))
        return max(65, 100 - 3 * extra)
    dist = damerau_levenshtein(brand_label, reg_label)
    ratio = 1.0 - (dist / max(len(brand_label), len(reg_label)))
    return max(0, min(100, round(ratio * 100)))


# ============================================================================
# SIGNAL EXTRACTORS BY CATEGORY
# ============================================================================

def extract_technique_signals(candidate: Candidate) -> list[Signal]:
    """Evaluates the primary impersonation technique baseline."""
    signals: list[Signal] = []
    # Base weight normalized to technique cap
    pts = min(CATEGORY_CAPS["technique"], candidate.weight // 2)
    signals.append(
        create_signal(
            key="technique_baseline",
            label=f"Impersonation technique: {candidate.technique.replace('_', ' ').title()}",
            points=pts,
            evidence=f"Technique family '{candidate.family}', rule '{candidate.rule}', priority {candidate.importance}",
        )
    )
    if candidate.importance == "Very High":
        signals.append(
            create_signal(
                key="high_priority_technique",
                label="High-precision impersonation vector",
                points=5,
                evidence=f"{candidate.technique} poses acute deception risk",
            )
        )
    return _cap_category_signals(signals, CATEGORY_CAPS["technique"])


def extract_similarity_signals(brand: str, candidate: Candidate) -> list[Signal]:
    """Evaluates string, homoglyph, and script deception."""
    signals: list[Signal] = []
    brand_label = _get_brand_label(brand)
    brand_sk = skeleton(brand_label)
    reg = candidate.registrable.lower()
    reg_label = reg.split(".")[0]
    reg_sk = skeleton(reg_label)

    if brand_in_subdomain_only(brand_label, candidate.domain):
        signals.append(
            create_signal(
                key="subdomain_spoof",
                label="Brand spoofed via subdomain on attacker domain",
                points=14,
                evidence=f"Parent eTLD+1 is '{candidate.registrable}'",
            )
        )
    elif reg_sk == brand_sk and reg_label != brand_label:
        signals.append(
            create_signal(
                key="homoglyph_visual_clone",
                label="Skeleton-identical homoglyph clone",
                points=15,
                evidence=f"'{reg_label}' visually folds to brand '{brand_label}'",
            )
        )
    elif reg_label == brand_label and reg != normalize(brand):
        signals.append(
            create_signal(
                key="exact_brand_tld_swap",
                label="Exact brand name registered on alternate TLD",
                points=12,
                evidence=f"Brand label identical, TLD changed to .{tld_of(reg)}",
            )
        )
    else:
        dist = damerau_levenshtein(brand_label, reg_label)
        if dist == 1:
            signals.append(
                create_signal(
                    key="typosquat_edit_1",
                    label="Single edit-distance typosquat (1 char difference)",
                    points=10,
                    evidence=f"'{reg_label}' has Levenshtein distance 1 from '{brand_label}'",
                )
            )
        elif dist == 2:
            signals.append(
                create_signal(
                    key="typosquat_edit_2",
                    label="Close typosquat (2 chars difference)",
                    points=6,
                    evidence=f"'{reg_label}' has Levenshtein distance 2 from '{brand_label}'",
                )
            )
        elif brand_label in reg:
            signals.append(
                create_signal(
                    key="brand_embedding",
                    label="Target brand keyword embedded in domain name",
                    points=10,
                    evidence=f"'{brand_label}' embedded in '{reg}'",
                )
            )

    if has_mixed_script(reg):
        signals.append(
            create_signal(
                key="mixed_script_label",
                label="Mixed-script label (Cyrillic/Greek/Latin mixture)",
                points=4,
                evidence="Mixed character scripts indicate deceptive intent",
            )
        )

    if any(part.startswith("xn--") for part in to_ascii(candidate.registrable).split(".")):
        signals.append(
            create_signal(
                key="punycode_encoded",
                label="Internationalized Domain Name (Punycode xn--)",
                points=3,
                evidence=candidate.ascii_form or candidate.domain,
            )
        )

    return _cap_category_signals(signals, CATEGORY_CAPS["similarity"])


def extract_registration_signals(facts: DnsFacts | None, candidate: Candidate) -> list[Signal]:
    """Evaluates domain age, registration timing, and TLD reputation."""
    signals: list[Signal] = []

    # Domain age
    if facts and facts.created_days_ago is not None:
        days = facts.created_days_ago
        if days < 7:
            signals.append(
                create_signal(
                    key="ultrafresh_domain",
                    label="Ultra-fresh domain (<7 days old)",
                    points=10,
                    evidence=f"Registered {days} days ago",
                )
            )
        elif days < 30:
            signals.append(
                create_signal(
                    key="fresh_domain",
                    label="Recently registered domain (<30 days old)",
                    points=7,
                    evidence=f"Registered {days} days ago",
                )
            )
        elif days < 90:
            signals.append(
                create_signal(
                    key="recent_domain",
                    label="Young domain (<90 days old)",
                    points=4,
                    evidence=f"Registered {days} days ago",
                )
            )

    # TLD reputation
    tld = tld_of(candidate.registrable)
    if tld in RISKY_TLDS:
        signals.append(
            create_signal(
                key="risky_tld",
                label=f"High-abuse / risky TLD (.{tld})",
                points=5,
                evidence=f"TLD .{tld} has high historical malicious association",
            )
        )
    elif tld in TYPO_TLDS:
        signals.append(
            create_signal(
                key="typo_tld",
                label=f"Typo-prone TLD extension (.{tld})",
                points=4,
                evidence=f"TLD .{tld} commonly mistyped from legitimate TLDs",
            )
        )

    # Lures in domain name
    lures = lures_in(candidate.registrable)
    if lures:
        signals.append(
            create_signal(
                key="brand_lure_token",
                label="Phishing lure token detected in domain",
                points=6,
                evidence=f"Tokens: {', '.join(lures)}",
            )
        )

    return _cap_category_signals(signals, CATEGORY_CAPS["registration"])


def extract_dns_infra_signals(facts: DnsFacts | None) -> list[Signal]:
    """Evaluates DNS resolution, mail security configurations, and hosting risk."""
    if not facts:
        return []

    signals: list[Signal] = []

    # Live A/AAAA records — PIC-02: existence is infrastructure context,
    # not suspicion; retained at 0 points for visibility (see scoring.py).
    if facts.a_records or facts.aaaa_records:
        rec_summary = ", ".join((*facts.a_records, *facts.aaaa_records)[:2])
        signals.append(
            create_signal(
                key="live_dns_resolution",
                label="Active DNS resolution observed — existence is not suspicion",
                points=0,
                evidence=f"IPs: {rec_summary}",
            )
        )

    # Mail exchange — same PIC-02 semantics as A/AAAA existence.
    if facts.mx_records:
        signals.append(
            create_signal(
                key="mail_enabled_mx",
                label="Mail-enabled domain observed — existence is not suspicion",
                points=0,
                evidence=f"MX: {', '.join(facts.mx_records[:2])}",
            )
        )

    # Missing email authentication on mail-enabled / live domain
    if facts.is_live:
        if not facts.spf:
            signals.append(
                create_signal(
                    key="spf_absent",
                    label="SPF record absent or unconfigured",
                    points=2,
                    evidence="Allows unauthorized spoofed emails originating from domain",
                )
            )
        if not facts.dmarc:
            signals.append(
                create_signal(
                    key="dmarc_absent",
                    label="DMARC record absent",
                    points=2,
                    evidence="No DMARC enforcement policy defined",
                )
            )

    # High-risk / Bulletproof hosting provider
    if facts.infra_role and "Bulletproof" in facts.infra_role:
        signals.append(
            create_signal(
                key="bulletproof_hosting",
                label="Hosted on high-risk / bulletproof infrastructure",
                points=6,
                evidence=f"{facts.asn_org or 'Known high-risk network'} ({facts.asn})",
            )
        )

    return _cap_category_signals(signals, CATEGORY_CAPS["dns_infra"])


def extract_threat_intel_signals(threat_intel: Mapping[str, Any] | None) -> list[Signal]:
    """Evaluates third-party threat feeds, blocklists, and malware/phishing reports."""
    if not threat_intel or threat_intel.get("stale"):
        return []
    # DEMO-03: conflicting provider reports are retained as contradictory
    # evidence by verification; they must not also contribute positive risk
    # signals (previously a conflicting blocklist hit still added +18 and
    # could elevate a finding to CRITICAL while flagged contradictory).
    if threat_intel.get("conflicting"):
        return []

    source = str(threat_intel.get("source") or "threat intelligence")
    observed = str(threat_intel.get("checked_at") or "unknown time")
    signals: list[Signal] = []

    # Direct blocklist or malicious categorization
    malicious_count = threat_intel.get("malicious_votes") or threat_intel.get("positives", 0)
    blocklists = threat_intel.get("blocklists") or threat_intel.get("threat_lists", [])

    if blocklists:
        signals.append(
            create_signal(
                key="blocklist_confirmed_hit",
                label="Confirmed hit on threat intelligence blocklists",
                points=18,
                evidence=(
                    f"Listed on: {', '.join(str(b) for b in blocklists[:3])} "
                    f"(source {source}, observed {observed})"
                ),
            )
        )
    elif malicious_count > 0:
        pts = 16 if malicious_count >= 3 else 10
        signals.append(
            create_signal(
                key="threat_intel_flagged",
                label=f"Flagged malicious by {malicious_count} security engines",
                points=pts,
                evidence=f"{malicious_count} detections ({source}, observed {observed})",
            )
        )

    # Known phishing campaign or malware C2 tag
    threat_tags = threat_intel.get("tags") or []
    matching_tags = [t for t in threat_tags if str(t).lower() in ("phishing", "malware", "c2", "scam")]
    if matching_tags:
        signals.append(
            create_signal(
                key="phishing_threat_tag",
                label=f"Threat intelligence category: {', '.join(matching_tags).upper()}",
                points=6,
                evidence=f"Observed tags: {', '.join(matching_tags)} ({source}, {observed})",
            )
        )

    return _cap_category_signals(signals, CATEGORY_CAPS["threat_intel"])


def extract_branding_signals(
    brand: str,
    inspection: Mapping[str, Any] | None,
    dna: Mapping[str, Any] | None = None,
) -> list[Signal]:
    """Evaluates website branding evidence, logo matches, and title spoofing.

    Only live inspection observations contribute signals. Deterministic DNA
    fields (logo_match, visual_match) are intentionally excluded because they
    are hash-generated heuristics, not observed evidence.
    """
    signals: list[Signal] = []
    brand_label = _get_brand_label(brand)

    # Web inspection records only
    if inspection:
        title = (inspection.get("title") or "").lower()
        if brand_label in title:
            signals.append(
                create_signal(
                    key="brand_in_page_title",
                    label="Target brand explicitly declared in page title",
                    points=6,
                    evidence=f"HTML <title>: '{inspection.get('title')}'",
                )
            )

        brand_mentions = inspection.get("brand_mentions") or []
        if brand_mentions and not any(s.key == "brand_in_page_title" for s in signals):
            signals.append(
                create_signal(
                    key="brand_content_mentions",
                    label="Frequent authentic brand mentions across page content",
                    points=4,
                    evidence=f"Found mentions: {', '.join(str(m) for m in brand_mentions[:3])}",
                )
            )

    return _cap_category_signals(signals, CATEGORY_CAPS["branding"])


def extract_form_evidence_signals(
    inspection: Mapping[str, Any] | None,
    dna: Mapping[str, Any] | None = None,
) -> list[Signal]:
    """Evaluates login, credential harvesting, and payment forms."""
    signals: list[Signal] = []

    # Explicit forms from inspection
    if inspection:
        forms = inspection.get("forms") or []
        has_password = False
        has_payment = False
        external_action = False

        for f in forms:
            ftype = str(f.get("form_type") or "").lower()
            if ftype in ("payment", "checkout", "billing", "credit_card"):
                has_payment = True
            elif ftype in ("login", "auth", "signin", "otp"):
                has_password = True

            # Scan fields if provided
            fields = f.get("fields") or []
            for fld in fields:
                name = str(fld.get("name") or "").lower()
                ftype_fld = str(fld.get("type") or "").lower()
                if ftype_fld == "password" or "pass" in name or "secret" in name:
                    has_password = True
                if any(k in name for k in ("card", "cc_", "cvv", "cvc", "expir", "pan", "iban")):
                    has_payment = True

            if f.get("external_destination") or f.get("destination_domain"):
                external_action = True

        if has_payment:
            signals.append(
                create_signal(
                    key="payment_form",
                    label="Payment / credit card collection form detected",
                    points=18,
                    evidence="Form requests credit card numbers, CVV, or banking credentials",
                )
            )
        elif has_password:
            signals.append(
                create_signal(
                    key="credential_form",
                    label="Credential harvesting form detected (password input)",
                    points=14,
                    evidence="Form contains password or secret authentication inputs",
                )
            )

        if external_action:
            signals.append(
                create_signal(
                    key="external_form_action",
                    label="Form posts data to external or unverified destination",
                    points=6,
                    evidence="Action URL points away from hosting origin to drop server",
                )
            )

    return _cap_category_signals(signals, CATEGORY_CAPS["credential_form"])


def extract_redirect_signals(inspection: Mapping[str, Any] | None) -> list[Signal]:
    """Evaluates redirect chains and cloaking behavior."""
    if not inspection:
        return []

    signals: list[Signal] = []
    redirects = inspection.get("redirects") or []
    final_url = inspection.get("final_url") or ""

    if len(redirects) >= 2:
        signals.append(
            create_signal(
                key="multi_hop_redirect",
                label=f"Multi-hop redirection chain ({len(redirects)} hops)",
                points=5,
                evidence=f"{len(redirects)} redirects before landing on final destination",
            )
        )

    # Cross-domain redirection
    if redirects:
        first_hop = redirects[0]
        from_url = first_hop.get("from_url", "")
        to_url = first_hop.get("to_url", "")
        if from_url and to_url and from_url.split("/")[2] != to_url.split("/")[2]:
            signals.append(
                create_signal(
                    key="cross_domain_redirect",
                    label="Immediate cross-domain redirect to external host",
                    points=5,
                    evidence=f"Redirects from {from_url} to {to_url}",
                )
            )

    return _cap_category_signals(signals, CATEGORY_CAPS["redirect"])


# ============================================================================
# PRIMARY RISK SCORING ENGINE
# ============================================================================

@dataclass
class RiskAssessment:
    risk_score: int
    severity: str
    signals: list[Signal]
    breakdown_by_category: dict[str, int]
    similarity_pct: int


def calculate_risk(
    brand: str,
    candidate: Candidate,
    facts: DnsFacts | None = None,
    inspection: Mapping[str, Any] | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    dna: Mapping[str, Any] | None = None,
) -> RiskAssessment:
    """Authoritative scoring model for both initial and post-inspection states.

    The base dimensions are identical to the initial scan model; inspection and
    threat-intelligence observations are additive evidence categories. This
    guarantees that the same evidence produces the same score regardless of
    whether website inspection ran.
    """
    # Imported lazily to avoid the scoring <-> analysis import cycle.
    from core.scoring import (
        _infra_signals,
        _lure_signals,
        _similarity_signals,
        _technique_signal,
        _tier,
    )

    brand_label = _get_brand_label(brand)
    reg_label = candidate.registrable.lower().split(".")[0]
    similarity_pct = compute_domain_similarity(brand_label, reg_label)

    fixture = bool(facts and facts.source != "LIVE PUBLIC")
    base_provenance = "fixture" if fixture else "observed"

    tech_sigs = [
        _with_provenance(_technique_signal(candidate), "heuristic")
    ]
    sim_sigs = [
        _with_provenance(sig, "lexical")
        for sig in _similarity_signals(brand, candidate)
    ]
    lure_sigs = [
        _with_provenance(sig, "heuristic")
        for sig in _lure_signals(candidate)
    ]
    infra_sigs = [
        _with_provenance(
            sig,
            base_provenance
            if sig.key in ("a_record", "mx_present", "spf_absent",
                           "dmarc_absent", "fresh_domain")
            else "static",
        )
        for sig in _infra_signals(facts, candidate, None)
    ]

    intel_sigs = [
        _with_provenance(sig, "threat_intel")
        for sig in extract_threat_intel_signals(threat_intel)
    ]
    brand_sigs = [
        _with_provenance(sig, "observed")
        for sig in extract_branding_signals(brand, inspection, dna)
    ]
    form_sigs = [
        _with_provenance(sig, "observed")
        for sig in extract_form_evidence_signals(inspection, dna)
    ]
    redir_sigs = [
        _with_provenance(sig, "observed")
        for sig in extract_redirect_signals(inspection)
    ]

    all_signals = (
        tech_sigs
        + sim_sigs
        + lure_sigs
        + infra_sigs
        + intel_sigs
        + brand_sigs
        + form_sigs
        + redir_sigs
    )

    breakdown = {
        "technique": sum(s.points for s in tech_sigs),
        "similarity": sum(s.points for s in sim_sigs),
        "lure": sum(s.points for s in lure_sigs),
        "infra": sum(s.points for s in infra_sigs),
        "threat_intel": sum(s.points for s in intel_sigs),
        "branding": sum(s.points for s in brand_sigs),
        "credential_form": sum(s.points for s in form_sigs),
        "redirect": sum(s.points for s in redir_sigs),
    }

    risk_score = min(OVERALL_SCORE_CAP, sum(s.points for s in all_signals))
    severity = _tier(risk_score, facts, candidate)

    return RiskAssessment(
        risk_score=risk_score,
        severity=severity,
        signals=all_signals,
        breakdown_by_category=breakdown,
        similarity_pct=similarity_pct,
    )
