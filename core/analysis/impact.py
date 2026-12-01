"""Business impact assessment for PROTEUS.

Evaluates organizational and financial exposure caused by brand abuse:
- Brand similarity & customer confusion potential
- Potential credential collection (account takeover risk)
- Potential payment information collection (PCI-DSS & fraud exposure)
- Confirmed threat intelligence (active weaponization)
- Number of related suspicious domains (campaign footprint)
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence
from dataclasses import dataclass, field


@dataclass
class BusinessImpact:
    impact_level: str  # CRITICAL, HIGH, MODERATE, LOW
    harm_categories: list[str]
    financial_exposure_level: str  # HIGH, MEDIUM, LOW
    reputation_damage_potential: str  # CRITICAL, HIGH, MODERATE, LOW
    affected_stakeholders: list[str]
    recommended_remediation: list[str]
    summary: str


def assess_business_impact(
    brand: str,
    risk_score: int,
    signals: Sequence[Any],
    similarity_pct: int = 0,
    inspection: Mapping[str, Any] | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    related_domains_count: int = 0,
) -> BusinessImpact:
    """Calculates business risk and recommends defensive playbooks."""
    signal_keys = {
        s.key if hasattr(s, "key") else s.get("key", "")
        for s in signals
    }

    harm_categories: list[str] = []
    stakeholders: list[str] = ["Security Operations"]
    remediation: list[str] = []
    has_threat_intel = (
        "blocklist_confirmed_hit" in signal_keys
        or "threat_intel_flagged" in signal_keys
        or "phishing_threat_tag" in signal_keys
    )

    # 1. Credential & Account Takeover Risk
    has_credential_form = "credential_form" in signal_keys
    has_payment_form = "payment_form" in signal_keys

    if has_payment_form:
        harm_categories.append("Payment Card Fraud & Direct Financial Extortion")
        stakeholders.extend(["Customers", "Finance & Risk Team", "Compliance / Legal"])
        remediation.append("Immediate emergency registrar takedown to prevent financial card theft")
        remediation.append("Alert payment processors and merchant acquiring banks")
        financial_exposure = "HIGH"
    elif has_credential_form:
        harm_categories.append("Credential Harvesting & Customer Account Takeover")
        stakeholders.extend(["Customers", "Customer Support", "Identity & Access Team"])
        remediation.append("Issue domain takedown request citing active credential harvesting")
        remediation.append("Implement automated user password reset if victim telemetry surfaces")
        financial_exposure = "MEDIUM"
    else:
        financial_exposure = "LOW"

    # 2. Brand Impersonation & Customer Trust
    # CP9.1E: the standalone extractor keys below were never emitted by the
    # authoritative calculate_risk path. Map the ACTIVE signal vocabulary too;
    # otherwise subdomain and homoglyph impersonation lose this harm category.
    brand_deception_keys = {
        "homoglyph_visual_clone", "subdomain_spoof",          # standalone extractors
        "homoglyph_clone", "brand_in_subdomain_only",          # active calculate_risk keys
        "tld_swap_same_label", "typosquat_distance_1",         # active lookalike keys
    }
    has_brand_deception_signal = bool(signal_keys & brand_deception_keys)
    if similarity_pct >= 85 or has_brand_deception_signal:
        harm_categories.append("Brand Deception & Customer Phishing")
        stakeholders.append("Marketing & Brand Communications")
        # Potential brand confusion alone is not an active abuse signal; do
        # not recommend takedown-style escalation for benign high-similarity
        # domains (e.g. reserved example domains).
        if has_credential_form or has_payment_form or has_threat_intel:
            remediation.append("Submit URL to Google Safe Browsing and Microsoft Defender SmartScreen")
        else:
            remediation.append("Monitor the domain for changes; no active abuse was observed")
        reputation_damage = "HIGH"
    elif similarity_pct >= 60:
        harm_categories.append("Lookalike Domain & Organic Traffic Diversion")
        reputation_damage = "MODERATE"
    else:
        reputation_damage = "LOW"

    # 3. Active Threat Intelligence Hit
    if has_threat_intel:
        harm_categories.append("Active Phishing Campaign with External IOCs")
        remediation.append("Distribute domain to corporate DNS RPZ and perimeter firewall blocklists")

    # 4. Campaign Footprint
    if related_domains_count >= 3:
        harm_categories.append(f"Distributed Attack Campaign ({related_domains_count} coordinated nodes)")
        remediation.append("Perform campaign-wide takedown targeting the hosting provider netblock")

    # Baseline remediation for any suspicious domain
    if not remediation:
        remediation.append("Place domain on DNS monitoring and periodic resolution watch")

    # Determine overall impact level
    if has_payment_form or (has_credential_form and has_threat_intel):
        impact_level = "CRITICAL"
        reputation_damage = "CRITICAL"
    elif has_credential_form or (has_threat_intel and similarity_pct >= 75):
        impact_level = "HIGH"
    elif has_threat_intel or similarity_pct >= 80:
        impact_level = "MODERATE"
    else:
        impact_level = "LOW"

    # Deduplicate stakeholders and categories
    dedup_stakeholders = sorted(set(stakeholders))
    dedup_harms = sorted(set(harm_categories))

    summary = (
        f"Domain presents {impact_level} business impact to {brand}. "
        f"Risk score: {risk_score}/100. "
        + (
            f"{'Observed harmful signals' if has_credential_form or has_payment_form or has_threat_intel else 'Potential harm categories'}: "
            f"{', '.join(dedup_harms[:2])}. "
            if dedup_harms else "Passive monitoring advised."
        )
    )

    return BusinessImpact(
        impact_level=impact_level,
        harm_categories=dedup_harms,
        financial_exposure_level=financial_exposure,
        reputation_damage_potential=reputation_damage,
        affected_stakeholders=dedup_stakeholders,
        recommended_remediation=remediation,
        summary=summary,
    )
