"""Simulated Threat Intel: Brand DNA, Clusters, PreCrime, and Drift."""
from __future__ import annotations
from dataclasses import dataclass
from .models import Finding

@dataclass
class BrandDNA:
    similarity_pct: int
    logo_match: bool
    login_form: bool
    visual_match: bool
    matched_phrases: list[str]

def get_brand_dna(finding: Finding, scan_pass: int = 1) -> BrandDNA | None:
    if not finding.facts or not finding.facts.is_live:
        if scan_pass == 2 and "login" in finding.candidate.domain:
            return BrandDNA(96, True, True, True, ["Sign in to Acme", "Forgot Password"])
        return None
    
    base_sim = min(98, finding.score + 15)
    return BrandDNA(base_sim, True, True, True, ["Acme Corp", "Customer Support"])

def get_precrime_risk(finding: Finding) -> int | None:
    if finding.facts and finding.facts.is_live:
        return None
    if finding.score < 40:
        return None
    risk = finding.score + 15
    return min(100, risk)

def get_drift_status(finding: Finding, scan_pass: int) -> tuple[bool, dict | None]:
    if scan_pass == 2 and ("login" in finding.candidate.domain or "portal" in finding.candidate.domain):
        return True, {
            "before": "Parking Page / Login: No",
            "after": "Brand Login Clone / Visual Sim: 96%"
        }
    return False, None

def build_constellation_graph(findings: list[Finding]) -> dict:
    nodes = {}
    links = []
    for f in findings:
        if f.facts and f.facts.a_records:
            ip = f.facts.a_records[0]
            cluster_id = f"IP-{ip}"
            if cluster_id not in nodes:
                nodes[cluster_id] = {"id": cluster_id, "label": ip, "type": "cluster", "size": 12}
            if f.candidate.domain not in nodes:
                nodes[f.candidate.domain] = {"id": f.candidate.domain, "label": f.candidate.domain, "type": "domain", "size": 6, "tier": f.tier}
            links.append({"source": cluster_id, "target": f.candidate.domain})
    return {"nodes": list(nodes.values()), "links": links}