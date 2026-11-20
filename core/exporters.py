"""Deterministic exporters: CSV, Takedown, and Executive Summary."""
from __future__ import annotations
import csv
import io
from typing import Iterable
from .models import Finding
from .triage import sort_findings, tier_counts

CSV_COLUMNS = ["domain", "punycode", "tier", "score", "mx", "spf", "dmarc", "reasons"]

def export_csv(findings: Iterable[Finding]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    for f in sort_findings(findings):
        facts = f.facts
        writer.writerow({
            "domain": f.candidate.domain,
            "punycode": f.candidate.ascii_form,
            "tier": f.tier,
            "score": str(f.score),
            "mx": "1" if facts and facts.mx_records else "0",
            "spf": "1" if facts and facts.spf else "0",
            "dmarc": "1" if facts and facts.dmarc else "0",
            "reasons": " | ".join(f"{s.key}:{s.points}" for s in f.signals),
        })
    return buf.getvalue()

def generate_takedown_report(f: Finding) -> str:
    facts = f.facts
    return f"""ABUSE REPORT: DOMAIN IMPERSONATION
===================================
Target Brand: Acme Corp (acmecorp.com)
Suspicious Domain: {f.candidate.domain}
Punycode: {f.candidate.ascii_form}
Risk Score: {f.score}/100 ({f.tier})

TECHNICAL EVIDENCE
------------------
A Records: {', '.join(facts.a_records) if facts else 'None'}
MX Records: {', '.join(facts.mx_records) if facts else 'None'}
SPF Present: {bool(facts and facts.spf)}
DMARC Present: {bool(facts and facts.dmarc)}
Registrar: {facts.registrar if facts else 'Unknown'}

REQUESTED ACTION
----------------
Please suspend this domain immediately. It is actively hosting a phishing page.
"""

def generate_exec_summary(brand: str, findings: list[Finding], total_generated: int) -> str:
    tiers = tier_counts(findings)
    active_threats = [f for f in findings if f.tier == "CRITICAL"]
    top_threats = ""
    for f in active_threats[:5]:
        top_threats += f"- {f.candidate.domain} (Score: {f.score})\n"

    return f"""# EXECUTIVE THREAT SUMMARY
**Target Brand:** {brand}
**Generated Vectors:** {total_generated}
**Total Threats Found:** {len(findings)}

## RISK BREAKDOWN
- CRITICAL (Active Phishing): {tiers['CRITICAL']}
- HIGH (Suspicious/Mail-Ready): {tiers['HIGH']}
- WATCH (Monitoring): {tiers['WATCH']}
- LOW (Harmless variants): {tiers['LOW']}

## TOP ACTIONABLE THREATS
{top_threats if top_threats else "No active critical threats detected in this scan."}

## RECOMMENDATIONS
1. Immediately issue takedown requests for CRITICAL domains.
2. Add HIGH and WATCH domains to the perimeter blocklist.
3. Enable PreCrime monitoring for unconfirmed variants.
"""