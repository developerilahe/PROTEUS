"""Unit tests for PROTEUS analytical logic, scoring, confidence, correlation, and impact.

Can be run via:
  python -m unittest tests/test_analysis.py
or:
  pytest tests/test_analysis.py
"""
from __future__ import annotations

import unittest
from core.models import Candidate, DnsFacts, Signal
from core.analysis.risk import (
    calculate_risk,
    extract_technique_signals,
    extract_similarity_signals,
    extract_form_evidence_signals,
    CATEGORY_CAPS,
)
from core.analysis.confidence import calculate_confidence
from core.analysis.correlation import build_correlation_index
from core.analysis.clustering import cluster_campaigns
from core.analysis.impact import assess_business_impact
from core.analysis import assess_domain


class TestProteusAnalysis(unittest.TestCase):
    def setUp(self) -> None:
        self.brand = "acmecorp.com"
        self.cand_phish = Candidate(
            domain="acmecorp-login.xyz",
            ascii_form="acmecorp-login.xyz",
            registrable="acmecorp-login.xyz",
            family="keyword",
            rule="brand_plus_token",
            technique="combosquatting",
            importance="High",
            weight=75,
        )
        self.cand_homoglyph = Candidate(
            domain="аcmecorp.com",  # Cyrillic 'а'
            ascii_form="xn--cmecorp-41a.com",
            registrable="xn--cmecorp-41a.com",
            family="homoglyph",
            rule="single_char_swap",
            technique="homoglyph",
            importance="Very High",
            weight=90,
        )

    def test_acceptance_criteria_format(self) -> None:
        """Ensures assess_domain returns exact schema required by acceptance criteria."""
        facts = DnsFacts(
            a_records=("198.51.100.22",),
            mx_records=("mail.acmecorp-login.xyz",),
            created_days_ago=5,
            asn="AS13335",
            asn_org="Cloudflare, Inc.",
            source="LIVE PUBLIC",
        )
        inspection = {
            "title": "AcmeCorp Portal Login",
            "forms": [
                {
                    "form_type": "login",
                    "fields": [{"name": "password", "type": "password"}],
                }
            ],
            "brand_mentions": ["AcmeCorp"],
        }
        threat_intel = {
            "blocklists": ["PhishTank", "OpenPhish"],
            "malicious_votes": 4,
        }

        result = assess_domain(
            brand=self.brand,
            candidate=self.cand_phish,
            dns_facts=facts,
            inspection=inspection,
            threat_intel=threat_intel,
        )

        # Validate top-level acceptance criteria fields
        self.assertIn("risk_score", result)
        self.assertIn("confidence_score", result)
        self.assertIn("severity", result)
        self.assertIn("signals", result)

        self.assertIsInstance(result["risk_score"], int)
        self.assertIsInstance(result["confidence_score"], int)
        self.assertIn(result["severity"], ["CRITICAL", "HIGH", "WATCH", "LOW"])
        self.assertIsInstance(result["signals"], list)

        # Validate signal structure
        self.assertTrue(len(result["signals"]) > 0)
        for sig in result["signals"]:
            self.assertIn("key", sig)
            self.assertIn("label", sig)
            self.assertIn("points", sig)
            self.assertIn("evidence", sig)
            self.assertIsInstance(sig["points"], int)
            # PIC-02: ordinary-existence signals (a_record/mx_present) carry
            # 0 points by design; all concern signals remain positive.
            self.assertTrue(sig["points"] >= 0)
            if sig["key"] in ("a_record", "mx_present"):
                self.assertEqual(sig["points"], 0)

        # With active login form, blocklist hit, and live DNS, severity must be CRITICAL
        self.assertEqual(result["severity"], "CRITICAL")
        self.assertGreaterEqual(result["risk_score"], 80)
        self.assertGreaterEqual(result["confidence_score"], 75)

    def test_risk_category_caps_prevent_double_counting(self) -> None:
        """Category caps must prevent any single dimension from inflating the score."""
        risk = calculate_risk(
            brand=self.brand,
            candidate=self.cand_homoglyph,
            facts=DnsFacts(
                a_records=("1.2.3.4",),
                created_days_ago=2,
            ),
        )
        # Check that individual categories do not exceed their caps
        for cat, pts in risk.breakdown_by_category.items():
            self.assertLessEqual(
                pts,
                CATEGORY_CAPS[cat],
                f"Category '{cat}' exceeded cap {CATEGORY_CAPS[cat]} with {pts} pts",
            )
        self.assertLessEqual(risk.risk_score, 100)

    def test_payment_form_triggers_critical_impact(self) -> None:
        """Payment form evidence must raise financial exposure and emergency takedown."""
        inspection = {
            "forms": [
                {
                    "form_type": "payment",
                    "fields": [
                        {"name": "card_number", "type": "text"},
                        {"name": "cvv", "type": "password"},
                    ],
                    "external_destination": True,
                }
            ]
        }
        result = assess_domain(
            brand=self.brand,
            candidate=self.cand_phish,
            dns_facts=DnsFacts(a_records=("10.0.0.1",)),
            inspection=inspection,
        )
        self.assertIn("payment_form", [s["key"] for s in result["signals"]])
        self.assertEqual(result["business_impact"]["financial_exposure_level"], "HIGH")
        self.assertEqual(result["business_impact"]["impact_level"], "CRITICAL")

    def test_confidence_scoring_corroboration(self) -> None:
        """Confidence score must increase with multi-source corroboration."""
        # 1. Candidate only
        res_bare = calculate_confidence(self.cand_phish)
        self.assertLessEqual(res_bare.confidence_score, 30)
        self.assertEqual(res_bare.confidence_level, "LOW")

        # 2. Candidate + Verified DNS
        facts = DnsFacts(a_records=("1.2.3.4",), registrar="Namecheap", source="LIVE PUBLIC")
        res_dns = calculate_confidence(self.cand_phish, facts=facts)
        self.assertGreater(res_dns.confidence_score, res_bare.confidence_score)

        # 3. Candidate + DNS + Live Inspection + Threat Intel
        inspection = {"forms": [{"form_type": "login"}]}
        threat = {"blocklists": ["OpenPhish"]}
        res_full = calculate_confidence(
            self.cand_phish, facts=facts, inspection=inspection, threat_intel=threat
        )
        self.assertGreaterEqual(res_full.confidence_score, 75)
        self.assertEqual(res_full.confidence_level, "HIGH")

    def test_evidence_correlation_shared_infrastructure(self) -> None:
        """Correlation engine must detect shared IP and nameserver links."""
        records = [
            {
                "domain": "phish-one.com",
                "dns": {
                    "a": ["192.0.2.1"],
                    "ns": ["ns1.bulletproof-host.xyz"],
                    "asn": "AS9999",
                },
            },
            {
                "domain": "phish-two.com",
                "dns": {
                    "a": ["192.0.2.1"],
                    "ns": ["ns1.bulletproof-host.xyz"],
                    "asn": "AS9999",
                },
            },
            {
                "domain": "unrelated.org",
                "dns": {
                    "a": ["198.51.100.50"],
                    "ns": ["ns1.clean-nameserver.net"],
                },
            },
        ]
        index = build_correlation_index(records)

        # Verify shared IP index
        self.assertIn("192.0.2.1", index.shared_ips)
        self.assertEqual(len(index.shared_ips["192.0.2.1"]), 2)

        # Verify shared NS index
        self.assertIn("ns1.bulletproof-host.xyz", index.shared_nameservers)

        # Verify pairwise correlation
        corrs = index.get_correlations_for_domain("phish-one.com")
        self.assertEqual(len(corrs), 1)
        self.assertEqual(corrs[0].related_domain, "phish-two.com")
        self.assertIn("SHARED_IP", corrs[0].relationship_types)
        self.assertIn("SHARED_NAMESERVER", corrs[0].relationship_types)

    def test_campaign_clustering(self) -> None:
        """Campaign clustering must group correlated domains together."""
        records = [
            {
                "domain": "camp-a.xyz",
                "tier": "CRITICAL",
                "dns": {"a": ["203.0.113.10"], "asn": "AS1234"},
            },
            {
                "domain": "camp-b.xyz",
                "tier": "HIGH",
                "dns": {"a": ["203.0.113.10"], "asn": "AS1234"},
            },
            {
                "domain": "solo.com",
                "tier": "LOW",
                "dns": {"a": ["198.51.100.99"]},
            },
        ]
        clusters = cluster_campaigns(records)
        self.assertEqual(len(clusters), 1)
        c = clusters[0]
        self.assertEqual(c.primary_pivot_type, "IP")
        self.assertEqual(c.primary_pivot_value, "203.0.113.10")
        self.assertEqual(c.domains, ["camp-a.xyz", "camp-b.xyz"])
        self.assertEqual(c.threat_count, 2)
        self.assertEqual(c.highest_severity, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
