"""Exercise structured enrichment through the scan and JSON export entry points."""

import json
import unittest
from unittest.mock import patch

from app import ScanRequest, get_json, scan_brand
from core.enrichment.cache import EnrichmentCache
from core.enrichment.models import DnsEnrichment, LookupResult, LookupStatus, Registration, Reputation
from core.models import Candidate


CHECKED_AT = "2026-11-20T10:00:00+00:00"


def _candidate(domain, registrable, weight):
    return Candidate(domain, domain, registrable, "combosquat", "brand_lure", weight=weight)


class ScanEnrichmentTests(unittest.TestCase):
    @patch("app.generate")
    @patch("core.resolver.lookup_dns")
    def test_offline_scan_retains_fixtures_and_marks_live_data_as_not_collected(self, dns, generate):
        generate.return_value = [_candidate("acmecorp-login.com", "acmecorp-login.com", 80)]
        result = scan_brand(ScanRequest(brand="acmecorp.com"))
        finding = result["findings"][0]
        self.assertEqual(finding["dns"]["source"], "OFFLINE FIXTURE")
        self.assertEqual(finding["enrichment"]["dns"]["a"]["status"], "not_collected")
        self.assertEqual(finding["enrichment"]["rdap"]["status"], "not_collected")
        self.assertIsNone(finding["enrichment"]["rdap"]["checked_at"])
        dns.assert_not_called()

    @patch("app.ENRICHMENT_CACHE", new_callable=EnrichmentCache)
    @patch("app.generate")
    @patch("core.resolver.DynamicResolver.LIVE_CAP", 1)
    @patch("core.resolver.lookup_certificates")
    @patch("core.resolver.lookup_reputation")
    @patch("core.resolver.lookup_rdap")
    @patch("core.resolver.lookup_dns")
    def test_online_scan_retains_independent_lookup_states_and_exports_them(
        self, dns, rdap, reputation, ct, generate, cache
    ):
        generate.return_value = [
            _candidate("acmecorp-login.com", "acmecorp-login.com", 50),
            _candidate("www.example.com", "example.com", 90),
            _candidate("owned.example", "owned.example", 100),
        ]
        dns.return_value = DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, ("192.0.2.8",), "DNS", CHECKED_AT),
            mx=LookupResult(LookupStatus.FOUND, ("0 .",), "DNS", CHECKED_AT),
            spf=LookupResult(
                LookupStatus.LOOKUP_FAILED, source="DNS", checked_at=CHECKED_AT, detail="Timeout"
            ),
            dmarc=LookupResult(LookupStatus.NO_RECORDS, source="DNS", checked_at=CHECKED_AT),
        )
        rdap.return_value = LookupResult(
            LookupStatus.FOUND, Registration(registrar="Registry Registrar"), "RDAP", CHECKED_AT
        )
        reputation.return_value = LookupResult(
            LookupStatus.FOUND, Reputation(malicious=0), "VirusTotal", CHECKED_AT
        )
        ct.return_value = LookupResult(
            LookupStatus.SOURCE_UNAVAILABLE, source="crt.sh", checked_at=CHECKED_AT
        )

        result = scan_brand(ScanRequest(
            brand="acmecorp.com", online_enrich=True, allowlist=["Owned.Example."]
        ))
        findings = {item["domain"]: item for item in result["findings"]}
        self.assertEqual(set(findings), {"www.example.com", "acmecorp-login.com"})
        live = findings["www.example.com"]
        skipped = findings["acmecorp-login.com"]
        dns.assert_called_once_with("www.example.com", timeout=2, cache=cache)
        rdap.assert_called_once_with("example.com", cache=cache)
        self.assertEqual(live["enrichment"]["dns"]["mx"]["data"], ("0 .",))
        self.assertEqual(live["dns"]["mx"], [])
        self.assertEqual(live["enrichment"]["dns"]["spf"]["status"], "lookup_failed")
        self.assertEqual(live["enrichment"]["dns"]["dmarc"]["status"], "no_records")
        self.assertEqual(live["enrichment"]["reputation"]["data"]["malicious"], 0)
        self.assertEqual(live["enrichment"]["infrastructure"][0]["ptr"]["status"], "not_collected")
        self.assertEqual(live["enrichment"]["certificates"]["status"], "source_unavailable")
        self.assertIsNone(live["dna"])
        self.assertFalse(live["timeline"])
        self.assertFalse(live["osint"]["intel"])
        keys = {signal["key"] for signal in live["signals"]}
        self.assertTrue({"spf_absent", "dmarc_absent", "mx_present"}.isdisjoint(keys))
        self.assertEqual(skipped["status"], "NOT COLLECTED")
        self.assertEqual(skipped["enrichment"]["collection_note"], "Scan lookup budget reached")
        self.assertEqual(skipped["dns"]["a"], [])

        exported = {item["domain"]: item for item in json.loads(get_json().body)["findings"]}
        for domain, finding in findings.items():
            self.assertEqual(exported[domain]["enrichment"], json.loads(json.dumps(finding["enrichment"])))
