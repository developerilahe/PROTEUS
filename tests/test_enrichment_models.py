"""Contract tests for the structured enrichment response."""

import json
import unittest
from dataclasses import asdict

from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    LookupResult,
    LookupStatus,
    Registration,
)


CHECKED_AT = "2026-11-20T10:00:00+00:00"


class EnrichmentModelTests(unittest.TestCase):
    def test_one_response_preserves_independent_lookup_states_and_provenance(self):
        enrichment = DomainEnrichment(
            domain="mail.example.com",
            registrable="example.com",
            rdap=LookupResult(
                LookupStatus.FOUND,
                data=Registration(registrar="Example Registrar"),
                source="Example Registry",
                checked_at=CHECKED_AT,
            ),
            dns=DnsEnrichment(
                a=LookupResult(
                    LookupStatus.NO_RECORDS,
                    source="DNS resolver",
                    checked_at=CHECKED_AT,
                ),
                aaaa=LookupResult(
                    LookupStatus.LOOKUP_FAILED,
                    source="DNS resolver",
                    checked_at=CHECKED_AT,
                    detail="timeout",
                ),
            ),
            reputation=LookupResult(
                LookupStatus.SOURCE_UNAVAILABLE,
                source="Reputation provider",
                detail="missing credentials",
            ),
        )

        record = json.loads(json.dumps(asdict(enrichment)))
        self.assertEqual(record["rdap"]["status"], "found")
        self.assertEqual(record["rdap"]["data"]["registrar"], "Example Registrar")
        self.assertIsNone(record["rdap"]["data"]["expiration_date"])
        self.assertEqual(record["dns"]["a"]["status"], "no_records")
        self.assertEqual(record["dns"]["aaaa"]["status"], "lookup_failed")
        self.assertEqual(record["dns"]["aaaa"]["source"], "DNS resolver")
        self.assertEqual(record["dns"]["aaaa"]["checked_at"], CHECKED_AT)
        self.assertEqual(record["dns"]["aaaa"]["detail"], "timeout")
        self.assertEqual(record["reputation"]["status"], "source_unavailable")
        self.assertIsNone(record["reputation"]["checked_at"])
        self.assertEqual(record["certificates"]["status"], "not_collected")
        self.assertIsNone(record["certificates"]["checked_at"])

    def test_rejects_inconsistent_observations(self):
        with self.assertRaises(ValueError):
            LookupResult(LookupStatus.FOUND, source="Registry", checked_at=CHECKED_AT)
        with self.assertRaises(ValueError):
            LookupResult(
                LookupStatus.NO_RECORDS, data=("unexpected",),
                source="DNS resolver", checked_at=CHECKED_AT,
            )
        with self.assertRaises(ValueError):
            LookupResult(LookupStatus.LOOKUP_FAILED, source="DNS resolver")
        with self.assertRaises(ValueError):
            LookupResult(LookupStatus.SOURCE_UNAVAILABLE)
        with self.assertRaises(ValueError):
            LookupResult(LookupStatus.NOT_COLLECTED, checked_at=CHECKED_AT)
        with self.assertRaises(ValueError):
            LookupResult(
                LookupStatus.NO_RECORDS,
                source="DNS resolver",
                checked_at="2026-11-20T10:00:00+04:00",
            )
