"""Regression tests for RDAP and DNS provider responses."""

import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from dns.exception import DNSException, Timeout
from dns.rdata import from_text
from dns.resolver import NoNameservers, NoResolverConfiguration, NXDOMAIN

from core.enrichment.dns import _SOURCE, lookup_dns
from core.enrichment.models import LookupStatus
from core.enrichment.rdap import lookup_rdap


class RdapCollectorTests(unittest.TestCase):
    @patch("core.enrichment.rdap.fetch_json")
    def test_collects_registration_and_preserves_registry_provenance(self, fetch):
        fetch.return_value = ({
            "objectClassName": "domain",
            "ldhName": "XN--PYPAL-4VE.COM",
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
            ],
            "entities": [{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            }],
            "status": ["client transfer prohibited"],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}],
        }, "https://registry.example/domain/xn--pypal-4ve.com")

        result = lookup_rdap("p\u0430ypal.com", timeout=2)
        fetch.assert_called_once_with(
            "https://rdap.org/domain/xn--pypal-4ve.com",
            accept="application/rdap+json, application/json",
            timeout=2,
        )
        self.assertEqual(result.status, LookupStatus.FOUND)
        self.assertEqual(result.source, "registry.example")
        self.assertTrue(result.checked_at.endswith("+00:00"))
        self.assertEqual(result.data.registration_date, "2020-01-01T00:00:00Z")
        self.assertEqual(result.data.expiration_date, "2030-01-01T00:00:00Z")
        self.assertEqual(result.data.registrar, "Example Registrar")
        self.assertEqual(result.data.domain_statuses, ("client transfer prohibited",))
        self.assertEqual(result.data.nameservers, ("ns1.example.com",))

    @patch("core.enrichment.rdap.fetch_json")
    def test_bootstrap_and_registry_404_have_different_meanings(self, fetch):
        for source, expected in [
            ("rdap.org", LookupStatus.SOURCE_UNAVAILABLE),
            ("registry.example", LookupStatus.NO_RECORDS),
        ]:
            with self.subTest(source=source):
                fetch.side_effect = HTTPError(
                    f"https://{source}/domain/example.com", 404, "Not found", {}, None
                )
                result = lookup_rdap("example.com")
                self.assertEqual(result.status, expected)
                self.assertEqual(result.source, source)
                self.assertIsNone(result.data)

    @patch("core.enrichment.rdap.fetch_json")
    def test_unrelated_or_invalid_response_is_a_failure(self, fetch):
        fetch.return_value = (
            {"objectClassName": "domain", "ldhName": "other.example"},
            "https://registry.example/domain/example.com",
        )
        self.assertEqual(lookup_rdap("example.com").status, LookupStatus.LOOKUP_FAILED)


class DnsCollectorTests(unittest.TestCase):
    @staticmethod
    def _answer(record_type, *values):
        answer = MagicMock(nameserver="192.0.2.53")
        answer.__iter__.return_value = [from_text("IN", record_type, value) for value in values]
        return answer

    @patch("core.enrichment.dns.Resolver")
    def test_collects_records_and_preserves_each_lookup_outcome(self, resolver):
        answers = {
            ("mail.example.com.", "A"): self._answer("A", "192.0.2.4"),
            ("mail.example.com.", "AAAA"): self._answer("AAAA"),
            ("mail.example.com.", "MX"): self._answer("MX", "0 ."),
            ("mail.example.com.", "NS"): NoNameservers(),
            ("mail.example.com.", "TXT"): self._answer(
                "TXT", '"v=spf1 include:" "example.net -all"', r'"other\032text\"quoted"'
            ),
            ("_dmarc.mail.example.com.", "TXT"): self._answer("TXT", '"v=DMARC1; p=reject"'),
        }

        def response(name, record_type, *, lifetime, raise_on_no_answer, search):
            self.assertEqual(lifetime, 2)
            self.assertFalse(raise_on_no_answer)
            self.assertFalse(search)
            answer = answers.pop((name, record_type))
            if isinstance(answer, Exception):
                raise answer
            return answer

        resolver.return_value.resolve.side_effect = response
        result = lookup_dns("Mail.Example.Com.", timeout=2)
        self.assertFalse(answers)
        self.assertEqual(result.a.data, ("192.0.2.4",))
        self.assertEqual(result.a.source, "DNS resolver 192.0.2.53")
        self.assertEqual(result.aaaa.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.mx.data, ("0 .",))
        self.assertEqual(result.ns.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(result.txt.data, ("v=spf1 include:example.net -all", 'other text"quoted'))
        self.assertEqual(result.spf.data, ("v=spf1 include:example.net -all",))
        self.assertEqual(result.spf.source, result.txt.source)
        self.assertEqual(result.spf.checked_at, result.txt.checked_at)
        self.assertEqual(result.dmarc.data, ("v=DMARC1; p=reject",))

    @patch("core.enrichment.dns.Resolver")
    def test_dns_absence_and_unusable_responses_do_not_get_confused(self, resolver):
        resolve = resolver.return_value.resolve
        resolve.return_value = self._answer("TXT", '"other=value"')
        result = lookup_dns("example.com")
        self.assertEqual(result.txt.status, LookupStatus.FOUND)
        self.assertEqual(result.spf.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.dmarc.status, LookupStatus.NO_RECORDS)

        for error, expected in [
            (NXDOMAIN(), LookupStatus.NO_RECORDS),
            (Timeout(), LookupStatus.LOOKUP_FAILED),
        ]:
            with self.subTest(error=error):
                resolve.side_effect = error
                result = lookup_dns("example.com")
                self.assertEqual(result.a.status, expected)
                self.assertEqual(result.spf.status, expected)
                self.assertEqual(result.dmarc.status, expected)

        resolver.side_effect = NoResolverConfiguration()
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertEqual(result.dmarc.status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertIsNone(result.a.checked_at)

    @patch("core.enrichment.dns.Resolver")
    def test_invalid_hostname_is_rejected_before_fetching(self, resolver):
        with self.assertRaises(ValueError):
            lookup_dns("bad..example.com")
        resolver.assert_not_called()

    @patch("core.enrichment.dns.Resolver")
    def test_successful_a_record_lookup(self, resolver):
        answers = {
            ("example.com.", "A"): self._answer("A", "192.0.2.4"),
        }

        def response(name, record_type, *, lifetime, raise_on_no_answer, search):
            answer = answers.get((name, record_type))
            if answer is None:
                raise NXDOMAIN()
            return answer

        resolver.return_value.resolve.side_effect = response
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.FOUND)
        self.assertEqual(result.a.data, ("192.0.2.4",))
        self.assertEqual(result.a.source, "DNS resolver 192.0.2.53")

    @patch("core.enrichment.dns.Resolver")
    def test_nxdomain_returns_no_records(self, resolver):
        resolver.return_value.resolve.side_effect = NXDOMAIN()
        result = lookup_dns("nonexistent.example.com")
        self.assertEqual(result.a.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.a.source, _SOURCE)
        self.assertEqual(result.a.detail, "NXDOMAIN")

    @patch("core.enrichment.dns.Resolver")
    def test_dns_exception_returns_lookup_failed(self, resolver):
        resolver.return_value.resolve.side_effect = DNSException("timeout")
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(result.a.source, _SOURCE)
        self.assertEqual(result.a.detail, "DNSException")

    @patch("core.enrichment.dns.Resolver")
    def test_os_error_returns_lookup_failed(self, resolver):
        resolver.return_value.resolve.side_effect = OSError("network unreachable")
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(result.a.source, _SOURCE)
        self.assertEqual(result.a.detail, "OSError")

    @patch("core.enrichment.dns.Resolver")
    def test_no_resolver_configured_returns_source_unavailable(self, resolver):
        resolver.return_value = None
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertEqual(result.a.source, _SOURCE)
        self.assertEqual(result.a.detail, "No DNS resolver configured")

    @patch("core.enrichment.dns.Resolver")
    def test_empty_answer_returns_no_records(self, resolver):
        resolver.return_value.resolve.return_value = self._answer("A")
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.a.source, "DNS resolver 192.0.2.53")
        self.assertIsNone(result.a.data)

    @patch("core.enrichment.dns.Resolver")
    def test_one_record_type_failure_does_not_affect_others(self, resolver):
        answers = {
            ("example.com.", "A"): self._answer("A", "192.0.2.4"),
            ("example.com.", "AAAA"): self._answer("AAAA"),
            ("example.com.", "MX"): self._answer("MX", "0 ."),
        }

        def response(name, record_type, *, lifetime, raise_on_no_answer, search):
            answer = answers.get((name, record_type))
            if answer is None:
                raise NXDOMAIN()
            return answer

        resolver.return_value.resolve.side_effect = response
        result = lookup_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.FOUND)
        self.assertEqual(result.aaaa.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.mx.data, ("0 .",))
