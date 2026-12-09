"""Tests for threat intelligence, certificate logs, and IP infrastructure."""

import os
import unittest
from ipaddress import ip_address
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from dns.rdata import from_text

from core.enrichment.certificates import lookup_certificates
from core.enrichment.http import _HttpsRedirectHandler, fetch_json
from core.enrichment.infrastructure import lookup_ip
from core.enrichment.models import LookupStatus
from core.enrichment.reputation import lookup_reputation


class ReputationTests(unittest.TestCase):
    @patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "vt-test", "URLHAUS_AUTH_KEY": "uh-test"})
    @patch("core.enrichment.reputation.fetch_json")
    def test_virustotal_is_preferred_and_preserves_zero_counts(self, fetch):
        url = "https://www.virustotal.com/api/v3/domains/example.com"
        fetch.return_value = ({
            "data": {
                "type": "domain",
                "id": "example.com",
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 1, "undetected": 7},
                    "last_analysis_date": 1700000000,
                },
            },
        }, url)
        result = lookup_reputation("EXAMPLE.COM.", timeout=2)
        fetch.assert_called_once_with(url, timeout=2, auth_headers={"x-apikey": "vt-test"})
        self.assertEqual(result.source, "VirusTotal")
        self.assertEqual(result.status, LookupStatus.FOUND)
        self.assertEqual(result.data.malicious, 0)
        self.assertIsNone(result.data.harmless)
        self.assertEqual(result.data.last_analysis_at, "2023-11-14T22:13:20+00:00")

        for code, expected in [(404, LookupStatus.NO_RECORDS), (429, LookupStatus.SOURCE_UNAVAILABLE)]:
            fetch.side_effect = HTTPError(url, code, "Provider response", {}, None)
            self.assertEqual(lookup_reputation("example.com").status, expected)

    @patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "", "URLHAUS_AUTH_KEY": "uh-test"})
    @patch("core.enrichment.reputation.fetch_json")
    def test_urlhaus_is_used_when_only_its_key_is_available(self, fetch):
        url = "https://urlhaus-api.abuse.ch/v1/host/"
        fetch.return_value = {"query_status": "ok", "url_count": "4"}, url

        result = lookup_reputation("example.com", timeout=2)
        fetch.assert_called_once_with(
            url, timeout=2, auth_headers={"Auth-Key": "uh-test"}, form={"host": "example.com"}
        )
        self.assertEqual(result.source, "URLhaus")
        self.assertEqual(result.data.matched_url_count, 4)

        for response, expected in [
            ({"query_status": "no_results"}, LookupStatus.NO_RECORDS),
            ({"query_status": "unknown_auth_key"}, LookupStatus.SOURCE_UNAVAILABLE),
            ({"query_status": "ok"}, LookupStatus.LOOKUP_FAILED),
        ]:
            fetch.return_value = response, url
            self.assertEqual(lookup_reputation("example.com").status, expected)

    @patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "", "URLHAUS_AUTH_KEY": "", "ABUSECH_AUTH_KEY": "ab-test"})
    @patch("core.enrichment.reputation.fetch_json")
    def test_urlhaus_uses_centralized_abusec_key(self, fetch):
        url = "https://urlhaus-api.abuse.ch/v1/host/"
        fetch.return_value = {"query_status": "ok", "url_count": "2"}, url

        result = lookup_reputation("example.com", timeout=2)
        fetch.assert_called_once_with(
            url, timeout=2, auth_headers={"Auth-Key": "ab-test"}, form={"host": "example.com"}
        )
        self.assertEqual(result.source, "URLhaus")
        self.assertEqual(result.data.matched_url_count, 2)

    @patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "", "URLHAUS_AUTH_KEY": "", "ABUSECH_AUTH_KEY": ""})
    @patch("core.enrichment.reputation.fetch_json")
    def test_missing_credentials_skip_the_request(self, fetch):
        result = lookup_reputation("example.com")
        fetch.assert_not_called()
        self.assertEqual(result.status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertIsNone(result.checked_at)

    @patch("core.enrichment.http._opener")
    def test_http_credentials_and_form_are_carried_by_the_initial_request(self, opener):
        response = opener.open.return_value.__enter__.return_value
        response.read.return_value = b"{}"
        url = "https://provider.example/host/"
        fetch_json(url, timeout=3, auth_headers={"Auth-Key": "test"}, form={"host": "example.com"})
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, b"host=example.com")
        self.assertEqual(request.get_header("Auth-key"), "test")
        redirected = _HttpsRedirectHandler().redirect_request(
            request, None, 302, "Found", {}, "https://other.example/host/"
        )
        self.assertFalse(redirected.has_header("Auth-key"))


class CertificateTests(unittest.TestCase):
    @patch("core.enrichment.certificates.fetch_json")
    def test_matches_exact_hostname_and_keeps_provenance(self, fetch):
        url = "https://crt.sh/?q=example.com&output=json"
        record = {
            "name_value": "EXAMPLE.COM\nexample.com\nwww.example.com",
            "issuer_name": "Example Issuer",
            "entry_timestamp": "2025-08-01T01:02:03",
            "not_before": "2025-08-01T00:00:00",
            "not_after": "2025-09-01T00:00:00",
        }
        fetch.return_value = [record, {"name_value": "other-example.com"}, record], url

        result = lookup_certificates("Example.com.", timeout=2)
        fetch.assert_called_once_with(url, timeout=2)
        self.assertEqual(result.status, LookupStatus.FOUND)
        self.assertEqual(result.source, "crt.sh")
        self.assertTrue(result.checked_at.endswith("+00:00"))
        self.assertEqual(len(result.data), 1)
        self.assertEqual(result.data[0].names, ("example.com", "www.example.com"))
        self.assertEqual(result.data[0].logged_at, "2025-08-01T01:02:03")

        fetch.return_value = [], url
        self.assertEqual(lookup_certificates("example.com").status, LookupStatus.NO_RECORDS)
        fetch.return_value = {}, url
        self.assertEqual(lookup_certificates("example.com").status, LookupStatus.LOOKUP_FAILED)


class InfrastructureTests(unittest.TestCase):
    @patch("core.enrichment.dns.Resolver")
    @patch("core.enrichment.rdap.fetch_json")
    def test_ipv6_range_and_ptr_are_attributed_independently(self, fetch, resolver):
        ip = ip_address("2606:4700:4700::1111")
        fetch.return_value = ({
            "objectClassName": "ip network",
            "name": "EXAMPLE-NETWORK",
            "handle": "NET6-EXAMPLE",
            "startAddress": "2606:4700::",
            "endAddress": "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff",
            "country": "US",
        }, f"https://rir.example/rdap/ip/{ip}")
        answer = MagicMock(nameserver="192.0.2.53")
        answer.__iter__.return_value = [from_text("IN", "PTR", "resolver.example.")]
        resolver.return_value.resolve.return_value = answer

        result = lookup_ip(str(ip), timeout=2)
        fetch.assert_called_once_with(
            f"https://rdap.org/ip/{ip}", timeout=2, accept="application/rdap+json, application/json"
        )
        resolver.return_value.resolve.assert_called_once_with(
            f"{ip.reverse_pointer}.", "PTR", lifetime=2, raise_on_no_answer=False, search=False
        )
        self.assertEqual(result.registration.source, "rir.example")
        self.assertEqual(result.registration.data.country_code, "US")
        self.assertEqual(result.ptr.source, "DNS resolver 192.0.2.53")
        self.assertEqual(result.ptr.data, ("resolver.example.",))

        fetch.return_value[0]["startAddress"] = "2606:4700:4701::"
        result = lookup_ip(str(ip))
        self.assertEqual(result.registration.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(result.ptr.status, LookupStatus.FOUND)

    @patch("core.enrichment.infrastructure.lookup_ptr")
    @patch("core.enrichment.infrastructure.lookup_network_registration")
    def test_nonpublic_addresses_do_not_trigger_external_queries(self, rdap, ptr):
        for address in ("10.0.0.1", "192.0.2.1", "224.0.0.1", "fd00::1"):
            result = lookup_ip(address)
            self.assertEqual(result.registration.status, LookupStatus.NOT_COLLECTED)
            self.assertEqual(result.ptr.status, LookupStatus.NOT_COLLECTED)
        rdap.assert_not_called()
        ptr.assert_not_called()
