
"""Offline unit tests for the Mail Shield DNS adapter."""

import unittest
from unittest.mock import Mock, patch

import dns.message
import dns.resolver
import dns.rrset
from dns.exception import Timeout
import dns.flags

from core.enrichment.models import LookupStatus
from core.mail_security.dns_client import (
    MailDNSClient,
    validate_domain,
    validate_selector,
    validate_query_name,
)



def make_answer(name, record_type, *records):
    """Create a DNS answer without sending network traffic."""

    query = dns.message.make_query(name, record_type)
    response = dns.message.make_response(query)

    if records:
        response.answer.append(
            dns.rrset.from_text(
                name, 300, "IN", record_type, *records
            )
        )

    # Rebuild the response as a real wire-format DNS message.
    response = dns.message.from_wire(response.to_wire())

    return dns.resolver.Answer(
        query.question[0].name,
        query.question[0].rdtype,
        query.question[0].rdclass,
        response,
    )



class DomainValidationTests(unittest.TestCase):

    def test_domain_normalization(self):
        self.assertEqual(
            validate_domain("EXAMPLE.COM."),
            "example.com",
        )

    def test_invalid_domains(self):
        for domain in (
            "",
            "localhost",
            "127.0.0.1",
            "https://example.com",
            "example.com/path",
            "example..com",
            "-example.com",
        ):
            with self.subTest(domain=domain):
                with self.assertRaises(ValueError):
                    validate_domain(domain)

    def test_valid_selector(self):
        self.assertEqual(
            validate_selector("Selector1"),
            "selector1",
        )

    def test_invalid_selectors(self):
        for selector in (
            "",
            "../test",
            "selector..test",
            "_invalid",
            "a" * 64,
        ):
            with self.subTest(selector=selector):
                with self.assertRaises(ValueError):
                    validate_selector(selector)

    def test_policy_query_names(self):
        for name in (
            "_dmarc.example.com",
            "_mta-sts.example.com",
            "_smtp._tls.example.com",
            "selector1._domainkey.example.com",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    validate_query_name(name),
                    name,
                )


class MailDNSClientTests(unittest.TestCase):

    def setUp(self):
        self.resolver = Mock()
        self.client = MailDNSClient(
            resolver=self.resolver
        )

    def test_spf_record_collection(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
        )
        self.resolver.resolve.return_value.nameserver = "192.0.2.53"

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertEqual(
            evidence.records,
            ("v=spf1 -all",),
        )
        self.assertEqual(evidence.source, "Configured DNS resolver")
        self.assertTrue(evidence.checked_at)

    def test_long_txt_record_is_preserved(self):
        part1 = "v=DKIM1; k=rsa; p=" + "A" * 200
        part2 = "B" * 200

        self.resolver.resolve.return_value = make_answer(
            "selector1._domainkey.example.com.",
            "TXT",
            f'"{part1}" "{part2}"',
        )

        evidence = self.client.dkim(
            "example.com", "selector1"
        )

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertEqual(
            evidence.records,
            (part1 + part2,),
        )

    def test_multiple_txt_records_preserved(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
            '"v=spf1 +all"',
        )

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertCountEqual(
            evidence.records,
            ("v=spf1 -all", "v=spf1 +all"),
        )

    def test_nxdomain_is_no_records(self):
        self.resolver.resolve.side_effect = (
            dns.resolver.NXDOMAIN()
        )

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.NO_RECORDS,
        )
        self.assertEqual(evidence.detail, "NXDOMAIN")

    def test_nodata_is_no_records(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.", "TXT"
        )

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.NO_RECORDS,
        )
        self.assertEqual(evidence.detail, "NODATA")

    def test_timeout_is_lookup_failed(self):
        self.resolver.resolve.side_effect = Timeout()

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )
        self.assertEqual(evidence.detail, "TIMEOUT")

    def test_resolver_unavailable(self):
        with patch(
            "core.mail_security.dns_client.shared_dns._resolver",
            return_value=None,
        ):
            client = MailDNSClient()
            evidence = client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.SOURCE_UNAVAILABLE,
        )
        self.assertEqual(client.queries_used, 0)

    def test_cache_avoids_duplicate_queries(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
        )

        first = self.client.spf("example.com")
        second = self.client.spf("EXAMPLE.COM")

        self.assertEqual(first, second)
        self.assertEqual(self.client.queries_used, 1)
        self.resolver.resolve.assert_called_once()

    def test_query_budget(self):
        client = MailDNSClient(
            resolver=self.resolver,
            max_queries=1,
        )

        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
        )

        client.spf("example.com")
        evidence = client.dmarc("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.NOT_COLLECTED,
        )
        self.assertEqual(client.queries_used, 1)

    def test_runtime_budget(self):
        with patch.object(
            self.client,
            "remaining_seconds",
            return_value=0.0,
        ):
            evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.NOT_COLLECTED,
        )
        self.resolver.resolve.assert_not_called()

    def test_tls_rpt_correct_query_name(self):
        self.resolver.resolve.return_value = make_answer(
            "_smtp._tls.example.com.",
            "TXT",
            '"v=TLSRPTv1; rua=mailto:tls@example.com"',
        )

        evidence = self.client.tls_rpt("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertEqual(
            evidence.query_name,
            "_smtp._tls.example.com",
        )
        self.assertEqual(
            self.resolver.resolve.call_args.args[0],
            "_smtp._tls.example.com.",
        )

    def test_mx_collection(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "MX",
            "10 mail.example.com.",
        )

        evidence = self.client.mx("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertEqual(
            evidence.records,
            ("10 mail.example.com.",),
        )

    def test_invalid_domain_does_not_query_dns(self):
        with self.assertRaises(ValueError):
            self.client.spf("https://example.com")

        self.resolver.resolve.assert_not_called()

    def test_invalid_selector_does_not_query_dns(self):
        with self.assertRaises(ValueError):
            self.client.dkim("example.com", "../test")

        self.resolver.resolve.assert_not_called()


    def test_oversized_txt_response(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
        )

        with patch(
            "core.mail_security.dns_client.MAX_RECORD_BYTES",
            5,
        ):
            evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )
        self.assertEqual(
            evidence.detail,
            "INCOMPLETE_DNS_RESPONSE",
        )
        self.assertEqual(evidence.records, ())

    def test_record_count_limit(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
            '"v=spf1 +all"',
        )

        with patch(
            "core.mail_security.dns_client.MAX_RECORDS",
            1,
        ):
            evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )
        self.assertEqual(evidence.records, ())

    def test_response_size_limit(self):
        self.resolver.resolve.return_value = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
            '"v=spf1 ~all"',
        )

        with patch(
            "core.mail_security.dns_client.MAX_RESPONSE_BYTES",
            15,
        ):
            evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )

    def test_timeout_is_not_cached(self):
        self.resolver.resolve.side_effect = [
            Timeout(),
            make_answer(
                "example.com.",
                "TXT",
                '"v=spf1 -all"',
            ),
        ]

        first = self.client.spf("example.com")
        second = self.client.spf("example.com")

        self.assertEqual(
            first.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )
        self.assertEqual(
            second.lookup_status,
            LookupStatus.FOUND,
        )
        self.assertEqual(self.client.queries_used, 2)

    def test_missing_records_are_cached(self):
        self.resolver.resolve.side_effect = (
            dns.resolver.NXDOMAIN()
        )

        first = self.client.spf("example.com")
        second = self.client.spf("example.com")

        self.assertEqual(
            first.lookup_status,
            LookupStatus.NO_RECORDS,
        )
        self.assertEqual(first, second)
        self.resolver.resolve.assert_called_once()


    def test_truncated_dns_response(self):
        answer = make_answer(
            "example.com.",
            "TXT",
            '"v=spf1 -all"',
        )

        answer.response.flags |= dns.flags.TC
        self.resolver.resolve.return_value = answer

        evidence = self.client.spf("example.com")

        self.assertEqual(
            evidence.lookup_status,
            LookupStatus.LOOKUP_FAILED,
        )
        self.assertEqual(
            evidence.detail,
            "INCOMPLETE_DNS_RESPONSE",
        )
        self.assertEqual(evidence.records, ())


    def test_idna_query_length_limit(self):
        domain = ".".join([
            "ü" * 56,
            "ü" * 56,
            "ü" * 56,
            "ü" * 56,
        ])

        ascii_domain = validate_domain(domain)

        self.assertEqual(len(ascii_domain), 251)
        self.assertGreater(
            len(f"_dmarc.{ascii_domain}"),
            253,
        )

        with self.assertRaises(ValueError):
            self.client.dmarc(domain)

        self.resolver.resolve.assert_not_called()



if __name__ == "__main__":
    unittest.main()



def test_empty_system_nameserver_list_is_source_unavailable():
    from dns.resolver import Resolver
    from unittest.mock import patch

    with patch("core.mail_security.dns_client.shared_dns._resolver", return_value=Resolver(configure=False)):
        client = MailDNSClient()
        result = client.spf("example.com")
    assert result.lookup_status == LookupStatus.SOURCE_UNAVAILABLE
    assert client.queries_used == 0
