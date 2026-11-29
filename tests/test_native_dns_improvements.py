"""Offline tests for bounded native DNS collection (DIE-07A).

All DNS answers are synthetic; no network or production provider is contacted.
"""

from __future__ import annotations

import contextlib
import unittest
from dataclasses import replace
from ipaddress import ip_address
from threading import Lock
from time import sleep
from unittest.mock import patch

import dns.flags
import dns.rcode
import dns.rrset
from dns.exception import DNSException, FormError
from dns.resolver import NXDOMAIN, NoAnswer, Timeout

from core.enrichment.dns import (
    LIMITS,
    collect_native_dns,
    lookup_dns,
    lookup_ptr,
)
from core.enrichment.models import LookupStatus
from core.enrichment.names import dns_target_ok, policy_query_name, wire_name


class FakeSection:
    def __init__(self, rrsets=()):
        self._rrsets = {(rrset.rdclass, rrset.rdtype): rrset for rrset in rrsets}

    def get_rdataset(self, rdclass, rdtype):
        return self._rrsets.get((rdclass, rdtype))


class FakeResponse:
    def __init__(self, rcode="NOERROR", answer=(), authority=(), flags=0):
        self._rcode = dns.rcode.from_text(rcode)
        self.answer = FakeSection(answer)
        self.authority = FakeSection(authority)
        self.flags = flags

    def rcode(self):
        return self._rcode


class FakeAnswer:
    def __init__(self, name, record_type, values, *, ttl=300, rcode="NOERROR",
                 nameserver="192.0.2.53", answer_section=(), authority_section=(),
                 flags=0):
        self.nameserver = nameserver
        self.response = FakeResponse(rcode, answer_section, authority_section, flags)
        self.rrset = (
            dns.rrset.from_text(name, ttl, "IN", record_type, *values)
            if values else None
        )

    def __iter__(self):
        return iter(self.rrset or ())


class RcodeError(DNSException):
    def __init__(self, rcode):
        super().__init__(rcode)
        self.response = FakeResponse(rcode)


class FakeResolver:
    """Controlled resolver returning only fixture records; tracks query bounds."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []
        self.active = 0
        self.peak = 0
        self._lock = Lock()

    def resolve(self, name, record_type, lifetime=None, raise_on_no_answer=False,
                search=False):
        assert raise_on_no_answer is False and search is False
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            self.calls.append((name, record_type, lifetime))
            value = self.mapping.get((name, record_type), NoAnswer())
            if isinstance(value, Exception):
                raise value
            if callable(value):
                try:
                    return value(name, record_type, lifetime)
                except TypeError:
                    return value(name, record_type)
            return value
        finally:
            with self._lock:
                self.active -= 1


@contextlib.contextmanager
def fake_lookup(mapping):
    """Patch the system resolver for the duration of one call."""
    fake = FakeResolver(mapping)
    with patch("core.enrichment.dns.Resolver", return_value=fake):
        yield fake


NAME = "example.com."


def full_mapping():
    cname_section = dns.rrset.from_text(
        NAME, 90, "IN", "CNAME", "alias.example.net."
    )
    alias_section = dns.rrset.from_text(
        "alias.example.net.", 90, "IN", "CNAME", "target.example.net."
    )
    soa_section = dns.rrset.from_text(
        NAME, 200, "IN", "SOA",
        "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
    )
    return {
        (NAME, "A"): FakeAnswer(
            NAME, "A", ["8.8.8.8"], ttl=300,
            answer_section=[cname_section], authority_section=[soa_section],
        ),
        (NAME, "AAAA"): FakeAnswer(NAME, "AAAA", ["2001:db8::1"], ttl=301),
        (NAME, "MX"): FakeAnswer(NAME, "MX", ["10 mail.example.com."], ttl=302),
        (NAME, "NS"): FakeAnswer(NAME, "NS", ["ns1.example.com."], ttl=303),
        (NAME, "TXT"): FakeAnswer(NAME, "TXT", [
            '"v=spf1 -all"', '"v=BIMI1; l=https://example.com/logo.svg"',
        ], ttl=304),
        (NAME, "CNAME"): FakeAnswer(
            NAME, "CNAME", ["alias.example.net."], ttl=305,
            answer_section=[alias_section],
        ),
        (NAME, "SOA"): FakeAnswer(NAME, "SOA", [
            "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
        ], ttl=306),
        (NAME, "CAA"): FakeAnswer(NAME, "CAA", ['0 issue "ca.example.net"'], ttl=307),
        ("alias.example.net.", "CNAME"): FakeAnswer(
            "alias.example.net.", "CNAME", ["target.example.net."], ttl=90
        ),
        ("_dmarc.example.com.", "TXT"): FakeAnswer(
            "_dmarc.example.com.", "TXT", ['"v=DMARC1; p=reject"']
        ),
        ("_mta-sts.example.com.", "TXT"): FakeAnswer(
            "_mta-sts.example.com.", "TXT", ['"v=STSv1; id=20240101"']
        ),
        ("_smtp-tlsrpt.example.com.", "TXT"): FakeAnswer(
            "_smtp-tlsrpt.example.com.", "TXT", ['"v=TLSRPTv1; rua=mailto:r@example.com"']
        ),
    }


class RecordCollectionTests(unittest.TestCase):
    def test_all_record_types_and_policy_extraction(self):
        mapping = full_mapping()
        with fake_lookup(mapping) as resolver:
            result = collect_native_dns("Example.COM.")

        for field in ("a", "aaaa", "mx", "ns", "txt", "cname", "soa", "caa",
                      "spf", "dmarc", "mta_sts", "tlsrpt", "bimi"):
            self.assertEqual(getattr(result, field).status, LookupStatus.FOUND, field)
        self.assertEqual(result.a.data, ("8.8.8.8",))
        self.assertEqual(result.mx.data, ("10 mail.example.com.",))
        self.assertEqual(result.cname.data, ("alias.example.net.",))
        self.assertEqual(result.soa.data, (
            "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
        ))
        self.assertEqual(result.spf.data, ("v=spf1 -all",))
        self.assertEqual(result.dmarc.data, ("v=DMARC1; p=reject",))
        self.assertEqual(result.mta_sts.data, ("v=STSv1; id=20240101",))
        self.assertEqual(result.tlsrpt.data, (
            "v=TLSRPTv1; rua=mailto:r@example.com",
        ))
        self.assertEqual(result.bimi.data, ("v=BIMI1; l=https://example.com/logo.svg",))
        self.assertEqual(result.cname_chain, (
            "alias.example.net.", "target.example.net.",
        ))
        self.assertEqual(result.ptr.status, LookupStatus.NOT_COLLECTED)
        self.assertEqual(result.queries_used, 13)

        by_key = {
            (item.name, item.record_type): item for item in result.observations
        }
        a_obs = by_key[(NAME, "A")]
        self.assertEqual(a_obs.rcode, "NOERROR")
        self.assertEqual(a_obs.resolver, "DNS resolver 192.0.2.53")
        self.assertTrue(a_obs.checked_at.endswith("+00:00"))
        self.assertEqual(a_obs.records[0].ttl, 300)
        self.assertEqual(by_key[(NAME, "MX")].records[0].preference, 10)
        self.assertEqual(by_key[(NAME, "MX")].records[0].target, "mail.example.com.")
        self.assertEqual(by_key[(NAME, "CNAME")].records[0].target, "alias.example.net.")
        self.assertEqual(by_key[(NAME, "CNAME")].chain[0].target, "target.example.net.")
        soa = by_key[(NAME, "SOA")].records[0]
        self.assertEqual((soa.primary, soa.serial, soa.refresh, soa.retry,
                          soa.expire, soa.minimum),
                         ("ns1.example.com.", 2024010101, 7200, 3600, 1209600, 300))
        self.assertEqual(by_key[(NAME, "A")].authority[0].serial, 2024010101)

        queried = {(name, rtype) for name, rtype, _ in resolver.calls}
        self.assertNotIn(("_dkim.example.com.", "TXT"), queried)
        self.assertTrue(all(not name.endswith("unknown.example.com.")
                            for name, _ in queried))

    def test_original_lookup_dns_does_not_issue_extra_queries(self):
        mapping = full_mapping()
        with fake_lookup(mapping) as resolver:
            result = lookup_dns("example.com")
        self.assertEqual([name for name, _, _ in resolver.calls], [
            NAME, NAME, NAME, NAME, NAME, "_dmarc.example.com.",
        ])
        self.assertEqual([rtype for _, rtype, _ in resolver.calls],
                         ["A", "AAAA", "MX", "NS", "TXT", "TXT"])
        self.assertEqual(result.a.data, ("8.8.8.8",))
        self.assertEqual(result.spf.data, ("v=spf1 -all",))
        self.assertEqual(result.cname.data, ("alias.example.net.",))
        self.assertTrue(any(record.serial == 2024010101
                            for item in result.observations
                            for record in item.authority))

    def test_ptr_uses_infrastructure_path_and_refuses_nonpublic_addresses(self):
        ptr_answer = FakeAnswer("8.8.8.8.in-addr.arpa.", "PTR", ["host.example."])
        mapping = {("8.8.8.8.in-addr.arpa.", "PTR"): ptr_answer}
        with fake_lookup(mapping) as resolver:
            result = lookup_ptr(ip_address("8.8.8.8"), timeout=2)
            self.assertEqual(result.status, LookupStatus.FOUND)
            self.assertEqual(result.data, ("host.example.",))
            self.assertEqual(result.source, "DNS resolver 192.0.2.53")
            self.assertIsNotNone(result.checked_at)
            for address in ("10.0.0.1", "169.254.169.254", "100.64.0.1",
                            "fd00::1", "224.0.0.1", "127.0.0.1"):
                skipped = lookup_ptr(ip_address(address))
                self.assertEqual(skipped.status, LookupStatus.NOT_COLLECTED)
        self.assertEqual(resolver.calls, [
            ("8.8.8.8.in-addr.arpa.", "PTR", 2)
        ])


class ProtocolStatusTests(unittest.TestCase):
    def _collect(self, error):
        mapping = full_mapping()
        mapping[(NAME, "A")] = error
        mapping[(NAME, "MX")] = FakeAnswer(NAME, "MX", (), rcode="NOERROR")
        with fake_lookup(mapping):
            return collect_native_dns("example.com")

    def test_rcode_and_failure_details_are_preserved(self):
        cases = {
            "NXDOMAIN": (NXDOMAIN(), LookupStatus.NO_RECORDS,
                         "NXDOMAIN", "NXDOMAIN", "System DNS"),
            "NODATA": (FakeAnswer(NAME, "A", ()), LookupStatus.NO_RECORDS,
                       "NOERROR", "NODATA", "DNS resolver 192.0.2.53"),
            "SERVFAIL": (RcodeError("SERVFAIL"), LookupStatus.LOOKUP_FAILED,
                         "SERVFAIL", "SERVFAIL", "System DNS"),
            "REFUSED": (RcodeError("REFUSED"), LookupStatus.LOOKUP_FAILED,
                        "REFUSED", "REFUSED", "System DNS"),
        }
        for label, (error, status, observation_rcode, detail, source) in cases.items():
            with self.subTest(rcode=label):
                result = self._collect(error)
                self.assertEqual(result.a.status, status)
                self.assertEqual(result.a.detail, detail)
                obs = next(item for item in result.observations
                           if item.name == NAME and item.record_type == "A")
                self.assertEqual(obs.rcode, observation_rcode)
                self.assertEqual(obs.status, status)
                self.assertIsNotNone(obs.checked_at)
                self.assertEqual(obs.resolver, source)

        timeout = self._collect(Timeout())
        self.assertEqual(timeout.a.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(timeout.a.detail, "TIMEOUT")
        malformed = self._collect(FormError())
        self.assertEqual(malformed.a.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(malformed.a.detail, "MALFORMED")
        self.assertEqual(malformed.a.checked_at is None, False)

    def test_truncated_answer_is_kept_and_labelled(self):
        mapping = full_mapping()
        mapping[(NAME, "A")] = FakeAnswer(
            NAME, "A", ["192.0.2.10"], flags=dns.flags.TC
        )
        with fake_lookup(mapping):
            result = collect_native_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.FOUND)
        self.assertEqual(result.a.detail, "TRUNCATED")
        obs = next(item for item in result.observations
                   if item.name == NAME and item.record_type == "A")
        self.assertTrue(obs.truncated)

    def test_nodata_does_not_become_nxdomain_and_ns_txt_only_is_not_activity(self):
        mapping = full_mapping()
        mapping[(NAME, "A")] = FakeAnswer(NAME, "A", ())
        mapping[(NAME, "AAAA")] = FakeAnswer(NAME, "AAAA", ())
        mapping[(NAME, "MX")] = FakeAnswer(NAME, "MX", ())
        mapping[(NAME, "CNAME")] = FakeAnswer(NAME, "CNAME", ())
        mapping[(NAME, "SOA")] = FakeAnswer(NAME, "SOA", ())
        mapping[(NAME, "CAA")] = FakeAnswer(NAME, "CAA", ())
        with fake_lookup(mapping):
            result = collect_native_dns("example.com")
        self.assertEqual(result.a.status, LookupStatus.NO_RECORDS)
        self.assertEqual(result.a.detail, "NODATA")
        self.assertNotEqual(result.a.detail, "NXDOMAIN")
        self.assertEqual(result.ns.status, LookupStatus.FOUND)
        self.assertEqual(result.txt.status, LookupStatus.FOUND)
        self.assertEqual(result.a.data, None)
        self.assertEqual(result.answer_addresses, ())
        self.assertFalse(any("activity" in field.lower()
                             for field in result.__dataclass_fields__))


class LimitTests(unittest.TestCase):
    def test_record_count_and_response_size_are_bounded(self):
        many = [f"192.0.2.{index}" for index in range(200)]
        mapping = full_mapping()
        mapping[(NAME, "A")] = FakeAnswer(NAME, "A", many)
        with fake_lookup(mapping):
            result = collect_native_dns("example.com")
        self.assertEqual(len(result.a.data), LIMITS.max_records_per_query)

        huge = [f"{'a' * 190}{index:03d}" for index in range(20)]
        mapping = full_mapping()
        mapping[(NAME, "TXT")] = FakeAnswer(NAME, "TXT", [
            f'"{value}"' for value in huge
        ])
        small = replace(LIMITS, max_records_per_query=20, max_response_chars=1000)
        with patch("core.enrichment.dns.LIMITS", small), fake_lookup(mapping):
            result = collect_native_dns("example.com")
        obs = next(item for item in result.observations
                   if item.name == NAME and item.record_type == "TXT")
        self.assertTrue(obs.truncated)
        self.assertLessEqual(sum(len(record.rdata) for record in obs.records), 1000)
        self.assertLessEqual(len(obs.records), 20)

    def test_query_timeout_is_clamped_and_concurrency_is_bounded(self):
        seen = []

        def resolve(name, rtype, lifetime=None):
            seen.append(lifetime)
            sleep(0.005)
            return full_mapping()[(name, rtype)]

        mapping = full_mapping()
        mapping.update({key: resolve for key in mapping})
        small = replace(LIMITS, max_concurrency=2)
        with patch("core.enrichment.dns.LIMITS", small), fake_lookup(mapping) as resolver:
            collect_native_dns("example.com", timeout=0.001)
        self.assertGreaterEqual(min(seen), LIMITS.min_query_timeout)
        self.assertLessEqual(max(seen), LIMITS.max_query_timeout)
        self.assertLessEqual(resolver.peak, 2)

    def test_query_count_and_runtime_budgets_stop_collection(self):
        mapping = full_mapping()
        tiny = replace(LIMITS, max_queries_per_candidate=3)
        with patch("core.enrichment.dns.LIMITS", tiny), fake_lookup(mapping) as resolver:
            result = collect_native_dns("example.com")
        self.assertLessEqual(result.queries_used, 3)
        self.assertLessEqual(len(resolver.calls), 3)
        self.assertTrue(any(item.status is LookupStatus.NOT_COLLECTED
                            for item in result.observations))

        expired = replace(LIMITS, total_runtime_seconds=0.001)

        def slow(name, rtype):
            sleep(0.01)
            return full_mapping()[(name, rtype)]

        mapping = {key: slow for key in full_mapping()}
        with patch("core.enrichment.dns.LIMITS", expired), fake_lookup(mapping):
            result = collect_native_dns("example.com")
        self.assertLess(result.runtime_seconds, 1.0)
        self.assertTrue(any(item.status is LookupStatus.NOT_COLLECTED
                            for item in result.observations))


class SafetyAndContradictionTests(unittest.TestCase):
    def test_answer_addresses_never_authorize_connections(self):
        mapping = full_mapping()
        mapping[(NAME, "A")] = FakeAnswer(NAME, "A", [
            "8.8.8.8", "10.0.0.1", "169.254.169.254", "100.64.0.1",
            "224.0.0.1", "127.0.0.1",
        ])
        mapping[(NAME, "AAAA")] = FakeAnswer(NAME, "AAAA", ["fd00::1"])
        with fake_lookup(mapping):
            result = collect_native_dns("example.com")
        classifications = {item.address: item.classification
                           for item in result.answer_addresses}
        self.assertEqual(classifications["8.8.8.8"], "public_unicast")
        self.assertEqual(classifications["10.0.0.1"], "private")
        self.assertEqual(classifications["169.254.169.254"], "metadata_endpoint")
        self.assertEqual(classifications["100.64.0.1"], "cgnat")
        self.assertEqual(classifications["224.0.0.1"], "multicast")
        self.assertEqual(classifications["fd00::1"], "private")
        self.assertEqual(classifications["127.0.0.1"], "loopback")
        self.assertTrue(all(not item.collection_target_allowed
                            for item in result.answer_addresses[1:]))
        self.assertTrue(all(item.connection_permission == "NOT_AUTHORIZED"
                            for item in result.answer_addresses))

    def test_loop_detection_and_contradiction_provenance(self):
        mapping = full_mapping()
        mapping[(NAME, "CNAME")] = FakeAnswer(
            NAME, "CNAME", ["a.example.net."], nameserver="192.0.2.53"
        )
        mapping[("a.example.net.", "CNAME")] = FakeAnswer(
            "a.example.net.", "CNAME", ["example.com."], nameserver="192.0.2.54"
        )
        with fake_lookup(mapping) as resolver:
            result = collect_native_dns("example.com")
        self.assertEqual(result.cname_chain, ("a.example.net.",))
        loops = [item for item in result.contradictions
                 if item.reason == "CNAME loop"]
        self.assertEqual(len(loops), 1)
        self.assertEqual(len(loops[0].observations), 2)
        self.assertEqual(len({item.resolver for item in loops[0].observations}), 2)
        self.assertTrue(all(item.checked_at for item in loops[0].observations))
        self.assertEqual(
            [(name, rtype) for name, rtype, _ in resolver.calls].count(
                ("example.com.", "CNAME")
            ), 1,
        )

    def test_conflicting_values_are_preserved_with_source_and_time(self):
        mapping = full_mapping()
        mapping[(NAME, "TXT")] = FakeAnswer(NAME, "TXT", [
            '"v=spf1 -all"', '"v=spf1 +all"'
        ])
        with fake_lookup(mapping):
            result = collect_native_dns("example.com")
        conflicts = [item for item in result.contradictions
                     if item.reason == "Conflicting SPF records"]
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(len(conflicts[0].observations[0].records), 2)
        self.assertTrue(all(item.resolver == "DNS resolver 192.0.2.53"
                            for item in conflicts[0].observations))
        self.assertTrue(all(item.checked_at and item.checked_at.endswith("+00:00")
                            for item in conflicts[0].observations))

    def test_name_helpers_reject_guessed_or_unsafe_names(self):
        self.assertEqual(wire_name("Example.COM."), "example.com.")
        self.assertEqual(policy_query_name("_dmarc", "example.com"),
                         "_dmarc.example.com.")
        for prefix in ("_dkim", "selector1._domainkey", "bad name", ""):
            with self.assertRaises(ValueError):
                policy_query_name(prefix, "example.com")
        self.assertFalse(dns_target_ok("127.0.0.1"))
        self.assertFalse(dns_target_ok("a" * 254 + ".com"))
        self.assertTrue(dns_target_ok("target.example.net."))


if __name__ == "__main__":
    unittest.main()
