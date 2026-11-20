"""Regression tests for lookup reuse and provider retry delays."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from dns.exception import Timeout

from core.enrichment.cache import EnrichmentCache
from core.enrichment.certificates import lookup_certificates
from core.enrichment.dns import lookup_dns
from core.enrichment.http import lookup_error
from core.enrichment.models import LookupResult, LookupStatus
from core.enrichment.rdap import lookup_rdap


CHECKED_AT = "2026-11-20T10:00:00+00:00"


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.cache = EnrichmentCache(
            max_entries=2, found_ttl=10, empty_ttl=3,
            default_retry_delay=6, clock=lambda: self.now,
        )
        self.found = LookupResult(LookupStatus.FOUND, ("record",), "Source", CHECKED_AT)
        self.empty = LookupResult(LookupStatus.NO_RECORDS, source="Source", checked_at=CHECKED_AT)

    def test_positive_and_negative_results_expire_at_different_times(self):
        found = Mock(return_value=self.found)
        empty = Mock(return_value=self.empty)
        self.cache.lookup("dns", "A", "example.com", found)
        self.cache.lookup("dns", "AAAA", "example.com", empty)
        self.now = 2
        self.assertIs(self.cache.lookup("dns", "AAAA", "example.com", empty), self.empty)
        empty.assert_called_once()
        self.now = 3
        self.cache.lookup("dns", "AAAA", "example.com", empty)
        self.assertEqual(empty.call_count, 2)
        self.now = 9
        self.assertIs(self.cache.lookup("dns", "A", "example.com", found), self.found)
        found.assert_called_once()
        self.now = 10
        self.cache.lookup("dns", "A", "example.com", found)
        self.assertEqual(found.call_count, 2)

    def test_capacity_evicts_the_least_recently_used_entry(self):
        fetch = Mock(return_value=self.found)
        for host in ("one.example", "two.example", "one.example", "three.example", "one.example"):
            self.cache.lookup("dns", "A", host, fetch)
        self.assertEqual(fetch.call_count, 3)
        self.cache.lookup("dns", "A", "two.example", fetch)
        self.assertEqual(fetch.call_count, 4)

    def test_temporary_failures_can_be_retried(self):
        failed = LookupResult(LookupStatus.LOOKUP_FAILED, source="Source", checked_at=CHECKED_AT)
        fetch = Mock(side_effect=[failed, self.found])
        self.assertIs(self.cache.lookup("dns", "A", "example.com", fetch), failed)
        self.assertIs(self.cache.lookup("dns", "A", "example.com", fetch), self.found)

    def test_rate_limit_is_shared_across_queries_and_preserves_cached_data(self):
        fetch = Mock(return_value=self.found)
        self.cache.lookup("rdap", "domain", "cached.example", fetch)
        limited = LookupResult(
            LookupStatus.SOURCE_UNAVAILABLE, source="Registry", checked_at=CHECKED_AT,
            http_status=429, retry_after_seconds=4,
        )
        self.cache.lookup("rdap", "domain", "limited.example", Mock(return_value=limited))
        self.now = 1.25
        skipped = self.cache.lookup("rdap", "ip", "192.0.2.8", fetch)
        self.assertEqual(skipped.status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertEqual(skipped.source, "Registry")
        self.assertEqual(skipped.retry_after_seconds, 3)
        self.assertIsNone(skipped.checked_at)
        self.assertIs(self.cache.lookup("rdap", "domain", "cached.example", fetch), self.found)
        fetch.assert_called_once()

        self.assertIs(self.cache.lookup("dns", "PTR", "192.0.2.8", fetch), self.found)
        self.now = 4
        self.assertIs(self.cache.lookup("rdap", "ip", "192.0.2.8", fetch), self.found)
        self.assertEqual(fetch.call_count, 3)

    def test_simultaneous_requests_for_one_key_share_a_result(self):
        started = Event()
        release = Event()

        def fetch():
            started.set()
            self.assertTrue(release.wait(5))
            return self.found

        operation = Mock(side_effect=fetch)
        with ThreadPoolExecutor(2) as workers:
            one = workers.submit(self.cache.lookup, "dns", "A", "example.com", operation)
            self.assertTrue(started.wait(5))
            two = workers.submit(self.cache.lookup, "dns", "A", "example.com", operation)
            release.set()
            self.assertIs(one.result(5), self.found)
            self.assertIs(two.result(5), self.found)
        operation.assert_called_once()


class CollectorCacheTests(unittest.TestCase):
    @patch("core.enrichment.rdap.fetch_json")
    def test_rdap_429_uses_default_delay_when_header_missing(self, fetch):
        now = Mock(return_value=0.0)
        cache = EnrichmentCache(clock=now, default_retry_delay=6)
        url = "https://rdap.org/domain/example.com"
        fetch.side_effect = HTTPError(url, 429, "Too many requests", {}, None)
        first = lookup_rdap("example.com", cache=cache)
        self.assertEqual(first.http_status, 429)
        self.assertIsNotNone(first.checked_at)
        blocked = lookup_rdap("another.example", cache=cache)
        self.assertEqual(blocked.retry_after_seconds, 6)
        self.assertIsNone(blocked.checked_at)
        fetch.assert_called_once()

        now.return_value = 6
        fetch.side_effect = None
        fetch.return_value = {"objectClassName": "domain", "ldhName": "example.com"}, url
        self.assertEqual(lookup_rdap("Example.COM.", cache=cache).status, LookupStatus.FOUND)
        self.assertEqual(fetch.call_count, 2)
        lookup_rdap("example.com", cache=cache)
        self.assertEqual(fetch.call_count, 2)

    @patch("core.enrichment.dns.Resolver")
    def test_partial_dns_responses_cache_by_record_type(self, resolver):
        answer = Mock(nameserver="192.0.2.53")
        answer.__iter__ = Mock(return_value=iter(()))
        resolve = resolver.return_value.resolve
        resolve.side_effect = [answer, Timeout(), answer, answer, answer, answer, answer]
        cache = EnrichmentCache()
        first = lookup_dns("Example.COM.", cache=cache)
        second = lookup_dns("example.com", cache=cache)
        self.assertEqual(first.aaaa.status, LookupStatus.LOOKUP_FAILED)
        self.assertEqual(second.aaaa.status, LookupStatus.NO_RECORDS)
        self.assertIs(first.a, second.a)
        self.assertEqual(resolve.call_count, 7)
        self.assertEqual(resolve.call_args.args[:2], ("example.com.", "AAAA"))

    @patch("core.enrichment.certificates.fetch_json")
    def test_http_503_retry_hint_delays_certificate_requests(self, fetch):
        cache = EnrichmentCache(clock=lambda: 0.0)
        fetch.side_effect = HTTPError(
            "https://crt.sh/", 503, "Service Unavailable", {"Retry-After": "8"}, None
        )
        first = lookup_certificates("example.com", cache=cache)
        self.assertEqual(first.retry_after_seconds, 8)
        self.assertIsNotNone(first.checked_at)
        skipped = lookup_certificates("another.example", cache=cache)
        self.assertEqual(skipped.http_status, 503)
        self.assertIsNone(skipped.checked_at)
        fetch.assert_called_once()

    @patch("core.enrichment.http.checked_now", return_value=CHECKED_AT)
    def test_http_retry_after_accepts_dates_and_ignores_invalid_values(self, _):
        for header, expected in [
            ("Fri, 20 Nov 2026 10:00:12 GMT", 12),
            ("Fri, 20 Nov 2026 09:59:00 GMT", 0),
            ("0", 0),
            ("invalid", None),
        ]:
            with self.subTest(header=header):
                error = HTTPError("https://example.com/", 429, "", {"Retry-After": header}, None)
                result = lookup_error(error, "Source", CHECKED_AT)
                self.assertEqual(result.retry_after_seconds, expected)
