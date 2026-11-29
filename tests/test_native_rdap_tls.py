"""DIE-07A: exact outcomes for native RDAP and TLS evidence collectors.

No live provider request is made. RDAP/CT transports are mocked and TLS uses a
loopback-only server with locally generated certificate material and an
explicit test override. No scoring, resolver wiring or production defaults are
changed by this module.
"""
from __future__ import annotations

import io
import os
import re
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from core.enrichment.certificates import (
    CertificateChannel,
    CertificateEvidence,
    HostnameOutcome,
    TlsStatus,
    ValidityState,
    canonicalize_sans,
    classify_validity,
    collect_live_certificate,
    hostname_matches_sans,
    lookup_certificates,
    normalize_fingerprint,
    reconcile_certificates,
)
from core.enrichment.models import LookupStatus
from core.enrichment.rdap import (
    RdapOutcome,
    _parse_date,
    compare_registration_dates,
    collect_domain_evidence,
    collect_network_evidence,
    lookup_rdap,
)


_CA_CERT = """-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUfCmiomwRnjh+N3vQ/EkI4LfvKLwwDQYJKoZIhvcNAQEL
BQAwJTEjMCEGA1UEAwwaUFJPVEVVUyBOYXRpdmUgVExTIFRlc3QgQ0EwHhcNMjYx
MTI5MDgzMDU0WhcNNDYxMTI0MDgzMDU0WjAlMSMwIQYDVQQDDBpQUk9URVVTIE5h
dGl2ZSBUTFMgVGVzdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
AMonUNaJ76hNeQwi6aX8mBAXuSMooKVKrkweXKypYKGk66dKTEz4k0D0Cwi6SOsy
m1Ob+gEjD9QGQN/pfUwVfX3DRbDP15Kycgl+G/OtjYDpAHMvLZaBcgXeqDJNQHJN
uwvxjiXxoOLzQSoErs4P/HAUe7mz0wYxwxBleMI82nJ61XoDmshCGTEYJnIBG0sM
Xl/gal1i9uJfeVj1RIXzV0fjItBlm0OsyTt0yRJ9sZLQHlR7Cfpzx0sSIPgQTNLY
7/5t5TgfkIglCFR725zW9wjmVz5rVLrtdbgsx7yd7EUqDmer6Gq4LpcagWOj7H3Q
oLsu5Cpy5356b3uZPq8sYOcCAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFEe4Ar3chlCc73pqwz4xQIQvfMugMA0GCSqG
SIb3DQEBCwUAA4IBAQCv+ggtqXFGNDldCIUv2jtxPDswU7UQ6v33xsoevqv2A/09
IPH/RT04y8cZnuy1mX03DPHn2fMn1aPy36t2+b2kzd+699HDRJMtjJMzYSNUefPC
cXpGqAM4VWs9XVmLrXK2pVnqDIHWMXRNAuCrVa7YNHK3MJmyFU3+XngOkEF8EavF
jJ61ViF1ECKaig5J/v7nCgwps3yGbrS1Wvg4BlFfuzTrNmSM38W2zxqYIC8Z+0ef
4CgnDSZqJzogsO0XA0cXb4L6ScQnKqPhvbzLEc/1S6BY52hqoSbnf7iE+zKuISdP
SiEH3RuFfpLUq0O/CCALF1m+hgCyCsyLG1oc1Lct
-----END CERTIFICATE-----
"""

_SERVER_CHAIN = """-----BEGIN CERTIFICATE-----
MIIDGjCCAgKgAwIBAgIUfCmiomwRnjh+N3vQ/EkI4LfvKLwwDQYJKoZIhvcNAQEL
BQAwJTEjMCEGA1UEAwwaUFJPVEVVUyBOYXRpdmUgVExTIFRlc3QgQ0EwHhcNMjYx
MTI5MDgzMDU0WhcNNDYxMTI0MDgzMDU0WjAlMSMwIQYDVQQDDBpQUk9URVVTIE5h
dGl2ZSBUTFMgVGVzdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
AMonUNaJ76hNeQwi6aX8mBAXuSMooKVKrkweXKypYKGk66dKTEz4k0D0Cwi6SOsy
m1Ob+gEjD9QGQN/pfUwVfX3DRbDP15Kycgl+G/OtjYDpAHMvLZaBcgXeqDJNQHJN
uwvxjiXxoOLzQSoErs4P/HAUe7mz0wYxwxBleMI82nJ61XoDmshCGTEYJnIBG0sM
Xl/gal1i9uJfeVj1RIXzV0fjItBlm0OsyTt0yRJ9sZLQHlR7Cfpzx0sSIPgQTNLY
7/5t5TgfkIglCFR725zW9wjmVz5rVLrtdbgsx7yd7EUqDmer6Gq4LpcagWOj7H3Q
oLsu5Cpy5356b3uZPq8sYOcCAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFEe4Ar3chlCc73pqwz4xQIQvfMugMA0GCSqG
SIb3DQEBCwUAA4IBAQCv+ggtqXFGNDldCIUv2jtxPDswU7UQ6v33xsoevqv2A/09
IPH/RT04y8cZnuy1mX03DPHn2fMn1aPy36t2+b2kzd+699HDRJMtjJMzYSNUefPC
cXpGqAM4VWs9XVmLrXK2pVnqDIHWMXRNAuCrVa7YNHK3MJmyFU3+XngOkEF8EavF
jJ61ViF1ECKaig5J/v7nCgwps3yGbrS1Wvg4BlFfuzTrNmSM38W2zxqYIC8Z+0ef
4CgnDSZqJzogsO0XA0cXb4L6ScQnKqPhvbzLEc/1S6BY52hqoSbnf7iE+zKuISdP
SiEH3RuFfpLUq0O/CCALF1m+hgCyCsyLG1oc1Lct
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDpzCCAo+gAwIBAgIUWWr/V14Fml7IiWjA0VP7NiFZHoQwDQYJKoZIhvcNAQEL
BQAwJTEjMCEGA1UEAwwaUFJPVEVVUyBOYXRpdmUgVExTIFRlc3QgQ0EwHhcNMjYx
MTI5MDgzMDU0WhcNNDYxMTI0MDgzMDU0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3Qw
ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDfrWVqInt0bueoQ/zT8eUQ
PvSsTJPmTSANgEOjvl25SkIhEUMen9H3eCBSaLLLTxaRRMuwPr/Ssv8zEi92srds
60Ydhz7/3y20l/UtUbMx2C8YF244lSV1UpDU/XZKTC+VGxlh76XOIdU6O38QYgM1
4uo4KGN7hpIXYXE/MUj/Km5hmA59HKhzxlW3+AjzmbMATTSAsjvZEBEPk2Sa0c3K
F+Fsf4FSDqv8bsPl0HgAgolKr6yRYSH50zxFAAgXL88CpvZe348S+OPD05oovoHg
8fEXqYqTX4kCk0qPFwKhKS351TrK1yOqmOJkHLPIZH/ooy4fQXRTEQ+QCOQ9tw1/
AgMBAAGjgd8wgdwwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAww
CgYIKwYBBQUHAwEwagYDVR0RBGMwYYIJbG9jYWxob3N0gglMT0NBTEhPU1SCD3d3
dy5leGFtcGxlLmNvbYIQV1dXLkVYQU1QTEUuQ09NLoINKi5leGFtcGxlLmNvbYIR
eG4tLXB5cGFsLTR2ZS5jb22HBH8AAAEwHQYDVR0OBBYEFHAXEoFmuCPkPILivsrD
CpEWTGiZMB8GA1UdIwQYMBaAFEe4Ar3chlCc73pqwz4xQIQvfMugMA0GCSqGSIb3
DQEBCwUAA4IBAQBI/DLDgCx7EpukAdAvTbvmyqZSozqO2IZRJocFXu053Uv67EZZ
3K+RXnC6nEQsUgvMxQCi3ZB/IghSJk4/ZTqKcXYls60Wsi6uazg61u2EhqIz/JHp
3H5dk4WQDLDWvyYSeB5J3SEDq4faN998cmAzFt2TtsijHVwusgCQodWEAmuduIfb
2VaqWDbeiYxYlZMdB0zL5JvWNiqXuxNVYq+Vfg+RuRkHqlu2AqAqUhci8aj0KMId
77jThoPiSfjVtkJ6oBrIRSl48bC9JszzcruNxxcTYio/2W6I/uqiJF0mZpgVx/xN
nwch4XzrJdfBOfrqG8DzwTLpQUoTJxZeFuIP
-----END CERTIFICATE-----
"""

_SERVER_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDfrWVqInt0bueo
Q/zT8eUQPvSsTJPmTSANgEOjvl25SkIhEUMen9H3eCBSaLLLTxaRRMuwPr/Ssv8z
Ei92srds60Ydhz7/3y20l/UtUbMx2C8YF244lSV1UpDU/XZKTC+VGxlh76XOIdU6
O38QYgM14uo4KGN7hpIXYXE/MUj/Km5hmA59HKhzxlW3+AjzmbMATTSAsjvZEBEP
k2Sa0c3KF+Fsf4FSDqv8bsPl0HgAgolKr6yRYSH50zxFAAgXL88CpvZe348S+OPD
05oovoHg8fEXqYqTX4kCk0qPFwKhKS351TrK1yOqmOJkHLPIZH/ooy4fQXRTEQ+Q
COQ9tw1/AgMBAAECggEAEQKmy8ODj/8/LtS8zYF/4hRnlxLbzI/g+CXg/vrjNcwn
60vcxt9woFlKW/oKXtvM449Pzj93ZxalwcSIR4af3HCoDGbUq7DVUP6dbqzf69J9
AmAFydfN2XZF/WypKk1Q8Q32iDQpb9uy05LivuQ1SkvPdCXeKu64/X4zlpKw8nar
MgeX0h/p5BFlRZU5t7p+vViPY+ltb/TmBotQQPFdo6yfpk1cR+OQXLzFlSvywPpN
nnPYyq4vTcbnyijeLbJOp4DhzG3HGeD7DW82Pt4FJCr959fTWFOuy064QHXx+lYe
39xj9RRKQv7oWNIzqrLwLlmy0lXwsHFIJ6aiCA0mAQKBgQD4m5+hPPaJFSS2x8RF
K1hfvbSGZyieS1dI08z18NZrLCpSiigp1Ic7zG9+AdfhHkB3a7quy01rwtuyOpQZ
yZBh7FZ19tFWJbYitCqTjs3JwUj0G1pvda3ywWeK2HLvfF3t52a+4KRlDaNCwmFD
0pWv2UbRg4vKH5891ypTmvh/3wKBgQDmVAD1/zztccaIzSVrLltKo5u5YCxEuZHZ
UKm64CO6SzfDVLqmhvzybpp6zHhjRDT+G7J2P1l3JCgm9Jv9lK+jpVYwAVk9DbgF
w++Dnj3D7YWLBDuhEQFZfbP9ZIzwM5Tyg0P2s/Hal465H1dawHXoPOA0itKvNwqm
HgRIYdymYQKBgQDgt5LwJPHX8WOxUBsqRsboK8sNHhwKEaIBM2n1+U9nqpFK8JTj
Urc2p1E0PihL1ZOCHr+tFhmSSZ1amjaapKa8zOtOT97jFs1uyxodLRz4vJzcAgmZ
7G5ims2kJIinzuv8iolGCjqvGUe0pY1Tx/sD68tmwJhQCIthU6dv0QnEUwKBgFkE
pG5u3Cxk6bdbmhenje719qyZp+JT2jOkQkUQdZ59jaq3p3/O8hn8d0X4mpq69MQ1
Di83YqtyVPZhWZyTB6L2tq3NB6FaGQJZbMtwsCx2M0O8OhORD/V3aMYJQ5NeTDXC
V9UUTOgP5UBVBZz0f11nkbuc37qKSlpThZI4CGBhAoGADG+knAVYIqaB6mym+c0p
fyygm2UGNP9uHKuuBWVnhLt2Krw8x8EF22GOim7Y6ulA+9+rh9XAj6eVPY7n34zR
Uc5Fa36c98vzI8M1l/yqE8WcjrzQXvdDslTRkRPk6orfVE45JynKdK7ASg6ULmTZ
kNwX7GQ0EfVe/5w1Bs9YUIo=
-----END PRIVATE KEY-----
"""


class _TlsHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            self.request.recv(1)
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass


class _TlsServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, certfile: str, keyfile: str) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self.tls_context = context
        super().__init__(("127.0.0.1", 0), _TlsHandler)

    def get_request(self):
        raw, address = super().get_request()
        try:
            return self.tls_context.wrap_socket(raw, server_side=True), address
        except (OSError, ssl.SSLError):
            raw.close()
            raise


class RdapEvidenceTests(unittest.TestCase):
    @staticmethod
    def _payload() -> dict:
        return {
            "objectClassName": "domain",
            "ldhName": "EXAMPLE.COM",
            "events": [
                {"eventAction": "registration", "eventDate": "2019-12-31T19:00:00-05:00"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00.123456Z"},
                {"eventAction": "last changed", "eventDate": "2026-01-02T03:04:05Z"},
                {"eventAction": "transfer", "eventDate": "2024-05-06T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "handle": "REG-123",
                    "publicIds": [{"type": "IANA Registrar ID", "identifier": "1234"}],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
                },
                {
                    "roles": ["registrant", "admin"],
                    "vcardArray": ["vcard", [
                        ["fn", {}, "text", "Alice Smith"],
                        ["email", {}, "text", "alice@example.net"],
                    ]],
                },
            ],
            "status": ["client transfer prohibited", "active"],
            "nameservers": [
                {"ldhName": "NS1.EXAMPLE.COM."},
                {"ldhName": "ns2.example.com"},
            ],
            "dnssec": [8, 13],
            "secureDNS": {
                "zoneSigned": True, "delegationSigned": True, "maxSigLife": 86400,
                "keyData": [{"algorithm": 8}],
            },
            "redacted": [{"name": "registrant contact", "type": "object truncate"}],
        }

    @patch("core.enrichment.rdap.fetch_json")
    def test_full_domain_evidence_and_no_registrant_data(self, fetch) -> None:
        fetch.return_value = (self._payload(), "https://registry.example/domain/example.com")
        result = lookup_rdap("example.com", timeout=2)
        attempt = collect_domain_evidence("example.com", timeout=2)
        data = attempt.data

        self.assertEqual(result.status, LookupStatus.FOUND)
        self.assertEqual(result.source, "registry.example")
        self.assertEqual(attempt.outcome, RdapOutcome.REDACTED_FIELD)
        self.assertEqual(data.registration_date, "2019-12-31T19:00:00-05:00")
        self.assertEqual(data.registration.normalized, "2020-01-01T00:00:00+00:00")
        self.assertFalse(data.registration.date_only)
        self.assertEqual(data.expiration_date, "2030-01-01T00:00:00.123456Z")
        self.assertEqual(data.expiration.normalized, "2030-01-01T00:00:00.123456+00:00")
        self.assertEqual(data.last_changed.raw, "2026-01-02T03:04:05Z")
        self.assertEqual(
            tuple(event.action for event in data.events),
            ("registration", "expiration", "last changed", "transfer"),
        )
        self.assertEqual(data.registrar, "Example Registrar")
        self.assertEqual(data.registrar_handle, "REG-123")
        self.assertEqual(data.registrar_iana_id, "1234")
        self.assertEqual(data.domain_statuses, ("client transfer prohibited", "active"))
        self.assertEqual(data.nameservers, ("ns1.example.com", "ns2.example.com"))
        self.assertEqual(data.dnssec_algorithms, (8, 13))
        self.assertEqual(data.secure_dns.key_algorithms, (8,))
        self.assertTrue(data.secure_dns.zone_signed)
        self.assertEqual(data.redactions[0].name, "registrant contact")
        self.assertEqual(data.source_registry, "registry.example")
        self.assertEqual(data.collected_at, attempt.checked_at)
        self.assertTrue(attempt.checked_at.endswith("+00:00"))
        self.assertEqual(data.missing_fields, ())
        blob = repr(data)
        self.assertNotIn("Alice", blob)
        self.assertNotIn("alice@example.net", blob)

    @patch("core.enrichment.rdap.fetch_json")
    def test_failure_classes_are_distinct_from_nonexistence(self, fetch) -> None:
        url = "https://rdap.org/domain/example.com"
        cases = [
            (HTTPError(url, 404, "Not found", {}, None), RdapOutcome.BOOTSTRAP_UNAVAILABLE,
             LookupStatus.SOURCE_UNAVAILABLE),
            (HTTPError("https://registry.example/domain/example.com", 404, "Not found", {}, None),
             RdapOutcome.AUTHORITATIVE_NOT_FOUND, LookupStatus.NO_RECORDS),
            (HTTPError(url, 404, "Not found", {}, io.BytesIO(b"unsupported tld")),
             RdapOutcome.UNSUPPORTED_TLD, LookupStatus.SOURCE_UNAVAILABLE),
            (HTTPError(url, 429, "Slow down", {}, None), RdapOutcome.RATE_LIMITED,
             LookupStatus.SOURCE_UNAVAILABLE),
            (HTTPError(url, 403, "Forbidden", {}, None), RdapOutcome.ACCESS_RESTRICTED,
             LookupStatus.SOURCE_UNAVAILABLE),
            (HTTPError(url, 503, "Down", {}, None), RdapOutcome.OUTAGE,
             LookupStatus.SOURCE_UNAVAILABLE),
            (TimeoutError("timed out"), RdapOutcome.TIMEOUT, LookupStatus.LOOKUP_FAILED),
            (ValueError("bad JSON"), RdapOutcome.MALFORMED_RESPONSE, LookupStatus.LOOKUP_FAILED),
        ]
        for error, outcome, status in cases:
            with self.subTest(error=error):
                fetch.side_effect = error
                attempt = collect_domain_evidence("example.com")
                self.assertEqual(attempt.outcome, outcome)
                self.assertEqual(attempt.as_lookup_result().status, status)
                self.assertIsNone(attempt.data)
                if outcome is RdapOutcome.RATE_LIMITED:
                    self.assertEqual(attempt.http_status, 429)

    @patch("core.enrichment.rdap.fetch_json")
    def test_missing_and_redacted_fields_are_observed_not_inferred(self, fetch) -> None:
        payload = self._payload()
        payload["entities"][0]["vcardArray"] = ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]
        fetch.return_value = (payload, "https://registry.example/domain/example.com")
        redacted = collect_domain_evidence("example.com")
        self.assertEqual(redacted.outcome, RdapOutcome.REDACTED_FIELD)
        self.assertEqual(redacted.data.redacted_fields, ("registrar.name",))
        self.assertIsNone(redacted.data.registrar)

        minimal = {"objectClassName": "domain", "ldhName": "example.com", "events": []}
        fetch.return_value = (minimal, "https://registry.example/domain/example.com")
        missing = collect_domain_evidence("example.com")
        self.assertEqual(missing.outcome, RdapOutcome.MISSING_FIELD)
        self.assertIn("registration_date", missing.data.missing_fields)
        self.assertIn("nameservers", missing.data.missing_fields)
        self.assertEqual(missing.status, LookupStatus.FOUND)

    def test_one_day_date_differences_are_not_reconciled(self) -> None:
        rdap = _parse_date("2020-01-01T00:00:00Z")
        same = compare_registration_dates(rdap, "2019-12-31T19:00:00-05:00")
        self.assertEqual(same.classification, "identical")
        self.assertEqual(same.observations[0][1], "2020-01-01T00:00:00Z")
        self.assertEqual(same.observations[1][1], "2019-12-31T19:00:00-05:00")

        date_only = compare_registration_dates(rdap, "2019-12-31")
        self.assertEqual(date_only.classification, "date_only_precision")
        self.assertTrue(date_only.delta_seconds)

        conflict = compare_registration_dates(rdap, "2021-06-01T00:00:00Z", other_source="WhoisJSON")
        self.assertEqual(conflict.classification, "contradictory")
        self.assertFalse(conflict.resolved)
        self.assertEqual(len(conflict.observations), 2)

    @patch("core.enrichment.rdap.fetch_json")
    def test_ip_rdap_projects_only_supplied_values(self, fetch) -> None:
        address = ip_address("2606:4700:4700::1111")
        fetch.return_value = ({
            "objectClassName": "ip network", "name": "CLOUDFLARE-NET",
            "handle": "NET6-EXAMPLE", "startAddress": "2606:4700::",
            "endAddress": "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff", "country": "US",
            "redacted": [{"name": "abuse contact"}],
        }, "https://rir.example/rdap/ip/2606:4700:4700::1111")
        attempt = collect_network_evidence(address)
        self.assertEqual(attempt.status, LookupStatus.FOUND)
        self.assertEqual(attempt.data.name, "CLOUDFLARE-NET")
        self.assertEqual(attempt.data.handle, "NET6-EXAMPLE")
        self.assertEqual(attempt.data.start_address, "2606:4700::")
        self.assertEqual(attempt.data.end_address, "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff")
        self.assertEqual(attempt.data.country_code, "US")
        self.assertEqual(attempt.data.source_registry, "rir.example")
        self.assertEqual(attempt.data.redactions[0].name, "abuse contact")
        self.assertIsNone(attempt.data.asn)


class CertificateEvidenceTests(unittest.TestCase):
    @patch("core.enrichment.certificates.fetch_json")
    def test_cached_ct_observation_is_not_a_live_certificate(self, fetch) -> None:
        fetch.return_value = ([{
            "id": "12345",
            "name_value": "EXAMPLE.COM\nexample.com.\nwww.example.com\nWWW.EXAMPLE.COM\n*.example.com\nXN--PYPAL-4VE.COM",
            "issuer_name": "Example Issuer",
            "entry_timestamp": "2025-08-01T01:02:03",
            "not_before": "2025-08-01T00:00:00",
            "not_after": "2025-09-01T00:00:00",
        }], "https://crt.sh/?q=example.com&output=json")
        result = lookup_certificates("Example.com.", timeout=2)
        self.assertEqual(result.status, LookupStatus.FOUND)
        self.assertEqual(result.source, "crt.sh")
        record = result.data[0]
        self.assertEqual(record.channel, CertificateChannel.PROVIDER_CACHED_CT)
        self.assertEqual(
            record.names,
            ("*.example.com", "example.com", "www.example.com", "xn--pypal-4ve.com"),
        )
        self.assertEqual(record.ct_record_id, "12345")
        self.assertIsNone(record.fingerprint_sha256)
        self.assertIsNone(record.verification)
        self.assertIsNone(record.collected_at)
        self.assertEqual(result.checked_at.endswith("+00:00"), True)

    def test_canonicalization_fingerprints_and_reconciliation(self) -> None:
        self.assertEqual(
            canonicalize_sans(["WWW.Example.COM.", "www.example.com", "*.EXAMPLE.com", "pаypal.com"]),
            ("*.example.com", "www.example.com", "xn--pypal-4ve.com"),
        )
        self.assertTrue(hostname_matches_sans("a.example.com", ("*.example.com",)))
        self.assertFalse(hostname_matches_sans("example.com", ("*.example.com",)))
        self.assertTrue(hostname_matches_sans("127.0.0.1", (), ("127.0.0.1",)))
        fingerprint = "a" * 64
        self.assertEqual(normalize_fingerprint(f"SHA256:{':'.join(['AA'] * 32)}"), fingerprint)
        self.assertIsNone(normalize_fingerprint("not-a-fingerprint"))

        names = ("www.example.com", "example.com", "*.example.com")
        first = CertificateEvidence(names=names, fingerprint_sha256=fingerprint)
        second = CertificateEvidence(
            names=tuple(reversed(names)),
            fingerprint_sha256=":".join(["aa"] * 32),
        )
        consistent = reconcile_certificates([first, second])
        self.assertTrue(consistent.consistent)
        self.assertEqual(consistent.canonical_sans[fingerprint], canonicalize_sans(names))
        self.assertEqual(consistent.conflicts, ())
        self.assertEqual(consistent.incomplete, 0)

        different = CertificateEvidence(names=("other.example",), fingerprint_sha256=fingerprint)
        conflicted = reconcile_certificates([first, different, CertificateEvidence(names=("x.example",))])
        self.assertFalse(conflicted.consistent)
        self.assertEqual(conflicted.conflicts[0].fingerprint, fingerprint)
        self.assertEqual(conflicted.incomplete, 1)

    def test_validity_classification_has_exact_states(self) -> None:
        now = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.assertEqual(
            classify_validity("2020-01-01T00:00:00Z", "2025-01-01T00:00:00Z", now=now),
            ValidityState.EXPIRED,
        )
        self.assertEqual(
            classify_validity("2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z", now=now),
            ValidityState.NOT_YET_VALID,
        )
        self.assertEqual(
            classify_validity("2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z", now=now),
            ValidityState.VALID,
        )
        self.assertEqual(classify_validity(None, None, now=now), ValidityState.UNKNOWN)


class LocalTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temp = tempfile.TemporaryDirectory()
        root = Path(cls._temp.name)
        cls._ca = root / "ca.crt"
        cls._chain = root / "server-chain.crt"
        cls._key = root / "server.key"
        cls._ca.write_text(_CA_CERT, encoding="ascii")
        # load_cert_chain expects the leaf first, then the supplied issuer.
        blocks = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", _SERVER_CHAIN, re.S
        )
        cls._chain.write_text("\n".join(reversed(blocks)) + "\n", encoding="ascii")
        cls._key.write_text(_SERVER_KEY, encoding="ascii")
        cls._server = _TlsServer(str(cls._chain), str(cls._key))
        cls._thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        cls._thread.start()
        cls._port = cls._server.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._server.shutdown()
        cls._server.server_close()
        cls._thread.join(timeout=5)
        cls._temp.cleanup()

    def _collect(self, **kwargs):
        return collect_live_certificate(
            "127.0.0.1", port=self._port, server_hostname="localhost",
            allow_private_target=True, **kwargs,
        )

    def test_verified_local_server_records_only_supplied_evidence(self) -> None:
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(self._ca)}):
            first = self._collect()
            second = self._collect()
        self.assertEqual(first.status, TlsStatus.FOUND)
        self.assertEqual(first.data.verification.value, "verified")
        self.assertEqual(first.data.hostname_verification, HostnameOutcome.VERIFIED)
        self.assertIn("commonName=localhost", first.data.subject)
        self.assertIn("PROTEUS", first.data.issuer)
        self.assertTrue(first.data.serial_number)
        self.assertEqual(len(first.data.fingerprint_sha256), 64)
        self.assertEqual(first.data.fingerprint_sha256, second.data.fingerprint_sha256)
        self.assertEqual(first.data.names, second.data.names)
        self.assertEqual(
            first.data.names,
            ("*.example.com", "localhost", "www.example.com", "xn--pypal-4ve.com"),
        )
        self.assertTrue(first.data.tls_version.startswith("TLSv1"))
        self.assertTrue(first.data.cipher)
        self.assertEqual(len(first.data.chain), 1)
        self.assertIsNone(first.data.logged_at)
        self.assertTrue(first.data.collected_at.endswith("+00:00"))
        self.assertIn("not a verdict about legitimacy", first.detail)
        self.assertEqual(first.as_lookup_result().status, LookupStatus.FOUND)
        self.assertTrue(reconcile_certificates([first.data, second.data]).consistent)

    def test_untrusted_issuer_and_hostname_mismatch_are_separate(self) -> None:
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(Path(self._temp.name) / "no-ca.pem")}):
            missing_ca = self._collect()
        self.assertEqual(missing_ca.status, TlsStatus.UNTRUSTED_ISSUER)
        self.assertEqual(missing_ca.data.verification.value, "untrusted")
        self.assertEqual(missing_ca.data.hostname_verification, HostnameOutcome.NOT_PERFORMED)
        self.assertTrue(missing_ca.data.san_hostname_match)
        self.assertEqual(missing_ca.as_lookup_result().status, LookupStatus.FOUND)

        with patch.dict(os.environ, {"SSL_CERT_FILE": str(self._ca)}):
            mismatched = collect_live_certificate(
                "127.0.0.1", port=self._port, server_hostname="wrong.example",
                allow_private_target=True,
            )
        self.assertEqual(mismatched.status, TlsStatus.HOSTNAME_MISMATCH)
        self.assertEqual(mismatched.data.hostname_verification, HostnameOutcome.MISMATCH)
        self.assertIsNotNone(mismatched.data.fingerprint_sha256)

    def test_expired_and_not_yet_valid_are_distinct_from_handshake_failure(self) -> None:
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(self._ca)}):
            expired = self._collect(now=datetime(2047, 1, 1, tzinfo=timezone.utc))
            future = self._collect(now=datetime(2020, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(expired.status, TlsStatus.EXPIRED)
        self.assertEqual(expired.data.verification.value, "expired")
        self.assertEqual(future.status, TlsStatus.NOT_YET_VALID)
        self.assertEqual(future.data.verification.value, "not_yet_valid")
        self.assertEqual(expired.as_lookup_result().status, LookupStatus.FOUND)

    def test_private_destinations_require_explicit_local_override(self) -> None:
        blocked = collect_live_certificate(
            "127.0.0.1", port=self._port, server_hostname="localhost"
        )
        self.assertEqual(blocked.status, TlsStatus.POLICY_BLOCKED)
        self.assertIn("SSRF policy", blocked.detail)
        self.assertIsNone(blocked.data)
        self.assertEqual(blocked.as_lookup_result().status, LookupStatus.SOURCE_UNAVAILABLE)
        self.assertEqual(
            collect_live_certificate("10.0.0.1", port=443).status, TlsStatus.POLICY_BLOCKED
        )

    @patch("core.enrichment.certificates._handshake")
    def test_no_certificate_timeout_and_handshake_failure(self, handshake) -> None:
        empty = MagicMock()
        empty.getpeercert.side_effect = lambda binary_form=False: b"" if binary_form else {}
        handshake.return_value = empty
        self.assertEqual(self._collect().status, TlsStatus.NO_CERTIFICATE)

        handshake.side_effect = TimeoutError("timed out")
        timed_out = self._collect()
        self.assertEqual(timed_out.status, TlsStatus.TIMEOUT)
        self.assertEqual(timed_out.as_lookup_result().status, LookupStatus.LOOKUP_FAILED)
        self.assertIsNone(timed_out.data)

        handshake.side_effect = ssl.SSLError("protocol mismatch")
        failed = self._collect()
        self.assertEqual(failed.status, TlsStatus.HANDSHAKE_FAILED)
        self.assertNotEqual(failed.as_lookup_result().status, LookupStatus.NO_RECORDS)


if __name__ == "__main__":
    unittest.main()
