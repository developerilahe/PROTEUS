"""Offline policy, transport, and mounted API tests for Mail Shield."""

import asyncio
import base64
from types import SimpleNamespace
from unittest.mock import Mock, patch

import h11
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from auth.deps import get_auth_settings, get_current_session
from auth.tokens import hash_token
from core.enrichment.models import LookupStatus
from core.mail_security.audit import audit_domain
from core.mail_security.models import AssessmentStatus, CheckType, MailEvidence
from core.mail_security.mta_sts import _read_policy, assess_mta_sts
from core.mail_security.policies import assess_dkim, assess_dmarc, assess_mx, assess_tls_rpt
from core.mail_security.routes import MAIL_AUDIT_PATH

DOMAIN = "example.com"
POLICY = b"version: STSv1\r\nmode: enforce\r\nmx: *.example.com\r\nmax_age: 3600\r\n"


def evidence(name, record_type, *records, status=None):
    return MailEvidence(
        name, record_type, status or (LookupStatus.FOUND if records else LookupStatus.NO_RECORDS),
        records,
    )


@pytest.mark.parametrize(("record", "code"), [
    ("v=DKIM1; p=", "DKIM_REVOKED"),
    ("v=DKIM1; k=ed25519; p=AAAA", "DKIM_MALFORMED"),
    ("v=DKIM1; p=YWJj", "DKIM_MALFORMED"),
    ("v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(range(32))).decode(), "DKIM_VALID"),
    ("v=DKIM1; p=AAAA; p=AAAA", "DKIM_MALFORMED"),
])
def test_dkim_key_status(record, code):
    finding = assess_dkim(DOMAIN, "mail", evidence("mail._domainkey.example.com", "TXT", record))
    assert finding.code == code
    assert finding.selector == "mail"


def test_dkim_rsa_strength():
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    for bits, code in ((1024, "DKIM_SMALL_KEY"), (2048, "DKIM_VALID")):
        key = generate_private_key(public_exponent=65537, key_size=bits)
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1)
        txt = "v=DKIM1; p=" + base64.b64encode(der).decode()
        assert assess_dkim(DOMAIN, "mail", evidence("mail._domainkey.example.com", "TXT", txt)).code == code


@pytest.mark.parametrize(("records", "code"), [
    (("third-party-verification",), "DMARC_MISSING"),
    (("v=DMARC1; p=reject",), "DMARC_ENFORCING"),
    (("v=DMARC1; p=none",), "DMARC_LIMITED_ENFORCEMENT"),
    (("v=DMARC1; p=reject; pct=50",), "DMARC_LIMITED_ENFORCEMENT"),
    (("v=DMARC1; p=reject; t=y",), "DMARC_LIMITED_ENFORCEMENT"),
    (("v=DMARC1; p=reject; adkim=x",), "DMARC_MALFORMED"),
    (("v=DMARC1; p=reject; rua=mailto:reports@example.com!10m",), "DMARC_ENFORCING"),
    (("v=DMARC1; p=reject; rua=mailto:invalid",), "DMARC_REPORT_URI_INVALID"),
    (("v=DMARC1; p=reject; ruf=https://reports.example.com/%zz",), "DMARC_REPORT_URI_INVALID"),
    (("v=DMARC1; p=reject", "v=DMARC1; p=none"), "DMARC_DUPLICATE"),
])
def test_dmarc(records, code):
    assert assess_dmarc(DOMAIN, evidence("_dmarc.example.com", "TXT", *records)).code == code


@pytest.mark.parametrize(("record", "code"), [
    ("v=TLSRPTv1; rua=mailto:reports@example.com,https://reports.example.com/r", "TLS_RPT_VALID"),
    ("v=TLSRPTv1; rua=http://reports.example.com/r", "TLS_RPT_MALFORMED"),
    ("v=TLSRPTv1; rua=https://user@reports.example.com/r", "TLS_RPT_MALFORMED"),
    ("v=TLSRPTv1; rua=mailto:reports@example.com,", "TLS_RPT_MALFORMED"),
    ("v=TLSRPTv1; rua=https://reports.example.com/\\evil", "TLS_RPT_MALFORMED"),
    ("v=TLSRPTv1; rua=https://reports.example.com/%zz", "TLS_RPT_MALFORMED"),
])
def test_tls_report(record, code):
    assert assess_tls_rpt(DOMAIN, evidence("_smtp._tls.example.com", "TXT", record)).code == code


def test_mx_distinguishes_absence_null_and_mixed():
    assert assess_mx(DOMAIN, evidence(DOMAIN, "MX"))[0].code == "MX_IMPLICIT"
    assert assess_mx(DOMAIN, evidence(DOMAIN, "MX", "0 ."))[0].code == "MX_NULL"
    assert assess_mx(DOMAIN, evidence(DOMAIN, "MX", "0 .", "10 mx.example.com."))[0].code == "MX_MALFORMED"
    assert assess_mx(DOMAIN, evidence(DOMAIN, "MX", "10 mx.example.com."))[1] == ("mx.example.com",)


def client_fixture():
    client = Mock()
    client.mx.return_value = evidence(DOMAIN, "MX", "10 mx.example.com.")
    client.spf.return_value = evidence(DOMAIN, "TXT", "v=spf1 -all")
    client.dmarc.return_value = evidence("_dmarc.example.com", "TXT", "v=DMARC1; p=reject")
    client.tls_rpt.return_value = evidence("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=mailto:t@example.com")
    client.mta_sts.return_value = evidence("_mta-sts.example.com", "TXT")
    client.dkim.side_effect = lambda domain, selector: evidence(f"{selector}._domainkey.{domain}", "TXT")
    client.queries_used = 5
    client.runtime_seconds = 0.02
    return client


def test_audit_normalizes_and_deduplicates_selectors():
    client = client_fixture()
    result = audit_domain("EXAMPLE.COM.", ("Mail", "mail"), client=client)
    assert result.domain == DOMAIN
    assert result.selectors == ("mail",)
    client.dkim.assert_called_once_with(DOMAIN, "mail")
    assert {item.check_type for item in result.findings} == set(CheckType)
    assert result.dns_queries_used == 5


@pytest.mark.parametrize("status", [LookupStatus.LOOKUP_FAILED, LookupStatus.NOT_COLLECTED])
def test_unknown_dns_never_becomes_missing(status):
    source = evidence("example.com", "TXT", status=status)
    assert assess_dkim(DOMAIN, "mail", source).status == AssessmentStatus.UNKNOWN
    assert assess_dmarc(DOMAIN, source).status == AssessmentStatus.UNKNOWN
    assert assess_tls_rpt(DOMAIN, source).status == AssessmentStatus.UNKNOWN


@pytest.mark.parametrize(("ipv4", "ipv6", "body", "code"), [
    ("8.8.8.8", None, POLICY, "MTA_STS_ENFORCING"),
    ("8.8.8.8", None, POLICY.replace(b"*.example.com", b"*.other.example"), "MTA_STS_MX_MISMATCH"),
    ("8.8.8.8", None, POLICY.replace(b"enforce", b"testing"), "MTA_STS_TESTING"),
    ("8.8.8.8", None, b"version: STSv1", "MTA_STS_POLICY_MALFORMED"),
    ("8.8.8.8", "::1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
    ("8.8.8.8", "64:ff9b::7f00:1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
    ("8.8.8.8", "2002:7f00:1::1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
    ("8.8.8.8", "fe80::1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
    ("8.8.8.8", "ff02::1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
    ("8.8.8.8", "::ffff:127.0.0.1", POLICY, "MTA_STS_POLICY_UNAVAILABLE"),
])
def test_mta_sts_pins_checked_address_and_assesses_policy(ipv4, ipv6, body, code):
    client = client_fixture()
    client.remaining_seconds.return_value = 2.0
    client.mta_sts.return_value = evidence("_mta-sts.example.com", "TXT", "v=STSv1; id=20261130")
    client.lookup.side_effect = [
        evidence("mta-sts.example.com", "A", ipv4),
        evidence("mta-sts.example.com", "AAAA", *((ipv6,) if ipv6 else ())),
    ]
    mx, hosts = assess_mx(DOMAIN, client.mx(DOMAIN))
    fetch = Mock(return_value=body)
    result = assess_mta_sts(DOMAIN, client, hosts, mx, fetch)
    assert result.code == code
    if ipv6:
        fetch.assert_not_called()
    else:
        fetch.assert_called_once_with("mta-sts.example.com", ipv4, 2.0)


@pytest.mark.parametrize(("response", "error"), [
    (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", None),
    (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", ValueError),
    (b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\n\r\n", ValueError),
    (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nabc", Exception),
    (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 65537\r\n\r\n" + b"a" * 65537, ValueError),
])
def test_mta_sts_https_transport(response, error):
    async def check():
        reader = asyncio.StreamReader()
        reader.feed_data(response)
        reader.feed_eof()
        from unittest.mock import AsyncMock

        writer = Mock(drain=AsyncMock())
        with patch("core.mail_security.mta_sts.asyncio.open_connection", return_value=(reader, writer)) as connect:
            if error:
                with pytest.raises(error):
                    await _read_policy("mta-sts.example.com", "8.8.8.8", 1.0)
            else:
                assert await _read_policy("mta-sts.example.com", "8.8.8.8", 1.0) == b"abc"
            assert connect.call_args.args == ("8.8.8.8", 443)
            assert connect.call_args.kwargs["server_hostname"] == "mta-sts.example.com"
            writer.close.assert_called_once()

    asyncio.run(check())


def test_mounted_api_rejects_unauthenticated_and_validates_authenticated_requests(monkeypatch):
    from app import app

    origin = "http://localhost:3000"
    token = "offline-mail-shield-csrf"
    settings = SimpleNamespace(allowed_origins={origin}, csrf_cookie="csrf")
    session = SimpleNamespace(settings=settings, session=SimpleNamespace(csrf_token_hash=hash_token(token)))

    def signed_out():
        raise HTTPException(401, "Authentication required")

    monkeypatch.setitem(app.dependency_overrides, get_auth_settings, lambda: settings)
    monkeypatch.setitem(app.dependency_overrides, get_current_session, signed_out)
    client = TestClient(app)
    body = {"domain": DOMAIN}
    assert client.post(MAIL_AUDIT_PATH, json=body, headers={"Origin": origin}).status_code == 401
    monkeypatch.setitem(app.dependency_overrides, get_current_session, lambda: session)
    client.cookies.set("csrf", token)
    assert client.post(MAIL_AUDIT_PATH, json=body, headers={"Origin": origin}).status_code == 403

    headers = {"Origin": origin, "X-CSRF-Token": token}
    assert client.post(MAIL_AUDIT_PATH, json=body, headers={**headers, "Origin": "http://invalid.test"}).status_code == 403
    assert client.post(MAIL_AUDIT_PATH, json={"domain": "https://example.com"}, headers=headers).status_code == 422
    assert client.post(MAIL_AUDIT_PATH, json={"domain": DOMAIN, "selectors": ["a"] * 9}, headers=headers).status_code == 422
    assert client.post(MAIL_AUDIT_PATH, content=b"x" * 16385, headers=headers).status_code == 413

    monkeypatch.setattr("core.mail_security.audit.MailDNSClient", client_fixture)
    response = client.post(MAIL_AUDIT_PATH, json=body, headers=headers)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    result = response.json()
    assert result["domain"] == DOMAIN
    assert {finding["check_type"] for finding in result["findings"]} == {check.value for check in CheckType}
    dkim = next(finding for finding in result["findings"] if finding["check_type"] == "dkim")
    assert dkim["status"] == "not_checked"



@pytest.mark.parametrize(("detail", "code"), [
    ("NODATA", "DMARC_LIMITED_ENFORCEMENT"),
    ("NXDOMAIN", "DMARC_ENFORCING"),
])
def test_audit_discovers_inherited_dmarc_policy(detail, code):
    domain = "mail.example.com"
    client = client_fixture()
    client.mx.return_value = MailEvidence(domain, "MX", LookupStatus.NO_RECORDS, detail=detail)
    client.dmarc.side_effect = [
        evidence("_dmarc.mail.example.com", "TXT"),
        evidence("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; sp=none; np=reject; psd=n"),
    ]
    result = audit_domain(domain, client=client)
    dmarc = next(item for item in result.findings if item.check_type == CheckType.DMARC)
    assert dmarc.code == code
    assert [item.query_name for item in dmarc.evidence] == [
        "_dmarc.mail.example.com", "_dmarc.example.com", domain,
    ]


def test_dmarc_tree_walk_is_limited_to_eight_queries():
    domain = "a.b.c.d.e.f.g.h.i.example.com"
    client = client_fixture()
    client.dmarc.side_effect = lambda target: evidence(f"_dmarc.{target}", "TXT")
    audit_domain(domain, client=client)
    assert [call.args[0] for call in client.dmarc.call_args_list] == [
        domain, "e.f.g.h.i.example.com", "f.g.h.i.example.com", "g.h.i.example.com",
        "h.i.example.com", "i.example.com", "example.com", "com",
    ]



def test_small_dkim_key_with_unsupported_hash_is_not_reported_as_usable():
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = generate_private_key(public_exponent=65537, key_size=1024)
    public_key = base64.b64encode(key.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1)).decode()
    txt = f"v=DKIM1; h=sha1; p={public_key}"
    finding = assess_dkim(DOMAIN, "mail", evidence("mail._domainkey.example.com", "TXT", txt))
    assert finding.code == "DKIM_HASH_RESTRICTED"
    assert finding.status == AssessmentStatus.FAIL


def test_mx_nxdomain_is_distinct_from_implicit_fallback():
    source = MailEvidence(DOMAIN, "MX", LookupStatus.NO_RECORDS, detail="NXDOMAIN")
    finding, hosts = assess_mx(DOMAIN, source)
    assert finding.code == "MX_NXDOMAIN"
    assert finding.status == AssessmentStatus.FAIL
    assert not hosts


def test_mta_sts_cannot_claim_enforcement_with_null_mx():
    client = client_fixture()
    client.remaining_seconds.return_value = 2.0
    client.mta_sts.return_value = evidence("_mta-sts.example.com", "TXT", "v=STSv1; id=1")
    client.lookup.side_effect = [evidence("mta-sts.example.com", "A", "8.8.8.8"), evidence("mta-sts.example.com", "AAAA")]
    mx, hosts = assess_mx(DOMAIN, evidence(DOMAIN, "MX", "0 ."))
    finding = assess_mta_sts(DOMAIN, client, hosts, mx, Mock(return_value=POLICY))
    assert finding.status == AssessmentStatus.NOT_CHECKED
    assert finding.code == "MTA_STS_NOT_APPLICABLE"
    assert {item.record_type for item in finding.evidence} >= {"HTTPS", "MX"}



def test_mta_sts_advertisement_with_no_policy_host_addresses():
    client = client_fixture()
    client.mta_sts.return_value = evidence("_mta-sts.example.com", "TXT", "v=STSv1; id=1")
    client.lookup.side_effect = lambda name, kind: evidence(name, kind)
    mx, hosts = assess_mx(DOMAIN, client.mx(DOMAIN))
    fetch = Mock()
    finding = assess_mta_sts(DOMAIN, client, hosts, mx, fetch)
    assert finding.code == "MTA_STS_POLICY_HOST_MISSING"
    assert finding.status == AssessmentStatus.FAIL
    fetch.assert_not_called()



def test_audit_preserves_policy_evidence_without_unrelated_txt():
    client = client_fixture()
    unrelated = "site-verification=synthetic"
    client.spf.return_value = evidence(DOMAIN, "TXT", unrelated, "v=spf1 -all")
    client.dmarc.return_value = evidence("_dmarc.example.com", "TXT", unrelated, "v=DMARC1; p=reject")
    result = audit_domain(DOMAIN, client=client)
    assert unrelated not in {record for item in result.findings for entry in item.evidence for record in entry.records}
    assert result.findings[0].evidence[0].records == ("v=spf1 -all",)
