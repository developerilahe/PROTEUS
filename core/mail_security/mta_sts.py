"""Collect and assess the MTA-STS policy over a pinned HTTPS connection."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import ssl
from collections.abc import Callable

import h11

from core.enrichment.models import LookupStatus
from core.inspection.network import is_prohibited_address

from .dns_client import MailDNSClient, validate_domain
from .models import AssessmentStatus as Status, CheckType, ConfigurationStatus as Config
from .models import MailEvidence, MailFinding, Severity, utc_now
from .policies import _UNAVAILABLE, finding, policy_record, tags

POLICY_PATH = "/.well-known/mta-sts.txt"
MAX_POLICY_BYTES = 65536
_TRANSLATION_NETWORKS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
)


def _eligible_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if not address.is_global or is_prohibited_address(address):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return not (
            address.ipv4_mapped or address.sixtofour or address.teredo
            or any(address in network for network in _TRANSLATION_NETWORKS)
        )
    return True


async def _read_policy(host: str, address: str, timeout: float) -> bytes:
    async with asyncio.timeout(timeout):
        tls = ssl.create_default_context()
        tls.hostname_checks_common_name = False
        reader, writer = await asyncio.open_connection(
            address, 443, ssl=tls, server_hostname=host,
        )
        try:
            connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=16384)
            writer.write(connection.send(h11.Request(
                method="GET", target=POLICY_PATH,
                headers=[("Host", host), ("Connection", "close"), ("Accept", "text/plain")],
            )))
            writer.write(connection.send(h11.EndOfMessage()))
            await writer.drain()

            body = bytearray()
            while True:
                event = connection.next_event()
                if event is h11.NEED_DATA:
                    connection.receive_data(await reader.read(8192))
                elif isinstance(event, h11.Response):
                    if event.status_code != 200:
                        raise ValueError("MTA-STS policy endpoint did not return HTTP 200")
                    content_types = [value for key, value in event.headers if key == b"content-type"]
                    if len(content_types) != 1 or content_types[0].split(b";", 1)[0].strip().lower() != b"text/plain":
                        raise ValueError("MTA-STS policy endpoint must serve text/plain")
                    if sum(len(key) + len(value) + 4 for key, value in event.headers) > 16384:
                        raise ValueError("MTA-STS policy headers exceeded the size limit")
                elif isinstance(event, h11.Data):
                    body.extend(event.data)
                    if len(body) > MAX_POLICY_BYTES:
                        raise ValueError("MTA-STS policy exceeded the size limit")
                elif isinstance(event, h11.EndOfMessage):
                    return bytes(body)
                elif not isinstance(event, h11.InformationalResponse):
                    raise ValueError("Incomplete MTA-STS response")
        finally:
            writer.close()


def fetch_policy(host: str, address: str, timeout: float) -> bytes:
    return asyncio.run(_read_policy(host, address, timeout))


def _parse_policy(body: bytes) -> tuple[str, tuple[str, ...], int]:
    if re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", body):
        raise ValueError("Invalid MTA-STS policy characters")
    entries: dict[str, list[str]] = {}
    for line in body.decode("ascii").splitlines():
        if not line.strip():
            continue
        key, separator, value = line.partition(":")
        if not separator or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", key):
            raise ValueError("Invalid MTA-STS policy field")
        entries.setdefault(key, []).append(value.strip(" \t"))
    if entries.get("version") != ["STSv1"]:
        raise ValueError("Invalid MTA-STS policy version")
    modes = entries.get("mode", [])
    ages = entries.get("max_age", [])
    if len(modes) != 1 or modes[0] not in {"enforce", "testing", "none"}:
        raise ValueError("Invalid MTA-STS mode")
    if len(ages) != 1 or not re.fullmatch(r"[0-9]{1,10}", ages[0]) or int(ages[0]) > 31557600:
        raise ValueError("Invalid MTA-STS maximum age")
    patterns = tuple(
        ("*." if value.startswith("*.") else "") + validate_domain(value.removeprefix("*."))
        for value in entries.get("mx", [])
    )
    if modes[0] != "none" and not patterns:
        raise ValueError("Active MTA-STS policies require MX patterns")
    return modes[0], patterns, int(ages[0])


def _matches(host: str, pattern: str) -> bool:
    if not pattern.startswith("*."):
        return host == pattern
    left, _, suffix = host.partition(".")
    return bool(left) and suffix == pattern[2:]


def assess_mta_sts(
    domain: str, client: MailDNSClient, mx_hosts: tuple[str, ...], mx: MailFinding,
    fetch: Callable[[str, str, float], bytes] = fetch_policy,
) -> MailFinding:
    evidence = [client.mta_sts(domain)]

    def result(code, status, config, detail, advice, severity=Severity.INFO):
        return finding(domain, CheckType.MTA_STS, code, status, config, detail, advice,
                       tuple(evidence), severity=severity)

    source = evidence[0]
    if source.lookup_status in _UNAVAILABLE:
        return result("UNAVAILABLE", Status.UNKNOWN, _UNAVAILABLE[source.lookup_status],
                      "The MTA-STS lookup did not complete.", "Retry the audit.")
    records = policy_record(source, "STSv1")
    if not records:
        if mx.code == "MX_NULL":
            return result("NOT_APPLICABLE", Status.NOT_CHECKED, Config.NOT_CHECKED,
                          "The domain announces that it does not accept SMTP delivery.",
                          "Review MTA-STS if the domain starts receiving mail.")
        return result("MISSING", Status.WARNING, Config.MISSING, "No MTA-STS advertisement was found.",
                      "Publish a DNS advertisement and HTTPS policy for the mail service.", Severity.LOW)
    if len(records) > 1:
        return result("DUPLICATE", Status.FAIL, Config.DUPLICATE,
                      "Multiple MTA-STS advertisements were found.", "Publish a single advertisement.",
                      Severity.MEDIUM)
    try:
        if not re.fullmatch(r"[A-Za-z0-9]{1,32}", tags(records[0])["id"]):
            raise ValueError("Invalid policy ID")
        host = validate_domain(f"mta-sts.{domain}")
    except (ValueError, KeyError):
        return result("MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The MTA-STS advertisement is invalid.", "Correct the policy ID and host name.",
                      Severity.MEDIUM)

    for record_type in ("A", "AAAA"):
        evidence.append(client.lookup(host, record_type))
    if all(item.lookup_status == LookupStatus.NO_RECORDS for item in evidence[1:]):
        return result("POLICY_HOST_MISSING", Status.FAIL, Config.MISSING,
                      "The advertisement exists but its HTTPS policy host has no A or AAAA records.",
                      "Publish a public address for the policy host or remove the stale advertisement.",
                      Severity.MEDIUM)

    url = f"https://{host}{POLICY_PATH}"
    try:
        if any(item.lookup_status in _UNAVAILABLE for item in evidence[1:]):
            raise ValueError("Incomplete policy host resolution")
        addresses = [ipaddress.ip_address(raw) for item in evidence[1:] for raw in item.records]
        if not addresses or any(not _eligible_address(address) for address in addresses):
            raise ValueError("Policy host does not have an eligible public address")
        timeout = min(4.0, client.remaining_seconds())
        if timeout <= 0:
            raise TimeoutError
        body = fetch(host, str(addresses[0]), timeout)
    except (ValueError, OSError, h11.ProtocolError):
        evidence.append(MailEvidence(url, "HTTPS", LookupStatus.LOOKUP_FAILED, checked_at=utc_now()))
        return result("POLICY_UNAVAILABLE", Status.UNKNOWN, Config.LOOKUP_FAILED,
                      "The HTTPS policy could not be retrieved.",
                      "Check public DNS, HTTPS availability, and the policy host certificate.")

    evidence.append(MailEvidence(
        url, "HTTPS", LookupStatus.FOUND, (body[:MAX_POLICY_BYTES].decode("ascii", "backslashreplace"),),
        source="HTTPS", checked_at=utc_now(),
    ))
    try:
        mode, patterns, max_age = _parse_policy(body)
    except ValueError:
        return result("POLICY_MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The HTTPS policy body has invalid fields.", "Publish a valid MTA-STS policy file.",
                      Severity.MEDIUM)

    if mode == "none" or max_age == 0:
        return result("INACTIVE", Status.WARNING, Config.VALID, "The policy does not enable persistent enforcement.",
                      "Use an active mode and a positive max_age after validation.", Severity.LOW)
    if mx.status in (Status.UNKNOWN, Status.FAIL):
        evidence.extend(mx.evidence)
        return result("MX_UNVERIFIED", Status.UNKNOWN, Config.INCOMPLETE, "MX coverage could not be verified.",
                      "Correct or retry the MX lookup before relying on enforcement.")
    evidence.extend(mx.evidence)
    if mx.code == "MX_NULL":
        return result("NOT_APPLICABLE", Status.NOT_CHECKED, Config.NOT_CHECKED,
                      "The HTTPS policy was retrieved. Null MX leaves no mail exchanger to assess.",
                      "Review MTA-STS if the domain starts receiving mail.")
    expected_hosts = (domain,) if mx.code == "MX_IMPLICIT" else mx_hosts
    if any(not any(_matches(hostname, pattern) for pattern in patterns) for hostname in expected_hosts):
        return result("MX_MISMATCH", Status.FAIL if mode == "enforce" else Status.WARNING, Config.INSECURE,
                      "The policy does not cover every mail exchanger.",
                      "Update the policy MX patterns to match every intended exchanger.", Severity.HIGH)
    if mode == "testing":
        return result("TESTING", Status.WARNING, Config.VALID, "The policy is in testing mode.",
                      "Review TLS reports before enabling enforcement.", Severity.LOW)
    return result("ENFORCING", Status.PASS, Config.VALID,
                  "The HTTPS policy requests enforcement and covers the observed MX configuration.",
                  "Keep the policy and mail exchangers in sync.")
