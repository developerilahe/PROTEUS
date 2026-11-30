"""Assess published mail security configuration and retain DNS evidence."""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

from core.enrichment.models import LookupStatus

from .dns_client import validate_domain
from .models import (
    AssessmentStatus as Status,
    CheckType,
    Confidence,
    ConfigurationStatus as Config,
    MailEvidence,
    MailFinding,
    Severity,
)


_UNAVAILABLE = {
    LookupStatus.SOURCE_UNAVAILABLE: Config.SOURCE_UNAVAILABLE,
    LookupStatus.LOOKUP_FAILED: Config.LOOKUP_FAILED,
    LookupStatus.NOT_COLLECTED: Config.INCOMPLETE,
}


def finding(
    domain: str, check: CheckType, code: str, status: Status, config: Config,
    explanation: str, recommendation: str, evidence: tuple[MailEvidence, ...] = (),
    *, selector: str | None = None, severity: Severity = Severity.INFO,
) -> MailFinding:
    return MailFinding(
        domain, check, status, config, f"{check.name}_{code}", severity,
        explanation, recommendation,
        Confidence.UNKNOWN if status in (Status.UNKNOWN, Status.NOT_CHECKED) else Confidence.HIGH,
        evidence, selector,
    )


def tags(record: str) -> dict[str, str]:
    parts = record.strip().removesuffix(";").split(";")
    result = {}
    for part in parts:
        key, separator, value = part.strip().partition("=")
        key = key.rstrip()
        if not separator or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key) or key in result:
            raise ValueError("Invalid or duplicate tag")
        result[key] = value.strip()
    return result


def policy_record(source: MailEvidence, version: str) -> tuple[str, ...]:
    pattern = re.compile(r"^\s*v\s*=\s*" + re.escape(version) + r"(?=\s*(?:;|$))")
    return tuple(record for record in source.records if pattern.match(record))


def assess_dkim(domain: str, selector: str, evidence: MailEvidence) -> MailFinding:
    def result(code, status, config, detail, advice, severity=Severity.INFO):
        return finding(domain, CheckType.DKIM, code, status, config, detail, advice,
                       (evidence,), selector=selector, severity=severity)

    if evidence.lookup_status in _UNAVAILABLE:
        return result("UNAVAILABLE", Status.UNKNOWN, _UNAVAILABLE[evidence.lookup_status],
                      "The selector lookup did not complete.", "Retry the audit.")
    if not evidence.records:
        return result("MISSING", Status.WARNING, Config.MISSING,
                      "No key was found for this selector.", "Confirm the active selector with the mail provider.",
                      Severity.MEDIUM)
    if len(evidence.records) > 1:
        return result("DUPLICATE", Status.FAIL, Config.DUPLICATE,
                      "The selector publishes multiple TXT records.", "Publish a single key per selector.",
                      Severity.HIGH)

    try:
        key_tags = tags(evidence.records[0])
        if "v" in key_tags and (next(iter(key_tags)) != "v" or key_tags["v"] != "DKIM1"):
            raise ValueError("Invalid DKIM version")
        algorithm = key_tags.get("k", "rsa")
        if algorithm not in ("rsa", "ed25519"):
            raise ValueError("Unsupported DKIM key type")
        encoded = re.sub(r"[ \t]", "", key_tags["p"])
        if not encoded:
            return result("REVOKED", Status.WARNING, Config.REVOKED,
                          "This selector explicitly revokes its key.", "Confirm this selector is retired.",
                          Severity.MEDIUM)
        value = base64.b64decode(encoded, validate=True)
        if algorithm == "rsa":
            key = load_der_public_key(value)
            if not isinstance(key, RSAPublicKey):
                raise ValueError("Expected RSA key")
            if key.key_size < 1024:
                return result("WEAK_KEY", Status.FAIL, Config.INSECURE,
                              "The RSA key is shorter than 1024 bits.", "Rotate to RSA 2048 or Ed25519.",
                              Severity.HIGH)
        elif len(value) != 32:
            raise ValueError("Invalid Ed25519 key length")
        if "h" in key_tags and "sha256" not in [value.strip() for value in key_tags["h"].split(":")]:
            return result("HASH_RESTRICTED", Status.FAIL, Config.INSECURE,
                          "The DKIM key does not permit SHA-256.", "Publish a SHA-256 capable DKIM key.",
                          Severity.HIGH)
        if "s" in key_tags and not {"*", "email"}.intersection(value.strip() for value in key_tags["s"].split(":")):
            raise ValueError("The key does not authorize the email service")
    except (ValueError, KeyError, binascii.Error, UnsupportedAlgorithm):
        return result("MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The selector has an invalid key or tag set.", "Publish a valid DKIM public key.",
                      Severity.HIGH)
    if "y" in [value.strip() for value in key_tags.get("t", "").split(":")]:
        return result("TESTING", Status.WARNING, Config.VALID,
                      "The selector is marked as testing.", "Remove the testing flag after validation.",
                      Severity.LOW)
    if algorithm == "rsa" and key.key_size < 2048:
        return result("SMALL_KEY", Status.WARNING, Config.VALID,
                              "The RSA key is shorter than the recommended 2048 bits.",
                              "Plan a rotation to RSA 2048 or Ed25519.", Severity.LOW)
    return result("VALID", Status.PASS, Config.VALID,
                  "The selector publishes a supported DKIM public key.", "Rotate active keys on schedule.")


def _report_uri(value: str):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9:/?#@!$&'()*+,;=._~%\[\]-]+", value):
        raise ValueError("Invalid report URI")
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError("Invalid URI escape")
    uri = urlsplit(value)
    if uri.scheme == "mailto":
        if uri.netloc or not re.fullmatch(r"[^@/?#]+@[^@/?#]+", uri.path):
            raise ValueError("Invalid report mailbox")
        validate_domain(uri.path.rsplit("@", 1)[1])
    elif uri.scheme in ("http", "https"):
        if not uri.hostname or uri.username is not None or uri.password is not None:
            raise ValueError("Invalid report host")
        _ = uri.port
    return uri


def assess_dmarc(
    domain: str, evidence: MailEvidence, *,
    parents: tuple[MailEvidence, ...] = (), domain_existence: MailEvidence | None = None,
) -> MailFinding:
    check = CheckType.DMARC
    observed = (evidence, *parents)

    def result(code, status, config, detail, advice, severity=Severity.INFO):
        return finding(domain, check, code, status, config, detail, advice,
                       observed, severity=severity)

    unavailable = next((item for item in observed if item.lookup_status in _UNAVAILABLE), None)
    if unavailable is not None:
        return result("UNAVAILABLE", Status.UNKNOWN, _UNAVAILABLE[unavailable.lookup_status],
                      "The DMARC lookup did not complete.", "Retry the audit.")
    records = policy_record(evidence, "DMARC1")
    policy_source = evidence
    if not records:
        selected: tuple[MailEvidence, tuple[str, ...]] | None = None
        for parent in parents:
            candidates = policy_record(parent, "DMARC1")
            if len(candidates) != 1:
                continue
            try:
                psd = tags(candidates[0]).get("psd")
            except ValueError:
                continue
            if psd == "y" and selected:
                org_domain = selected[0].query_name.removeprefix("_dmarc.")
                if org_domain.partition(".")[2] == parent.query_name.removeprefix("_dmarc."):
                    break
            selected = (parent, candidates)
            if psd in ("n", "y"):
                break
        if selected:
            policy_source, records = selected

    if not records:
        return result("MISSING", Status.WARNING, Config.MISSING,
                      "No applicable DMARC policy was observed.",
                      "Publish an explicit DMARC policy where needed.",
                      Severity.MEDIUM)
    if len(records) > 1:
        return result("DUPLICATE", Status.FAIL, Config.DUPLICATE,
                      "Multiple DMARC policies were published.", "Publish a single DMARC policy.", Severity.HIGH)
    try:
        values = tags(records[0])
        policy = values["p"]
        for name in ("p", "sp", "np"):
            if name in values and values[name] not in {"none", "quarantine", "reject"}:
                raise ValueError("Invalid disposition")
        for name in ("adkim", "aspf"):
            if name in values and values[name] not in {"r", "s"}:
                raise ValueError("Invalid alignment mode")
        percent = values.get("pct", "100")
        if not re.fullmatch(r"[0-9]{1,3}", percent) or int(percent) > 100:
            raise ValueError("Invalid legacy percentage")
        if values.get("t", "n") not in {"y", "n"} or values.get("psd", "u") not in {"y", "n", "u"}:
            raise ValueError("Invalid DMARC mode")
    except (ValueError, KeyError):
        return result("MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The published DMARC policy has invalid tags.", "Correct the DMARC policy syntax.",
                      Severity.HIGH)

    for tag in ("rua", "ruf"):
        if tag not in values:
            continue
        try:
            for destination in values[tag].split(","):
                uri = re.sub(r"![0-9]+[kmgtKMGT]?$", "", destination.strip())
                if "!" in uri:
                    raise ValueError("Unencoded exclamation mark")
                _report_uri(uri)
        except ValueError:
            return result("REPORT_URI_INVALID", Status.WARNING, Config.MALFORMED,
                          f"The DMARC {tag} tag contains an invalid reporting destination.",
                          "Correct the report URI. Review enforcement separately.", Severity.MEDIUM)

    policy_domain = policy_source.query_name.removeprefix("_dmarc.")
    if policy_source is not evidence:
        if domain_existence is not None:
            observed = (*observed, domain_existence)
        if "np" in values and (domain_existence is None or domain_existence.lookup_status in _UNAVAILABLE):
            return result("DOMAIN_EXISTENCE_UNKNOWN", Status.UNKNOWN, Config.INCOMPLETE,
                          "The inherited policy distinguishes nonexistent subdomains.",
                          "Retry the audit to determine whether the domain exists.")
        if domain_existence is not None and domain_existence.detail == "NXDOMAIN":
            policy = values.get("np", policy)
        else:
            policy = values.get("sp", policy)

    if policy == "none" or values.get("t") == "y" or int(percent) < 100:
        return result("LIMITED_ENFORCEMENT", Status.WARNING, Config.VALID,
                      "The policy requests monitoring, testing, or partial enforcement in legacy receivers.",
                      "Validate legitimate senders before moving to full enforcement.", Severity.MEDIUM)
    return result("ENFORCING", Status.PASS, Config.VALID,
                  f"The policy at {policy_domain} requests DMARC {policy} for failing mail.",
                  "Monitor aggregate reports and maintain sender alignment.")


def assess_tls_rpt(domain: str, evidence: MailEvidence) -> MailFinding:
    check = CheckType.TLS_RPT

    def result(code, status, config, detail, advice, severity=Severity.INFO):
        return finding(domain, check, code, status, config, detail, advice,
                       (evidence,), severity=severity)

    if evidence.lookup_status in _UNAVAILABLE:
        return result("UNAVAILABLE", Status.UNKNOWN, _UNAVAILABLE[evidence.lookup_status],
                      "The TLS reporting lookup did not complete.", "Retry the audit.")
    records = policy_record(evidence, "TLSRPTv1")
    if not records:
        return result("MISSING", Status.WARNING, Config.MISSING,
                      "No TLS reporting policy was found.", "Publish a TLSRPT reporting destination.",
                      Severity.LOW)
    if len(records) > 1:
        return result("DUPLICATE", Status.FAIL, Config.DUPLICATE,
                      "Multiple TLS reporting policies were found.", "Publish a single reporting policy.",
                      Severity.MEDIUM)
    try:
        destinations = tags(records[0])["rua"].split(",")
        for destination in destinations:
            uri = _report_uri(destination.strip())
            if uri.scheme not in ("mailto", "https") or uri.fragment:
                raise ValueError("Unsupported destination")
    except (ValueError, KeyError):
        return result("MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The TLS reporting destination is invalid.", "Publish valid mailto or HTTPS report URIs.",
                      Severity.MEDIUM)
    return result("VALID", Status.PASS, Config.VALID,
                  "The domain advertises TLS reporting destinations.", "Monitor reports for delivery failures.")


def assess_mx(domain: str, evidence: MailEvidence) -> tuple[MailFinding, tuple[str, ...]]:
    def result(code, status, config, detail, advice, severity=Severity.INFO, hosts=()):
        return finding(domain, CheckType.MX, code, status, config, detail, advice,
                       (evidence,), severity=severity), hosts

    if evidence.lookup_status in _UNAVAILABLE:
        return result("UNAVAILABLE", Status.UNKNOWN, _UNAVAILABLE[evidence.lookup_status],
                      "The MX lookup did not complete.", "Retry the audit.")
    if evidence.detail == "NXDOMAIN":
        return result("NXDOMAIN", Status.FAIL, Config.MISSING,
                      "DNS reported that the domain does not exist.",
                      "Confirm the domain name and DNS publication.", Severity.MEDIUM)
    if not evidence.records:
        return result("IMPLICIT", Status.WARNING, Config.MISSING,
                      "No explicit MX record was found. SMTP can fall back to the domain address.",
                      "Publish explicit MX records or a null MX for a domain that receives no mail.",
                      Severity.LOW)
    if evidence.records == ("0 .",):
        return result("NULL", Status.PASS, Config.VALID,
                      "The domain explicitly announces that it does not accept mail.",
                      "Keep the null MX if this is intentional.")
    try:
        hosts = []
        for record in evidence.records:
            preference, host = record.split()
            if not re.fullmatch(r"[0-9]{1,5}", preference) or int(preference) > 65535:
                raise ValueError("Invalid preference")
            hosts.append(validate_domain(host))
    except ValueError:
        return result("MALFORMED", Status.FAIL, Config.MALFORMED,
                      "The MX set contains an invalid exchange or combines null MX with other records.",
                      "Correct the MX set.", Severity.MEDIUM)
    return result("PUBLISHED", Status.PASS, Config.VALID,
                  "The domain publishes explicit mail exchangers.",
                  "Keep the MX set aligned with the configured mail service.", hosts=tuple(dict.fromkeys(hosts)))
