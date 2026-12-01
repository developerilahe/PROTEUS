
"""SPF policy parsing and assessment for PROTEUS Mail Shield."""

from __future__ import annotations

import ipaddress
import re

from dataclasses import dataclass

from .dns_client import validate_spf_dns_name
from enum import Enum

from core.enrichment.models import LookupStatus
from .dns_client import MailDNSClient
from .models import MailEvidence

from .dns_client import validate_domain

from .models import (
    AssessmentStatus,
    CheckType,
    ConfigurationStatus,
    Severity,
    Confidence,
    MailFinding,
)

DNS_LOOKUP_LIMIT = 10

DNS_MECHANISMS = frozenset({
    "a", "mx", "include", "exists", "ptr",
})

SUPPORTED_MECHANISMS = frozenset({
    "all", "ip4", "ip6",
    "a", "mx", "include", "exists", "ptr",
})

QUALIFIERS = frozenset({"+", "-", "~", "?"})

_VERSION = re.compile(
    r"^v=spf1(?: |$)", re.IGNORECASE
)

_MODIFIER = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9_.-]*)=(.*)$"
)

_MECHANISM = re.compile(
    r"^([+\-~?]?)([a-zA-Z][a-zA-Z0-9]*)(.*)$"
)


class SPFParseError(ValueError):
    """Invalid SPF policy syntax."""


@dataclass(frozen=True)
class SPFMechanism:
    name: str
    qualifier: str = "+"
    argument: str | None = None
    raw: str = ""

    @property
    def requires_dns(self) -> bool:
        return self.name in DNS_MECHANISMS


@dataclass(frozen=True)
class SPFPolicy:
    raw: str
    mechanisms: tuple[SPFMechanism, ...]
    modifiers: tuple[tuple[str, str], ...]

    @property
    def all_qualifier(self) -> str | None:
        for mechanism in self.mechanisms:
            if mechanism.name == "all":
                return mechanism.qualifier

        return None

    @property
    def redirect(self) -> str | None:
        return dict(self.modifiers).get("redirect")

    @property
    def direct_dns_terms(self) -> int:
        count = 0

        for mechanism in self.mechanisms:
            if mechanism.name == "all":
                return count

            if mechanism.requires_dns:
                count += 1

        if self.redirect is not None:
            count += 1

        return count


def select_spf_records(
    records: tuple[str, ...],
) -> tuple[str, ...]:
    """Select SPF policies from a DNS TXT response."""

    return tuple(
        record
        for record in records
        if _VERSION.match(record)
    )


def _validate_domain_spec(value: str) -> None:
    if not value:
        raise SPFParseError("Missing domain specification")

    if "%" in value:
        tokens = re.compile(r"%[%_-]|%\{[slodipvhSLODIPVH][0-9]*[rR]?[.\-+,/_=]*\}|[a-zA-Z0-9_.-]+")
        position = 0
        last = ""
        while position < len(value):
            match = tokens.match(value, position)
            if match is None:
                raise SPFParseError("Invalid SPF domain macro")
            last = match.group()
            position = match.end()
        if not last.startswith("%{") and not re.search(
            r"\.(?=[a-zA-Z0-9-]*[a-zA-Z])[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$",
            last,
        ):
            raise SPFParseError("Invalid SPF macro domain ending")
        return

    try:
        validate_spf_dns_name(value)
    except ValueError as exc:
        raise SPFParseError(
            f"Invalid domain specification: {value}"
        ) from exc


def _validate_ip(name: str, argument: str) -> None:
    try:
        network = ipaddress.ip_network(
            argument, strict=False
        )
    except ValueError as exc:
        raise SPFParseError(
            f"Invalid {name} address or network"
        ) from exc

    expected_version = 4 if name == "ip4" else 6

    if network.version != expected_version:
        raise SPFParseError(
            f"Incorrect IP version for {name}"
        )


def _validate_a_mx(suffix: str) -> None:
    """Validate optional domain and dual CIDR lengths."""

    match = re.fullmatch(
        r"(?::((?:[^/%]|%(?:\{[^}]*\}|[%_-]))+))?(?:/([0-9]+))?(?://([0-9]+))?",
        suffix,
    )

    if match is None:
        raise SPFParseError("Invalid a/mx mechanism")

    domain, ipv4_cidr, ipv6_cidr = match.groups()

    if domain is not None:
        _validate_domain_spec(domain)

    if ipv4_cidr is not None:
        if len(ipv4_cidr) > 2 or int(ipv4_cidr) > 32:
            raise SPFParseError("Invalid IPv4 CIDR length")

    if ipv6_cidr is not None:
        if len(ipv6_cidr) > 3 or int(ipv6_cidr) > 128:
            raise SPFParseError("Invalid IPv6 CIDR length")


def _parse_mechanism(term: str) -> SPFMechanism:
    match = _MECHANISM.fullmatch(term)

    if match is None:
        raise SPFParseError(
            f"Invalid SPF mechanism: {term}"
        )

    qualifier, name, suffix = match.groups()

    qualifier = qualifier or "+"
    name = name.lower()

    if name not in SUPPORTED_MECHANISMS:
        raise SPFParseError(
            f"Unknown SPF mechanism: {name}"
        )

    argument = None

    if name == "all":
        if suffix:
            raise SPFParseError(
                "The all mechanism accepts no argument"
            )

    elif name in ("ip4", "ip6"):
        if not suffix.startswith(":"):
            raise SPFParseError(
                f"Missing argument for {name}"
            )

        argument = suffix[1:]
        _validate_ip(name, argument)

    elif name in ("include", "exists"):
        if not suffix.startswith(":"):
            raise SPFParseError(
                f"Missing domain for {name}"
            )

        argument = suffix[1:]
        _validate_domain_spec(argument)

    elif name == "ptr":
        if suffix:
            if not suffix.startswith(":"):
                raise SPFParseError(
                    "Invalid ptr mechanism"
                )

            argument = suffix[1:]
            _validate_domain_spec(argument)

    elif name in ("a", "mx"):
        _validate_a_mx(suffix)
        argument = suffix or None

    return SPFMechanism(
        name=name,
        qualifier=qualifier,
        argument=argument,
        raw=term,
    )


def parse_spf(record: str) -> SPFPolicy:
    """Parse an SPF policy without performing DNS lookups."""

    if not isinstance(record, str):
        raise SPFParseError("Invalid SPF record type")

    if not record.isascii():
        raise SPFParseError("Non-ASCII SPF record")

    if any(
        ord(char) < 32 or ord(char) == 127
        for char in record
    ):
        raise SPFParseError(
            "Invalid control character in SPF record"
        )

    if not _VERSION.match(record):
        raise SPFParseError("Invalid SPF version")

    mechanisms = []
    modifiers = []
    known_modifiers = set()

    for term in record.split()[1:]:
        modifier = _MODIFIER.fullmatch(term)

        if modifier:
            name, value = modifier.groups()
            name = name.lower()

            if name in ("redirect", "exp"):
                if name in known_modifiers:
                    raise SPFParseError(
                        f"Duplicate SPF modifier: {name}"
                    )

                _validate_domain_spec(value)
                known_modifiers.add(name)

            modifiers.append((name, value))
            continue

        mechanisms.append(_parse_mechanism(term))

    return SPFPolicy(
        raw=record,
        mechanisms=tuple(mechanisms),
        modifiers=tuple(modifiers),
    )


MAX_RECURSION_DEPTH = 10


class SPFAnalysisStatus(str, Enum):
    COMPLETE = "complete"
    INVALID = "invalid"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class SPFAnalysisIssue:
    code: str
    domain: str
    detail: str


@dataclass(frozen=True)
class SPFAnalysisResult:
    status: SPFAnalysisStatus
    dns_terms: int
    visited_domains: tuple[str, ...]
    evidence: tuple[MailEvidence, ...]
    issues: tuple[SPFAnalysisIssue, ...]
    terminal_policy: SPFPolicy | None = None


def analyze_spf_dependencies(
    domain: str,
    policy: SPFPolicy,
    client: MailDNSClient,
) -> SPFAnalysisResult:
    """Perform bounded static SPF dependency analysis."""

    domain = validate_spf_dns_name(domain)

    terminal_policy = None
    evidence = []
    issues = []
    visited = []

    dns_terms = 0
    invalid = False
    incomplete = False
    stopped = False

    def add_issue(
        code: str,
        target: str,
        detail: str,
        *,
        is_invalid: bool = False,
    ):
        nonlocal invalid, incomplete

        issues.append(
            SPFAnalysisIssue(
                code=code,
                domain=target,
                detail=detail,
            )
        )

        if is_invalid:
            invalid = True
        else:
            incomplete = True

    def count_term(target: str) -> bool:
        nonlocal dns_terms, stopped

        dns_terms += 1

        if dns_terms > DNS_LOOKUP_LIMIT:
            add_issue(
                "SPF_POTENTIAL_LOOKUP_LIMIT",
                target,
                "A potential evaluation path exceeds "
                "the SPF DNS-lookup term limit of 10.",
            )
            stopped = True
            return False

        return True

    def follow(
        target: str,
        path: tuple[str, ...],
        *,
        effective: bool = False,
    ):
        if "%" in target:
            add_issue(
                "SPF_DYNAMIC_MACRO",
                path[-1],
                "Dynamic SPF target requires "
                "message-specific context.",
            )
            return

        try:
            target = validate_spf_dns_name(target)
        except ValueError:
            add_issue(
                "SPF_INVALID_TARGET",
                path[-1],
                "Invalid SPF dependency target.",
                is_invalid=True,
            )
            return

        if target in path:
            add_issue(
                "SPF_DEPENDENCY_CYCLE",
                target,
                "Circular SPF dependency: "
                + " -> ".join((*path, target)),
            )
            return

        if len(path) >= MAX_RECURSION_DEPTH:
            add_issue(
                "SPF_RECURSION_LIMIT",
                target,
                "Static analysis recursion limit reached.",
            )
            return

        result = client.spf_target(target)
        evidence.append(result)

        if result.lookup_status == LookupStatus.NO_RECORDS:
            add_issue(
                "SPF_DEPENDENCY_MISSING",
                target,
                "Referenced SPF record does not exist.",
            )
            return

        if result.lookup_status != LookupStatus.FOUND:
            add_issue(
                "SPF_DEPENDENCY_LOOKUP_FAILED",
                target,
                result.detail or result.lookup_status.value,
            )
            return

        records = select_spf_records(result.records)

        if not records:
            add_issue(
                "SPF_DEPENDENCY_MISSING",
                target,
                "No SPF policy found in TXT records.",
            )
            return

        if len(records) > 1:
            add_issue(
                "SPF_DEPENDENCY_DUPLICATE",
                target,
                "Multiple SPF policies found.",
            )
            return

        try:
            nested_policy = parse_spf(records[0])
        except SPFParseError as exc:
            add_issue(
                "SPF_DEPENDENCY_MALFORMED",
                target,
                str(exc),
            )
            return

        walk(
            target,
            nested_policy,
            (*path, target),
            effective=effective,
        )

    def walk(
        current_domain: str,
        current_policy: SPFPolicy,
        path: tuple[str, ...],
        *,
        effective: bool = False,
    ):
        nonlocal terminal_policy
        if effective and (current_policy.all_qualifier is not None or current_policy.redirect is None):
            terminal_policy = current_policy

        if current_domain not in visited:
            visited.append(current_domain)

        if len(path) > 1 and (not effective or terminal_policy is None):
            if current_policy.all_qualifier == "+":
                add_issue(
                    "SPF_NESTED_PERMISSIVE_ALL",
                    current_domain,
                    "A referenced SPF policy contains "
                    "a permissive all mechanism.",
                )

            for nested_mechanism in current_policy.mechanisms:
                if nested_mechanism.name == "all":
                    break

                if nested_mechanism.name in ("ip4", "ip6"):
                    network = ipaddress.ip_network(
                        nested_mechanism.argument,
                        strict=False,
                    )

                    if (
                        network.prefixlen == 0
                        and nested_mechanism.qualifier == "+"
                    ):
                        add_issue(
                            "SPF_NESTED_UNRESTRICTED_IP",
                            current_domain,
                            "A referenced SPF policy contains "
                            f"an unrestricted IPv{network.version} "
                            "authorization range.",
                        )


        for mechanism in current_policy.mechanisms:
            if stopped:
                return

            if mechanism.name == "all":
                return

            if mechanism.requires_dns:
                if not count_term(current_domain):
                    return

            if mechanism.name == "include":
                follow(mechanism.argument, path)

            elif (
                mechanism.argument
                and "%" in mechanism.argument
            ):
                add_issue(
                    "SPF_DYNAMIC_MACRO",
                    current_domain,
                    "Dynamic mechanism cannot be fully "
                    "evaluated without message context.",
                )

        if stopped:
            return

        if current_policy.redirect is not None:
            if count_term(current_domain):
                follow(current_policy.redirect, path, effective=effective)

    walk(domain, policy, (domain,), effective=True)

    if invalid:
        status = SPFAnalysisStatus.INVALID
    elif incomplete:
        status = SPFAnalysisStatus.INCOMPLETE
    else:
        status = SPFAnalysisStatus.COMPLETE

    return SPFAnalysisResult(
        status=status,
        dns_terms=dns_terms,
        visited_domains=tuple(visited),
        evidence=tuple(evidence),
        issues=tuple(issues),
        terminal_policy=terminal_policy,
    )


def assess_spf(
    domain: str,
    client: MailDNSClient,
) -> tuple[MailFinding, ...]:
    """Assess SPF configuration and return structured findings."""

    domain = validate_domain(domain)
    root_evidence = client.spf(domain)

    findings = []

    def finding(
        code,
        status,
        configuration_status,
        severity,
        explanation,
        recommendation,
        confidence=Confidence.HIGH,
        evidence=None,
    ):
        return MailFinding(
            domain=domain,
            check_type=CheckType.SPF,
            status=status,
            configuration_status=configuration_status,
            code=code,
            severity=severity,
            explanation=explanation,
            recommendation=recommendation,
            confidence=confidence,
            evidence=(
                (root_evidence,)
                if evidence is None
                else evidence
            ),
        )

    if root_evidence.lookup_status == LookupStatus.NOT_COLLECTED:
        return (
            finding(
                "SPF_NOT_CHECKED",
                AssessmentStatus.NOT_CHECKED,
                ConfigurationStatus.NOT_CHECKED,
                Severity.INFO,
                "SPF collection was not performed.",
                "Repeat the audit with sufficient DNS budget.",
                Confidence.UNKNOWN,
            ),
        )

    if root_evidence.lookup_status == LookupStatus.SOURCE_UNAVAILABLE:
        return (
            finding(
                "SPF_SOURCE_UNAVAILABLE",
                AssessmentStatus.UNKNOWN,
                ConfigurationStatus.SOURCE_UNAVAILABLE,
                Severity.INFO,
                "DNS source is unavailable.",
                "Restore DNS availability and repeat the audit.",
                Confidence.UNKNOWN,
            ),
        )

    if root_evidence.lookup_status == LookupStatus.LOOKUP_FAILED:
        return (
            finding(
                "SPF_LOOKUP_FAILED",
                AssessmentStatus.UNKNOWN,
                ConfigurationStatus.LOOKUP_FAILED,
                Severity.INFO,
                "SPF lookup failed: "
                + (root_evidence.detail or "Unknown DNS error"),
                "Repeat the DNS lookup before assessing SPF.",
                Confidence.UNKNOWN,
            ),
        )

    records = select_spf_records(root_evidence.records)

    if not records:
        return (
            finding(
                "SPF_MISSING",
                AssessmentStatus.FAIL,
                ConfigurationStatus.MISSING,
                Severity.MEDIUM,
                "No SPF policy was found.",
                "Publish an SPF TXT record that authorizes "
                "legitimate senders. For non-sending domains, "
                "consider v=spf1 -all.",
            ),
        )

    if len(records) > 1:
        return (
            finding(
                "SPF_DUPLICATE",
                AssessmentStatus.FAIL,
                ConfigurationStatus.DUPLICATE,
                Severity.HIGH,
                "Multiple SPF policies were found.",
                "Consolidate authorized senders into "
                "a single SPF policy.",
            ),
        )

    try:
        policy = parse_spf(records[0])

    except SPFParseError as exc:
        return (
            finding(
                "SPF_MALFORMED",
                AssessmentStatus.FAIL,
                ConfigurationStatus.MALFORMED,
                Severity.HIGH,
                str(exc),
                "Correct the SPF policy syntax.",
            ),
        )

    analysis = analyze_spf_dependencies(
        domain,
        policy,
        client,
    )

    all_evidence = (
        root_evidence,
        *analysis.evidence,
    )

    terminal = analysis.terminal_policy
    qualifier = terminal.all_qualifier if terminal is not None else None

    if qualifier == "+":
        findings.append(
            finding(
                "SPF_PERMISSIVE_ALL",
                AssessmentStatus.FAIL,
                ConfigurationStatus.INSECURE,
                Severity.HIGH,
                "The SPF policy contains a permissive "
                "all mechanism that returns Pass for "
                "otherwise unmatched senders.",
                "Replace the permissive all mechanism "
                "with an appropriately restrictive policy "
                "after validating legitimate senders.",
                evidence=all_evidence,
            )
        )

    elif qualifier == "?":
        findings.append(
            finding(
                "SPF_NEUTRAL_ALL",
                AssessmentStatus.WARNING,
                ConfigurationStatus.INSECURE,
                Severity.MEDIUM,
                "The SPF policy returns Neutral for "
                "otherwise unmatched senders.",
                "Review authorized senders and consider "
                "a more restrictive SPF policy.",
                evidence=all_evidence,
            )
        )

    elif qualifier == "~":
        findings.append(
            finding(
                "SPF_SOFTFAIL_ALL",
                AssessmentStatus.WARNING,
                ConfigurationStatus.VALID,
                Severity.LOW,
                "The SPF policy uses SoftFail for "
                "otherwise unmatched senders.",
                "Validate legitimate mail sources before "
                "considering migration to -all.",
                evidence=all_evidence,
            )
        )

    elif qualifier is None:
        if terminal is not None:
            findings.append(
                finding(
                    "SPF_NO_TERMINAL_POLICY",
                    AssessmentStatus.WARNING,
                    ConfigurationStatus.VALID,
                    Severity.MEDIUM,
                    "No explicit all mechanism or redirect "
                    "modifier was found. Unmatched senders "
                    "normally receive a Neutral result.",
                    "Define an appropriate terminal SPF policy.",
                    evidence=all_evidence,
                )
            )

        else:
            findings.append(
                finding(
                    "SPF_REDIRECT_POLICY",
                    AssessmentStatus.UNKNOWN,
                    ConfigurationStatus.INCOMPLETE,
                    Severity.INFO,
                    "SPF delegates its terminal policy "
                    "to another domain.",
                    "Review the effective redirected policy.",
                    Confidence.MEDIUM,
                    all_evidence,
                )
            )

    effective_policies = (policy,) if terminal is None or terminal is policy else (policy, terminal)
    for mechanism in (term for effective in effective_policies for term in effective.mechanisms):
        if mechanism.name == "all":
            break

        if mechanism.name == "ptr":
            findings.append(
                finding(
                    "SPF_PTR_MECHANISM",
                    AssessmentStatus.WARNING,
                    ConfigurationStatus.VALID,
                    Severity.LOW,
                    "SPF uses the discouraged ptr mechanism.",
                    "Replace ptr with appropriate a, mx, "
                    "ip4, ip6 or include mechanisms.",
                    evidence=all_evidence,
                )
            )

        if mechanism.name in ("ip4", "ip6"):
            network = ipaddress.ip_network(
                mechanism.argument,
                strict=False,
            )

            if (
                network.prefixlen == 0
                and mechanism.qualifier == "+"
            ):
                findings.append(
                    finding(
                        "SPF_UNRESTRICTED_IP_RANGE",
                        AssessmentStatus.FAIL,
                        ConfigurationStatus.INSECURE,
                        Severity.HIGH,
                        "SPF authorizes an unrestricted "
                        f"IPv{network.version} address range.",
                        "Restrict the authorized network "
                        "to legitimate mail infrastructure.",
                        evidence=all_evidence,
                    )
                )

    for issue in analysis.issues:
        if issue.code in {
            "SPF_NESTED_PERMISSIVE_ALL",
            "SPF_NESTED_UNRESTRICTED_IP",
        }:
            findings.append(
                finding(
                    issue.code,
                    AssessmentStatus.WARNING,
                    ConfigurationStatus.INSECURE,
                    Severity.HIGH,
                    f"{issue.domain}: {issue.detail}",
                    "Review the referenced SPF policy and "
                    "restrict authorization to legitimate "
                    "mail infrastructure.",
                    Confidence.MEDIUM,
                    all_evidence,
                )
            )
            continue

        is_unknown = issue.code in {
            "SPF_DEPENDENCY_LOOKUP_FAILED",
            "SPF_DYNAMIC_MACRO",
            "SPF_RECURSION_LIMIT",
        }

        findings.append(
            finding(
                issue.code,
                (
                    AssessmentStatus.UNKNOWN
                    if is_unknown
                    else AssessmentStatus.WARNING
                ),
                ConfigurationStatus.INCOMPLETE,
                (
                    Severity.INFO
                    if is_unknown
                    else Severity.MEDIUM
                ),
                f"{issue.domain}: {issue.detail}",
                "Review the referenced SPF policy and "
                "resolve dependency or lookup problems.",
                Confidence.MEDIUM,
                all_evidence,
            )
        )

    if not findings:
        findings.append(
            finding(
                "SPF_RESTRICTIVE_POLICY",
                AssessmentStatus.PASS,
                ConfigurationStatus.VALID,
                Severity.INFO,
                "A restrictive -all policy was found. "
                "No issues were identified within the "
                "implemented static checks.",
                "Maintain the policy and periodically "
                "review authorized mail sources.",
                Confidence.MEDIUM,
                all_evidence,
            )
        )

    return tuple(findings)
