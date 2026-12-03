"""Orchestrate one stateless, bounded Mail Shield audit."""

from dataclasses import replace

from core.enrichment.models import LookupStatus

from .dns_client import MailDNSClient, validate_domain, validate_query_name, validate_selector
from .models import AssessmentStatus, CheckType, ConfigurationStatus, MailAuditResult, MailEvidence, MailFinding
from .mta_sts import assess_mta_sts
from .policies import assess_dkim, assess_dmarc, assess_mx, assess_tls_rpt, finding, policy_record, tags
from .spf import assess_spf, select_spf_records

MAX_SELECTORS = 8
_POLICY_VERSIONS = {
    CheckType.DMARC: "DMARC1",
    CheckType.MTA_STS: "STSv1",
    CheckType.TLS_RPT: "TLSRPTv1",
}


def _published_evidence(finding: MailFinding) -> MailFinding:
    """Keep protocol evidence without unrelated TXT values such as verification tokens."""
    if finding.check_type == CheckType.SPF:
        evidence = tuple(replace(item, records=select_spf_records(item.records)) for item in finding.evidence)
    elif finding.check_type in _POLICY_VERSIONS:
        version = _POLICY_VERSIONS[finding.check_type]
        evidence = tuple(
            replace(item, records=policy_record(item, version))
            if item.record_type == "TXT" else item
            for item in finding.evidence
        )
    else:
        return finding
    return replace(finding, evidence=evidence)


def audit_inputs(domain: str, selectors: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    domain = validate_domain(domain)
    if len(selectors) > MAX_SELECTORS:
        raise ValueError(f"Supply at most {MAX_SELECTORS} DKIM selectors")
    selectors = tuple(dict.fromkeys(validate_selector(selector) for selector in selectors))
    for name in (f"_mta-sts.{domain}", f"_smtp._tls.{domain}", f"mta-sts.{domain}"):
        validate_query_name(name)
    for selector in selectors:
        validate_query_name(f"{selector}._domainkey.{domain}")
    return domain, selectors


def audit_domain(
    domain: str, selectors: tuple[str, ...] = (), *, client: MailDNSClient | None = None,
) -> MailAuditResult:
    domain, selectors = audit_inputs(domain, selectors)
    client = MailDNSClient() if client is None else client
    mx, mx_hosts = assess_mx(domain, client.mx(domain))
    dmarc = _collect_dmarc(domain, client, mx.evidence[0])
    tls_rpt = assess_tls_rpt(domain, client.tls_rpt(domain))
    dkim = tuple(assess_dkim(domain, selector, client.dkim(domain, selector)) for selector in selectors)
    if not dkim:
        dkim = (finding(
            domain, CheckType.DKIM, "NOT_CHECKED", AssessmentStatus.NOT_CHECKED,
            ConfigurationStatus.NOT_CHECKED, "No DKIM selector was supplied.",
            "Enter the selectors published by the mail provider to assess their keys.",
        ),)
    spf = assess_spf(domain, client)
    mta_sts = assess_mta_sts(domain, client, mx_hosts, mx)
    findings = (*spf, *dkim, dmarc, mta_sts, tls_rpt, mx)
    return MailAuditResult(
        domain=domain, findings=tuple(map(_published_evidence, findings)), selectors=selectors,
        dns_queries_used=client.queries_used, runtime_seconds=round(client.runtime_seconds, 3),
    )


def _collect_dmarc(domain: str, client: MailDNSClient, existence: MailEvidence) -> MailFinding:
    direct = client.dmarc(domain)
    if direct.lookup_status not in (LookupStatus.FOUND, LookupStatus.NO_RECORDS) or policy_record(direct, "DMARC1"):
        return assess_dmarc(domain, direct)
    parents = []
    labels = domain.split(".")
    for count in range(min(7, len(labels) - 1), 0, -1):
        parent = client.dmarc(".".join(labels[-count:]))
        parents.append(parent)
        if parent.lookup_status not in (LookupStatus.FOUND, LookupStatus.NO_RECORDS):
            break
        candidates = policy_record(parent, "DMARC1")
        if len(candidates) == 1:
            try:
                psd = tags(candidates[0]).get("psd")
            except ValueError:
                continue
            if psd in ("y", "n"):
                break
    return assess_dmarc(domain, direct, parents=tuple(parents), domain_existence=existence)
