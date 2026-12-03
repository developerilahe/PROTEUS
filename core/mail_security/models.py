
"""Structured evidence and assessment models for PROTEUS Mail Shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from core.enrichment.models import LookupStatus


class CheckType(str, Enum):
    SPF = "spf"
    DKIM = "dkim"
    DMARC = "dmarc"
    MTA_STS = "mta_sts"
    TLS_RPT = "tls_rpt"
    MX = "mx"


class AssessmentStatus(str, Enum):
    PASS = "pass"
    WARNING = "warning"
    FAIL = "fail"
    UNKNOWN = "unknown"
    NOT_CHECKED = "not_checked"


class ConfigurationStatus(str, Enum):
    VALID = "valid"
    MISSING = "missing"
    MALFORMED = "malformed"
    DUPLICATE = "duplicate"
    INSECURE = "insecure"
    REVOKED = "revoked"
    LOOKUP_FAILED = "lookup_failed"
    SOURCE_UNAVAILABLE = "source_unavailable"
    INCOMPLETE = "incomplete"
    NOT_CHECKED = "not_checked"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class MailEvidence:
    query_name: str
    record_type: str
    lookup_status: LookupStatus
    records: tuple[str, ...] = ()
    source: str | None = None
    checked_at: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class MailFinding:
    domain: str
    check_type: CheckType
    status: AssessmentStatus
    configuration_status: ConfigurationStatus
    code: str
    severity: Severity
    explanation: str
    recommendation: str
    confidence: Confidence
    evidence: tuple[MailEvidence, ...] = ()
    selector: str | None = None
    assessed_at: str = field(default_factory=utc_now)


@dataclass(frozen=True)
class MailAuditResult:
    domain: str
    findings: tuple[MailFinding, ...] = ()
    selectors: tuple[str, ...] = ()
    dns_queries_used: int = 0
    runtime_seconds: float = 0.0
    assessed_at: str = field(default_factory=utc_now)
    limitations: tuple[str, ...] = (
        "Configuration assessment does not verify individual email messages.",
        "Email security weaknesses do not establish malicious domain activity.",
        "DKIM coverage is limited to explicitly supplied selectors.",
    )
