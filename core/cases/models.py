"""DIE-14 analyst-case domain vocabulary. Pure Python: no DB, no AI, no I/O."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID


class CaseStatus(str, Enum):
    OPEN = "OPEN"
    TRIAGING = "TRIAGING"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_EVIDENCE = "AWAITING_EVIDENCE"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class CasePriority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CaseDisposition(str, Enum):
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    LEGITIMATE_ASSOCIATION = "legitimate_association"
    SUSPECTED_IMPERSONATION = "suspected_impersonation"
    INDEPENDENTLY_CONFIRMED_ABUSE = "independently_confirmed_abuse"


class CaseAction(str, Enum):
    READ = "read"
    CREATE = "create"
    ASSIGN = "assign"
    COMMENT = "comment"
    LINK = "link"
    TRANSITION = "transition"
    DISPOSITION = "disposition"
    ARCHIVE = "archive"


class CaseError(Exception):
    """Base for service errors; ``code`` is safe to expose to clients."""

    code = "case_error"
    status = 400


class CasePermissionError(CaseError):
    code = "case_permission_denied"
    status = 403


class CaseNotFoundError(CaseError):
    code = "case_not_found"
    status = 404


class CaseVersionConflict(CaseError):
    code = "case_version_conflict"
    status = 409


class CaseTransitionError(CaseError):
    code = "case_invalid_transition"
    status = 422


class CaseValidationError(CaseError):
    code = "case_invalid_request"
    status = 422


class CaseUnavailableError(CaseError):
    code = "case_unavailable"
    status = 503


TITLE_MAX = 200
DESCRIPTION_MAX = 4000
COMMENT_MAX = 2000
TASK_TITLE_MAX = 200
TASK_DESCRIPTION_MAX = 2000
JUSTIFICATION_MAX = 500
EVIDENCE_REF_MAX = 320
MAX_COMMENTS = 100
MAX_TASKS = 50
MAX_EVIDENCE = 32
MAX_ACTIVITY = 200
MAX_PAGE = 100
STRONG_DISPOSITIONS = frozenset({
    CaseDisposition.SUSPECTED_IMPERSONATION.value,
    CaseDisposition.INDEPENDENTLY_CONFIRMED_ABUSE.value,
})


@dataclass(frozen=True)
class CaseRecord:
    id: UUID
    organization_id: UUID
    case_id: UUID
    title: str
    description: str
    creator_user_id: UUID | None
    assignee_user_id: UUID | None
    status: str
    priority: str
    disposition: str | None
    justification: str | None
    version: int
    source_alert_id: str | None
    source_investigation_id: UUID | None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None
    archived_at: datetime | None

    @property
    def archived(self) -> bool:
        return self.archived_at is not None


@dataclass(frozen=True)
class CaseComment:
    id: UUID
    case_id: UUID
    author_user_id: UUID | None
    body: str
    created_at: datetime


@dataclass(frozen=True)
class CaseTask:
    id: UUID
    task_id: UUID
    case_id: UUID
    title: str
    description: str
    assignee_user_id: UUID | None
    completed: bool
    completed_by_user_id: UUID | None
    completed_at: datetime | None
    version: int
    created_at: datetime


@dataclass(frozen=True)
class CaseEvidenceLink:
    id: UUID
    case_id: UUID
    evidence_kind: str
    evidence_ref: str
    digest: str | None
    available: bool
    unavailable_reason: str | None
    created_at: datetime


@dataclass(frozen=True)
class CaseActivity:
    id: UUID
    case_id: UUID
    actor_user_id: UUID | None
    event_type: str
    old_state: dict[str, Any]
    new_state: dict[str, Any]
    detail: dict[str, Any]
    created_at: datetime


@dataclass
class CaseContext:
    """Bounded, permission-checked snapshot handed to advisory AI handlers."""

    case: dict[str, Any] = field(default_factory=dict)
    comments: list[dict[str, Any]] = field(default_factory=list)
    tasks: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    unavailable_evidence: list[dict[str, Any]] = field(default_factory=list)
    activity: list[dict[str, Any]] = field(default_factory=list)
    truncation: dict[str, Any] = field(default_factory=dict)
