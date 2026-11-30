"""DIE-12 scheduler engine, quotas and evidence-backed alert policy.

Offline, deterministic and shadow-only. No network access, provider
activation, scoring promotion, migration or deployment is performed here.
Automatic external monitoring execution is disabled until an explicit
activation context is supplied to :class:`~core.monitoring.engine.MonitoringEngine`.
Import the public API from this package or from the individual modules.
"""
from __future__ import annotations

from .watchlist import (
    AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT,
    DEFAULT_COLLECTION_OPTIONS,
    POLICY_VERSION,
    AuthorizationState,
    Lifecycle,
    WatchlistItem,
    WatchlistService,
)
from .schedule import (
    Clock,
    FixedClock,
    MonitoringSchedule,
    ScheduleOccurrence,
    is_due,
    materialize,
)
from .scheduler import (
    ClaimStrategy,
    Job,
    JobClaim,
    JobClaimer,
    RetryPolicy,
    SchedulerConfig,
    catchup_bound,
)
from .quotas import (
    GAUGE_KINDS,
    OPERATIONAL_CATEGORY,
    MonitoringQuotaLimits,
    MonitoringQuotaManager,
    QuotaDecision,
    QuotaKind,
)
from .alerts import (
    AlertCondition,
    AlertFamily,
    AlertLifecycle,
    AlertOccurrence,
    AlertState,
    SeverityCategory,
    condition_fingerprint,
    normalize_condition,
)
from .policy import (
    ALERT_POLICY_VERSION,
    POLICY_RULES,
    AlertCandidate,
    AlertPolicy,
)
from .engine import ActivationContext, MonitoringEngine

__all__ = [
    "POLICY_VERSION",
    "ALERT_POLICY_VERSION",
    "POLICY_RULES",
    "AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT",
    "DEFAULT_COLLECTION_OPTIONS",
    "AuthorizationState",
    "Lifecycle",
    "WatchlistItem",
    "WatchlistService",
    "Clock",
    "FixedClock",
    "MonitoringSchedule",
    "ScheduleOccurrence",
    "is_due",
    "materialize",
    "ClaimStrategy",
    "Job",
    "JobClaim",
    "JobClaimer",
    "RetryPolicy",
    "SchedulerConfig",
    "catchup_bound",
    "GAUGE_KINDS",
    "OPERATIONAL_CATEGORY",
    "MonitoringQuotaLimits",
    "MonitoringQuotaManager",
    "QuotaDecision",
    "QuotaKind",
    "AlertState",
    "SeverityCategory",
    "AlertFamily",
    "AlertCondition",
    "AlertOccurrence",
    "AlertLifecycle",
    "condition_fingerprint",
    "normalize_condition",
    "AlertCandidate",
    "AlertPolicy",
    "ActivationContext",
    "MonitoringEngine",
]
