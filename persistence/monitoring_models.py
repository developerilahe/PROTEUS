"""DIE-12 SQLAlchemy Core definitions for continuous-monitoring tables.

Created by ``migrations/versions/0015_monitoring.py``.  Core tables are used
deliberately: the store issues narrow DML only and never exposes a mapped
object, a provider body, a credential or a filesystem path.  Every table has
``organization_id`` because all eight are FORCE-RLS and every tenant-aware
foreign key includes the tenant column.
"""
from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

metadata = sa.MetaData()

WATCHLIST_ACTIVE = "ACTIVE"
WATCHLIST_PAUSED = "PAUSED"
WATCHLIST_ARCHIVED = "ARCHIVED"
ITEM_ACTIVE = "ACTIVE"
ITEM_REMOVED = "REMOVED"
ITEM_EXPIRED = "EXPIRED"
SCHEDULE_ACTIVE = "ACTIVE"
SCHEDULE_PAUSED = "PAUSED"
SCHEDULE_ARCHIVED = "ARCHIVED"

JOB_SCHEDULED = "SCHEDULED"
JOB_QUEUED = "QUEUED"
JOB_RUNNING = "RUNNING"
JOB_COMPLETED = "COMPLETED"
JOB_FAILED = "FAILED"
JOB_CANCELLED = "CANCELLED"
JOB_SKIPPED = "SKIPPED"
JOB_EXPIRED = "EXPIRED"
JOB_TERMINAL = frozenset({JOB_COMPLETED, JOB_FAILED, JOB_CANCELLED,
                          JOB_SKIPPED, JOB_EXPIRED})
JOB_RETRYABLE = frozenset({JOB_FAILED, JOB_SKIPPED, JOB_EXPIRED})

ALERT_NEW = "NEW"
ALERT_ACKNOWLEDGED = "ACKNOWLEDGED"
ALERT_RESOLVED = "RESOLVED"
ALERT_SUPPRESSED = "SUPPRESSED"

WINDOW_MINUTE = "minute"
WINDOW_DAY = "day"
WINDOW_MONTH = "month"
WINDOWS = frozenset({WINDOW_MINUTE, WINDOW_DAY, WINDOW_MONTH})


def _id() -> sa.Column:
    return sa.Column("id", sa.Uuid(), primary_key=True,
                     server_default=sa.text("gen_random_uuid()"))


def _org() -> sa.Column:
    return sa.Column("organization_id", sa.Uuid(), nullable=False)

watchlists = sa.Table(
    "watchlists", metadata,
    _id(), _org(),
    sa.Column("watchlist_id", sa.Uuid(), nullable=False),
    sa.Column("watchlist_key", sa.String(64), nullable=False),
    sa.Column("name", sa.String(255), nullable=False),
    sa.Column("entity_type", sa.String(32), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("target_count", sa.Integer(), nullable=False),
    sa.Column("policy_version", sa.String(32), nullable=False),
    sa.Column("created_by_user_id", sa.Uuid()),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("deleted_at", sa.DateTime(timezone=True)),
)

watchlist_items = sa.Table(
    "watchlist_items", metadata,
    _id(), _org(),
    sa.Column("watchlist_id", sa.Uuid(), nullable=False),
    sa.Column("item_id", sa.Uuid(), nullable=False),
    sa.Column("item_key", sa.String(64), nullable=False),
    sa.Column("entity", sa.String(512), nullable=False),
    sa.Column("entity_type", sa.String(32), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("evidence_ref", sa.String(255)),
    sa.Column("observation_digest", sa.String(64)),
    sa.Column("edge_id", sa.Uuid()),
    sa.Column("artifact_id", sa.Uuid()),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

monitoring_schedules = sa.Table(
    "monitoring_schedules", metadata,
    _id(), _org(),
    sa.Column("schedule_id", sa.Uuid(), nullable=False),
    sa.Column("schedule_key", sa.String(64), nullable=False),
    sa.Column("watchlist_id", sa.Uuid(), nullable=False),
    sa.Column("cadence_seconds", sa.Integer(), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("last_run_at", sa.DateTime(timezone=True)),
    sa.Column("last_occurrence_at", sa.DateTime(timezone=True)),
    sa.Column("last_occurrence_key", sa.String(64)),
    sa.Column("occurrence_count", sa.Integer(), nullable=False),
    sa.Column("policy_version", sa.String(32), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

monitoring_jobs = sa.Table(
    "monitoring_jobs", metadata,
    _id(), _org(),
    sa.Column("job_id", sa.Uuid(), nullable=False),
    sa.Column("schedule_id", sa.Uuid()),
    sa.Column("watchlist_id", sa.Uuid()),
    sa.Column("occurrence_key", sa.String(64)),
    sa.Column("occurrence_at", sa.DateTime(timezone=True)),
    sa.Column("state", sa.String(16), nullable=False),
    sa.Column("generation", sa.Integer(), nullable=False),
    sa.Column("attempt", sa.Integer(), nullable=False),
    sa.Column("worker_id", sa.String(128)),
    sa.Column("lease_until", sa.DateTime(timezone=True)),
    sa.Column("queued_at", sa.DateTime(timezone=True)),
    sa.Column("started_at", sa.DateTime(timezone=True)),
    sa.Column("heartbeat_at", sa.DateTime(timezone=True)),
    sa.Column("finished_at", sa.DateTime(timezone=True)),
    sa.Column("result_ref", sa.String(255)),
    sa.Column("error_code", sa.String(64)),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

monitoring_accounting = sa.Table(
    "monitoring_accounting", metadata,
    _id(), _org(),
    sa.Column("accounting_id", sa.Uuid(), nullable=False),
    sa.Column("job_id", sa.Uuid()),
    sa.Column("kind", sa.String(48), nullable=False),
    sa.Column("window_kind", sa.String(8), nullable=False),
    sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
    sa.Column("units", sa.Integer(), nullable=False),
    sa.Column("reserved_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

alert_conditions = sa.Table(
    "alert_conditions", metadata,
    _id(), _org(),
    sa.Column("condition_id", sa.Uuid(), nullable=False),
    sa.Column("condition_fingerprint", sa.String(64), nullable=False),
    sa.Column("policy_version", sa.String(32), nullable=False),
    sa.Column("watchlist_id", sa.Uuid()),
    sa.Column("schedule_id", sa.Uuid()),
    sa.Column("name", sa.String(255), nullable=False),
    sa.Column("severity", sa.String(16), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("rule", JSONB(), nullable=False),
    sa.Column("created_by_user_id", sa.Uuid()),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

alert_occurrences = sa.Table(
    "alert_occurrences", metadata,
    _id(), _org(),
    sa.Column("occurrence_id", sa.Uuid(), nullable=False),
    sa.Column("occurrence_key", sa.String(64), nullable=False),
    sa.Column("occurrence_digest", sa.String(64), nullable=False),
    sa.Column("condition_id", sa.Uuid(), nullable=False),
    sa.Column("job_id", sa.Uuid()),
    sa.Column("watchlist_item_id", sa.Uuid()),
    sa.Column("entity", sa.String(512), nullable=False),
    sa.Column("severity", sa.String(16), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("evidence_ref", sa.String(255)),
    sa.Column("observation_digest", sa.String(64)),
    sa.Column("edge_id", sa.Uuid()),
    sa.Column("artifact_id", sa.Uuid()),
    sa.Column("detail", JSONB(), nullable=False),
    sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("ack_user_id", sa.Uuid()),
    sa.Column("ack_at", sa.DateTime(timezone=True)),
    sa.Column("resolved_at", sa.DateTime(timezone=True)),
    sa.Column("resolution_code", sa.String(64)),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

monitoring_audit = sa.Table(
    "monitoring_audit", metadata,
    _id(), _org(),
    sa.Column("audit_id", sa.Uuid(), nullable=False),
    sa.Column("event_type", sa.String(64), nullable=False),
    sa.Column("action", sa.String(64), nullable=False),
    sa.Column("actor", sa.String(128), nullable=False),
    sa.Column("actor_user_id", sa.Uuid()),
    sa.Column("target_type", sa.String(32)),
    sa.Column("target_id", sa.Uuid()),
    sa.Column("reason_code", sa.String(64)),
    sa.Column("detail", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

TABLES = (
    watchlists, watchlist_items, monitoring_schedules, monitoring_jobs,
    monitoring_accounting, alert_conditions, alert_occurrences,
    monitoring_audit,
)

__all__ = [
    "ALERT_ACKNOWLEDGED", "ALERT_NEW", "ALERT_RESOLVED", "ALERT_SUPPRESSED",
    "ITEM_ACTIVE", "ITEM_EXPIRED", "ITEM_REMOVED", "JOB_CANCELLED",
    "JOB_COMPLETED", "JOB_EXPIRED", "JOB_FAILED", "JOB_QUEUED",
    "JOB_RETRYABLE", "JOB_RUNNING", "JOB_SCHEDULED", "JOB_SKIPPED",
    "JOB_TERMINAL", "SCHEDULE_ACTIVE", "SCHEDULE_ARCHIVED",
    "SCHEDULE_PAUSED", "WATCHLIST_ACTIVE", "WATCHLIST_ARCHIVED",
    "WATCHLIST_PAUSED", "WINDOW_DAY", "WINDOW_MINUTE", "WINDOW_MONTH",
    "WINDOWS", "alert_conditions", "alert_occurrences", "metadata",
    "monitoring_accounting", "monitoring_audit", "monitoring_jobs",
    "monitoring_schedules", "TABLES", "watchlist_items", "watchlists",
]
