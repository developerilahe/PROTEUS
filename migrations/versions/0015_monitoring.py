"""DIE-12: additive continuous-monitoring persistence with tenant-isolated RLS.

Eight new tables hold watchlists and their items, versioned schedules, leased
jobs with a fencing token and a verified state machine, tenant window accounting,
deduplicated alert conditions and occurrences, and an append-only audit trail.
Alert occurrences reference durable evidence and relationship identities by
opaque digest/id instead of duplicating evidence payloads or relationship edges.

No SECURITY DEFINER function and no RLS bypass role is created: cross-tenant
scheduler operations are performed by the store under explicit authorization,
one transaction-local tenant context at a time.  The only new function is a
narrow, non-definer trigger that rejects invalid job transitions and fencing
token regressions.  The application role receives SELECT/INSERT and narrow
column-level UPDATE only; it never receives DELETE or a broad UPDATE.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0015_monitoring"
down_revision = "0014_relationship_intelligence"
branch_labels = None
depends_on = None

TABLES = (
    "watchlists", "watchlist_items", "monitoring_schedules", "monitoring_jobs",
    "monitoring_accounting", "alert_conditions", "alert_occurrences",
    "monitoring_audit",
)

_HEX64 = "'^[0-9a-f]{64}$'"
_JOB_STATES = "'SCHEDULED','QUEUED','RUNNING','COMPLETED','FAILED','CANCELLED','SKIPPED','EXPIRED'"
_TRIGGER_FN = "public.die12_guard_monitoring_job_state"
_TRIGGER = "die12_guard_monitoring_job_state"


def upgrade() -> None:
    op.create_table(
        "watchlists",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("watchlist_id", sa.Uuid(), nullable=False),
        sa.Column("watchlist_key", sa.String(64), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("entity_type", sa.String(32), nullable=False,
                  server_default=sa.text("'DOMAIN'")),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("target_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("policy_version", sa.String(32), nullable=False,
                  server_default=sa.text("'v1'")),
        sa.Column("created_by_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(f"watchlist_key ~ {_HEX64}",
                           name="ck_die12_watchlists_key"),
        sa.CheckConstraint("status IN ('ACTIVE','PAUSED','ARCHIVED')",
                           name="ck_die12_watchlists_status"),
        sa.CheckConstraint("target_count >= 0",
                           name="ck_die12_watchlists_count"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die12_watchlists_json_shapes"),
        sa.UniqueConstraint("organization_id", "watchlist_id",
                            name="uq_die12_watchlists_org_id"),
        sa.UniqueConstraint("organization_id", "watchlist_key",
                            name="uq_die12_watchlists_identity"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_watchlists_id_org"),
    )
    op.create_index("ix_die12_watchlists_status", "watchlists",
                    ["organization_id", "status",
                     sa.text("updated_at DESC")])
    op.create_index("ix_die12_watchlists_created", "watchlists",
                    ["organization_id", sa.text("created_at DESC")])

    op.create_table(
        "watchlist_items",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("watchlist_id", sa.Uuid(), nullable=False),
        sa.Column("item_id", sa.Uuid(), nullable=False),
        sa.Column("item_key", sa.String(64), nullable=False),
        sa.Column("entity", sa.String(512), nullable=False),
        sa.Column("entity_type", sa.String(32), nullable=False,
                  server_default=sa.text("'DOMAIN'")),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("evidence_ref", sa.String(255)),
        sa.Column("observation_digest", sa.String(64)),
        sa.Column("edge_id", sa.Uuid()),
        sa.Column("artifact_id", sa.Uuid()),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["watchlist_id", "organization_id"],
            ["watchlists.watchlist_id", "watchlists.organization_id"],
            name="fk_die12_items_watchlist_org", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["observation_digest", "organization_id"],
            ["evidence_observations.identity_digest",
             "evidence_observations.organization_id"],
            name="fk_die12_items_observation_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["edge_id", "organization_id"],
            ["relationship_edges.edge_id", "relationship_edges.organization_id"],
            name="fk_die12_items_edge_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id", "organization_id"],
            ["intel_artifacts.artifact_id", "intel_artifacts.organization_id"],
            name="fk_die12_items_artifact_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"item_key ~ {_HEX64} "
                           f"AND (observation_digest IS NULL "
                           f"OR observation_digest ~ {_HEX64})",
                           name="ck_die12_items_digests"),
        sa.CheckConstraint("status IN ('ACTIVE','REMOVED','EXPIRED')",
                           name="ck_die12_items_status"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die12_items_json_shapes"),
        sa.UniqueConstraint("organization_id", "watchlist_id", "item_key",
                            name="uq_die12_items_identity"),
        sa.UniqueConstraint("organization_id", "item_id",
                            name="uq_die12_items_org_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_items_id_org"),
    )
    op.create_index("ix_die12_items_watchlist", "watchlist_items",
                    ["organization_id", "watchlist_id", "status", "entity"])
    op.create_index("ix_die12_items_evidence", "watchlist_items",
                    ["organization_id", "observation_digest", "edge_id"])

    op.create_table(
        "monitoring_schedules",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("schedule_id", sa.Uuid(), nullable=False),
        sa.Column("schedule_key", sa.String(64), nullable=False),
        sa.Column("watchlist_id", sa.Uuid(), nullable=False),
        sa.Column("cadence_seconds", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True)),
        sa.Column("last_occurrence_at", sa.DateTime(timezone=True)),
        sa.Column("last_occurrence_key", sa.String(64)),
        sa.Column("occurrence_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("policy_version", sa.String(32), nullable=False,
                  server_default=sa.text("'v1'")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["watchlist_id", "organization_id"],
            ["watchlists.watchlist_id", "watchlists.organization_id"],
            name="fk_die12_schedules_watchlist_org", ondelete="CASCADE",
        ),
        sa.CheckConstraint("cadence_seconds > 0",
                           name="ck_die12_schedules_cadence"),
        sa.CheckConstraint("status IN ('ACTIVE','PAUSED','ARCHIVED')",
                           name="ck_die12_schedules_status"),
        sa.CheckConstraint(f"schedule_key ~ {_HEX64} "
                           f"AND (last_occurrence_key IS NULL "
                           f"OR last_occurrence_key ~ {_HEX64})",
                           name="ck_die12_schedules_digests"),
        sa.CheckConstraint("occurrence_count >= 0",
                           name="ck_die12_schedules_count"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die12_schedules_json_shapes"),
        sa.UniqueConstraint("organization_id", "schedule_id",
                            name="uq_die12_schedules_org_id"),
        sa.UniqueConstraint("organization_id", "schedule_key",
                            name="uq_die12_schedules_identity"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_schedules_id_org"),
    )
    # The global index serves the explicitly authorized cross-tenant due scan;
    # the tenant index serves ordinary tenant-scoped list/claim paths.
    op.create_index("ix_die12_schedules_due_tenant", "monitoring_schedules",
                    ["organization_id", "status", "next_run_at", "schedule_id"])
    op.create_index("ix_die12_schedules_due_global", "monitoring_schedules",
                    ["status", "next_run_at"])
    op.create_index("ix_die12_schedules_watchlist", "monitoring_schedules",
                    ["organization_id", "watchlist_id"])

    op.create_table(
        "monitoring_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("schedule_id", sa.Uuid()),
        sa.Column("watchlist_id", sa.Uuid()),
        sa.Column("occurrence_key", sa.String(64)),
        sa.Column("occurrence_at", sa.DateTime(timezone=True)),
        sa.Column("state", sa.String(16), nullable=False,
                  server_default=sa.text("'SCHEDULED'")),
        sa.Column("generation", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("attempt", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("worker_id", sa.String(128)),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.Column("queued_at", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("result_ref", sa.String(255)),
        sa.Column("error_code", sa.String(64)),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["schedule_id", "organization_id"],
            ["monitoring_schedules.schedule_id",
             "monitoring_schedules.organization_id"],
            name="fk_die12_jobs_schedule_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["watchlist_id", "organization_id"],
            ["watchlists.watchlist_id", "watchlists.organization_id"],
            name="fk_die12_jobs_watchlist_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"state IN ({_JOB_STATES})",
                           name="ck_die12_jobs_state"),
        sa.CheckConstraint("generation >= 0 AND attempt >= 0",
                           name="ck_die12_jobs_counters"),
        sa.CheckConstraint(f"occurrence_key IS NULL OR occurrence_key ~ {_HEX64}",
                           name="ck_die12_jobs_occurrence_key"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die12_jobs_json_shapes"),
        # Unique scheduled-occurrence identity: one job per schedule and due
        # instant, even when materialization is retried or delivered twice.
        sa.UniqueConstraint("organization_id", "schedule_id", "occurrence_key",
                            name="uq_die12_jobs_occurrence"),
        sa.UniqueConstraint("organization_id", "job_id",
                            name="uq_die12_jobs_org_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_jobs_id_org"),
    )
    op.create_index("ix_die12_jobs_due_claim", "monitoring_jobs",
                    ["organization_id", "state", "lease_until", "created_at"])
    op.create_index("ix_die12_jobs_due_global", "monitoring_jobs",
                    ["state", "lease_until"])
    op.create_index("ix_die12_jobs_history", "monitoring_jobs",
                    ["organization_id", sa.text("created_at DESC"),
                     sa.text("job_id DESC")])
    op.create_index("ix_die12_jobs_schedule", "monitoring_jobs",
                    ["organization_id", "schedule_id",
                     sa.text("occurrence_at DESC")])

    op.create_table(
        "monitoring_accounting",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("accounting_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid()),
        sa.Column("kind", sa.String(48), nullable=False),
        sa.Column("window_kind", sa.String(8), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("units", sa.Integer(), nullable=False,
                  server_default=sa.text("1")),
        sa.Column("reserved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["job_id", "organization_id"],
            ["monitoring_jobs.job_id", "monitoring_jobs.organization_id"],
            name="fk_die12_accounting_job_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("window_kind IN ('minute','day','month')",
                           name="ck_die12_accounting_window"),
        sa.CheckConstraint("units > 0", name="ck_die12_accounting_units"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object'",
                           name="ck_die12_accounting_json_shape"),
        sa.UniqueConstraint("organization_id", "accounting_id",
                            name="uq_die12_accounting_org_id"),
        sa.UniqueConstraint("organization_id", "job_id", "kind",
                            "window_kind", "window_start",
                            name="uq_die12_accounting_reservation"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_accounting_id_org"),
    )
    op.create_index("ix_die12_accounting_quota", "monitoring_accounting",
                    ["organization_id", "kind", "window_kind", "window_start"])
    op.create_index("ix_die12_accounting_job", "monitoring_accounting",
                    ["organization_id", "job_id"])

    op.create_table(
        "alert_conditions",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("condition_id", sa.Uuid(), nullable=False),
        sa.Column("condition_fingerprint", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(32), nullable=False),
        sa.Column("watchlist_id", sa.Uuid()),
        sa.Column("schedule_id", sa.Uuid()),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False,
                  server_default=sa.text("'INFO'")),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("rule", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_by_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["watchlist_id", "organization_id"],
            ["watchlists.watchlist_id", "watchlists.organization_id"],
            name="fk_die12_conditions_watchlist_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["schedule_id", "organization_id"],
            ["monitoring_schedules.schedule_id",
             "monitoring_schedules.organization_id"],
            name="fk_die12_conditions_schedule_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"condition_fingerprint ~ {_HEX64}",
                           name="ck_die12_conditions_fingerprint"),
        sa.CheckConstraint("severity IN ('INFO','WARNING','CRITICAL')",
                           name="ck_die12_conditions_severity"),
        sa.CheckConstraint("status IN ('ACTIVE','DISABLED')",
                           name="ck_die12_conditions_status"),
        sa.CheckConstraint("jsonb_typeof(rule) = 'object' "
                           "AND jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die12_conditions_json_shapes"),
        sa.UniqueConstraint("organization_id", "condition_fingerprint",
                            "policy_version",
                            name="uq_die12_conditions_identity"),
        sa.UniqueConstraint("organization_id", "condition_id",
                            name="uq_die12_conditions_org_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_conditions_id_org"),
    )
    op.create_index("ix_die12_conditions_status", "alert_conditions",
                    ["organization_id", "status",
                     sa.text("updated_at DESC")])
    op.create_index("ix_die12_conditions_watchlist", "alert_conditions",
                    ["organization_id", "watchlist_id"])

    op.create_table(
        "alert_occurrences",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("occurrence_id", sa.Uuid(), nullable=False),
        sa.Column("occurrence_key", sa.String(64), nullable=False),
        sa.Column("occurrence_digest", sa.String(64), nullable=False),
        sa.Column("condition_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid()),
        sa.Column("watchlist_item_id", sa.Uuid()),
        sa.Column("entity", sa.String(512), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False,
                  server_default=sa.text("'INFO'")),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'NEW'")),
        sa.Column("evidence_ref", sa.String(255)),
        sa.Column("observation_digest", sa.String(64)),
        sa.Column("edge_id", sa.Uuid()),
        sa.Column("artifact_id", sa.Uuid()),
        sa.Column("detail", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ack_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("ack_at", sa.DateTime(timezone=True)),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column("resolution_code", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["condition_id", "organization_id"],
            ["alert_conditions.condition_id",
             "alert_conditions.organization_id"],
            name="fk_die12_alerts_condition_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["job_id", "organization_id"],
            ["monitoring_jobs.job_id", "monitoring_jobs.organization_id"],
            name="fk_die12_alerts_job_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["watchlist_item_id", "organization_id"],
            ["watchlist_items.item_id", "watchlist_items.organization_id"],
            name="fk_die12_alerts_item_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["observation_digest", "organization_id"],
            ["evidence_observations.identity_digest",
             "evidence_observations.organization_id"],
            name="fk_die12_alerts_observation_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["edge_id", "organization_id"],
            ["relationship_edges.edge_id", "relationship_edges.organization_id"],
            name="fk_die12_alerts_edge_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id", "organization_id"],
            ["intel_artifacts.artifact_id", "intel_artifacts.organization_id"],
            name="fk_die12_alerts_artifact_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"occurrence_key ~ {_HEX64} "
                           f"AND occurrence_digest ~ {_HEX64} "
                           f"AND (observation_digest IS NULL "
                           f"OR observation_digest ~ {_HEX64})",
                           name="ck_die12_alerts_digests"),
        sa.CheckConstraint("severity IN ('INFO','WARNING','CRITICAL')",
                           name="ck_die12_alerts_severity"),
        sa.CheckConstraint("status IN ('NEW','ACKNOWLEDGED','RESOLVED','SUPPRESSED')",
                           name="ck_die12_alerts_status"),
        sa.CheckConstraint("jsonb_typeof(detail) = 'object'",
                           name="ck_die12_alerts_json_shape"),
        sa.UniqueConstraint("organization_id", "occurrence_key",
                            name="uq_die12_alerts_identity"),
        sa.UniqueConstraint("organization_id", "occurrence_id",
                            name="uq_die12_alerts_org_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_alerts_id_org"),
    )
    # Alert inbox, per-condition history and opaque evidence references.
    op.create_index("ix_die12_alerts_inbox", "alert_occurrences",
                    ["organization_id", "status",
                     sa.text("created_at DESC"), sa.text("occurrence_id DESC")])
    op.create_index("ix_die12_alerts_condition", "alert_occurrences",
                    ["organization_id", "condition_id",
                     sa.text("last_seen_at DESC")])
    op.create_index("ix_die12_alerts_evidence", "alert_occurrences",
                    ["organization_id", "observation_digest", "edge_id",
                     "artifact_id"])
    op.create_index("ix_die12_alerts_entity", "alert_occurrences",
                    ["organization_id", "entity", sa.text("created_at DESC")])

    op.create_table(
        "monitoring_audit",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False,
                  server_default=sa.text("'system'")),
        sa.Column("actor_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("target_type", sa.String(32)),
        sa.Column("target_id", sa.Uuid()),
        sa.Column("reason_code", sa.String(64)),
        sa.Column("detail", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("jsonb_typeof(detail) = 'object'",
                           name="ck_die12_audit_detail_shape"),
        sa.UniqueConstraint("organization_id", "audit_id",
                            name="uq_die12_audit_org_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die12_audit_id_org"),
    )
    op.create_index("ix_die12_audit_created", "monitoring_audit",
                    ["organization_id", sa.text("created_at DESC")])
    op.create_index("ix_die12_audit_event", "monitoring_audit",
                    ["organization_id", "event_type",
                     sa.text("created_at DESC")])
    op.create_index("ix_die12_audit_target", "monitoring_audit",
                    ["organization_id", "target_type", "target_id"])

    # Narrow backstop for the job state machine.  This plain (not SECURITY
    # DEFINER) trigger reads OLD/NEW only; it never changes tenant context or
    # queries another table, and is not executable by the application role.
    op.execute(f"""
        CREATE FUNCTION {_TRIGGER_FN}() RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $fn$
        DECLARE
            v_allowed text[];
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'SCHEDULED' OR NEW.generation <> 0 THEN
                    RAISE EXCEPTION 'invalid_initial_job_state'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
               OR NEW.job_id IS DISTINCT FROM OLD.job_id
               OR NEW.occurrence_key IS DISTINCT FROM OLD.occurrence_key THEN
                RAISE EXCEPTION 'immutable_job_identity' USING ERRCODE = '23514';
            END IF;
            IF NEW.generation < OLD.generation THEN
                RAISE EXCEPTION 'stale_fencing_token' USING ERRCODE = '40001';
            END IF;
            IF NEW.state IS DISTINCT FROM OLD.state THEN
                v_allowed := CASE OLD.state
                    WHEN 'SCHEDULED' THEN ARRAY['QUEUED','CANCELLED','SKIPPED','EXPIRED']
                    WHEN 'QUEUED' THEN ARRAY['RUNNING','FAILED','CANCELLED','EXPIRED']
                    WHEN 'RUNNING' THEN ARRAY['COMPLETED','FAILED','CANCELLED','SKIPPED','EXPIRED']
                    WHEN 'FAILED' THEN ARRAY['QUEUED']
                    WHEN 'SKIPPED' THEN ARRAY['QUEUED']
                    WHEN 'EXPIRED' THEN ARRAY['QUEUED']
                    ELSE ARRAY[]::text[] END;
                IF NOT (NEW.state = ANY(v_allowed)) THEN
                    RAISE EXCEPTION 'invalid_job_transition' USING ERRCODE = '23514';
                END IF;
                IF NEW.state = 'QUEUED' AND NEW.generation <> OLD.generation + 1 THEN
                    RAISE EXCEPTION 'invalid_fencing_token_increment'
                        USING ERRCODE = '40001';
                END IF;
            END IF;
            RETURN NEW;
        END
        $fn$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {_TRIGGER_FN}() FROM PUBLIC")
    op.execute(
        f"CREATE TRIGGER {_TRIGGER} BEFORE INSERT OR UPDATE ON "
        f"public.monitoring_jobs FOR EACH ROW EXECUTE FUNCTION {_TRIGGER_FN}()"
    )

    # FORCE RLS applies to the owner too.  The owner policy exists for
    # migration/maintenance only and is never granted to proteus_app.
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY die12_owner_all ON public.{table} "
            "FOR ALL TO proteus_owner USING (true) WITH CHECK (true)"
        )
        op.execute(
            f"CREATE POLICY die12_app_select ON public.{table} FOR SELECT "
            "TO proteus_app USING (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die12_app_insert ON public.{table} FOR INSERT "
            "TO proteus_app WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON TABLE public.{table} TO proteus_app")

    mutable = {
        "watchlists": "name, status, target_count, policy_version, metadata, "
                      "restrictions, updated_at, deleted_at",
        "watchlist_items": "status, evidence_ref, updated_at",
        "monitoring_schedules": "status, next_run_at, last_run_at, "
                                "last_occurrence_at, last_occurrence_key, "
                                "occurrence_count, updated_at",
        "monitoring_jobs": "state, generation, attempt, worker_id, lease_until, "
                           "queued_at, started_at, heartbeat_at, finished_at, "
                           "result_ref, error_code, updated_at",
        "alert_conditions": "name, severity, status, rule, updated_at",
        "alert_occurrences": "severity, status, last_seen_at, ack_user_id, "
                             "ack_at, resolved_at, resolution_code, updated_at",
    }
    for table in TABLES:
        op.execute(
            f"CREATE POLICY die12_app_update ON public.{table} FOR UPDATE "
            "TO proteus_app USING (organization_id = public.current_organization_id()) "
            "WITH CHECK (organization_id = public.current_organization_id())"
        )
        if table in mutable:
            op.execute(
                f"GRANT UPDATE ({mutable[table]}) ON TABLE public.{table} "
                "TO proteus_app"
            )
    # Append-only tables: policy exists, but no column UPDATE or DELETE grant.
    # No DELETE grant exists on any DIE-12 table.


def downgrade() -> None:
    op.execute(f"DROP TRIGGER IF EXISTS {_TRIGGER} ON public.monitoring_jobs")
    op.execute(f"DROP FUNCTION IF EXISTS {_TRIGGER_FN}()")
    for table in TABLES:
        for policy in ("die12_app_update", "die12_app_insert",
                       "die12_app_select", "die12_owner_all"):
            op.execute(f"DROP POLICY IF EXISTS {policy} ON public.{table}")
    for table in (
        "monitoring_audit", "alert_occurrences", "alert_conditions",
        "monitoring_accounting", "monitoring_jobs", "monitoring_schedules",
        "watchlist_items", "watchlists",
    ):
        op.drop_table(table)
