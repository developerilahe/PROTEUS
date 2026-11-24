"""CP5.1 database foundation: AI usage, quotas, idempotency, shared rate limits.

Implements Spec §3 (schema), §10 (RLS/grants/definers), §13 (migration),
§28.4 (operator recovery). Roles are provisioned by the privileged bootstrap
(deploy/dev/init/02_cp5_roles.sh, Spec §13.1) BEFORE this migration runs;
proteus_owner has no CREATEROLE. Function ownership is transferred via the
role memberships granted by that bootstrap.

Downgrade drops only CP5 objects. DATA LOSS: all CP5 usage, quota, audit,
idempotency, recovery-audit, pricing, and rate-limit data is permanently
deleted. Roles are bootstrap-managed and are not dropped here.

Revision ID: 0006_ai_usage_quotas_rate_limits
Revises: 0005_persistent_intelligence
Create Date: 2026-11-23
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_ai_usage_quotas_rate_limits"
down_revision = "0005_persistent_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ------------------------------------------------------------------ tables
    op.create_table(
        "organization_ai_quotas",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("plan_code", sa.String(32), nullable=False),
        sa.Column("daily_requests", sa.Integer(), nullable=False),
        sa.Column("monthly_requests", sa.Integer(), nullable=False),
        sa.Column("user_daily_requests", sa.Integer(), nullable=False),
        sa.Column("monthly_tokens", sa.BigInteger(), nullable=False),
        sa.Column("monthly_cost_micros", sa.BigInteger(), nullable=False),
        sa.Column("operation_limits", postgresql.JSONB(), nullable=True),
        sa.Column("updated_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"],
            name="fk_org_ai_quotas_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"], ["users.id"],
            name="fk_org_ai_quotas_updated_by", ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("organization_id", name="pk_organization_ai_quotas"),
        sa.CheckConstraint("daily_requests >= 0", name="ck_org_ai_quotas_daily"),
        sa.CheckConstraint("monthly_requests >= 0", name="ck_org_ai_quotas_monthly"),
        sa.CheckConstraint("user_daily_requests >= 0", name="ck_org_ai_quotas_user_daily"),
        sa.CheckConstraint("monthly_tokens >= 0", name="ck_org_ai_quotas_tokens"),
        sa.CheckConstraint("monthly_cost_micros >= 0", name="ck_org_ai_quotas_cost"),
        sa.CheckConstraint("version >= 1", name="ck_org_ai_quotas_version"),
    )

    op.create_table(
        "ai_usage_events",
        sa.Column("id", sa.Uuid(), nullable=False, server_default=sa.text("gen_random_uuid()")),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("quota_reserved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.String(32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("provider_outcome", sa.String(24), nullable=False),
        sa.Column("accounting_state", sa.String(24), nullable=False),
        sa.Column("failure_category", sa.String(32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_ai_usage_events_org", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_ai_usage_events_user", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_ai_usage_events"),
        sa.UniqueConstraint("request_id", name="uq_ai_usage_events_request_id"),
        sa.UniqueConstraint("id", "organization_id", name="uq_ai_usage_events_id_org"),
        sa.CheckConstraint("operation IN ('explain_domain','assistant')", name="ck_ai_usage_events_operation"),
        sa.CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_ai_usage_events_duration"),
        sa.CheckConstraint(
            "outcome IN ('pending','succeeded','accounting_incomplete','failed',"
            "'provider_outcome_unknown','refused_input','not_configured','quota_denied',"
            "'abandoned_pre_provider')",
            name="ck_ai_usage_events_outcome",
        ),
        sa.CheckConstraint(
            "provider_outcome IN ('not_called','unknown','succeeded','failed')",
            name="ck_ai_usage_events_provider_outcome",
        ),
        sa.CheckConstraint(
            "accounting_state IN ('admitted','finalized','finalization_failed')",
            name="ck_ai_usage_events_accounting_state",
        ),
        sa.CheckConstraint(
            "failure_category IS NULL OR failure_category IN ('quota','rate_limit',"
            "'input_refused','timeout','provider_http','malformed_response',"
            "'persistence_error','interrupted','not_configured','abandoned')",
            name="ck_ai_usage_events_failure_category",
        ),
        # Canonical state-machine projection (Spec §3.1 / §5.3.1).
        sa.CheckConstraint(
            "(provider_outcome IN ('unknown','succeeded','failed')) = "
            "(provider_started_at IS NOT NULL)",
            name="ck_ai_usage_events_marker",
        ),
        sa.CheckConstraint(
            "provider_outcome <> 'succeeded' OR outcome IN ('succeeded','accounting_incomplete')",
            name="ck_ai_usage_events_success",
        ),
        sa.CheckConstraint(
            "outcome <> 'accounting_incomplete' OR (provider_outcome = 'succeeded' "
            "AND accounting_state = 'finalization_failed' AND failure_category = 'persistence_error')",
            name="ck_ai_usage_events_acct_incomplete",
        ),
        sa.CheckConstraint(
            "provider_outcome <> 'failed' OR (outcome = 'failed' AND accounting_state = 'finalized' "
            "AND failure_category IN ('timeout','provider_http','malformed_response'))",
            name="ck_ai_usage_events_provider_failed",
        ),
        sa.CheckConstraint(
            "provider_outcome <> 'unknown' OR ((outcome = 'pending' AND accounting_state = 'admitted' "
            "AND finalized_at IS NULL) OR (outcome = 'provider_outcome_unknown' "
            "AND accounting_state = 'finalized' AND failure_category = 'interrupted'))",
            name="ck_ai_usage_events_unknown",
        ),
        sa.CheckConstraint(
            "accounting_state <> 'admitted' OR (outcome = 'pending' AND finalized_at IS NULL "
            "AND completed_at IS NULL)",
            name="ck_ai_usage_events_admitted",
        ),
        sa.CheckConstraint(
            "accounting_state = 'admitted' OR (finalized_at IS NOT NULL AND completed_at IS NOT NULL)",
            name="ck_ai_usage_events_terminal_ts",
        ),
        sa.CheckConstraint(
            "outcome <> 'succeeded' OR (accounting_state = 'finalized' AND failure_category IS NULL)",
            name="ck_ai_usage_events_succeeded",
        ),
        sa.CheckConstraint(
            "outcome <> 'failed' OR provider_outcome <> 'not_called' OR "
            "(accounting_state = 'finalized' AND failure_category = 'persistence_error')",
            name="ck_ai_usage_events_preprovider_failed",
        ),
        sa.CheckConstraint(
            "outcome NOT IN ('refused_input','not_configured','quota_denied','abandoned_pre_provider') "
            "OR (provider_outcome = 'not_called' AND accounting_state = 'finalized' "
            "AND failure_category = CASE outcome WHEN 'refused_input' THEN 'input_refused' "
            "WHEN 'not_configured' THEN 'not_configured' WHEN 'quota_denied' THEN 'quota' "
            "ELSE 'abandoned' END)",
            name="ck_ai_usage_events_preprovider_terminal",
        ),
        sa.CheckConstraint(
            "(quota_reserved_at IS NULL OR quota_reserved_at >= started_at) "
            "AND (provider_started_at IS NULL OR provider_started_at >= started_at) "
            "AND (completed_at IS NULL OR completed_at >= started_at)",
            name="ck_ai_usage_events_ordering",
        ),
    )
    op.create_index("ix_ai_usage_events_org_created", "ai_usage_events", ["organization_id", sa.text("created_at DESC")])
    op.create_index("ix_ai_usage_events_user_created", "ai_usage_events", ["user_id", sa.text("created_at DESC")])
    op.create_index("ix_ai_usage_events_outcome", "ai_usage_events", ["outcome"])
    op.create_index("ix_ai_usage_events_provider_state", "ai_usage_events", ["provider_outcome", "accounting_state"])

    op.create_table(
        "ai_provider_attempts",
        sa.Column("id", sa.Uuid(), nullable=False, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("usage_event_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_number", sa.SmallInteger(), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("fallback_used", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("failure_category", sa.String(32), nullable=True),
        sa.Column("provider_request_id", sa.String(128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("prompt_tokens", sa.Integer(), nullable=True),
        sa.Column("candidate_tokens", sa.Integer(), nullable=True),
        sa.Column("total_tokens", sa.Integer(), nullable=True),
        sa.Column("cached_tokens", sa.Integer(), nullable=True),
        sa.Column("token_source", sa.String(16), nullable=True),
        sa.Column("pricing_version", sa.String(32), nullable=True),
        sa.Column("pricing_provider", sa.String(32), nullable=True),
        sa.Column("pricing_model", sa.String(128), nullable=True),
        sa.Column("pricing_effective_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("estimated_cost_micros", sa.BigInteger(), nullable=True),
        sa.Column("cost_source", sa.String(16), nullable=True),
        sa.ForeignKeyConstraint(
            ["usage_event_id", "organization_id"],
            ["ai_usage_events.id", "ai_usage_events.organization_id"],
            name="fk_ai_provider_attempts_event_org", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ai_provider_attempts"),
        sa.UniqueConstraint("usage_event_id", "attempt_number", name="uq_ai_provider_attempts_event_number"),
        sa.CheckConstraint("attempt_number >= 1", name="ck_ai_provider_attempts_number"),
        sa.CheckConstraint("status IN ('started','succeeded','failed','unavailable')", name="ck_ai_provider_attempts_status"),
        sa.CheckConstraint(
            "failure_category IS NULL OR failure_category IN ('timeout','provider_http',"
            "'malformed_response','persistence_error','interrupted','not_configured')",
            name="ck_ai_provider_attempts_failure_category",
        ),
        sa.CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_ai_provider_attempts_duration"),
        sa.CheckConstraint("prompt_tokens IS NULL OR prompt_tokens >= 0", name="ck_ai_provider_attempts_prompt_tokens"),
        sa.CheckConstraint("candidate_tokens IS NULL OR candidate_tokens >= 0", name="ck_ai_provider_attempts_candidate_tokens"),
        sa.CheckConstraint("total_tokens IS NULL OR total_tokens >= 0", name="ck_ai_provider_attempts_total_tokens"),
        sa.CheckConstraint("cached_tokens IS NULL OR cached_tokens >= 0", name="ck_ai_provider_attempts_cached_tokens"),
        sa.CheckConstraint("estimated_cost_micros IS NULL OR estimated_cost_micros >= 0", name="ck_ai_provider_attempts_cost"),
        sa.CheckConstraint("token_source IS NULL OR token_source IN ('provider','partial','unavailable')", name="ck_ai_provider_attempts_token_source"),
        sa.CheckConstraint("cost_source IS NULL OR cost_source IN ('computed','partial','unavailable')", name="ck_ai_provider_attempts_cost_source"),
        sa.CheckConstraint("status <> 'started' OR completed_at IS NULL", name="ck_ai_provider_attempts_started_open"),
        sa.CheckConstraint(
            "status = 'started' OR (completed_at IS NOT NULL AND completed_at >= started_at)",
            name="ck_ai_provider_attempts_terminal_ts",
        ),
        sa.CheckConstraint("status <> 'succeeded' OR failure_category IS NULL", name="ck_ai_provider_attempts_success_category"),
        sa.CheckConstraint("status NOT IN ('failed','unavailable') OR failure_category IS NOT NULL", name="ck_ai_provider_attempts_failure_required"),
        sa.CheckConstraint(
            "token_source <> 'unavailable' OR (prompt_tokens IS NULL AND candidate_tokens IS NULL AND total_tokens IS NULL)",
            name="ck_ai_provider_attempts_unavailable_tokens",
        ),
        sa.CheckConstraint(
            "token_source <> 'provider' OR (prompt_tokens IS NOT NULL AND candidate_tokens IS NOT NULL AND total_tokens IS NOT NULL)",
            name="ck_ai_provider_attempts_provider_tokens",
        ),
        sa.CheckConstraint(
            "token_source <> 'partial' OR ((prompt_tokens IS NOT NULL OR candidate_tokens IS NOT NULL OR total_tokens IS NOT NULL) "
            "AND (prompt_tokens IS NULL OR candidate_tokens IS NULL OR total_tokens IS NULL))",
            name="ck_ai_provider_attempts_partial_tokens",
        ),
        sa.CheckConstraint("cost_source <> 'computed' OR estimated_cost_micros IS NOT NULL", name="ck_ai_provider_attempts_computed_cost"),
        sa.CheckConstraint("cost_source <> 'unavailable' OR estimated_cost_micros IS NULL", name="ck_ai_provider_attempts_unavailable_cost"),
    )
    op.create_index("ix_ai_provider_attempts_event_org", "ai_provider_attempts", ["usage_event_id", "organization_id"])

    op.create_table(
        "organization_usage_counters",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("period_kind", sa.String(8), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("requests", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("reserved_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("consumed_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("reserved_cost_micros", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("consumed_cost_micros", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_org_usage_counters_org", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("organization_id", "period_kind", "period_start", name="pk_organization_usage_counters"),
        sa.CheckConstraint("period_kind IN ('day','month')", name="ck_org_usage_counters_period_kind"),
        sa.CheckConstraint("requests >= 0", name="ck_org_usage_counters_requests"),
        sa.CheckConstraint("reserved_tokens >= 0 AND consumed_tokens >= 0", name="ck_org_usage_counters_tokens"),
        sa.CheckConstraint("reserved_cost_micros >= 0 AND consumed_cost_micros >= 0", name="ck_org_usage_counters_cost"),
    )

    op.create_table(
        "user_usage_counters",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("period_kind", sa.String(8), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("requests", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("reserved_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("consumed_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("reserved_cost_micros", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("consumed_cost_micros", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_user_usage_counters_org", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_user_usage_counters_user", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("organization_id", "user_id", "period_kind", "period_start", name="pk_user_usage_counters"),
        sa.CheckConstraint("period_kind IN ('day','month')", name="ck_user_usage_counters_period_kind"),
        sa.CheckConstraint("requests >= 0", name="ck_user_usage_counters_requests"),
        sa.CheckConstraint("reserved_tokens >= 0 AND consumed_tokens >= 0", name="ck_user_usage_counters_tokens"),
        sa.CheckConstraint("reserved_cost_micros >= 0 AND consumed_cost_micros >= 0", name="ck_user_usage_counters_cost"),
    )

    op.create_table(
        "ai_quota_audit_events",
        sa.Column("id", sa.Uuid(), nullable=False, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("before", postgresql.JSONB(), nullable=True),
        sa.Column("after", postgresql.JSONB(), nullable=True),
        sa.Column("reason", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_ai_quota_audit_org", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], name="fk_ai_quota_audit_actor", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_ai_quota_audit_events"),
        sa.CheckConstraint("action IN ('quota_override','plan_change')", name="ck_ai_quota_audit_action"),
    )
    op.create_index("ix_ai_quota_audit_org_created", "ai_quota_audit_events", ["organization_id", sa.text("created_at DESC")])

    # request_id / previous_request_id intentionally have NO foreign key to
    # ai_usage_events (Spec §3.9, final clarification Issue 3): reservation
    # precedes event insertion in the same admission transaction.
    op.create_table(
        "ai_idempotency_records",
        sa.Column("id", sa.Uuid(), nullable=False, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key_hash", sa.String(64), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("previous_request_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_ai_idempotency_org", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_ai_idempotency_user", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_ai_idempotency_records"),
        sa.UniqueConstraint("organization_id", "user_id", "idempotency_key_hash", name="uq_ai_idempotency_org_user_key"),
        sa.CheckConstraint("idempotency_key_hash ~ '^[0-9a-f]{64}$'", name="ck_ai_idempotency_hash_format"),
        sa.CheckConstraint("expires_at > created_at", name="ck_ai_idempotency_expiry"),
    )
    op.create_index("ix_ai_idempotency_expires", "ai_idempotency_records", ["expires_at"])
    op.create_index("ix_ai_idempotency_request", "ai_idempotency_records", ["request_id"])

    op.create_table(
        "ai_usage_recovery_audit",
        sa.Column("id", sa.Uuid(), nullable=False, server_default=sa.text("gen_random_uuid()")),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("operator_role", sa.Text(), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("evidence_ref", sa.String(200), nullable=False),
        sa.Column("before_state", postgresql.JSONB(), nullable=False),
        sa.Column("after_state", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["event_id"], ["ai_usage_events.id"], name="fk_ai_recovery_audit_event", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name="fk_ai_recovery_audit_org", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_ai_usage_recovery_audit"),
        sa.CheckConstraint("length(reason) BETWEEN 1 AND 500", name="ck_ai_recovery_audit_reason"),
        sa.CheckConstraint("length(evidence_ref) BETWEEN 1 AND 200", name="ck_ai_recovery_audit_evidence"),
    )
    op.create_index("ix_ai_recovery_audit_event", "ai_usage_recovery_audit", ["event_id"])
    op.create_index("ix_ai_recovery_audit_org_created", "ai_usage_recovery_audit", ["organization_id", sa.text("created_at DESC")])

    op.create_table(
        "rate_limit_counters",
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("scope", "key_hash", "window_seconds", "window_start", name="pk_rate_limit_counters"),
        sa.CheckConstraint("scope IN ('ip','user','organization','operation')", name="ck_rate_limit_scope"),
        sa.CheckConstraint("key_hash ~ '^[0-9a-f]{64}$'", name="ck_rate_limit_hash_format"),
        sa.CheckConstraint("window_seconds > 0", name="ck_rate_limit_window_positive"),
        sa.CheckConstraint("count >= 0", name="ck_rate_limit_count"),
    )
    op.create_index("ix_rate_limit_expires", "rate_limit_counters", ["expires_at"])

    op.create_table(
        "ai_plan_templates",
        sa.Column("plan_code", sa.String(32), nullable=False),
        sa.Column("display_name", sa.String(64), nullable=False),
        sa.Column("limits", postgresql.JSONB(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("plan_code", name="pk_ai_plan_templates"),
    )

    op.create_table(
        "ai_model_prices",
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("input_micros_per_million", sa.BigInteger(), nullable=False),
        sa.Column("output_micros_per_million", sa.BigInteger(), nullable=False),
        sa.Column("effective_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("pricing_version", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("provider", "model", "effective_from", name="pk_ai_model_prices"),
        sa.CheckConstraint("currency = 'USD'", name="ck_ai_model_prices_currency"),
        sa.CheckConstraint("input_micros_per_million >= 0", name="ck_ai_model_prices_input"),
        sa.CheckConstraint("output_micros_per_million >= 0", name="ck_ai_model_prices_output"),
    )

    # -------------------------------------------------------------------- RLS
    for table in (
        "ai_usage_events",
        "ai_provider_attempts",
        "organization_ai_quotas",
        "organization_usage_counters",
        "user_usage_counters",
        "ai_quota_audit_events",
        "ai_idempotency_records",
        "ai_usage_recovery_audit",
    ):
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")

    op.execute(
        """
        CREATE POLICY ai_usage_events_select ON public.ai_usage_events
        FOR SELECT TO proteus_app USING (
            user_id = public.current_user_id()
            OR (
                organization_id = public.current_organization_id()
                AND EXISTS (
                    SELECT 1 FROM public.organization_memberships m
                    WHERE m.organization_id = public.current_organization_id()
                      AND m.user_id = public.current_user_id()
                      AND m.status = 'active'
                      AND m.role IN ('owner','admin')
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_usage_events_insert ON public.ai_usage_events
        FOR INSERT TO proteus_app WITH CHECK (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin','member')
            )
        )
        """
    )
    # Terminal rows match no USING row: runtime immutability (Spec §28.1).
    op.execute(
        """
        CREATE POLICY ai_usage_events_update ON public.ai_usage_events
        FOR UPDATE TO proteus_app
        USING (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
            AND accounting_state = 'admitted'
        )
        WITH CHECK (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
        )
        """
    )

    op.execute(
        """
        CREATE POLICY ai_provider_attempts_select ON public.ai_provider_attempts
        FOR SELECT TO proteus_app USING (
            EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = usage_event_id
                  AND (
                      e.user_id = public.current_user_id()
                      OR (
                          e.organization_id = public.current_organization_id()
                          AND EXISTS (
                              SELECT 1 FROM public.organization_memberships m
                              WHERE m.organization_id = public.current_organization_id()
                                AND m.user_id = public.current_user_id()
                                AND m.status = 'active'
                                AND m.role IN ('owner','admin')
                          )
                      )
                  )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_provider_attempts_insert ON public.ai_provider_attempts
        FOR INSERT TO proteus_app WITH CHECK (
            EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = usage_event_id
                  AND e.organization_id = public.current_organization_id()
                  AND e.user_id = public.current_user_id()
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_provider_attempts_update ON public.ai_provider_attempts
        FOR UPDATE TO proteus_app
        USING (
            status = 'started'
            AND EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = usage_event_id
                  AND e.organization_id = public.current_organization_id()
                  AND e.user_id = public.current_user_id()
            )
        )
        WITH CHECK (
            status IN ('succeeded','failed','unavailable')
            AND EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = usage_event_id
                  AND e.organization_id = public.current_organization_id()
                  AND e.user_id = public.current_user_id()
            )
        )
        """
    )

    op.execute(
        """
        CREATE POLICY organization_ai_quotas_select ON public.organization_ai_quotas
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND public.is_active_organization_member(organization_id, public.current_user_id())
        )
        """
    )
    op.execute(
        """
        CREATE POLICY organization_ai_quotas_insert ON public.organization_ai_quotas
        FOR INSERT TO proteus_app WITH CHECK (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY organization_ai_quotas_update ON public.organization_ai_quotas
        FOR UPDATE TO proteus_app
        USING (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        WITH CHECK (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        """
    )

    op.execute(
        """
        CREATE POLICY organization_usage_counters_select ON public.organization_usage_counters
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY user_usage_counters_select ON public.user_usage_counters
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND (
                user_id = public.current_user_id()
                OR EXISTS (
                    SELECT 1 FROM public.organization_memberships m
                    WHERE m.organization_id = public.current_organization_id()
                      AND m.user_id = public.current_user_id()
                      AND m.status = 'active'
                      AND m.role IN ('owner','admin')
                )
            )
        )
        """
    )

    op.execute(
        """
        CREATE POLICY ai_quota_audit_events_select ON public.ai_quota_audit_events
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_quota_audit_events_insert ON public.ai_quota_audit_events
        FOR INSERT TO proteus_app WITH CHECK (
            organization_id = public.current_organization_id()
            AND actor_user_id = public.current_user_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND m.role IN ('owner','admin')
            )
        )
        """
    )

    op.execute(
        """
        CREATE POLICY ai_idempotency_records_select ON public.ai_idempotency_records
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_idempotency_records_insert ON public.ai_idempotency_records
        FOR INSERT TO proteus_app WITH CHECK (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
        )
        """
    )
    op.execute(
        """
        CREATE POLICY ai_idempotency_records_update ON public.ai_idempotency_records
        FOR UPDATE TO proteus_app
        USING (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
        )
        WITH CHECK (
            organization_id = public.current_organization_id()
            AND user_id = public.current_user_id()
        )
        """
    )

    op.execute(
        """
        CREATE POLICY ai_usage_recovery_audit_select ON public.ai_usage_recovery_audit
        FOR SELECT TO proteus_operator USING (true)
        """
    )
    op.execute(
        """
        CREATE POLICY ai_usage_recovery_audit_insert ON public.ai_usage_recovery_audit
        FOR INSERT TO proteus_cp5_recovery_fn_owner WITH CHECK (true)
        """
    )

    # ------------------------------------------------- function-owner policies
    op.execute(
        """
        CREATE POLICY cp5_quota_events_select ON public.ai_usage_events
        FOR SELECT TO proteus_cp5_quota_fn_owner
        USING (organization_id = public.current_organization_id()
               AND user_id = public.current_user_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_quota_events_update ON public.ai_usage_events
        FOR UPDATE TO proteus_cp5_quota_fn_owner
        USING (organization_id = public.current_organization_id()
               AND user_id = public.current_user_id()
               AND outcome = 'pending' AND accounting_state = 'admitted'
               AND provider_started_at IS NULL)
        WITH CHECK (organization_id = public.current_organization_id()
                    AND user_id = public.current_user_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_quota_quotas_select ON public.organization_ai_quotas
        FOR SELECT TO proteus_cp5_quota_fn_owner
        USING (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_quota_org_counters_write ON public.organization_usage_counters
        FOR ALL TO proteus_cp5_quota_fn_owner
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_quota_user_counters_write ON public.user_usage_counters
        FOR ALL TO proteus_cp5_quota_fn_owner
        USING (organization_id = public.current_organization_id()
               AND user_id = public.current_user_id())
        WITH CHECK (organization_id = public.current_organization_id()
                    AND user_id = public.current_user_id())
        """
    )

    op.execute(
        """
        CREATE POLICY cp5_reconcile_select ON public.ai_usage_events
        FOR SELECT TO proteus_cp5_reconcile_fn_owner
        USING (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_reconcile_update ON public.ai_usage_events
        FOR UPDATE TO proteus_cp5_reconcile_fn_owner
        USING (organization_id = public.current_organization_id()
               AND outcome = 'pending' AND accounting_state = 'admitted')
        WITH CHECK (organization_id = public.current_organization_id()
                    AND outcome IN ('abandoned_pre_provider','provider_outcome_unknown')
                    AND accounting_state = 'finalized')
        """
    )

    op.execute(
        """
        CREATE POLICY cp5_idemp_cleanup_select ON public.ai_idempotency_records
        FOR SELECT TO proteus_cp5_idempotency_fn_owner
        USING (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_idemp_cleanup_update_lock ON public.ai_idempotency_records
        FOR UPDATE TO proteus_cp5_idempotency_fn_owner
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_idemp_cleanup_delete ON public.ai_idempotency_records
        FOR DELETE TO proteus_cp5_idempotency_fn_owner
        USING (organization_id = public.current_organization_id())
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_idemp_cleanup_event_select ON public.ai_usage_events
        FOR SELECT TO proteus_cp5_idempotency_fn_owner
        USING (organization_id = public.current_organization_id())
        """
    )

    # Recovery owner: only states 4/6 readable/updatable; only finalized
    # succeeded/failed tuples writable (Spec §28.4). No org predicate: operator
    # recovery is cross-org support, narrowed by state + NOLOGIN + function scope.
    op.execute(
        """
        CREATE POLICY cp5_recovery_select ON public.ai_usage_events
        FOR SELECT TO proteus_cp5_recovery_fn_owner
        USING ((outcome = 'accounting_incomplete' AND accounting_state = 'finalization_failed')
               OR (outcome = 'provider_outcome_unknown' AND accounting_state = 'finalized')
               OR (id::text = current_setting('app.cp5_recovery_event_id', true)))
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_recovery_update ON public.ai_usage_events
        FOR UPDATE TO proteus_cp5_recovery_fn_owner
        USING ((outcome = 'accounting_incomplete' AND accounting_state = 'finalization_failed')
               OR (outcome = 'provider_outcome_unknown' AND accounting_state = 'finalized'))
        WITH CHECK (outcome IN ('succeeded','failed')
                    AND accounting_state = 'finalized'
                    AND finalized_at IS NOT NULL)
        """
    )
    op.execute(
        """
        CREATE POLICY cp5_recovery_attempts_select ON public.ai_provider_attempts
        FOR SELECT TO proteus_cp5_recovery_fn_owner
        USING (
            EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = usage_event_id
                  AND ((e.outcome = 'accounting_incomplete' AND e.accounting_state = 'finalization_failed')
                       OR (e.outcome = 'provider_outcome_unknown' AND e.accounting_state = 'finalized'))
            )
        )
        """
    )

    # ---------------------------------------------------------------- functions
    # PostgreSQL requires the new owning role to hold CREATE on the function's
    # schema for ALTER FUNCTION ... OWNER TO. Grant CREATE only for the
    # migration window and revoke it immediately after ownership transfer;
    # steady-state function owners have USAGE only (Spec §13.1).
    op.execute(
            """
            GRANT CREATE ON SCHEMA public TO proteus_cp5_quota_fn_owner;
            """
    )
    op.execute(
        """
        GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        GRANT CREATE ON SCHEMA public TO proteus_cp5_reconcile_fn_owner;
        """
    )
    op.execute(
        """
        GRANT CREATE ON SCHEMA public TO proteus_cp5_ratelimit_fn_owner;
        """
    )
    op.execute(
        """
        GRANT CREATE ON SCHEMA public TO proteus_cp5_recovery_fn_owner;
        """
    )
    op.execute(
        """
        CREATE FUNCTION public.reserve_ai_request_quota(
            p_org_id uuid, p_user_id uuid, p_operation text, p_request_id uuid
        )
        RETURNS TABLE(status text, scope text, remaining integer, reset_at timestamptz, detail text)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_event_id uuid;
            v_operation text;
            v_outcome text;
            v_provider_outcome text;
            v_accounting_state text;
            v_provider_started_at timestamptz;
            v_finalized_at timestamptz;
            v_quota_reserved_at timestamptz;
            v_daily integer;
            v_monthly integer;
            v_user_daily integer;
            v_role text;
            v_day timestamptz;
            v_month timestamptz;
            v_org_day integer;
            v_org_month integer;
            v_user_day integer;
            v_msg text;
        BEGIN
            IF p_org_id IS NULL OR p_user_id IS NULL OR p_request_id IS NULL
               OR p_org_id IS DISTINCT FROM public.current_organization_id()
               OR p_user_id IS DISTINCT FROM public.current_user_id()
               OR p_operation IS NULL OR p_operation NOT IN ('explain_domain','assistant') THEN
                RETURN QUERY SELECT 'invalid_context'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'missing or mismatched tenant context'::text;
                RETURN;
            END IF;

            SELECT m.role INTO v_role
            FROM public.organization_memberships m
            WHERE m.organization_id = p_org_id AND m.user_id = p_user_id AND m.status = 'active';
            IF NOT FOUND OR v_role NOT IN ('owner','admin','member') THEN
                RETURN QUERY SELECT 'invalid_context'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'no active permitted membership'::text;
                RETURN;
            END IF;

            SELECT e.id, e.operation, e.outcome, e.provider_outcome, e.accounting_state,
                   e.provider_started_at, e.finalized_at, e.quota_reserved_at
            INTO v_event_id, v_operation, v_outcome, v_provider_outcome, v_accounting_state,
                 v_provider_started_at, v_finalized_at, v_quota_reserved_at
            FROM public.ai_usage_events e
            WHERE e.request_id = p_request_id AND e.organization_id = p_org_id AND e.user_id = p_user_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RETURN QUERY SELECT 'request_not_found'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'no matching pending event'::text;
                RETURN;
            END IF;
            IF v_operation <> p_operation
               OR v_outcome <> 'pending' OR v_provider_outcome <> 'not_called'
               OR v_accounting_state <> 'admitted'
               OR v_provider_started_at IS NOT NULL OR v_finalized_at IS NOT NULL THEN
                RETURN QUERY SELECT 'request_not_found'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'event not in reservable state'::text;
                RETURN;
            END IF;
            IF v_quota_reserved_at IS NOT NULL THEN
                RETURN QUERY SELECT 'already_reserved'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'idempotent duplicate reservation'::text;
                RETURN;
            END IF;

            SELECT q.daily_requests, q.monthly_requests, q.user_daily_requests
            INTO v_daily, v_monthly, v_user_daily
            FROM public.organization_ai_quotas q WHERE q.organization_id = p_org_id;
            IF NOT FOUND THEN
                RETURN QUERY SELECT 'quota_configuration_missing'::text, NULL::text, NULL::integer,
                                    NULL::timestamptz, 'no effective quota row'::text;
                RETURN;
            END IF;

            v_day := date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
            v_month := date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';

            -- Subtransaction: any exhaustion rolls back ALL counter writes here.
            BEGIN
                INSERT INTO public.organization_usage_counters AS c
                    (organization_id, period_kind, period_start, requests, updated_at)
                SELECT p_org_id, 'day', v_day, 1, clock_timestamp()
                WHERE v_daily >= 1
                ON CONFLICT (organization_id, period_kind, period_start)
                DO UPDATE SET requests = c.requests + 1, updated_at = clock_timestamp()
                WHERE c.requests < v_daily
                RETURNING requests INTO v_org_day;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'organization_daily_exhausted';
                END IF;

                INSERT INTO public.organization_usage_counters AS c
                    (organization_id, period_kind, period_start, requests, updated_at)
                SELECT p_org_id, 'month', v_month, 1, clock_timestamp()
                WHERE v_monthly >= 1
                ON CONFLICT (organization_id, period_kind, period_start)
                DO UPDATE SET requests = c.requests + 1, updated_at = clock_timestamp()
                WHERE c.requests < v_monthly
                RETURNING requests INTO v_org_month;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'organization_monthly_exhausted';
                END IF;

                INSERT INTO public.user_usage_counters AS c
                    (organization_id, user_id, period_kind, period_start, requests, updated_at)
                SELECT p_org_id, p_user_id, 'day', v_day, 1, clock_timestamp()
                WHERE v_user_daily >= 1
                ON CONFLICT (organization_id, user_id, period_kind, period_start)
                DO UPDATE SET requests = c.requests + 1, updated_at = clock_timestamp()
                WHERE c.requests < v_user_daily
                RETURNING requests INTO v_user_day;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'user_daily_exhausted';
                END IF;
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS v_msg = MESSAGE_TEXT;
                RETURN QUERY SELECT v_msg::text,
                    CASE v_msg WHEN 'organization_daily_exhausted' THEN 'organization_day'
                               WHEN 'organization_monthly_exhausted' THEN 'organization_month'
                               ELSE 'user_day' END::text,
                    0::integer,
                    CASE WHEN v_msg = 'organization_monthly_exhausted'
                         THEN v_month + interval '1 month' ELSE v_day + interval '1 day' END::timestamptz,
                    'limit exhausted; admission transaction must roll back'::text;
                RETURN;
            END;

            UPDATE public.ai_usage_events
            SET quota_reserved_at = clock_timestamp(), updated_at = clock_timestamp()
            WHERE id = v_event_id;

            RETURN QUERY SELECT 'admitted'::text, 'request'::text,
                LEAST(v_daily - v_org_day, v_monthly - v_org_month, v_user_daily - v_user_day)::integer,
                (v_day + interval '1 day')::timestamptz, 'ok'::text;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.consume_rate_limit(
            p_scope text, p_key_hash char(64), p_window_seconds integer, p_limit integer
        )
        RETURNS TABLE(admitted boolean, valid_window boolean, remaining integer,
                      retry_after_seconds integer, window_start timestamptz, window_end timestamptz)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        #variable_conflict use_column
        BEGIN
            IF p_scope IS NULL OR p_scope NOT IN ('ip','user','organization','operation')
               OR p_key_hash IS NULL OR p_key_hash !~ '^[0-9a-f]{64}$'
               OR p_limit IS NULL OR p_limit < 0 THEN
                RETURN QUERY SELECT false, false, 0, NULL::integer, NULL::timestamptz, NULL::timestamptz;
                RETURN;
            END IF;
            RETURN QUERY
            WITH params AS (
                SELECT clock_timestamp() AS ts, p_window_seconds AS ws, p_limit AS lim
            ),
            safe_bucket AS (
                SELECT ts, ws, lim,
                    CASE WHEN ws > 0 THEN
                        to_timestamp(floor(extract(epoch FROM ts) / ws) * ws)
                    END AS w_start,
                    CASE WHEN ws > 0 THEN
                        to_timestamp(floor(extract(epoch FROM ts) / ws) * ws) + make_interval(secs => ws)
                    END AS w_end,
                    CASE WHEN ws > 0 THEN
                        to_timestamp(floor(extract(epoch FROM ts) / ws) * ws) + make_interval(secs => ws) + interval '5 minutes'
                    END AS w_expires
                FROM params
            ),
            upsert AS (
                INSERT INTO public.rate_limit_counters AS r
                    (scope, key_hash, window_seconds, window_start, count, expires_at)
                SELECT p_scope, p_key_hash, b.ws, b.w_start, 1, b.w_expires
                FROM safe_bucket b
                WHERE b.w_start IS NOT NULL AND b.lim >= 1
                ON CONFLICT (scope, key_hash, window_seconds, window_start)
                DO UPDATE SET count = r.count + 1,
                              expires_at = GREATEST(r.expires_at, EXCLUDED.expires_at)
                WHERE r.count < (SELECT lim FROM safe_bucket)
                RETURNING count
            )
            SELECT
                (u.count IS NOT NULL) AS admitted,
                (b.w_start IS NOT NULL) AS valid_window,
                CASE WHEN b.w_start IS NULL OR b.lim <= 0 THEN 0
                     ELSE GREATEST(0, b.lim - COALESCE(u.count, b.lim)) END AS remaining,
                CASE WHEN b.w_start IS NULL THEN NULL::integer
                     ELSE GREATEST(1, ceil(extract(epoch FROM (b.w_end - p.ts)))::integer) END,
                b.w_start, b.w_end
            FROM params p
            LEFT JOIN safe_bucket b ON true
            LEFT JOIN upsert u ON true;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.cleanup_rate_limit_counters(p_batch integer)
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE v_deleted integer;
        BEGIN
            IF session_user <> 'proteus_maint' THEN
                RAISE EXCEPTION 'maintenance identity required' USING ERRCODE = '42501';
            END IF;
            IF p_batch IS NULL OR p_batch < 1 OR p_batch > 100 THEN
                RAISE EXCEPTION 'batch must be 1..100' USING ERRCODE = '22023';
            END IF;
            WITH expired AS (
                SELECT scope, key_hash, window_seconds, window_start
                FROM public.rate_limit_counters
                WHERE expires_at < clock_timestamp()
                ORDER BY expires_at
                LIMIT p_batch
                FOR UPDATE SKIP LOCKED
            )
            DELETE FROM public.rate_limit_counters r
            USING expired e
            WHERE r.scope = e.scope AND r.key_hash = e.key_hash
              AND r.window_seconds = e.window_seconds AND r.window_start = e.window_start;
            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            RETURN v_deleted;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.cleanup_ai_idempotency_records(p_org_id uuid, p_batch integer)
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE v_deleted integer;
        BEGIN
            IF session_user <> 'proteus_maint' THEN
                RAISE EXCEPTION 'maintenance identity required' USING ERRCODE = '42501';
            END IF;
            IF p_org_id IS NULL THEN
                RAISE EXCEPTION 'organization required' USING ERRCODE = '22023';
            END IF;
            IF p_batch IS NULL OR p_batch < 1 OR p_batch > 100 THEN
                RAISE EXCEPTION 'batch must be 1..100' USING ERRCODE = '22023';
            END IF;
            PERFORM set_config('app.current_organization_id', p_org_id::text, true);
            WITH candidates AS (
                SELECT r.organization_id, r.user_id, r.idempotency_key_hash, r.request_id
                FROM public.ai_idempotency_records r
                WHERE r.organization_id = p_org_id
                  AND r.expires_at < clock_timestamp()
                ORDER BY r.expires_at
                LIMIT p_batch
                FOR UPDATE OF r SKIP LOCKED
            ),
            safe AS (
                SELECT c.organization_id, c.user_id, c.idempotency_key_hash
                FROM candidates c
                JOIN public.ai_usage_events e
                  ON e.request_id = c.request_id
                 AND e.organization_id = c.organization_id
                WHERE e.accounting_state = 'finalized'
                  AND e.finalized_at IS NOT NULL
                  AND (
                       (e.outcome = 'succeeded' AND e.provider_outcome = 'succeeded'
                        AND e.failure_category IS NULL AND e.provider_started_at IS NOT NULL)
                    OR (e.outcome = 'failed' AND e.provider_outcome = 'failed'
                        AND e.failure_category IN ('timeout','provider_http','malformed_response')
                        AND e.provider_started_at IS NOT NULL)
                    OR (e.outcome = 'failed' AND e.provider_outcome = 'not_called'
                        AND e.failure_category = 'persistence_error' AND e.provider_started_at IS NULL)
                    OR (e.outcome = 'refused_input' AND e.provider_outcome = 'not_called'
                        AND e.failure_category = 'input_refused' AND e.provider_started_at IS NULL)
                    OR (e.outcome = 'not_configured' AND e.provider_outcome = 'not_called'
                        AND e.failure_category = 'not_configured' AND e.provider_started_at IS NULL)
                    OR (e.outcome = 'abandoned_pre_provider' AND e.provider_outcome = 'not_called'
                        AND e.failure_category = 'abandoned' AND e.provider_started_at IS NULL)
                  )
            )
            DELETE FROM public.ai_idempotency_records r
            USING safe s
            WHERE r.organization_id = s.organization_id
              AND r.user_id = s.user_id
              AND r.idempotency_key_hash = s.idempotency_key_hash;
            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            RETURN v_deleted;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.reconcile_stale_ai_usage_events(
            p_org_id uuid, p_admission_grace_seconds integer,
            p_logical_deadline_seconds integer, p_grace_seconds integer, p_batch integer
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE v_abandoned integer; v_unknown integer;
        BEGIN
            IF session_user <> 'proteus_maint' THEN
                RAISE EXCEPTION 'maintenance identity required' USING ERRCODE = '42501';
            END IF;
            IF p_org_id IS NULL OR p_admission_grace_seconds IS NULL OR p_admission_grace_seconds < 0
               OR p_logical_deadline_seconds IS NULL OR p_logical_deadline_seconds < 0
               OR p_grace_seconds IS NULL OR p_grace_seconds < 0
               OR p_batch IS NULL OR p_batch < 1 OR p_batch > 100 THEN
                RAISE EXCEPTION 'invalid maintenance arguments' USING ERRCODE = '22023';
            END IF;
            PERFORM set_config('app.current_organization_id', p_org_id::text, true);

            WITH stale AS (
                SELECT id FROM public.ai_usage_events
                WHERE organization_id = p_org_id
                  AND outcome = 'pending' AND provider_outcome = 'not_called'
                  AND accounting_state = 'admitted' AND provider_started_at IS NULL
                  AND started_at <= clock_timestamp() - p_admission_grace_seconds * interval '1 second'
                ORDER BY started_at LIMIT p_batch
                FOR UPDATE SKIP LOCKED
            )
            UPDATE public.ai_usage_events e
            SET outcome = 'abandoned_pre_provider', provider_outcome = 'not_called',
                accounting_state = 'finalized', failure_category = 'abandoned',
                completed_at = COALESCE(e.completed_at, clock_timestamp()),
                finalized_at = clock_timestamp(), updated_at = clock_timestamp()
            FROM stale s WHERE e.id = s.id
              AND e.provider_started_at IS NULL AND e.outcome = 'pending'
              AND e.provider_outcome = 'not_called' AND e.accounting_state = 'admitted';
            GET DIAGNOSTICS v_abandoned = ROW_COUNT;

            WITH stale AS (
                SELECT id FROM public.ai_usage_events
                WHERE organization_id = p_org_id
                  AND outcome = 'pending' AND provider_outcome = 'unknown'
                  AND accounting_state = 'admitted' AND provider_started_at IS NOT NULL
                  AND provider_started_at <= clock_timestamp()
                      - (p_logical_deadline_seconds + p_grace_seconds) * interval '1 second'
                ORDER BY provider_started_at LIMIT p_batch
                FOR UPDATE SKIP LOCKED
            )
            UPDATE public.ai_usage_events e
            SET outcome = 'provider_outcome_unknown', provider_outcome = 'unknown',
                accounting_state = 'finalized', failure_category = 'interrupted',
                completed_at = COALESCE(e.completed_at, clock_timestamp()),
                finalized_at = clock_timestamp(), updated_at = clock_timestamp()
            FROM stale s WHERE e.id = s.id
              AND e.outcome = 'pending' AND e.provider_outcome = 'unknown'
              AND e.accounting_state = 'admitted';
            GET DIAGNOSTICS v_unknown = ROW_COUNT;

            RETURN v_abandoned + v_unknown;
        END
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.recover_ai_usage_event(
            p_event_id uuid, p_target_outcome text, p_reason text, p_evidence_ref text
        )
        RETURNS text
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_event record;
            v_attempt record;
            v_before jsonb;
            v_after jsonb;
            v_category text;
        BEGIN
            IF session_user <> 'proteus_operator' THEN
                RAISE EXCEPTION 'operator identity required' USING ERRCODE = '42501';
            END IF;
            IF p_event_id IS NULL OR p_target_outcome IS NULL
               OR p_target_outcome NOT IN ('succeeded','failed')
               OR p_reason IS NULL OR length(p_reason) < 1 OR length(p_reason) > 500
               OR p_evidence_ref IS NULL OR length(p_evidence_ref) < 1 OR length(p_evidence_ref) > 200 THEN
                RETURN 'invalid_input';
            END IF;

            -- Narrow RLS visibility aid only (not authorization): allows the UPDATE
            -- to see the post-transition row under FORCE RLS without broadening
            -- SELECT to unrelated finalized events. Transaction-local.
            PERFORM set_config('app.cp5_recovery_event_id', p_event_id::text, true);

            SELECT e.id, e.organization_id, e.outcome, e.provider_outcome, e.accounting_state,
                   e.failure_category, e.provider_started_at, e.completed_at, e.finalized_at
            INTO v_event FROM public.ai_usage_events e WHERE e.id = p_event_id FOR UPDATE;
            IF NOT FOUND THEN
                -- Row may exist but be non-lockable under UPDATE RLS (terminal state).
                SELECT e.id, e.organization_id, e.outcome, e.provider_outcome, e.accounting_state,
                       e.failure_category, e.provider_started_at, e.completed_at, e.finalized_at
                INTO v_event FROM public.ai_usage_events e WHERE e.id = p_event_id;
                IF NOT FOUND THEN
                    RETURN 'not_found';
                END IF;
                RETURN 'rejected_transition';
            END IF;
            IF NOT ((v_event.outcome = 'accounting_incomplete' AND v_event.accounting_state = 'finalization_failed')
                    OR (v_event.outcome = 'provider_outcome_unknown' AND v_event.accounting_state = 'finalized')) THEN
                RETURN 'rejected_transition';
            END IF;
            IF v_event.outcome = 'accounting_incomplete' AND p_target_outcome <> 'succeeded' THEN
                RETURN 'rejected_transition';
            END IF;

            IF p_target_outcome = 'succeeded' THEN
                SELECT a.usage_event_id, a.status, a.failure_category, a.attempt_number
                INTO v_attempt FROM public.ai_provider_attempts a
                WHERE a.usage_event_id = p_event_id AND a.status = 'succeeded'
                ORDER BY a.attempt_number DESC LIMIT 1;
                IF NOT FOUND THEN
                    RETURN 'rejected_no_evidence';
                END IF;
                v_category := NULL;
            ELSE
                SELECT a.usage_event_id, a.status, a.failure_category, a.attempt_number
                INTO v_attempt FROM public.ai_provider_attempts a
                WHERE a.usage_event_id = p_event_id AND a.status IN ('failed','unavailable')
                ORDER BY a.attempt_number DESC LIMIT 1;
                IF NOT FOUND OR v_attempt.failure_category IS NULL
                   OR v_attempt.failure_category NOT IN ('timeout','provider_http','malformed_response') THEN
                    RETURN 'rejected_no_evidence';
                END IF;
                v_category := v_attempt.failure_category;
            END IF;

            v_before := jsonb_build_object(
                'outcome', v_event.outcome, 'provider_outcome', v_event.provider_outcome,
                'accounting_state', v_event.accounting_state, 'failure_category', v_event.failure_category,
                'provider_started_at', v_event.provider_started_at, 'completed_at', v_event.completed_at,
                'finalized_at', v_event.finalized_at);

            UPDATE public.ai_usage_events
            SET outcome = p_target_outcome,
                provider_outcome = p_target_outcome,
                accounting_state = 'finalized',
                failure_category = v_category,
                completed_at = COALESCE(completed_at, clock_timestamp()),
                finalized_at = clock_timestamp(),
                updated_at = clock_timestamp()
            WHERE id = p_event_id;

            v_after := jsonb_build_object(
                'outcome', p_target_outcome, 'provider_outcome', p_target_outcome,
                'accounting_state', 'finalized', 'failure_category', v_category,
                'provider_started_at', v_event.provider_started_at,
                'completed_at', COALESCE(v_event.completed_at, clock_timestamp()),
                'finalized_at', clock_timestamp());

            INSERT INTO public.ai_usage_recovery_audit
                (event_id, organization_id, operator_role, reason, evidence_ref, before_state, after_state)
            VALUES (p_event_id, v_event.organization_id, session_user, p_reason, p_evidence_ref, v_before, v_after);

            RETURN 'recovered';
        END
        $$;
        """
    )

    # ------------------------------------------- ownership, grants, hardening
    op.execute("ALTER FUNCTION public.reserve_ai_request_quota(uuid, uuid, text, uuid) OWNER TO proteus_cp5_quota_fn_owner")
    op.execute("ALTER FUNCTION public.consume_rate_limit(text, char, integer, integer) OWNER TO proteus_cp5_ratelimit_fn_owner")
    op.execute("ALTER FUNCTION public.cleanup_rate_limit_counters(integer) OWNER TO proteus_cp5_ratelimit_fn_owner")
    op.execute("ALTER FUNCTION public.cleanup_ai_idempotency_records(uuid, integer) OWNER TO proteus_cp5_idempotency_fn_owner")
    op.execute("ALTER FUNCTION public.reconcile_stale_ai_usage_events(uuid, integer, integer, integer, integer) OWNER TO proteus_cp5_reconcile_fn_owner")
    op.execute("ALTER FUNCTION public.recover_ai_usage_event(uuid, text, text, text) OWNER TO proteus_cp5_recovery_fn_owner")

    # Ownership transferred; remove the temporary migration-window CREATE grant.
    op.execute(
            """
            REVOKE CREATE ON SCHEMA public FROM proteus_cp5_quota_fn_owner;
            """
    )
    op.execute(
        """
        REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        REVOKE CREATE ON SCHEMA public FROM proteus_cp5_reconcile_fn_owner;
        """
    )
    op.execute(
        """
        REVOKE CREATE ON SCHEMA public FROM proteus_cp5_ratelimit_fn_owner;
        """
    )
    op.execute(
        """
        REVOKE CREATE ON SCHEMA public FROM proteus_cp5_recovery_fn_owner;
        """
    )

    op.execute(
            """
            REVOKE ALL ON FUNCTION public.reserve_ai_request_quota(uuid, uuid, text, uuid) FROM PUBLIC;
            """
    )
    op.execute(
        """
        REVOKE ALL ON FUNCTION public.consume_rate_limit(text, char, integer, integer) FROM PUBLIC;
        """
    )
    op.execute(
        """
        REVOKE ALL ON FUNCTION public.cleanup_rate_limit_counters(integer) FROM PUBLIC;
        """
    )
    op.execute(
        """
        REVOKE ALL ON FUNCTION public.cleanup_ai_idempotency_records(uuid, integer) FROM PUBLIC;
        """
    )
    op.execute(
        """
        REVOKE ALL ON FUNCTION public.reconcile_stale_ai_usage_events(uuid, integer, integer, integer, integer) FROM PUBLIC;
        """
    )
    op.execute(
        """
        REVOKE ALL ON FUNCTION public.recover_ai_usage_event(uuid, text, text, text) FROM PUBLIC;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.reserve_ai_request_quota(uuid, uuid, text, uuid) TO proteus_app;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.consume_rate_limit(text, char, integer, integer) TO proteus_app;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.cleanup_rate_limit_counters(integer) TO proteus_maint;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.cleanup_ai_idempotency_records(uuid, integer) TO proteus_maint;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.reconcile_stale_ai_usage_events(uuid, integer, integer, integer, integer) TO proteus_maint;
        """
    )
    op.execute(
        """
        GRANT EXECUTE ON FUNCTION public.recover_ai_usage_event(uuid, text, text, text) TO proteus_operator;
        """
    )

    # CP1 default privileges granted proteus_app full DML on every new table.
    # Explicitly remove what the design forbids (Spec §13 step 3).
    op.execute(
            """
            REVOKE INSERT, UPDATE, DELETE ON public.organization_usage_counters FROM proteus_app;
            """
    )
    op.execute(
        """
        REVOKE INSERT, UPDATE, DELETE ON public.user_usage_counters FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE ALL ON public.rate_limit_counters FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE DELETE ON public.ai_idempotency_records FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE UPDATE, DELETE ON public.ai_quota_audit_events FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE ALL ON public.ai_usage_recovery_audit FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE DELETE ON public.ai_usage_events FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE DELETE ON public.ai_provider_attempts FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE DELETE ON public.organization_ai_quotas FROM proteus_app;
        """
    )
    # Spec §10.2: reference/global tables readable by app; writes via migrations/admin tooling only.
    op.execute(
        """
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.ai_plan_templates FROM proteus_app;
        """
    )
    op.execute(
        """
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.ai_model_prices FROM proteus_app;
        """
    )

    op.execute(
            """
            GRANT SELECT (id, request_id, organization_id, user_id, operation, outcome, provider_outcome, accounting_state, provider_started_at, finalized_at, quota_reserved_at), UPDATE (quota_reserved_at, updated_at) ON public.ai_usage_events TO proteus_cp5_quota_fn_owner;
            """
    )
    op.execute(
        """
        GRANT SELECT ON public.organization_ai_quotas TO proteus_cp5_quota_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT, INSERT, UPDATE (requests, updated_at) ON public.organization_usage_counters TO proteus_cp5_quota_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT, INSERT, UPDATE (requests, updated_at) ON public.user_usage_counters TO proteus_cp5_quota_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (organization_id, user_id, role, status) ON public.organization_memberships TO proteus_cp5_quota_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (id, organization_id, outcome, provider_outcome, accounting_state, provider_started_at, started_at, completed_at, finalized_at), UPDATE (outcome, provider_outcome, accounting_state, failure_category, completed_at, finalized_at, updated_at)
                    ON public.ai_usage_events TO proteus_cp5_reconcile_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (organization_id, user_id, idempotency_key_hash, request_id, expires_at) ON public.ai_idempotency_records TO proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        GRANT UPDATE (expires_at) ON public.ai_idempotency_records TO proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        GRANT DELETE ON public.ai_idempotency_records TO proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (organization_id, request_id, outcome, provider_outcome, accounting_state, failure_category, provider_started_at, finalized_at)
                    ON public.ai_usage_events TO proteus_cp5_idempotency_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (id, organization_id, outcome, provider_outcome, accounting_state, failure_category, provider_started_at, completed_at, finalized_at)
                    ON public.ai_usage_events TO proteus_cp5_recovery_fn_owner;
        """
    )
    op.execute(
        """
        GRANT UPDATE (outcome, provider_outcome, accounting_state, failure_category, completed_at, finalized_at, updated_at)
                    ON public.ai_usage_events TO proteus_cp5_recovery_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT (usage_event_id, status, failure_category, attempt_number) ON public.ai_provider_attempts TO proteus_cp5_recovery_fn_owner;
        """
    )
    op.execute(
        """
        GRANT INSERT ON public.ai_usage_recovery_audit TO proteus_cp5_recovery_fn_owner;
        """
    )
    op.execute(
        """
        GRANT SELECT ON public.ai_usage_recovery_audit TO proteus_operator;
        """
    )
    op.execute(
        """
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.rate_limit_counters TO proteus_cp5_ratelimit_fn_owner;
        """
    )

    # ------------------------------------------------------ seeds and backfill
    op.get_bind().exec_driver_sql(
        """
        INSERT INTO public.ai_plan_templates (plan_code, display_name, limits, enabled)
        VALUES ('free', 'Free', '{"daily_requests":100,"monthly_requests":1000,"user_daily_requests":25,"monthly_tokens":2000000,"monthly_cost_micros":10000000}'::jsonb, true)
        ON CONFLICT (plan_code) DO NOTHING
        """
    )
    # FORCE RLS applies to proteus_owner too; temporary owner-only policies
    # authorize the backfill reads/writes and are removed immediately after.
    op.execute(
        """
        CREATE POLICY organizations_owner_backfill_select ON public.organizations
        FOR SELECT TO proteus_owner USING (true)
        """
    )
    op.execute(
        """
        CREATE POLICY ai_quotas_owner_backfill ON public.organization_ai_quotas
        FOR ALL TO proteus_owner USING (true) WITH CHECK (true)
        """
    )
    op.execute(
        """
        INSERT INTO public.organization_ai_quotas
            (organization_id, plan_code, daily_requests, monthly_requests,
             user_daily_requests, monthly_tokens, monthly_cost_micros)
        SELECT o.id, 'free', 100, 1000, 25, 2000000, 10000000
        FROM public.organizations o
        ON CONFLICT (organization_id) DO NOTHING
        """
    )
    op.execute("DROP POLICY ai_quotas_owner_backfill ON public.organization_ai_quotas")
    op.execute("DROP POLICY organizations_owner_backfill_select ON public.organizations")


def downgrade() -> None:
    # DATA LOSS: dropping these tables permanently deletes all CP5 usage,
    # quota, audit, idempotency, recovery-audit, pricing, and rate-limit data.
    op.execute("DROP FUNCTION IF EXISTS public.recover_ai_usage_event(uuid, text, text, text)")
    op.execute("DROP FUNCTION IF EXISTS public.reconcile_stale_ai_usage_events(uuid, integer, integer, integer, integer)")
    op.execute("DROP FUNCTION IF EXISTS public.cleanup_ai_idempotency_records(uuid, integer)")
    op.execute("DROP FUNCTION IF EXISTS public.cleanup_rate_limit_counters(integer)")
    op.execute("DROP FUNCTION IF EXISTS public.consume_rate_limit(text, char, integer, integer)")
    op.execute("DROP FUNCTION IF EXISTS public.reserve_ai_request_quota(uuid, uuid, text, uuid)")
    op.drop_table("ai_usage_recovery_audit")
    op.drop_table("ai_provider_attempts")
    op.drop_table("ai_idempotency_records")
    op.drop_table("ai_quota_audit_events")
    op.drop_table("user_usage_counters")
    op.drop_table("organization_usage_counters")
    op.drop_table("organization_ai_quotas")
    op.drop_table("ai_usage_events")
    op.drop_table("rate_limit_counters")
    op.drop_table("ai_model_prices")
    op.drop_table("ai_plan_templates")
    # Roles/memberships are bootstrap-managed (02_cp5_roles.sh) and retained.
