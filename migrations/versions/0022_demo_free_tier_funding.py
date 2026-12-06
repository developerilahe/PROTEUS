"""Allow durable free-tier funding marker for bounded demo inference.

Demo requests are recorded in the same ledger as all other requests. The
``ai_funding`` marker lets the shared anonymous demo-provider pool be counted
durably (across restarts and processes) without a second accounting system.
"""
from alembic import op
import sqlalchemy as sa

revision = "0022_demo_free_tier_funding"
down_revision = "0021_ai_conversation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The earlier constraint was created with the metadata naming convention.
    op.execute(
        "ALTER TABLE public.ai_usage_events "
        "DROP CONSTRAINT IF EXISTS ck_ai_usage_events_ck_org_ai_usage_funding"
    )
    op.execute(
        "ALTER TABLE public.ai_usage_events "
        "DROP CONSTRAINT IF EXISTS ck_org_ai_usage_funding"
    )
    op.create_check_constraint(
        "ck_org_ai_usage_funding",
        "ai_usage_events",
        "ai_funding IS NULL OR ai_funding IN ('managed','org_byok','free_tier')",
    )
    op.create_index(
        "ix_ai_usage_events_demo_pool",
        "ai_usage_events",
        ["ai_funding", "started_at"],
        postgresql_where=sa.text("ai_funding = 'free_tier'"),
    )
    # The shared demo-provider pool spans every demo organization and every
    # user, so a normal RLS-filtered SELECT would under-count for non-owner
    # members. This definer returns only an aggregate count (no rows, no
    # identifiers) and is the sole cross-tenant read used by demo admission.
    op.execute(
        """
        CREATE FUNCTION public.count_demo_provider_usage(p_day timestamptz)
        RETURNS integer
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT count(*)::integer
            FROM public.ai_usage_events
            WHERE ai_funding = 'free_tier' AND started_at >= p_day
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION public.count_demo_provider_usage(timestamptz) FROM PUBLIC")
    op.execute(
        "GRANT EXECUTE ON FUNCTION public.count_demo_provider_usage(timestamptz) "
        "TO proteus_app, proteus_maint, proteus_operator"
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS public.count_demo_provider_usage(timestamptz)")
    op.drop_index("ix_ai_usage_events_demo_pool", table_name="ai_usage_events")
    # The pre-existing constraint has no free_tier value, so historical demo
    # markers must be cleared before it can be restored.
    op.execute(
        "UPDATE public.ai_usage_events SET ai_funding = NULL "
        "WHERE ai_funding = 'free_tier'"
    )
    op.execute(
        "ALTER TABLE public.ai_usage_events "
        "DROP CONSTRAINT IF EXISTS ck_ai_usage_events_ck_org_ai_usage_funding"
    )
    op.execute(
        "ALTER TABLE public.ai_usage_events "
        "DROP CONSTRAINT IF EXISTS ck_org_ai_usage_funding"
    )
    op.create_check_constraint(
        "ck_org_ai_usage_funding",
        "ai_usage_events",
        "ai_funding IS NULL OR ai_funding IN ('managed','org_byok')",
    )
