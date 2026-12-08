"""Isolate the cross-tenant demo pool counter behind a narrow definer owner.

``count_demo_provider_usage`` spans organizations, but FORCE RLS applies to
``proteus_owner`` as well. Keeping the function owned by the migration owner
made the count depend on the caller's organization and under-counted the shared
pool. A dedicated NOLOGIN, NOBYPASSRLS role owns only this aggregate function,
with SELECT granted solely on ``ai_funding = 'free_tier'`` rows.
"""
from alembic import op

revision = "0023_demo_pool_function_owner"
down_revision = "0022_demo_free_tier_funding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER FUNCTION public.count_demo_provider_usage(timestamptz) "
        "OWNER TO proteus_demo_pool_fn_owner"
    )
    op.execute(
        "GRANT SELECT ON public.ai_usage_events TO proteus_demo_pool_fn_owner"
    )
    op.execute(
        "DROP POLICY IF EXISTS cp5_demo_pool_select ON public.ai_usage_events"
    )
    op.execute(
        """
        CREATE POLICY cp5_demo_pool_select ON public.ai_usage_events
        FOR SELECT TO proteus_demo_pool_fn_owner
        USING (ai_funding = 'free_tier')
        """
    )
    op.execute(
        "ALTER FUNCTION public.count_demo_provider_usage(timestamptz) "
        "SET search_path = pg_catalog, public"
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS cp5_demo_pool_select ON public.ai_usage_events"
    )
    op.execute(
        "REVOKE SELECT ON public.ai_usage_events FROM proteus_demo_pool_fn_owner"
    )
    op.execute(
        "ALTER FUNCTION public.count_demo_provider_usage(timestamptz) "
        "OWNER TO proteus_owner"
    )
