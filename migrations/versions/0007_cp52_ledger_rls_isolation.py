"""CP5.2 AR-001: narrow AI ledger SELECT policies to current tenant context.

Do not silently rewrite 0006. Existing deployments may already be at 0006; this
forward migration replaces only the affected app SELECT policies.

Downgrade is deliberately blocked. Reverting to 0006 would restore the
vulnerable cross-organization own-user SELECT branch (AR-001), which is a
tenant-isolation regression. Recovery requires a reviewed, security-approved
forward migration.
"""

from __future__ import annotations

from alembic import op

revision = "0007_cp52_ledger_rls_isolation"
down_revision = "0006_ai_usage_quotas_rate_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DROP POLICY IF EXISTS ai_usage_events_select ON public.ai_usage_events")
    op.execute(
        """
        CREATE POLICY ai_usage_events_select ON public.ai_usage_events
        FOR SELECT TO proteus_app USING (
            organization_id = public.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = public.current_organization_id()
                  AND m.user_id = public.current_user_id()
                  AND m.status = 'active'
                  AND (
                      ai_usage_events.user_id = public.current_user_id()
                      OR m.role IN ('owner', 'admin')
                  )
            )
        )
        """
    )

    op.execute("DROP POLICY IF EXISTS ai_provider_attempts_select ON public.ai_provider_attempts")
    op.execute(
        """
        CREATE POLICY ai_provider_attempts_select ON public.ai_provider_attempts
        FOR SELECT TO proteus_app USING (
            EXISTS (
                SELECT 1 FROM public.ai_usage_events e
                WHERE e.id = ai_provider_attempts.usage_event_id
                  AND e.organization_id = public.current_organization_id()
                  AND e.organization_id = ai_provider_attempts.organization_id
                  AND EXISTS (
                      SELECT 1 FROM public.organization_memberships m
                      WHERE m.organization_id = public.current_organization_id()
                        AND m.user_id = public.current_user_id()
                        AND m.status = 'active'
                        AND (
                            e.user_id = public.current_user_id()
                            OR m.role IN ('owner', 'admin')
                        )
                  )
            )
        )
        """
    )


def downgrade() -> None:
    raise RuntimeError(
        "AR-001 security downgrade blocked: reverting 0007 would restore the "
        "vulnerable cross-organization AI ledger SELECT policy. Deploy a "
        "reviewed forward migration instead of downgrading past 0007."
    )
