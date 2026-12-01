"""CP1 RLS foundation: tenant-context helper.

No tenant-owned tables exist yet. This stable SQL function reads the
transaction-local setting that future RLS policies will use:

    SELECT set_config('app.current_organization_id', '<uuid>', true);

Policies must be created with ENABLE + FORCE ROW LEVEL SECURITY on tables owned
by the migration role, and the application role must not own those tables.
Actual tenant policies are deferred to CP3.

Revision ID: 0002_rls_foundation
Revises: 0001_baseline
Create Date: 2026-11-22
"""
from __future__ import annotations

from alembic import op

revision = "0002_rls_foundation"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.current_organization_id()
        RETURNS uuid
        LANGUAGE sql
        STABLE
        AS $$
            SELECT NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.current_organization_id()
        IS 'Transaction-local organization id for RLS policies (app.current_organization_id)'
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS public.current_organization_id()")
