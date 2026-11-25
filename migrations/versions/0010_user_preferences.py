"""CP6.2 user preferences: small, typed, user-scoped persistent settings.

The table is owned by the migration role. FORCE RLS plus policies keyed to the
transaction-local ``app.current_user_id`` prevent cross-user reads and writes.
The application role receives only SELECT/INSERT/UPDATE; no delete path and no
owner privileges are granted. A missing table is reported explicitly by the API
until an owner authorizes this migration on a shared environment.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0010_user_preferences"
down_revision = "0009_cp54_idempotency"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_preferences",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "preferences",
            JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("version >= 1", name="ck_user_preferences_version"),
        sa.CheckConstraint(
            "jsonb_typeof(preferences) = 'object'",
            name="ck_user_preferences_object",
        ),
    )
    op.execute("ALTER TABLE public.user_preferences ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.user_preferences FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY user_preferences_select ON public.user_preferences
        FOR SELECT TO proteus_app
        USING (user_id = public.current_user_id())
        """
    )
    op.execute(
        """
        CREATE POLICY user_preferences_insert ON public.user_preferences
        FOR INSERT TO proteus_app
        WITH CHECK (user_id = public.current_user_id())
        """
    )
    op.execute(
        """
        CREATE POLICY user_preferences_update ON public.user_preferences
        FOR UPDATE TO proteus_app
        USING (user_id = public.current_user_id())
        WITH CHECK (user_id = public.current_user_id())
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON public.user_preferences TO proteus_app")
    # Default privileges grant DELETE on new tables; preferences have no delete
    # path, so remove it explicitly to keep runtime privileges minimal.
    op.execute("REVOKE DELETE ON public.user_preferences FROM proteus_app")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS user_preferences_update ON public.user_preferences")
    op.execute("DROP POLICY IF EXISTS user_preferences_insert ON public.user_preferences")
    op.execute("DROP POLICY IF EXISTS user_preferences_select ON public.user_preferences")
    op.drop_table("user_preferences")
