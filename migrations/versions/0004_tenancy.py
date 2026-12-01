"""CP3 multi-tenancy: organizations, memberships, invitations, RLS.

Creates the tenant-owned tables and transaction-local user context helper,
backfills a personal workspace for existing users, then enables and forces
row-level security. The application role remains a non-owner with DML only.

Revision ID: 0004_tenancy
Revises: 0003_identity
Create Date: 2026-11-22
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_tenancy"
down_revision = "0003_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.current_user_id()
        RETURNS uuid
        LANGUAGE sql
        STABLE
        AS $$
            SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.current_user_id()
        IS 'Transaction-local user id for RLS policies (app.current_user_id)'
        """
    )

    op.create_table(
        "organizations",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("slug", sa.String(length=40), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column("owner_user_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "kind IN ('personal','shared')", name="ck_organizations_kind"
        ),
        sa.CheckConstraint(
            "status IN ('active','inactive')", name="ck_organizations_status"
        ),
        sa.CheckConstraint(
            "(kind = 'personal' AND owner_user_id IS NOT NULL) "
            "OR (kind = 'shared' AND owner_user_id IS NULL)",
            name="ck_organizations_kind_owner",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("slug", name="uq_organizations_slug"),
    )
    op.create_index(
        "uq_organizations_personal_owner",
        "organizations",
        ["owner_user_id"],
        unique=True,
        postgresql_where=sa.text("kind = 'personal'"),
    )
    op.create_index(
        "ix_organizations_created_by", "organizations", ["created_by_user_id"]
    )

    op.create_table(
        "organization_memberships",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "role IN ('owner','admin','member','viewer')",
            name="ck_organization_memberships_role",
        ),
        sa.CheckConstraint(
            "status IN ('active','revoked')",
            name="ck_organization_memberships_status",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "uq_organization_memberships_org_user",
        "organization_memberships",
        ["organization_id", "user_id"],
        unique=True,
    )
    op.create_index(
        "uq_organization_memberships_active_owner",
        "organization_memberships",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("role = 'owner' AND status = 'active'"),
    )
    op.create_index(
        "ix_organization_memberships_user", "organization_memberships", ["user_id"]
    )
    op.create_index(
        "ix_organization_memberships_org_status",
        "organization_memberships",
        ["organization_id", "status"],
    )

    op.create_table(
        "organization_invitations",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("email_normalized", sa.String(length=254), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("invited_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "role IN ('admin','member','viewer')",
            name="ck_organization_invitations_role",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["invited_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["accepted_by_user_id"], ["users.id"], ondelete="SET NULL"
        ),
        sa.UniqueConstraint(
            "token_hash", name="uq_organization_invitations_token_hash"
        ),
    )
    op.create_index(
        "uq_organization_invitations_active_email",
        "organization_invitations",
        ["organization_id", "email_normalized"],
        unique=True,
        postgresql_where=sa.text("accepted_at IS NULL AND revoked_at IS NULL"),
    )
    op.create_index(
        "ix_organization_invitations_org",
        "organization_invitations",
        ["organization_id", "created_at"],
    )
    op.create_index(
        "ix_organization_invitations_email",
        "organization_invitations",
        ["email_normalized"],
    )

    # Backfill personal workspaces before RLS is enabled. Migration owner runs
    # this while the new tables are still unprotected.
    op.execute(
        """
        INSERT INTO organizations (
            name, slug, kind, status, owner_user_id, created_by_user_id,
            created_at, updated_at
        )
        SELECT
            left(coalesce(nullif(trim(display_name), ''), split_part(email, '@', 1)), 100)
                || '''s workspace',
            'personal-' || substr(replace(id::text, '-', ''), 1, 12),
            'personal',
            'active',
            id,
            id,
            now(),
            now()
        FROM users u
        WHERE NOT EXISTS (
            SELECT 1 FROM organizations o
            WHERE o.kind = 'personal' AND o.owner_user_id = u.id
        )
        """
    )
    op.execute(
        """
        INSERT INTO organization_memberships (
            organization_id, user_id, role, status, created_at, updated_at
        )
        SELECT o.id, o.owner_user_id, 'owner', 'active', now(), now()
        FROM organizations o
        WHERE o.kind = 'personal'
        ON CONFLICT (organization_id, user_id) DO NOTHING
        """
    )

    # Narrow SECURITY DEFINER predicate used by RLS. It returns a boolean only,
    # pins search_path, and queries organization_memberships, which is therefore
    # ENABLEd but not FORCEd (the owner must bypass RLS inside this helper).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.is_active_organization_member(
            organization uuid, app_user uuid
        )
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT EXISTS (
                SELECT 1 FROM public.organization_memberships m
                WHERE m.organization_id = organization
                  AND m.user_id = app_user
                  AND m.status = 'active'
            )
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.is_active_organization_member(uuid, uuid)
        IS 'RLS membership predicate; SECURITY DEFINER, pinned search_path'
        """
    )

    op.execute("ALTER TABLE organizations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE organizations FORCE ROW LEVEL SECURITY")
    op.execute(
        "ALTER TABLE organization_memberships ENABLE ROW LEVEL SECURITY"
    )
    op.execute(
        "ALTER TABLE organization_invitations ENABLE ROW LEVEL SECURITY"
    )
    op.execute("ALTER TABLE organization_invitations FORCE ROW LEVEL SECURITY")

    op.execute(
        """
        CREATE POLICY organizations_insert ON organizations
        FOR INSERT
        WITH CHECK (
            created_by_user_id = current_user_id()
            AND status = 'active'
            AND (
                (kind = 'personal' AND owner_user_id = current_user_id())
                OR (kind = 'shared' AND owner_user_id IS NULL)
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY organizations_select ON organizations
        FOR SELECT
        USING (
            (
                id = current_organization_id()
                AND (
                    created_by_user_id = current_user_id()
                    OR is_active_organization_member(id, current_user_id())
                    OR EXISTS (
                        SELECT 1 FROM organization_invitations i
                        WHERE i.organization_id = organizations.id
                          AND i.email_normalized = (
                              SELECT u.email_normalized FROM users u
                              WHERE u.id = current_user_id()
                          )
                          AND i.accepted_at IS NULL
                          AND i.revoked_at IS NULL
                          AND i.expires_at > now()
                    )
                )
            )
            OR id IN (
                SELECT m.organization_id
                FROM organization_memberships m
                WHERE m.user_id = current_user_id()
                  AND m.status = 'active'
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY organizations_update ON organizations
        FOR UPDATE
        USING (
            id = current_organization_id()
            AND is_active_organization_member(id, current_user_id())
        )
        WITH CHECK (
            id = current_organization_id()
            AND is_active_organization_member(id, current_user_id())
        )
        """
    )

    op.execute(
        """
        CREATE POLICY memberships_select ON organization_memberships
        FOR SELECT
        USING (
            user_id = current_user_id()
            OR (
                organization_id = current_organization_id()
                AND is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY memberships_insert ON organization_memberships
        FOR INSERT
        WITH CHECK (
            organization_id = current_organization_id()
            AND user_id = current_user_id()
            AND (
                EXISTS (
                    SELECT 1 FROM organizations o
                    WHERE o.id = organization_id
                      AND o.created_by_user_id = current_user_id()
                )
                OR EXISTS (
                    SELECT 1 FROM organization_invitations i
                    WHERE i.organization_id = organization_id
                      AND i.email_normalized = (
                          SELECT u.email_normalized FROM users u
                          WHERE u.id = current_user_id()
                      )
                      AND i.accepted_at IS NOT NULL
                      AND i.revoked_at IS NULL
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY memberships_update ON organization_memberships
        FOR UPDATE
        USING (
            organization_id = current_organization_id()
            AND is_active_organization_member(
                organization_id, current_user_id()
            )
        )
        WITH CHECK (
            organization_id = current_organization_id()
            AND is_active_organization_member(
                organization_id, current_user_id()
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY memberships_delete ON organization_memberships
        FOR DELETE
        USING (
            organization_id = current_organization_id()
            AND is_active_organization_member(
                organization_id, current_user_id()
            )
        )
        """
    )

    op.execute(
        """
        CREATE POLICY invitations_select ON organization_invitations
        FOR SELECT
        USING (
            (
                organization_id = current_organization_id()
                AND is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
            OR email_normalized = (
                SELECT u.email_normalized FROM users u
                WHERE u.id = current_user_id()
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY invitations_insert ON organization_invitations
        FOR INSERT
        WITH CHECK (
            organization_id = current_organization_id()
            AND is_active_organization_member(
                organization_id, current_user_id()
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY invitations_update ON organization_invitations
        FOR UPDATE
        USING (
            (
                organization_id = current_organization_id()
                AND is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
            OR (
                email_normalized = (
                    SELECT u.email_normalized FROM users u
                    WHERE u.id = current_user_id()
                )
                AND accepted_at IS NULL
                AND revoked_at IS NULL
            )
        )
        WITH CHECK (
            (
                organization_id = current_organization_id()
                AND is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
            OR (
                email_normalized = (
                    SELECT u.email_normalized FROM users u
                    WHERE u.id = current_user_id()
                )
                AND accepted_at IS NOT NULL
                AND accepted_by_user_id = current_user_id()
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY invitations_delete ON organization_invitations
        FOR DELETE
        USING (
            organization_id = current_organization_id()
            AND is_active_organization_member(
                organization_id, current_user_id()
            )
        )
        """
    )


def downgrade() -> None:
    # Policies and the helper reference each other and the tables; drop in
    # dependency order before the tables themselves.
    op.execute("DROP POLICY IF EXISTS organizations_insert ON organizations")
    op.execute("DROP POLICY IF EXISTS organizations_select ON organizations")
    op.execute("DROP POLICY IF EXISTS organizations_update ON organizations")
    op.execute("DROP POLICY IF EXISTS memberships_select ON organization_memberships")
    op.execute("DROP POLICY IF EXISTS memberships_insert ON organization_memberships")
    op.execute("DROP POLICY IF EXISTS memberships_update ON organization_memberships")
    op.execute("DROP POLICY IF EXISTS memberships_delete ON organization_memberships")
    op.drop_table("organization_invitations")
    op.execute(
        "DROP FUNCTION IF EXISTS public.is_active_organization_member(uuid, uuid)"
    )
    op.drop_table("organization_memberships")
    op.drop_table("organizations")
    op.execute("DROP FUNCTION IF EXISTS public.current_user_id()")
