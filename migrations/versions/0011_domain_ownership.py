"""CP9.2G Phase B: tenant-isolated domain ownership verification.

Four organization-scoped tables are owned by the migration role. FORCE RLS with
policies keyed to the transaction-local app.current_organization_id prevents
cross-tenant reads and writes. The application role receives only the DML it
needs: no DELETE and no ownership of the tables. Plaintext verification tokens
are never stored; only a keyed HMAC-SHA256 digest is persisted.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0011_domain_ownership"
down_revision = "0010_user_preferences"
branch_labels = None
depends_on = None


TABLES = (
    "organization_domains",
    "domain_verification_challenges",
    "ownership_evidence",
    "domain_verification_audit",
)


def upgrade() -> None:
    op.create_table(
        "organization_domains",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("normalized_domain", sa.String(253), nullable=False),
        sa.Column("display_domain", sa.String(253), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False,
                  server_default=sa.text("'apex'")),
        sa.Column("verification_status", sa.String(24), nullable=False,
                  server_default=sa.text("'UNKNOWN'")),
        sa.Column("verification_method", sa.String(24)),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.Column("verification_expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_checked_at", sa.DateTime(timezone=True)),
        sa.Column("created_by", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("scope IN ('apex','subdomain')",
                           name="ck_org_domains_scope"),
        sa.CheckConstraint(
            "verification_status IN ('VERIFIED_OWNED','VERIFIED_AUTHORIZED',"
            "'VERIFIED_NOT_OWNED','UNKNOWN','CONFLICTED')",
            name="ck_org_domains_status",
        ),
        sa.UniqueConstraint("organization_id", "normalized_domain",
                            name="uq_org_domains_org_domain"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_org_domains_id_org"),
        sa.Index("ix_org_domains_org_created", "organization_id", "created_at"),
        sa.Index("ix_org_domains_expires", "verification_expires_at"),
    )
    op.create_table(
        "domain_verification_challenges",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("organization_domain_id", sa.Uuid(),
                  sa.ForeignKey("organization_domains.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("token_digest", sa.String(64), nullable=False),
        sa.Column("dns_record_name", sa.String(320), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("cancelled_at", sa.DateTime(timezone=True)),
        sa.Column("attempt_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'PENDING'")),
        sa.CheckConstraint(
            "status IN ('PENDING','VERIFIED','EXPIRED','CANCELLED','FAILED')",
            name="ck_domain_challenges_status",
        ),
        sa.CheckConstraint("attempt_count >= 0",
                           name="ck_domain_challenges_attempts"),
        sa.CheckConstraint("completed_at IS NULL OR status = 'VERIFIED'",
                           name="ck_domain_challenges_completed"),
        sa.Index("ix_domain_challenges_domain_status",
                 "organization_domain_id", "status"),
        sa.Index("ix_domain_challenges_expiry", "expires_at"),
        sa.ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_domain_challenges_domain_org",
        ),
    )
    op.create_table(
        "ownership_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("organization_domain_id", sa.Uuid(),
                  sa.ForeignKey("organization_domains.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("evidence_type", sa.String(40), nullable=False),
        sa.Column("evidence_reference", sa.String(320), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("provenance", JSONB(), nullable=False),
        sa.Column("verification_method", sa.String(24), nullable=False),
        sa.CheckConstraint(
            "evidence_type IN ('DOMAIN_CONTROL','OWNER_INVENTORY',"
            "'AUTHORIZED_CONFIRMATION','OWNER_EXCLUSION','CONFLICT')",
            name="ck_ownership_evidence_type",
        ),
        sa.Index("ix_ownership_evidence_domain",
                 "organization_domain_id", "collected_at"),
        sa.ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_ownership_evidence_domain_org",
        ),
    )
    op.create_table(
        "domain_verification_audit",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("organization_domain_id", sa.Uuid(),
                  sa.ForeignKey("organization_domains.id", ondelete="SET NULL")),
        sa.Column("actor_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("outcome", sa.String(40), nullable=False),
        sa.Column("reason_code", sa.String(40)),
        sa.Column("detail", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Index("ix_domain_audit_org_created", "organization_id", "created_at"),
        sa.ForeignKeyConstraint(
            ["organization_domain_id", "organization_id"],
            ["organization_domains.id", "organization_domains.organization_id"],
            name="fk_domain_audit_domain_org",
        ),
    )

    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        policy = f"{table}_tenant_select"
        op.execute(
            f"CREATE POLICY {policy} ON public.{table} FOR SELECT TO proteus_app "
            f"USING (organization_id = public.current_organization_id())"
        )
        policy = f"{table}_tenant_insert"
        op.execute(
            f"CREATE POLICY {policy} ON public.{table} FOR INSERT TO proteus_app "
            f"WITH CHECK (organization_id = public.current_organization_id())"
        )
    for table in ("organization_domains", "domain_verification_challenges"):
        policy = f"{table}_tenant_update"
        op.execute(
            f"CREATE POLICY {policy} ON public.{table} FOR UPDATE TO proteus_app "
            f"USING (organization_id = public.current_organization_id()) "
            f"WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON public.{table} TO proteus_app")
        op.execute(f"REVOKE DELETE ON public.{table} FROM proteus_app")
    for table in ("ownership_evidence", "domain_verification_audit"):
        op.execute(f"GRANT SELECT, INSERT ON public.{table} TO proteus_app")
        op.execute(f"REVOKE DELETE, UPDATE ON public.{table} FROM proteus_app")

    # Minimal non-RLS claim index for controlled cross-tenant conflict handling.
    # It stores only normalized domains, org ids and status; proteus_app has no
    # direct privileges. Definer functions reveal only a boolean conflict result.
    op.create_table(
        "domain_claim_index",
        sa.Column("normalized_domain", sa.String(253), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), primary_key=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.register_domain_claim(
            p_domain text, p_org uuid, p_status text
        ) RETURNS boolean
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = public, pg_catalog
        AS $$
        DECLARE
            v_conflict boolean;
        BEGIN
            INSERT INTO public.domain_claim_index(normalized_domain, organization_id, status)
            VALUES (p_domain, p_org, p_status)
            ON CONFLICT (normalized_domain, organization_id)
            DO UPDATE SET status = EXCLUDED.status, updated_at = now();
            SELECT EXISTS(
                SELECT 1 FROM public.domain_claim_index c
                WHERE c.normalized_domain = p_domain
                  AND c.organization_id <> p_org
                  AND c.status IN ('VERIFIED_OWNED', 'VERIFIED_AUTHORIZED')
            ) INTO v_conflict;
            RETURN v_conflict;
        END
        $$
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.domain_conflict_exists(
            p_domain text, p_org uuid
        ) RETURNS boolean
        LANGUAGE sql SECURITY DEFINER STABLE
        SET search_path = public, pg_catalog
        AS $$
            SELECT EXISTS(
                SELECT 1 FROM public.domain_claim_index c
                WHERE c.normalized_domain = p_domain
                  AND c.organization_id <> p_org
                  AND c.status IN ('VERIFIED_OWNED', 'VERIFIED_AUTHORIZED')
            )
        $$
        """
    )
    for signature in (
        "public.register_domain_claim(text, uuid, text)",
        "public.domain_conflict_exists(text, uuid)",
    ):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO proteus_app")


def downgrade() -> None:
    op.execute(
        "DROP FUNCTION IF EXISTS public.register_domain_claim(text, uuid, text)"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.domain_conflict_exists(text, uuid)"
    )
    op.drop_table("domain_claim_index")
    for table in reversed(TABLES):
        for verb in ("select", "insert", "update"):
            op.execute(
                f"DROP POLICY IF EXISTS {table}_tenant_{verb} ON public.{table}"
            )
    for table in reversed(TABLES):
        op.drop_table(table)
