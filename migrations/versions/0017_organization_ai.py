"""Add tenant-scoped organization AI settings and encrypted credential slots."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0017_organization_ai"
down_revision = "0016_analyst_cases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ai_usage_events", sa.Column("ai_mode", sa.String(16)))
    op.add_column("ai_usage_events", sa.Column("ai_config_version", sa.Integer()))
    op.add_column("ai_usage_events", sa.Column("ai_funding", sa.String(16)))
    op.create_check_constraint(
        "ck_org_ai_usage_mode", "ai_usage_events",
        "ai_mode IS NULL OR ai_mode IN ('MANAGED','BYOK')",
    )
    op.create_check_constraint(
        "ck_org_ai_usage_funding", "ai_usage_events",
        "ai_funding IS NULL OR ai_funding IN ('managed','org_byok')",
    )
    op.execute("GRANT UPDATE (ai_mode, ai_config_version, ai_funding) "
               "ON public.ai_usage_events TO proteus_app")
    op.create_table(
        "organization_ai_config",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False, unique=True),
        sa.Column("mode", sa.String(16), nullable=False, server_default="DISABLED"),
        sa.Column("provider_id", sa.String(32)),
        sa.Column("model_id", sa.String(64)),
        sa.Column("credential_ref", sa.String(128)),
        sa.Column("credential_status", sa.String(16), nullable=False, server_default="NONE"),
        sa.Column("credential_key_id", sa.String(64)),
        sa.Column("credential_nonce", sa.LargeBinary()),
        sa.Column("credential_ciphertext", sa.LargeBinary()),
        sa.Column("external_ai_authorized", sa.Boolean(), nullable=False,
                  server_default=sa.text("false")),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("updated_by_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("credential_created_at", sa.DateTime(timezone=True)),
        sa.Column("credential_rotated_at", sa.DateTime(timezone=True)),
        sa.Column("credential_revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("id", "organization_id", name="uq_org_ai_config_id_org"),
        sa.CheckConstraint("mode IN ('DISABLED', 'MANAGED', 'BYOK')", name="ck_org_ai_mode"),
        sa.CheckConstraint("provider_id IS NULL OR provider_id = 'gemini'",
                           name="ck_org_ai_provider"),
        sa.CheckConstraint("model_id IS NULL OR model_id IN "
                           "('gemini-4-hydrogen', 'gemini-3.1-flash-lite')",
                           name="ck_org_ai_model"),
        sa.CheckConstraint("credential_status IN ('NONE', 'ACTIVE', 'ROTATED', 'REVOKED')",
                           name="ck_org_ai_credential_status"),
        sa.CheckConstraint("version >= 1", name="ck_org_ai_version"),
        sa.CheckConstraint(
            "(credential_status = 'ACTIVE' AND credential_ref IS NOT NULL "
            "AND credential_key_id IS NOT NULL AND octet_length(credential_nonce) = 12 "
            "AND octet_length(credential_ciphertext) BETWEEN 24 AND 8192) "
            "OR (credential_status <> 'ACTIVE' AND credential_nonce IS NULL "
            "AND credential_ciphertext IS NULL AND credential_key_id IS NULL)",
            name="ck_org_ai_credential_blob",
        ),
    )
    op.create_table(
        "organization_ai_config_audit",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("config_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("event", sa.String(48), nullable=False),
        sa.Column("detail", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["config_id", "organization_id"],
                                ["organization_ai_config.id", "organization_ai_config.organization_id"],
                                ondelete="CASCADE", name="fk_org_ai_audit_config_org"),
    )
    op.execute("""
        CREATE FUNCTION public.guard_org_ai_version() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $fn$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id OR
               NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
                RAISE EXCEPTION 'immutable_org_ai_identity' USING ERRCODE = '23514';
            END IF;
            IF NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'stale_org_ai_version' USING ERRCODE = '40001';
            END IF;
            RETURN NEW;
        END $fn$
    """)
    op.execute("REVOKE ALL ON FUNCTION public.guard_org_ai_version() FROM PUBLIC")
    op.execute("CREATE TRIGGER guard_org_ai_version BEFORE UPDATE ON public.organization_ai_config "
               "FOR EACH ROW EXECUTE FUNCTION public.guard_org_ai_version()")
    for table in ("organization_ai_config", "organization_ai_config_audit"):
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY org_ai_owner ON public.{table} FOR ALL TO proteus_owner "
                   "USING (true) WITH CHECK (true)")
        op.execute(f"CREATE POLICY org_ai_select ON public.{table} FOR SELECT TO proteus_app "
                   "USING (organization_id = public.current_organization_id())")
        op.execute(f"CREATE POLICY org_ai_insert ON public.{table} FOR INSERT TO proteus_app "
                   "WITH CHECK (organization_id = public.current_organization_id())")
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON TABLE public.{table} TO proteus_app")
    op.execute("CREATE POLICY org_ai_update ON public.organization_ai_config FOR UPDATE "
               "TO proteus_app USING (organization_id = public.current_organization_id()) "
               "WITH CHECK (organization_id = public.current_organization_id())")
    op.execute("GRANT UPDATE (mode, provider_id, model_id, external_ai_authorized, "
               "credential_ref, credential_status, credential_key_id, credential_nonce, "
               "credential_ciphertext, credential_created_at, credential_rotated_at, "
               "credential_revoked_at, updated_by_user_id, updated_at, version) "
               "ON TABLE public.organization_ai_config TO proteus_app")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS guard_org_ai_version ON public.organization_ai_config")
    op.execute("DROP FUNCTION IF EXISTS public.guard_org_ai_version()")
    op.drop_table("organization_ai_config_audit")
    op.drop_table("organization_ai_config")
    op.execute("ALTER TABLE public.ai_usage_events DROP CONSTRAINT IF EXISTS ck_org_ai_usage_funding")
    op.execute("ALTER TABLE public.ai_usage_events DROP CONSTRAINT IF EXISTS ck_org_ai_usage_mode")
    for column in ("ai_funding", "ai_config_version", "ai_mode"):
        op.execute(f"ALTER TABLE public.ai_usage_events DROP COLUMN IF EXISTS {column}")
