"""Durable AI domain assessments (UIX-05R).

Stores validated explain-domain assessments per organization/investigation/
domain so reopening an investigation does not require a new provider
inference. One row per (organization, investigation, domain); regeneration
upserts. FORCE RLS with tenant policy mirrors ai_conversations.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0025_ai_domain_assessments"
down_revision = "0024_nullable_investigation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ai_domain_assessments",
        sa.Column("id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", UUID(as_uuid=True), nullable=True),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("assessment", JSONB, nullable=False),
        sa.Column("evidence_refs", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
        sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("scan_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "organization_id", "investigation_id", "domain",
            name="uq_ai_domain_assessments_org_inv_domain",
        ),
    )
    op.execute("ALTER TABLE public.ai_domain_assessments ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.ai_domain_assessments FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY ai_domain_assessments_owner ON public.ai_domain_assessments TO proteus_owner USING (true) WITH CHECK (true)
    """)
    op.execute("""
        CREATE POLICY ai_domain_assessments_tenant ON public.ai_domain_assessments TO proteus_app
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id())
    """)
    op.execute("REVOKE ALL ON public.ai_domain_assessments FROM proteus_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON public.ai_domain_assessments TO proteus_app")


def downgrade():
    op.execute("DROP POLICY IF EXISTS ai_domain_assessments_tenant ON public.ai_domain_assessments")
    op.execute("DROP POLICY IF EXISTS ai_domain_assessments_owner ON public.ai_domain_assessments")
    op.drop_table("ai_domain_assessments")
