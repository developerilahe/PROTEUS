"""AI conversation persistence (PEEP-05D).

Stores conversation turns for the contextual AI investigation assistant.
Every operation binds tenant/organization context; FORCE RLS is the second line
of defence.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0021_ai_conversation"
down_revision = "0020_report_snapshots"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ai_conversations",
        sa.Column("conversation_id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_id", UUID(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default=text("'active'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("version", sa.Integer, nullable=False, server_default=text("'1'")),
    )
    op.execute("ALTER TABLE public.ai_conversations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.ai_conversations FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY ai_conversations_owner ON public.ai_conversations TO proteus_owner USING (true) WITH CHECK (true)
    """)
    op.execute("""
        CREATE POLICY ai_conversations_tenant ON public.ai_conversations TO proteus_app
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id())
    """)
    op.execute("REVOKE ALL ON public.ai_conversations FROM proteus_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON public.ai_conversations TO proteus_app")

    op.create_table(
        "ai_conversation_turns",
        sa.Column("turn_id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("conversation_id", UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("evidence_ids", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
        sa.Column("validated", sa.Boolean, nullable=False, server_default=text("'true'")),
        sa.Column("citations", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["conversation_id"], ["ai_conversations.conversation_id"], ondelete="CASCADE"),
    )
    op.execute("ALTER TABLE public.ai_conversation_turns ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.ai_conversation_turns FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY ai_conversation_turns_owner ON public.ai_conversation_turns TO proteus_owner USING (true) WITH CHECK (true)
    """)
    op.execute("""
        CREATE POLICY ai_conversation_turns_tenant ON public.ai_conversation_turns TO proteus_app
        USING (organization_id = public.current_organization_id())
        WITH CHECK (organization_id = public.current_organization_id())
    """)
    op.execute("REVOKE ALL ON public.ai_conversation_turns FROM proteus_app")
    op.execute("GRANT SELECT, INSERT ON public.ai_conversation_turns TO proteus_app")


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS immutable_conversation_history ON public.ai_conversation_turns")
    op.execute("DROP FUNCTION IF EXISTS public.guard_conversation_history()")
    op.drop_table("ai_conversation_turns")
    op.execute("DROP POLICY IF EXISTS ai_conversation_turns_tenant ON public.ai_conversation_turns")
    op.execute("DROP POLICY IF EXISTS ai_conversation_turns_owner ON public.ai_conversation_turns")
    op.execute("ALTER TABLE public.ai_conversation_turns DISABLE ROW LEVEL SECURITY")
    op.drop_table("ai_conversations")
    op.execute("DROP POLICY IF EXISTS ai_conversations_tenant ON public.ai_conversations")
    op.execute("DROP POLICY IF EXISTS ai_conversations_owner ON public.ai_conversations")
    op.execute("ALTER TABLE public.ai_conversations DISABLE ROW LEVEL SECURITY")