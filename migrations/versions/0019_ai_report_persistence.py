"""Add ai_reports and ai_report_versions tables for PEEP-05C report persistence."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

# revision identifiers, used by Alembic.
revision = "0019_ai_report_persistence"
down_revision = "0018_soc_delivery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_reports",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default=sa.text("'draft'")),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("model_id", sa.String(128)),
        sa.Column("model_label", sa.String(128)),
        sa.Column("prompt_version", sa.String(128)),
        sa.Column("evidence_snapshot_id", sa.String(128)),
        sa.Column("generated_at", sa.DateTime(timezone=True)),
        sa.Column("narrative", JSONB),
        sa.Column("validated_claims", JSONB),
        sa.Column("rejected_claims", JSONB),
        sa.Column("raw_tokens_in", sa.Integer()),
        sa.Column("raw_tokens_out", sa.Integer()),
        sa.Column("raw_cost_micros", sa.BigInteger()),
        sa.Column("cost_source", sa.String(16)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index(
        "ix_ai_reports_org_created", "ai_reports",
        ["organization_id", sa.text("created_at DESC")],
    )
    op.create_index(
        "ix_ai_reports_investigation", "ai_reports", ["investigation_id"],
    )
    op.create_check_constraint(
        "ck_ai_reports_status", "ai_reports",
        "status IN ('draft','finalized','archived')",
    )
    op.create_unique_constraint(
        "uq_ai_reports_id_org", "ai_reports", ["id", "organization_id"],
    )

    op.create_table(
        "ai_report_versions",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("report_id", sa.Uuid(), sa.ForeignKey("ai_reports.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("narrative", JSONB),
        sa.Column("validated_claims", JSONB),
        sa.Column("rejected_claims", JSONB),
        sa.Column("model_id", sa.String(128)),
        sa.Column("model_label", sa.String(128)),
        sa.Column("prompt_version", sa.String(128)),
        sa.Column("evidence_snapshot_id", sa.String(128)),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_foreign_key(
        "fk_ai_report_versions_report",
        "ai_report_versions", "ai_reports",
        ["report_id", "organization_id"], ["id", "organization_id"],
        ondelete="CASCADE",
    )
    op.create_index(
        "ix_ai_report_versions_report_version", "ai_report_versions", ["report_id", "version"],
    )
    op.create_unique_constraint(
        "uq_ai_report_versions_version", "ai_report_versions", ["report_id", "version"],
    )


def downgrade() -> None:
    op.drop_constraint("uq_ai_report_versions_version", "ai_report_versions", type_="unique")
    op.drop_index("ix_ai_report_versions_report_version", table_name="ai_report_versions")
    op.drop_constraint("fk_ai_report_versions_report", "ai_report_versions", type_="foreignkey")
    op.drop_constraint("uq_ai_reports_id_org", "ai_reports", type_="unique")
    op.drop_table("ai_report_versions")
    op.drop_constraint("ck_ai_reports_status", "ai_reports", type_="check")
    op.drop_index("ix_ai_reports_investigation", table_name="ai_reports")
    op.drop_index("ix_ai_reports_org_created", table_name="ai_reports")
    op.drop_table("ai_reports")
