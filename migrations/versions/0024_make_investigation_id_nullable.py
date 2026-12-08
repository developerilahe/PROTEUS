"""Make investigation_id nullable in evidence_observations to allow standalone URL inspections.

This migration addresses the issue where standalone URL inspection evidence cannot satisfy
the foreign-key relationship requiring a scan identifier. By making investigation_id nullable,
standalone URL observations can persist with investigation_id=NULL while maintaining the
distinction between domain investigations and standalone URL inspections.

The foreign key investigation_id -> scans.id is preserved for organized investigations;
only the NOT NULL constraint is removed.
"""

from alembic import op
import sqlalchemy as sa

revision = "0024_make_investigation_id_nullable"
down_revision = "0023_demo_pool_function_owner"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Make investigation_id nullable to allow standalone URL inspections
    # that are not associated with a full investigation/scan
    op.alter_column(
        "evidence_observations",
        "investigation_id",
        type_=sa.Uuid(),
        nullable=True,
    )


def downgrade() -> None:
    # Re-add the NOT NULL constraint (requires all rows to have a valid investigation_id)
    op.alter_column(
        "evidence_observations",
        "investigation_id",
        type_=sa.Uuid(),
        nullable=False,
    )
