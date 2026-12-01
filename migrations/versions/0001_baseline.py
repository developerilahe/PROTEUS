"""CP1 baseline: no business tables.

Identity, tenancy, scans, URL inspections, and AI records are intentionally
deferred to later checkpoints. This revision exists so the migration graph and
Alembic version table are established without inventing entities.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-22
"""
from __future__ import annotations

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
