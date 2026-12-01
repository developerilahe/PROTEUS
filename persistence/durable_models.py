"""DIE-09 SQLAlchemy Core definitions for the durable evidence tables.

These tables are created by ``migrations/versions/0013_durable_evidence.py``.
They are Core (not ORM) declarations so the store can use explicit, narrow DML
and never expose a mapped object or a filesystem path to callers.  All tables
carry ``organization_id`` because every one of them is FORCE-RLS and every
tenant-aware foreign key includes the tenant column.
"""
from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

metadata = sa.MetaData()

ARTIFACT_ACTIVE = "ACTIVE"
ARTIFACT_PENDING_DELETE = "PENDING_DELETE"
ARTIFACT_DELETED = "DELETED"
OBSERVATION_ACTIVE = "ACTIVE"
OBSERVATION_RETIRED = "RETIRED"

intel_artifacts = sa.Table(
    "intel_artifacts", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("artifact_id", sa.Uuid(), nullable=False),
    sa.Column("sha256", sa.String(64), nullable=False),
    sa.Column("media_type", sa.String(128), nullable=False),
    sa.Column("byte_length", sa.Integer(), nullable=False),
    sa.Column("width", sa.Integer()),
    sa.Column("height", sa.Integer()),
    sa.Column("purpose", sa.String(48), nullable=False),
    sa.Column("provenance", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("retention_status", sa.String(16), nullable=False),
    sa.Column("retention_until", sa.DateTime(timezone=True)),
    sa.Column("storage_key", sa.String(255), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("deleted_at", sa.DateTime(timezone=True)),
)

evidence_observations = sa.Table(
    "evidence_observations", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("investigation_id", sa.Uuid(), nullable=False),
    sa.Column("canonical_entity", sa.String(512), nullable=False),
    sa.Column("scope", sa.String(32), nullable=False),
    sa.Column("observation_type", sa.String(64), nullable=False),
    sa.Column("source", sa.String(128), nullable=False),
    sa.Column("source_record_id", sa.String(255), nullable=False),
    sa.Column("content_fingerprint", sa.String(64), nullable=False),
    sa.Column("source_observed_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("identity_digest", sa.String(64), nullable=False),
    sa.Column("freshness", JSONB(), nullable=False),
    sa.Column("outcome", JSONB(), nullable=False),
    sa.Column("provenance", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("artifact_refs", JSONB(), nullable=False),
    sa.Column("uncertainty", JSONB(), nullable=False),
    sa.Column("conflicts", JSONB(), nullable=False),
    sa.Column("schema_version", sa.String(32), nullable=False),
    sa.Column("transformation_version", sa.String(32), nullable=False),
    sa.Column("algorithm_version", sa.String(32), nullable=False),
    sa.Column("reference_version", sa.String(32), nullable=False),
    sa.Column("payload", JSONB(), nullable=False),
    sa.Column("lifecycle_status", sa.String(16), nullable=False),
    sa.Column("retention_until", sa.DateTime(timezone=True)),
    sa.Column("deleted_at", sa.DateTime(timezone=True)),
    sa.Column("primary_artifact_id", sa.Uuid()),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

reference_profiles = sa.Table(
    "reference_profiles", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("profile_id", sa.Uuid(), nullable=False),
    sa.Column("brand", sa.String(253), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("current_version_id", sa.Uuid()),
    sa.Column("source", sa.String(128), nullable=False),
    sa.Column("permission", sa.String(128), nullable=False),
    sa.Column("created_by", sa.Uuid()),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("asset_metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
)

reference_versions = sa.Table(
    "reference_versions", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("profile_id", sa.Uuid(), nullable=False),
    sa.Column("version_id", sa.Uuid(), nullable=False),
    sa.Column("version", sa.Integer(), nullable=False),
    sa.Column("brand", sa.String(253), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("source", sa.String(128), nullable=False),
    sa.Column("permission", sa.String(128), nullable=False),
    sa.Column("created_by", sa.Uuid()),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("asset_metadata", JSONB(), nullable=False),
    sa.Column("provenance", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("content_fingerprint", sa.String(64), nullable=False),
    sa.Column("artifact_refs", JSONB(), nullable=False),
)

retention_events = sa.Table(
    "retention_events", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("event_id", sa.Uuid(), nullable=False),
    sa.Column("mode", sa.String(10), nullable=False),
    sa.Column("action", sa.String(48), nullable=False),
    sa.Column("target_type", sa.String(32), nullable=False),
    sa.Column("target_id", sa.Uuid()),
    sa.Column("reason_code", sa.String(64), nullable=False),
    sa.Column("detail", JSONB(), nullable=False),
    sa.Column("dry_run", sa.Boolean(), nullable=False),
    sa.Column("affected_count", sa.Integer(), nullable=False),
    sa.Column("actor_user_id", sa.Uuid()),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

__all__ = [
    "ARTIFACT_ACTIVE", "ARTIFACT_DELETED", "ARTIFACT_PENDING_DELETE",
    "OBSERVATION_ACTIVE", "OBSERVATION_RETIRED", "evidence_observations",
    "intel_artifacts", "metadata", "reference_profiles", "reference_versions",
    "retention_events",
]
