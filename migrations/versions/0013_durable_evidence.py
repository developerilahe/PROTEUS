"""DIE-09: additive durable evidence metadata with tenant-isolated RLS.

PostgreSQL stores only metadata and opaque identifiers. Artifact bytes live in a local, content-addressed filesystem backend behind a storage abstraction; no raw filesystem path is exposed through this schema or any API built on it. All new tables are FORCE-RLS with transaction-local organization context, composite tenant-aware foreign keys, deterministic unique identities and narrow column-level application grants. The application role gets no DELETE and can mutate only lifecycle columns. No secret, credential or plaintext provider body is stored.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013_durable_evidence"
down_revision = "0012_provider_accounting"
branch_labels = None
depends_on = None

TABLES = (
    "intel_artifacts",
    "evidence_observations",
    "reference_profiles",
    "reference_versions",
    "retention_events",
)

_HEX64 = "'^[0-9a-f]{64}$'"


def upgrade() -> None:
    op.create_table(
        "intel_artifacts",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("media_type", sa.String(128), nullable=False),
        sa.Column("byte_length", sa.Integer(), nullable=False),
        sa.Column("width", sa.Integer()),
        sa.Column("height", sa.Integer()),
        sa.Column("purpose", sa.String(48), nullable=False),
        sa.Column("provenance", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("retention_status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("storage_key", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(f"sha256 ~ {_HEX64}",
                           name="ck_die09_artifacts_sha256"),
        sa.CheckConstraint("byte_length >= 0 AND (width IS NULL OR width >= 0) "
                           "AND (height IS NULL OR height >= 0)",
                           name="ck_die09_artifacts_size"),
        sa.CheckConstraint("retention_status IN ('ACTIVE','PENDING_DELETE','DELETED')",
                           name="ck_die09_artifacts_retention_status"),
        sa.CheckConstraint("jsonb_typeof(provenance) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die09_artifacts_json_shapes"),
        sa.UniqueConstraint("organization_id", "artifact_id",
                            name="uq_die09_artifacts_org_artifact"),
        sa.UniqueConstraint("organization_id", "sha256",
                            name="uq_die09_artifacts_org_sha256"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die09_artifacts_id_org"),
    )
    op.create_index("ix_die09_artifacts_org_created", "intel_artifacts",
                    ["organization_id", "created_at"])
    op.create_index("ix_die09_artifacts_retention", "intel_artifacts",
                    ["organization_id", "retention_status", "created_at"])

    op.create_table(
        "evidence_observations",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("canonical_entity", sa.String(512), nullable=False),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("observation_type", sa.String(64), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("source_record_id", sa.String(255), nullable=False),
        sa.Column("content_fingerprint", sa.String(64), nullable=False),
        sa.Column("source_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("identity_digest", sa.String(64), nullable=False),
        sa.Column("freshness", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("outcome", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("provenance", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("artifact_refs", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("uncertainty", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("conflicts", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("schema_version", sa.String(32), nullable=False),
        sa.Column("transformation_version", sa.String(32), nullable=False),
        sa.Column("algorithm_version", sa.String(32), nullable=False),
        sa.Column("reference_version", sa.String(32), nullable=False),
        sa.Column("payload", JSONB(), nullable=False),
        sa.Column("lifecycle_status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.Column("primary_artifact_id", sa.Uuid()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            name="fk_die09_observations_scan_org", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["primary_artifact_id", "organization_id"],
            ["intel_artifacts.artifact_id", "intel_artifacts.organization_id"],
            name="fk_die09_observations_artifact_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"content_fingerprint ~ {_HEX64} "
                           f"AND identity_digest ~ {_HEX64}",
                           name="ck_die09_observations_digests"),
        sa.CheckConstraint("lifecycle_status IN ('ACTIVE','RETIRED')",
                           name="ck_die09_observations_lifecycle_status"),
        sa.CheckConstraint(
            "jsonb_typeof(freshness) = 'object' AND jsonb_typeof(outcome) = 'object' "
            "AND jsonb_typeof(provenance) = 'object' AND jsonb_typeof(uncertainty) = 'object' "
            "AND jsonb_typeof(restrictions) = 'array' AND jsonb_typeof(artifact_refs) = 'array' "
            "AND jsonb_typeof(conflicts) = 'array'",
            name="ck_die09_observations_json_shapes",
        ),
        sa.UniqueConstraint("organization_id", "identity_digest",
                            name="uq_die09_observations_identity"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die09_observations_id_org"),
    )
    op.create_index("ix_die09_observations_entity_history", "evidence_observations",
                    ["organization_id", "canonical_entity",
                     sa.text("source_observed_at DESC"), sa.text("id DESC")])
    op.create_index("ix_die09_observations_investigation", "evidence_observations",
                    ["organization_id", "investigation_id",
                     sa.text("source_observed_at DESC"), sa.text("id DESC")])
    op.create_index("ix_die09_observations_retention", "evidence_observations",
                    ["organization_id", "lifecycle_status", "ingested_at"])
    op.create_index("ix_die09_observations_fingerprint", "evidence_observations",
                    ["organization_id", "content_fingerprint"])

    op.create_table(
        "reference_profiles",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("brand", sa.String(253), nullable=False),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("current_version_id", sa.Uuid()),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("permission", sa.String(128), nullable=False),
        sa.Column("created_by", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("asset_metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.CheckConstraint("status IN ('ACTIVE','SUPERSEDED','ARCHIVED')",
                           name="ck_die09_profiles_status"),
        sa.CheckConstraint("jsonb_typeof(asset_metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die09_profiles_json_shapes"),
        sa.UniqueConstraint("organization_id", "profile_id",
                            name="uq_die09_profiles_org_profile"),
        sa.UniqueConstraint("organization_id", "brand", "source",
                            name="uq_die09_profiles_org_brand_source"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die09_profiles_id_org"),
    )
    op.create_index("ix_die09_profiles_org_brand", "reference_profiles",
                    ["organization_id", "brand", sa.text("created_at DESC")])
    op.create_index("ix_die09_profiles_org_status", "reference_profiles",
                    ["organization_id", "status"])

    op.create_table(
        "reference_versions",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("brand", sa.String(253), nullable=False),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'IMMUTABLE'")),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("permission", sa.String(128), nullable=False),
        sa.Column("created_by", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("asset_metadata", JSONB(), nullable=False),
        sa.Column("provenance", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("content_fingerprint", sa.String(64), nullable=False),
        sa.Column("artifact_refs", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.ForeignKeyConstraint(
            ["profile_id", "organization_id"],
            ["reference_profiles.profile_id", "reference_profiles.organization_id"],
            name="fk_die09_versions_profile_org", ondelete="CASCADE",
        ),
        sa.CheckConstraint("version > 0", name="ck_die09_versions_positive"),
        sa.CheckConstraint("status IN ('IMMUTABLE','SUPERSEDED')",
                           name="ck_die09_versions_status"),
        sa.CheckConstraint(f"content_fingerprint ~ {_HEX64}",
                           name="ck_die09_versions_fingerprint"),
        sa.CheckConstraint("jsonb_typeof(asset_metadata) = 'object' "
                           "AND jsonb_typeof(provenance) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array' "
                           "AND jsonb_typeof(artifact_refs) = 'array'",
                           name="ck_die09_versions_json_shapes"),
        sa.UniqueConstraint("organization_id", "version_id",
                            name="uq_die09_versions_org_version_id"),
        sa.UniqueConstraint("organization_id", "profile_id", "version",
                            name="uq_die09_versions_org_profile_version"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die09_versions_id_org"),
    )
    op.create_index("ix_die09_versions_profile", "reference_versions",
                    ["organization_id", "profile_id",
                     sa.text("version DESC")])
    op.create_index("ix_die09_versions_brand", "reference_versions",
                    ["organization_id", "brand", sa.text("created_at DESC")])

    op.create_table(
        "retention_events",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("mode", sa.String(10), nullable=False),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=False),
        sa.Column("target_id", sa.Uuid()),
        sa.Column("reason_code", sa.String(64), nullable=False),
        sa.Column("detail", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("affected_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("actor_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("mode IN ('DRY_RUN','APPLY')",
                           name="ck_die09_retention_events_mode"),
        sa.CheckConstraint("affected_count >= 0",
                           name="ck_die09_retention_events_count"),
        sa.CheckConstraint("jsonb_typeof(detail) = 'object'",
                           name="ck_die09_retention_events_detail"),
        sa.UniqueConstraint("organization_id", "event_id",
                            name="uq_die09_retention_events_org_event"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die09_retention_events_id_org"),
    )
    op.create_index("ix_die09_retention_events_org_created", "retention_events",
                    ["organization_id", sa.text("created_at DESC")])
    op.create_index("ix_die09_retention_events_mode", "retention_events",
                    ["organization_id", "mode", sa.text("created_at DESC")])

    # FORCE RLS applies to the table owner too.  A broad owner policy is
    # necessary for migration/maintenance sessions; it is never granted to the
    # application role, whose policies are strictly tenant-scoped below.
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY die09_owner_all ON public.{table} "
            "FOR ALL TO proteus_owner USING (true) WITH CHECK (true)"
        )
        op.execute(
            f"CREATE POLICY die09_app_select ON public.{table} FOR SELECT "
            "TO proteus_app USING (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die09_app_insert ON public.{table} FOR INSERT "
            "TO proteus_app WITH CHECK (organization_id = public.current_organization_id())"
        )

    for table in ("intel_artifacts", "evidence_observations", "reference_profiles"):
        op.execute(
            f"CREATE POLICY die09_app_update ON public.{table} FOR UPDATE "
            "TO proteus_app USING (organization_id = public.current_organization_id()) "
            "WITH CHECK (organization_id = public.current_organization_id())"
        )

    # Column-level UPDATE: evidence payloads, digests, identities and immutable
    # versions can never be rewritten by the application role.
    for table in TABLES:
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON TABLE public.{table} TO proteus_app")
    op.execute(
        "GRANT UPDATE (retention_status, retention_until, deleted_at, updated_at) "
        "ON TABLE public.intel_artifacts TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (lifecycle_status, retention_until, deleted_at, updated_at) "
        "ON TABLE public.evidence_observations TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (status, current_version_id, updated_at) "
        "ON TABLE public.reference_profiles TO proteus_app"
    )


def downgrade() -> None:
    # Reversible on disposable databases only.  Dropping tables removes their
    # policies, grants and constraints with them.
    for table in reversed(TABLES):
        op.execute(f"DROP POLICY IF EXISTS die09_owner_all ON public.{table}")
        op.execute(f"DROP POLICY IF EXISTS die09_app_select ON public.{table}")
        op.execute(f"DROP POLICY IF EXISTS die09_app_insert ON public.{table}")
        op.execute(f"DROP POLICY IF EXISTS die09_app_update ON public.{table}")
    for table in (
        "retention_events", "reference_versions", "reference_profiles",
        "evidence_observations", "intel_artifacts",
    ):
        op.drop_table(table)
