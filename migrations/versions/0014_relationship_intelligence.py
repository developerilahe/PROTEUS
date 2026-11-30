"""DIE-11: additive relationship persistence with tenant-isolated RLS.

Five new tables hold canonical relationship edges, compact supporting evidence
references, stable clusters, immutable cluster versions and versioned membership
history.  Every identity is deterministic, every tenant-aware foreign key
includes ``organization_id``, and no app role can DELETE or rewrite an immutable
version, a digest or an evidence payload.  Only compact metadata and opaque
references are stored: no provider body, credential, secret or filesystem path.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0014_relationship_intelligence"
down_revision = "0013_durable_evidence"
branch_labels = None
depends_on = None

TABLES = (
    "relationship_edges",
    "relationship_evidence",
    "relationship_clusters",
    "cluster_versions",
    "cluster_members",
)

_HEX64 = "'^[0-9a-f]{64}$'"

# Shared infrastructure is never evidence of common control.  The database
# constraint is a backstop for the application-level rejection in the store.
_INFRASTRUCTURE_TYPES = (
    "SHARED_IP", "SHARED_ASN", "SHARED_CERT", "SHARED_CERTIFICATE", "CDN",
    "REGISTRAR", "HOSTING", "SHARED_HOSTING", "FAVICON", "PERMUTATION",
    "STRUCTURAL_SIMILARITY",
)
_INFRA_SQL = ", ".join("'" + item + "'" for item in _INFRASTRUCTURE_TYPES)


def upgrade() -> None:
    op.create_table(
        "relationship_edges",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("edge_id", sa.Uuid(), nullable=False),
        sa.Column("edge_identity_digest", sa.String(64), nullable=False),
        sa.Column("source_entity", sa.String(512), nullable=False),
        sa.Column("target_entity", sa.String(512), nullable=False),
        sa.Column("relationship_type", sa.String(64), nullable=False),
        sa.Column("relationship_level", sa.String(64), nullable=False,
                  server_default=sa.text("'ASSOCIATION'")),
        sa.Column("direction", sa.String(16), nullable=False,
                  server_default=sa.text("'UNDIRECTED'")),
        sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("lifecycle_status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["investigation_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            name="fk_die11_edges_scan_org", ondelete="CASCADE",
        ),
        sa.CheckConstraint(f"edge_identity_digest ~ {_HEX64}",
                           name="ck_die11_edges_digest"),
        sa.CheckConstraint("source_entity <> target_entity",
                           name="ck_die11_edges_distinct_entities"),
        sa.CheckConstraint("direction IN ('DIRECTED','UNDIRECTED')",
                           name="ck_die11_edges_direction"),
        sa.CheckConstraint("lifecycle_status IN ('ACTIVE','EXPIRED','RETIRED')",
                           name="ck_die11_edges_lifecycle"),
        sa.CheckConstraint("evidence_count >= 0", name="ck_die11_edges_count"),
        sa.CheckConstraint(
            f"relationship_level <> 'strong_evidence_of_common_control' "
            f"OR relationship_type NOT IN ({_INFRA_SQL})",
            name="ck_die11_edges_no_infra_control",
        ),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die11_edges_json_shapes"),
        sa.UniqueConstraint("organization_id", "edge_identity_digest",
                            name="uq_die11_edges_identity"),
        sa.UniqueConstraint("organization_id", "edge_id",
                            name="uq_die11_edges_org_edge"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die11_edges_id_org"),
    )
    op.create_index("ix_die11_edges_entity", "relationship_edges",
                    ["organization_id", "source_entity", "relationship_type",
                     sa.text("last_observed_at DESC"), sa.text("edge_id DESC")])
    op.create_index("ix_die11_edges_entity_reverse", "relationship_edges",
                    ["organization_id", "target_entity",
                     sa.text("last_observed_at DESC"), sa.text("edge_id DESC")])
    op.create_index("ix_die11_edges_time", "relationship_edges",
                    ["organization_id", "investigation_id",
                     sa.text("last_observed_at DESC"), sa.text("edge_id DESC")])
    op.create_index("ix_die11_edges_retention", "relationship_edges",
                    ["organization_id", "lifecycle_status", "updated_at"])

    op.create_table(
        "relationship_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("edge_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_digest", sa.String(64), nullable=False),
        sa.Column("observation_digest", sa.String(64)),
        sa.Column("artifact_id", sa.Uuid()),
        sa.Column("evidence_ref", sa.String(255), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("lifecycle_status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["edge_id", "organization_id"],
            ["relationship_edges.edge_id", "relationship_edges.organization_id"],
            name="fk_die11_evidence_edge_org", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["observation_digest", "organization_id"],
            ["evidence_observations.identity_digest",
             "evidence_observations.organization_id"],
            name="fk_die11_evidence_observation_org", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id", "organization_id"],
            ["intel_artifacts.artifact_id", "intel_artifacts.organization_id"],
            name="fk_die11_evidence_artifact_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"evidence_digest ~ {_HEX64} "
                           f"AND (observation_digest IS NULL "
                           f"OR observation_digest ~ {_HEX64})",
                           name="ck_die11_evidence_digests"),
        sa.CheckConstraint("lifecycle_status IN ('ACTIVE','EXPIRED','RETIRED')",
                           name="ck_die11_evidence_lifecycle"),
        sa.CheckConstraint("jsonb_typeof(restrictions) = 'array' "
                           "AND jsonb_typeof(metadata) = 'object'",
                           name="ck_die11_evidence_json_shapes"),
        sa.UniqueConstraint("organization_id", "evidence_digest",
                            name="uq_die11_evidence_identity"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die11_evidence_id_org"),
    )
    op.create_index("ix_die11_evidence_edge", "relationship_evidence",
                    ["organization_id", "edge_id",
                     sa.text("observed_at DESC")])
    op.create_index("ix_die11_evidence_observation", "relationship_evidence",
                    ["organization_id", "observation_digest"])
    op.create_index("ix_die11_evidence_retention", "relationship_evidence",
                    ["organization_id", "lifecycle_status", "retention_until"])

    op.create_table(
        "relationship_clusters",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("cluster_id", sa.Uuid(), nullable=False),
        sa.Column("cluster_key", sa.String(64), nullable=False),
        sa.Column("label", sa.String(255), nullable=False),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("current_version_id", sa.Uuid()),
        sa.Column("current_version", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("status IN ('ACTIVE','ARCHIVED')",
                           name="ck_die11_clusters_status"),
        sa.CheckConstraint("current_version >= 0",
                           name="ck_die11_clusters_version"),
        sa.CheckConstraint(f"cluster_key ~ {_HEX64}",
                           name="ck_die11_clusters_key"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die11_clusters_json_shapes"),
        sa.UniqueConstraint("organization_id", "cluster_id",
                            name="uq_die11_clusters_org_cluster"),
        sa.UniqueConstraint("organization_id", "cluster_key",
                            name="uq_die11_clusters_org_key"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die11_clusters_id_org"),
    )
    op.create_index("ix_die11_clusters_status", "relationship_clusters",
                    ["organization_id", "status",
                     sa.text("updated_at DESC")])

    op.create_table(
        "cluster_versions",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("cluster_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("previous_version_id", sa.Uuid()),
        sa.Column("status", sa.String(16), nullable=False,
                  server_default=sa.text("'IMMUTABLE'")),
        sa.Column("content_fingerprint", sa.String(64), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False,
                  server_default=sa.text("0")),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("restrictions", JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("superseded_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["cluster_id", "organization_id"],
            ["relationship_clusters.cluster_id",
             "relationship_clusters.organization_id"],
            name="fk_die11_versions_cluster_org", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["previous_version_id", "organization_id"],
            ["cluster_versions.version_id", "cluster_versions.organization_id"],
            name="fk_die11_versions_previous_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("version > 0", name="ck_die11_versions_positive"),
        sa.CheckConstraint("status IN ('IMMUTABLE','SUPERSEDED')",
                           name="ck_die11_versions_status"),
        sa.CheckConstraint("member_count >= 0",
                           name="ck_die11_versions_member_count"),
        sa.CheckConstraint(f"content_fingerprint ~ {_HEX64}",
                           name="ck_die11_versions_fingerprint"),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' "
                           "AND jsonb_typeof(restrictions) = 'array'",
                           name="ck_die11_versions_json_shapes"),
        sa.UniqueConstraint("organization_id", "version_id",
                            name="uq_die11_versions_org_version_id"),
        sa.UniqueConstraint("organization_id", "cluster_id", "version",
                            name="uq_die11_versions_org_cluster_version"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die11_versions_id_org"),
    )
    op.create_index("ix_die11_versions_cluster", "cluster_versions",
                    ["organization_id", "cluster_id",
                     sa.text("version DESC")])
    op.create_index("ix_die11_versions_fingerprint", "cluster_versions",
                    ["organization_id", "content_fingerprint"])

    op.create_foreign_key(
        "fk_die11_clusters_current_version_org", "relationship_clusters",
        "cluster_versions", ["current_version_id", "organization_id"],
        ["version_id", "organization_id"], ondelete="RESTRICT",
    )

    op.create_table(
        "cluster_members",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("cluster_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("edge_id", sa.Uuid(), nullable=False),
        sa.Column("membership_status", sa.String(16), nullable=False,
                  server_default=sa.text("'ACTIVE'")),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("removed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(
            ["version_id", "organization_id"],
            ["cluster_versions.version_id", "cluster_versions.organization_id"],
            name="fk_die11_members_version_org", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["edge_id", "organization_id"],
            ["relationship_edges.edge_id", "relationship_edges.organization_id"],
            name="fk_die11_members_edge_org", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("membership_status IN ('ACTIVE','REMOVED','EXPIRED')",
                           name="ck_die11_members_status"),
        sa.UniqueConstraint("organization_id", "version_id", "edge_id",
                            name="uq_die11_members_version_edge"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die11_members_id_org"),
    )
    op.create_index("ix_die11_members_cluster", "cluster_members",
                    ["organization_id", "cluster_id", "membership_status",
                     "edge_id"])
    op.create_index("ix_die11_members_version", "cluster_members",
                    ["organization_id", "version_id", sa.text("added_at DESC")])
    op.create_index("ix_die11_members_retention", "cluster_members",
                    ["organization_id", "membership_status", "removed_at"])

    # FORCE RLS applies to the owner as well.  The broad owner policy is for
    # migration and maintenance only; it is never granted to proteus_app.
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY die11_owner_all ON public.{table} "
            "FOR ALL TO proteus_owner USING (true) WITH CHECK (true)"
        )
        op.execute(
            f"CREATE POLICY die11_app_select ON public.{table} FOR SELECT "
            "TO proteus_app USING (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die11_app_insert ON public.{table} FOR INSERT "
            "TO proteus_app WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die11_app_update ON public.{table} FOR UPDATE "
            "TO proteus_app USING (organization_id = public.current_organization_id()) "
            "WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON TABLE public.{table} TO proteus_app")

    # No DELETE grant anywhere.  Digest, identity, source entity, relationship
    # type and version columns are immutable to the application role.
    op.execute(
        "GRANT UPDATE (last_observed_at, evidence_count, retention_until, "
        "lifecycle_status, updated_at, deleted_at) ON TABLE "
        "public.relationship_edges TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (observed_at, retention_until, lifecycle_status, "
        "restrictions, updated_at) ON TABLE public.relationship_evidence "
        "TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (status, current_version_id, current_version, updated_at) "
        "ON TABLE public.relationship_clusters TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (status, superseded_at) ON TABLE "
        "public.cluster_versions TO proteus_app"
    )
    op.execute(
        "GRANT UPDATE (membership_status, removed_at, updated_at) ON TABLE "
        "public.cluster_members TO proteus_app"
    )


def downgrade() -> None:
    op.drop_constraint(
        "fk_die11_clusters_current_version_org", "relationship_clusters",
        type_="foreignkey",
    )
    for table in TABLES:
        for policy in ("die11_owner_all", "die11_app_select",
                       "die11_app_insert", "die11_app_update"):
            op.execute(f"DROP POLICY IF EXISTS {policy} ON public.{table}")
    for table in (
        "cluster_members", "cluster_versions", "relationship_clusters",
        "relationship_evidence", "relationship_edges",
    ):
        op.drop_table(table)
