"""DIE-11 SQLAlchemy Core definitions for relationship persistence tables.

Created by ``migrations/versions/0014_relationship_intelligence.py``.  Core
tables are used deliberately: the store issues narrow DML only and never exposes
a mapped object, a provider body or a filesystem path.  Every table carries
``organization_id`` because all five are FORCE-RLS and every tenant-aware
foreign key includes the tenant column.
"""
from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

metadata = sa.MetaData()

EDGE_ACTIVE = "ACTIVE"
EDGE_EXPIRED = "EXPIRED"
EDGE_RETIRED = "RETIRED"
EVIDENCE_ACTIVE = "ACTIVE"
EVIDENCE_EXPIRED = "EXPIRED"
EVIDENCE_RETIRED = "RETIRED"
CLUSTER_ACTIVE = "ACTIVE"
CLUSTER_ARCHIVED = "ARCHIVED"
VERSION_IMMUTABLE = "IMMUTABLE"
VERSION_SUPERSEDED = "SUPERSEDED"
MEMBER_ACTIVE = "ACTIVE"
MEMBER_REMOVED = "REMOVED"
MEMBER_EXPIRED = "EXPIRED"

INFRASTRUCTURE_RELATIONSHIPS = frozenset({
    "SHARED_IP", "SHARED_ASN", "SHARED_CERT", "SHARED_CERTIFICATE", "CDN",
    "REGISTRAR", "HOSTING", "SHARED_HOSTING", "FAVICON", "PERMUTATION",
    "STRUCTURAL_SIMILARITY",
})
FORBIDDEN_CONTROL_LEVEL = "strong_evidence_of_common_control"

relationship_edges = sa.Table(
    "relationship_edges", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("investigation_id", sa.Uuid(), nullable=False),
    sa.Column("edge_id", sa.Uuid(), nullable=False),
    sa.Column("edge_identity_digest", sa.String(64), nullable=False),
    sa.Column("source_entity", sa.String(512), nullable=False),
    sa.Column("target_entity", sa.String(512), nullable=False),
    sa.Column("relationship_type", sa.String(64), nullable=False),
    sa.Column("relationship_level", sa.String(64), nullable=False),
    sa.Column("direction", sa.String(16), nullable=False),
    sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("evidence_count", sa.Integer(), nullable=False),
    sa.Column("retention_until", sa.DateTime(timezone=True)),
    sa.Column("lifecycle_status", sa.String(16), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("deleted_at", sa.DateTime(timezone=True)),
)

relationship_evidence = sa.Table(
    "relationship_evidence", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("edge_id", sa.Uuid(), nullable=False),
    sa.Column("evidence_digest", sa.String(64), nullable=False),
    sa.Column("observation_digest", sa.String(64)),
    sa.Column("artifact_id", sa.Uuid()),
    sa.Column("evidence_ref", sa.String(255), nullable=False),
    sa.Column("source", sa.String(128), nullable=False),
    sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("retention_until", sa.DateTime(timezone=True)),
    sa.Column("lifecycle_status", sa.String(16), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

relationship_clusters = sa.Table(
    "relationship_clusters", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("cluster_id", sa.Uuid(), nullable=False),
    sa.Column("cluster_key", sa.String(64), nullable=False),
    sa.Column("label", sa.String(255), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("current_version_id", sa.Uuid()),
    sa.Column("current_version", sa.Integer(), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

cluster_versions = sa.Table(
    "cluster_versions", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("cluster_id", sa.Uuid(), nullable=False),
    sa.Column("version_id", sa.Uuid(), nullable=False),
    sa.Column("version", sa.Integer(), nullable=False),
    sa.Column("previous_version_id", sa.Uuid()),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("content_fingerprint", sa.String(64), nullable=False),
    sa.Column("member_count", sa.Integer(), nullable=False),
    sa.Column("metadata", JSONB(), nullable=False),
    sa.Column("restrictions", JSONB(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("superseded_at", sa.DateTime(timezone=True)),
)

cluster_members = sa.Table(
    "cluster_members", metadata,
    sa.Column("id", sa.Uuid(), primary_key=True,
              server_default=sa.text("gen_random_uuid()")),
    sa.Column("organization_id", sa.Uuid(), nullable=False),
    sa.Column("cluster_id", sa.Uuid(), nullable=False),
    sa.Column("version_id", sa.Uuid(), nullable=False),
    sa.Column("edge_id", sa.Uuid(), nullable=False),
    sa.Column("membership_status", sa.String(16), nullable=False),
    sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("removed_at", sa.DateTime(timezone=True)),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
)

TABLES = (
    relationship_edges, relationship_evidence, relationship_clusters,
    cluster_versions, cluster_members,
)

__all__ = [
    "CLUSTER_ACTIVE", "CLUSTER_ARCHIVED", "EDGE_ACTIVE", "EDGE_EXPIRED",
    "EDGE_RETIRED", "EVIDENCE_ACTIVE", "EVIDENCE_EXPIRED", "EVIDENCE_RETIRED",
    "FORBIDDEN_CONTROL_LEVEL", "INFRASTRUCTURE_RELATIONSHIPS",
    "MEMBER_ACTIVE", "MEMBER_EXPIRED", "MEMBER_REMOVED", "VERSION_IMMUTABLE",
    "VERSION_SUPERSEDED", "cluster_members", "cluster_versions", "metadata",
    "relationship_clusters", "relationship_edges", "relationship_evidence",
]
