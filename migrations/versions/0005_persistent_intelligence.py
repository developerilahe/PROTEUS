"""CP4 persistent intelligence: scans, findings, clusters, summaries, URL history.

Tenant-owned tables with forced RLS. Three narrow SECURITY DEFINER functions
support restart recovery and bounded URL-inspection retention without granting
general cross-tenant access.

Revision ID: 0005_persistent_intelligence
Revises: 0004_tenancy
Create Date: 2026-11-22
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005_persistent_intelligence"
down_revision = "0004_tenancy"
branch_labels = None
depends_on = None


def _grant_maintenance_functions() -> None:
    op.execute(
        """
        DO $$
        DECLARE r record;
        BEGIN
            FOR r IN
                SELECT rolname FROM pg_roles
                WHERE rolcanlogin AND NOT rolsuper AND rolname <> current_user
            LOOP
                EXECUTE format(
                    'GRANT EXECUTE ON FUNCTION public.recover_interrupted_scans(text, integer) TO %I',
                    r.rolname
                );
                EXECUTE format(
                    'GRANT EXECUTE ON FUNCTION public.list_queued_scans(integer) TO %I',
                    r.rolname
                );
                EXECUTE format(
                    'GRANT EXECUTE ON FUNCTION public.cleanup_url_inspections(timestamp with time zone, integer) TO %I',
                    r.rolname
                );
            END LOOP;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column(
            "id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("brand", sa.String(length=253), nullable=False),
        sa.Column("scan_pass", sa.SmallInteger(), nullable=False),
        sa.Column("online_enrich", sa.Boolean(), nullable=False),
        sa.Column("inspect_websites", sa.Boolean(), nullable=False),
        sa.Column(
            "allowlist", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'queued'")
        ),
        sa.Column(
            "progress_pct", sa.SmallInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "current_step",
            sa.String(length=80),
            nullable=False,
            server_default=sa.text("'queued'"),
        ),
        sa.Column("domains_total", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "domains_processed", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "findings_so_far", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("failure_code", sa.String(length=40), nullable=True),
        sa.Column("failure_message", sa.String(length=500), nullable=True),
        sa.Column("worker_id", sa.String(length=80), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "status IN ('queued','running','completed','failed','cancelled')",
            name="ck_scans_status",
        ),
        sa.CheckConstraint("scan_pass IN (1,2)", name="ck_scans_scan_pass"),
        sa.CheckConstraint(
            "progress_pct BETWEEN 0 AND 100", name="ck_scans_progress"
        ),
        sa.CheckConstraint(
            "domains_processed >= 0", name="ck_scans_domains_processed"
        ),
        sa.CheckConstraint(
            "findings_so_far >= 0", name="ck_scans_findings_so_far"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "id", "organization_id", name="uq_scans_id_organization"
        ),
    )
    op.create_index("ix_scans_org_created", "scans", ["organization_id", "created_at"])
    op.create_index("ix_scans_org_status", "scans", ["organization_id", "status"])
    op.create_index("ix_scans_status", "scans", ["status"])
    op.create_index("ix_scans_creator", "scans", ["created_by_user_id"])

    op.create_table(
        "scan_findings",
        sa.Column(
            "id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("ascii_form", sa.String(length=253), nullable=False),
        sa.Column("registrable", sa.String(length=253), nullable=False),
        sa.Column("tier", sa.String(length=16), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("similarity_pct", sa.SmallInteger(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "payload_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("payload", JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_findings_scan_org",
        ),
        sa.UniqueConstraint(
            "scan_id", "position", name="uq_scan_findings_position"
        ),
        sa.CheckConstraint("payload_version >= 1", name="ck_scan_findings_payload_version"),
        sa.CheckConstraint(
            "octet_length(payload::text) <= 1048576",
            name="ck_scan_findings_payload_size",
        ),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name="ck_scan_findings_score"),
        sa.CheckConstraint(
            "similarity_pct BETWEEN 0 AND 100", name="ck_scan_findings_similarity"
        ),
    )
    op.create_index(
        "ix_scan_findings_scan", "scan_findings", ["scan_id", "position"]
    )
    op.create_index(
        "ix_scan_findings_org", "scan_findings", ["organization_id"]
    )

    op.create_table(
        "scan_clusters",
        sa.Column(
            "id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("cluster_key", sa.String(length=64), nullable=False),
        sa.Column("asn", sa.String(length=64), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("threats", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.SmallInteger(), nullable=False),
        sa.Column("highest_severity", sa.String(length=16), nullable=True),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column(
            "payload_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("payload", JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_clusters_scan_org",
        ),
        sa.UniqueConstraint(
            "scan_id", "position", name="uq_scan_clusters_position"
        ),
        sa.UniqueConstraint(
            "scan_id", "cluster_key", name="uq_scan_clusters_key"
        ),
        sa.CheckConstraint(
            "payload_version >= 1", name="ck_scan_clusters_payload_version"
        ),
        sa.CheckConstraint(
            "octet_length(payload::text) <= 1048576",
            name="ck_scan_clusters_payload_size",
        ),
    )
    op.create_index(
        "ix_scan_clusters_scan", "scan_clusters", ["scan_id", "position"]
    )
    op.create_index(
        "ix_scan_clusters_org", "scan_clusters", ["organization_id"]
    )

    op.create_table(
        "scan_summaries",
        sa.Column("scan_id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("generated_count", sa.Integer(), nullable=False),
        sa.Column("tier_counts", JSONB(), nullable=False),
        sa.Column("impact", JSONB(), nullable=False),
        sa.Column("geo", JSONB(), nullable=False),
        sa.Column(
            "payload_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_summaries_scan_org",
        ),
        sa.CheckConstraint(
            "payload_version >= 1", name="ck_scan_summaries_payload_version"
        ),
        sa.CheckConstraint(
            "octet_length(tier_counts::text) <= 1048576",
            name="ck_scan_summaries_tier_size",
        ),
        sa.CheckConstraint(
            "octet_length(impact::text) <= 1048576",
            name="ck_scan_summaries_impact_size",
        ),
        sa.CheckConstraint(
            "octet_length(geo::text) <= 1048576",
            name="ck_scan_summaries_geo_size",
        ),
    )
    op.create_index(
        "ix_scan_summaries_org", "scan_summaries", ["organization_id"]
    )

    op.create_table(
        "url_inspections",
        sa.Column(
            "id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("submitted_url", sa.Text(), nullable=False),
        sa.Column("hostname", sa.String(length=253), nullable=True),
        sa.Column("registrable", sa.String(length=253), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.SmallInteger(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("confidence_score", sa.SmallInteger(), nullable=True),
        sa.Column("confidence_level", sa.String(length=16), nullable=True),
        sa.Column(
            "payload_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("result", JSONB(), nullable=True),
        sa.Column("failure_code", sa.String(length=40), nullable=True),
        sa.Column("failure_message", sa.String(length=500), nullable=True),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "status IN ('completed','failed')", name="ck_url_inspections_status"
        ),
        sa.CheckConstraint(
            "payload_version >= 1", name="ck_url_inspections_payload_version"
        ),
        sa.CheckConstraint(
            "octet_length(coalesce(result::text, '')) <= 1048576",
            name="ck_url_inspections_result_size",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
    )
    op.create_index(
        "ix_url_inspections_org_created",
        "url_inspections",
        ["organization_id", "created_at"],
    )
    op.create_index(
        "ix_url_inspections_created", "url_inspections", ["created_at"]
    )
    op.create_index(
        "ix_url_inspections_creator", "url_inspections", ["created_by_user_id"]
    )

    for table in (
        "scans",
        "scan_findings",
        "scan_clusters",
        "scan_summaries",
        "url_inspections",
    ):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    # FORCE is applied to tenant result tables. Scans and URL inspections are
    # ENABLEd but not FORCEd because the three narrow SECURITY DEFINER
    # maintenance functions must read/update them as the migration owner. The
    # application role is a non-owner and remains subject to every policy.
    for table in ("scan_findings", "scan_clusters", "scan_summaries"):
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

    op.execute(
        """
        CREATE POLICY scans_select ON scans
        FOR SELECT
        USING (
            (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            OR organization_id IN (
                SELECT m.organization_id
                FROM organization_memberships m
                WHERE m.user_id = current_user_id()
                  AND m.status = 'active'
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY scans_insert ON scans
        FOR INSERT
        WITH CHECK (
            organization_id = current_organization_id()
            AND created_by_user_id = current_user_id()
            AND is_active_organization_member(organization_id, current_user_id())
        )
        """
    )
    op.execute(
        """
        CREATE POLICY scans_update ON scans
        FOR UPDATE
        USING (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        WITH CHECK (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )

    for table in ("scan_findings", "scan_clusters", "scan_summaries"):
        op.execute(
            f"""
            CREATE POLICY {table}_tenant_select ON {table}
            FOR SELECT USING (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            """
        )
        op.execute(
            f"""
            CREATE POLICY {table}_tenant_insert ON {table}
            FOR INSERT WITH CHECK (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            """
        )
        op.execute(
            f"""
            CREATE POLICY {table}_tenant_update ON {table}
            FOR UPDATE
            USING (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            WITH CHECK (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            """
        )
        op.execute(
            f"""
            CREATE POLICY {table}_tenant_delete ON {table}
            FOR DELETE USING (
                organization_id = current_organization_id()
                AND (
                    current_user_id() IS NULL
                    OR is_active_organization_member(
                        organization_id, current_user_id()
                    )
                )
            )
            """
        )

    op.execute(
        """
        CREATE POLICY url_inspections_tenant_select ON url_inspections
        FOR SELECT USING (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY url_inspections_tenant_insert ON url_inspections
        FOR INSERT WITH CHECK (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY url_inspections_tenant_update ON url_inspections
        FOR UPDATE
        USING (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        WITH CHECK (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )
    op.execute(
        """
        CREATE POLICY url_inspections_tenant_delete ON url_inspections
        FOR DELETE USING (
            organization_id = current_organization_id()
            AND (
                current_user_id() IS NULL
                OR is_active_organization_member(
                    organization_id, current_user_id()
                )
            )
        )
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.recover_interrupted_scans(
            p_current_worker text, p_grace_seconds integer
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE affected integer;
        BEGIN
            IF p_grace_seconds IS NULL OR p_grace_seconds < 0
               OR p_grace_seconds > 86400 THEN
                RAISE EXCEPTION 'grace seconds out of range';
            END IF;
            UPDATE public.scans
            SET status = 'failed',
                failure_code = 'interrupted',
                failure_message = 'Scan interrupted by a server restart. Start a new scan.',
                completed_at = now(),
                updated_at = now(),
                lease_expires_at = NULL,
                worker_id = NULL
            WHERE status = 'running'
              AND (
                  worker_id IS DISTINCT FROM p_current_worker
                  OR lease_expires_at < now()
                     - make_interval(secs => p_grace_seconds)
              );
            GET DIAGNOSTICS affected = ROW_COUNT;
            RETURN affected;
        END
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.recover_interrupted_scans(text, integer)
        IS 'CP4 maintenance: fail interrupted running scans; no payload access'
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.list_queued_scans(p_limit integer)
        RETURNS TABLE(scan_id uuid, organization_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
                RAISE EXCEPTION 'limit out of range';
            END IF;
            RETURN QUERY
                SELECT s.id, s.organization_id
                FROM public.scans s
                WHERE s.status = 'queued'
                ORDER BY s.created_at
                LIMIT p_limit;
        END
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.list_queued_scans(integer)
        IS 'CP4 maintenance: list queued scan ids/org ids only; no payload access'
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.cleanup_url_inspections(
            p_cutoff timestamp with time zone, p_batch integer
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE affected integer;
        BEGIN
            IF p_cutoff IS NULL THEN
                RAISE EXCEPTION 'cutoff is required';
            END IF;
            IF p_cutoff > now() THEN
                RAISE EXCEPTION 'cutoff must not be in the future';
            END IF;
            IF p_batch IS NULL OR p_batch < 1 OR p_batch > 1000 THEN
                RAISE EXCEPTION 'batch out of range';
            END IF;
            WITH doomed AS (
                SELECT id FROM public.url_inspections
                WHERE created_at < p_cutoff
                ORDER BY created_at
                LIMIT p_batch
            )
            DELETE FROM public.url_inspections u
            USING doomed d
            WHERE u.id = d.id;
            GET DIAGNOSTICS affected = ROW_COUNT;
            RETURN affected;
        END
        $$;
        """
    )
    op.execute(
        """
        COMMENT ON FUNCTION public.cleanup_url_inspections(timestamp with time zone, integer)
        IS 'CP4 maintenance: bounded URL-inspection retention; returns deleted count'
        """
    )

    op.execute(
        "REVOKE ALL ON FUNCTION public.recover_interrupted_scans(text, integer) FROM PUBLIC"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION public.list_queued_scans(integer) FROM PUBLIC"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION public.cleanup_url_inspections(timestamp with time zone, integer) FROM PUBLIC"
    )
    _grant_maintenance_functions()


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS public.cleanup_url_inspections(timestamp with time zone, integer)")
    op.execute("DROP FUNCTION IF EXISTS public.list_queued_scans(integer)")
    op.execute("DROP FUNCTION IF EXISTS public.recover_interrupted_scans(text, integer)")
    op.drop_table("url_inspections")
    op.drop_table("scan_summaries")
    op.drop_table("scan_clusters")
    op.drop_table("scan_findings")
    op.drop_table("scans")
