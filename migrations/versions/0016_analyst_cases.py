"""DIE-14: additive analyst-case persistence with tenant-isolated RLS.

Five new tables hold cases, bounded comments/tasks, evidence *references*
(no evidence payload is ever copied) and an append-oriented activity trail.

The case workflow status, priority, security disposition, alert acknowledgement,
condition resolution and the authoritative assessment are distinct concerns:
this migration creates no column that duplicates an assessment verdict and no
trigger that writes to an evidence, monitoring or assessment table.  Child
tables use tenant-aware composite foreign keys so a case cannot be reparented
into another tenant.  FORCE RLS applies to the owner too; the application role
gets SELECT/INSERT, narrow column-level UPDATE, and DELETE only on evidence
links (so an analyst can unlink a reference).  Comments and activity have no
app-role UPDATE or DELETE grant.  No SECURITY DEFINER function is created.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0016_analyst_cases"
down_revision = "0015_monitoring"
branch_labels = None
depends_on = None

TABLES = (
    "analyst_cases", "analyst_case_comments", "analyst_case_tasks",
    "analyst_case_evidence", "analyst_case_activity",
)

_HEX64 = "'^[0-9a-f]{64}$'"
_STATUSES = ("'OPEN','TRIAGING','INVESTIGATING','AWAITING_EVIDENCE',"
             "'RESOLVED','CLOSED'")
_PRIORITIES = "'LOW','MEDIUM','HIGH','CRITICAL'"
_DISPOSITIONS = ("'insufficient_evidence','legitimate_association',"
                 "'suspected_impersonation','independently_confirmed_abuse'")
_TRIGGER_FN = "public.die14_guard_case_version"
_TRIGGER = "die14_guard_case_version"


def upgrade() -> None:
    op.create_table(
        "analyst_cases",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("creator_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("assignee_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("status", sa.String(24), nullable=False,
                  server_default=sa.text("'OPEN'")),
        sa.Column("priority", sa.String(16), nullable=False,
                  server_default=sa.text("'MEDIUM'")),
        sa.Column("disposition", sa.String(48)),
        sa.Column("justification", sa.String(500)),
        sa.Column("version", sa.Integer(), nullable=False,
                  server_default=sa.text("1")),
        sa.Column("source_alert_id", sa.String(128)),
        sa.Column("source_investigation_id", sa.Uuid()),
        sa.Column("idempotency_key_hash", sa.String(64)),
        sa.Column("metadata", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.Column("archived_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(f"status IN ({_STATUSES})",
                           name="ck_die14_cases_status"),
        sa.CheckConstraint(f"priority IN ({_PRIORITIES})",
                           name="ck_die14_cases_priority"),
        sa.CheckConstraint(f"disposition IS NULL OR disposition IN ({_DISPOSITIONS})",
                           name="ck_die14_cases_disposition"),
        sa.CheckConstraint(
            "length(title) BETWEEN 1 AND 200 "
            "AND octet_length(description) <= 16000 "
            "AND (justification IS NULL OR length(justification) BETWEEN 1 AND 500)",
            name="ck_die14_cases_text_bounds",
        ),
        sa.CheckConstraint("version >= 1", name="ck_die14_cases_version"),
        sa.CheckConstraint(
            f"idempotency_key_hash IS NULL OR idempotency_key_hash ~ {_HEX64}",
            name="ck_die14_cases_idempotency_hash",
        ),
        sa.CheckConstraint(
            "(disposition IS NULL) OR (justification IS NOT NULL)",
            name="ck_die14_cases_disposition_justification",
        ),
        sa.UniqueConstraint("organization_id", "case_id",
                            name="uq_die14_cases_org_case_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die14_cases_id_org"),
        sa.UniqueConstraint("organization_id", "idempotency_key_hash",
                            name="uq_die14_cases_idempotency"),
    )
    op.create_index("ix_die14_cases_status", "analyst_cases",
                    ["organization_id", "status",
                     sa.text("updated_at DESC")])
    op.create_index("ix_die14_cases_priority", "analyst_cases",
                    ["organization_id", "priority",
                     sa.text("updated_at DESC")])
    op.create_index("ix_die14_cases_assignee", "analyst_cases",
                    ["organization_id", "assignee_user_id",
                     sa.text("updated_at DESC")])
    op.execute(
        "CREATE UNIQUE INDEX uq_die14_cases_alert ON public.analyst_cases "
        "(organization_id, source_alert_id) WHERE source_alert_id IS NOT NULL"
    )

    op.create_table(
        "analyst_case_comments",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("author_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("octet_length(body) BETWEEN 1 AND 8000",
                           name="ck_die14_comments_body"),
        sa.ForeignKeyConstraint(
            ["case_id", "organization_id"],
            ["analyst_cases.case_id", "analyst_cases.organization_id"],
            name="fk_die14_comments_case_org", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die14_comments_id_org"),
    )
    op.create_index("ix_die14_comments_case", "analyst_case_comments",
                    ["organization_id", "case_id",
                     sa.text("created_at DESC"), sa.text("id DESC")])

    op.create_table(
        "analyst_case_tasks",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("created_by_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("assignee_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("completed", sa.Boolean(), nullable=False,
                  server_default=sa.text("false")),
        sa.Column("completed_by_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("version", sa.Integer(), nullable=False,
                  server_default=sa.text("1")),
        sa.CheckConstraint("length(title) BETWEEN 1 AND 200 "
                           "AND octet_length(description) <= 4000",
                           name="ck_die14_tasks_text"),
        sa.CheckConstraint("version >= 1", name="ck_die14_tasks_version"),
        sa.CheckConstraint("completed = false OR completed_at IS NOT NULL",
                           name="ck_die14_tasks_completed"),
        sa.ForeignKeyConstraint(
            ["case_id", "organization_id"],
            ["analyst_cases.case_id", "analyst_cases.organization_id"],
            name="fk_die14_tasks_case_org", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("organization_id", "case_id", "task_id",
                            name="uq_die14_tasks_case_task"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die14_tasks_id_org"),
    )
    op.create_index("ix_die14_tasks_case", "analyst_case_tasks",
                    ["organization_id", "case_id", "created_at"])

    op.create_table(
        "analyst_case_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_kind", sa.String(32), nullable=False),
        sa.Column("evidence_ref", sa.String(320), nullable=False),
        sa.Column("digest", sa.String(64)),
        sa.Column("added_by_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint(
            "evidence_kind IN ('observation','artifact','investigation',"
            "'finding','entity','alert')",
            name="ck_die14_evidence_kind",
        ),
        sa.CheckConstraint("length(evidence_ref) BETWEEN 1 AND 320 "
                           "AND (digest IS NULL OR digest ~ " + _HEX64 + ")",
                           name="ck_die14_evidence_ref"),
        sa.ForeignKeyConstraint(
            ["case_id", "organization_id"],
            ["analyst_cases.case_id", "analyst_cases.organization_id"],
            name="fk_die14_evidence_case_org", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("organization_id", "case_id", "evidence_kind",
                            "evidence_ref", name="uq_die14_evidence_case_ref"),
        sa.UniqueConstraint("organization_id", "case_id", "evidence_id",
                            name="uq_die14_evidence_case_id"),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die14_evidence_id_org"),
    )
    op.create_index("ix_die14_evidence_case", "analyst_case_evidence",
                    ["organization_id", "case_id", "evidence_kind"])

    op.create_table(
        "analyst_case_activity",
        sa.Column("id", sa.Uuid(), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", sa.Uuid(),
                  sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("event_type", sa.String(48), nullable=False),
        sa.Column("old_state", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("new_state", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        # Codes and opaque IDs only: no justification/comment/body text.
        sa.Column("detail", JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("length(event_type) BETWEEN 1 AND 48",
                           name="ck_die14_activity_event"),
        sa.CheckConstraint(
            "jsonb_typeof(old_state) = 'object' "
            "AND jsonb_typeof(new_state) = 'object' "
            "AND jsonb_typeof(detail) = 'object'",
            name="ck_die14_activity_json",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "organization_id"],
            ["analyst_cases.case_id", "analyst_cases.organization_id"],
            name="fk_die14_activity_case_org", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("id", "organization_id",
                            name="uq_die14_activity_id_org"),
    )
    op.create_index("ix_die14_activity_case", "analyst_case_activity",
                    ["organization_id", "case_id",
                     sa.text("created_at DESC"), sa.text("id DESC")])

    # Narrow backstop for optimistic concurrency.  Plain (not SECURITY
    # DEFINER) function: it reads OLD/NEW only and touches no other table.
    op.execute(f"""
        CREATE FUNCTION {_TRIGGER_FN}() RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $fn$
        BEGIN
            IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
               OR NEW.id IS DISTINCT FROM OLD.id
               OR NEW.case_id IS DISTINCT FROM OLD.case_id THEN
                RAISE EXCEPTION 'immutable_case_identity' USING ERRCODE = '23514';
            END IF;
            IF NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'stale_case_version' USING ERRCODE = '40001';
            END IF;
            RETURN NEW;
        END
        $fn$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {_TRIGGER_FN}() FROM PUBLIC")
    op.execute(
        f"CREATE TRIGGER {_TRIGGER} BEFORE UPDATE ON public.analyst_cases "
        f"FOR EACH ROW EXECUTE FUNCTION {_TRIGGER_FN}()"
    )

    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY die14_owner_all ON public.{table} "
            "FOR ALL TO proteus_owner USING (true) WITH CHECK (true)"
        )
        op.execute(
            f"CREATE POLICY die14_app_select ON public.{table} FOR SELECT "
            "TO proteus_app USING (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die14_app_insert ON public.{table} FOR INSERT "
            "TO proteus_app WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(
            f"CREATE POLICY die14_app_update ON public.{table} FOR UPDATE "
            "TO proteus_app USING (organization_id = public.current_organization_id()) "
            "WITH CHECK (organization_id = public.current_organization_id())"
        )
        op.execute(f"REVOKE ALL ON TABLE public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON TABLE public.{table} TO proteus_app")

    mutable = {
        "analyst_cases":
            "title, description, assignee_user_id, status, priority, "
            "disposition, justification, version, metadata, updated_at, "
            "closed_at, archived_at",
        "analyst_case_tasks":
            "title, description, assignee_user_id, completed, "
            "completed_by_user_id, completed_at, version, updated_at",
    }
    for table, columns in mutable.items():
        op.execute(
            f"GRANT UPDATE ({columns}) ON TABLE public.{table} TO proteus_app"
        )
    # The only DELETE grant: unlinking a reference, never deleting history.
    op.execute(
        "CREATE POLICY die14_app_delete ON public.analyst_case_evidence FOR DELETE "
        "TO proteus_app USING (organization_id = public.current_organization_id())"
    )
    op.execute("GRANT DELETE ON TABLE public.analyst_case_evidence TO proteus_app")


def downgrade() -> None:
    op.execute(f"DROP TRIGGER IF EXISTS {_TRIGGER} ON public.analyst_cases")
    op.execute(f"DROP FUNCTION IF EXISTS {_TRIGGER_FN}()")
    for table in TABLES:
        for policy in ("die14_app_delete", "die14_app_update",
                       "die14_app_insert", "die14_app_select",
                       "die14_owner_all"):
            op.execute(f"DROP POLICY IF EXISTS {policy} ON public.{table}")
    op.execute("DROP INDEX IF EXISTS public.uq_die14_cases_alert")
    for table in (
        "analyst_case_activity", "analyst_case_evidence", "analyst_case_tasks",
        "analyst_case_comments", "analyst_cases",
    ):
        op.drop_table(table)
