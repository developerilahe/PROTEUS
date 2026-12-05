"""Immutable report snapshots and tenant policies.

Legacy versions intentionally retain NULL snapshots.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0020_report_snapshots"
down_revision = "0019_ai_report_persistence"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("ai_reports", "ai_report_versions"):
        op.add_column(table, sa.Column("snapshot", JSONB(), nullable=True))
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY report_owner ON public.{table} TO proteus_owner "
                   "USING (true) WITH CHECK (true)")
        op.execute(f"CREATE POLICY report_tenant ON public.{table} TO proteus_app "
                   "USING (organization_id = public.current_organization_id()) "
                   "WITH CHECK (organization_id = public.current_organization_id())")
        op.execute(f"REVOKE ALL ON public.{table} FROM proteus_app")
        op.execute(f"GRANT SELECT, INSERT ON public.{table} TO proteus_app")
    op.execute("GRANT UPDATE ON public.ai_reports TO proteus_app")
    op.execute("""
        CREATE FUNCTION public.guard_report_history() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        BEGIN
          RAISE EXCEPTION 'immutable_report_version' USING ERRCODE = '23514';
        END $$;
    """)
    op.execute("""CREATE TRIGGER immutable_report_history
        BEFORE UPDATE OR DELETE ON public.ai_report_versions
        FOR EACH ROW EXECUTE FUNCTION public.guard_report_history()""")
    op.execute("""CREATE FUNCTION public.guard_final_report() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        BEGIN
          IF OLD.status <> 'draft' THEN
            RAISE EXCEPTION 'immutable_finalized_report' USING ERRCODE = '23514';
          END IF;
          IF NEW.organization_id <> OLD.organization_id OR NEW.id <> OLD.id
             OR NEW.investigation_id <> OLD.investigation_id THEN
            RAISE EXCEPTION 'immutable_report_identity' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END $$""")
    op.execute("""CREATE TRIGGER finalized_report_guard BEFORE UPDATE ON public.ai_reports
        FOR EACH ROW EXECUTE FUNCTION public.guard_final_report()""")


def downgrade():
    op.execute("DROP TRIGGER finalized_report_guard ON public.ai_reports")
    op.execute("DROP FUNCTION public.guard_final_report()")
    op.execute("DROP TRIGGER immutable_report_history ON public.ai_report_versions")
    op.execute("DROP FUNCTION public.guard_report_history()")
    for table in ("ai_report_versions", "ai_reports"):
        op.execute(f"DROP POLICY report_tenant ON public.{table}")
        op.execute(f"DROP POLICY report_owner ON public.{table}")
        op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
        op.drop_column(table, "snapshot")
