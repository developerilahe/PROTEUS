"""Harden quota admission markers, retry SQLSTATEs and UTC window arithmetic."""
from alembic import op
from sqlalchemy import text

revision = "0008_cp53_quota_admission"
down_revision = "0007_cp52_ledger_rls_isolation"
branch_labels = None
depends_on = None


def _rewrite(forward):
    connection = op.get_bind()
    definition = connection.scalar(text(
        "SELECT pg_get_functiondef('public.reserve_ai_request_quota(uuid,uuid,text,uuid)'::regprocedure)"
    ))
    replacements = (
        ("v_msg text;", "v_msg text;\n            v_now timestamptz;"),
        ("v_day := date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';",
         "v_now := clock_timestamp();\n"
         "            v_day := date_trunc('day', v_now AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';"),
        ("v_month := date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';",
         "v_month := date_trunc('month', v_now AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';"),
        ("EXCEPTION WHEN OTHERS THEN\n                GET STACKED DIAGNOSTICS v_msg = MESSAGE_TEXT;",
         "EXCEPTION WHEN serialization_failure OR deadlock_detected THEN\n"
         "                RAISE;\n"
         "            WHEN OTHERS THEN\n"
         "                GET STACKED DIAGNOSTICS v_msg = MESSAGE_TEXT;\n"
         "                IF SQLSTATE <> 'P0001' OR v_msg NOT IN\n"
         "                    ('organization_daily_exhausted','organization_monthly_exhausted','user_daily_exhausted') THEN\n"
         "                    RAISE;\n"
         "                END IF;"),
    )
    for old, new in replacements:
        if not forward:
            old, new = new, old
        if definition.count(old) != 1:
            raise RuntimeError("Unexpected quota function definition; review migration compatibility")
        definition = definition.replace(old, new)
    for period in ("day", "month"):
        old = f"v_{period} + interval '1 {period}'"
        new = f"((v_{period} AT TIME ZONE 'UTC') + interval '1 {period}') AT TIME ZONE 'UTC'"
        if not forward:
            old, new = new, old
        if old not in definition:
            raise RuntimeError("Missing quota reset expression")
        definition = definition.replace(old, new)
    op.execute(definition)


def upgrade():
    _rewrite(True)
    op.execute("""
        CREATE FUNCTION public.guard_ai_quota_marker() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        BEGIN
            IF current_user IN ('proteus_app','proteus_maint','proteus_operator') THEN
                IF (TG_OP = 'INSERT' AND NEW.quota_reserved_at IS NOT NULL)
                   OR (TG_OP = 'UPDATE' AND NEW.quota_reserved_at IS DISTINCT FROM OLD.quota_reserved_at) THEN
                    RAISE EXCEPTION 'quota marker is managed by reservation function' USING ERRCODE='42501';
                END IF;
            END IF;
            RETURN NEW;
        END $$;
    """)
    op.execute("REVOKE ALL ON FUNCTION public.guard_ai_quota_marker() FROM PUBLIC")
    op.execute("""
        CREATE TRIGGER guard_ai_quota_marker BEFORE INSERT OR UPDATE OF quota_reserved_at
        ON public.ai_usage_events FOR EACH ROW EXECUTE FUNCTION public.guard_ai_quota_marker()
    """)


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS guard_ai_quota_marker ON public.ai_usage_events")
    op.execute("DROP FUNCTION IF EXISTS public.guard_ai_quota_marker()")
    _rewrite(False)
