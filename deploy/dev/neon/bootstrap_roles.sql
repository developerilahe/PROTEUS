-- PROTEUS Neon PostgreSQL role/bootstrap (idempotent)
-- Target: Neon-managed PostgreSQL (no superuser). Run sections as indicated.
-- Do NOT put passwords in Git. Do NOT run as proteus_app.
--
-- Variables (psql -v): owner_pw, app_pw, maint_pw, operator_pw, dbname
-- Example:
--   psql "host=<neon-host> dbname=<db> user=<neon-admin> sslmode=require" \
--     -v owner_pw='...' -v app_pw='...' -v maint_pw='...' -v operator_pw='...' \
--     -v dbname='neondb' -f deploy/dev/neon/bootstrap_roles.sql
--
-- Neon differences from local Docker init (01_roles.sh / 02_cp5_roles.sh):
-- - No superuser; ALTER DATABASE/SCHEMA OWNER TO may be denied. Tables created by
--   proteus_owner become owned by proteus_owner; grants on those tables must be
--   issued by proteus_owner (or a member of proteus_owner), not by neondb_owner.
-- - ALTER ROLE ... NOSUPERUSER/NOCREATEROLE/NOCREATEDB may fail with
--   "Only roles with the SUPERUSER attribute may change the SUPERUSER attribute";
--   skip only when role is already NOBYPASSRLS/NOSUPERUSER/NOCREATEROLE/NOCREATEDB.
-- - Default privileges FOR ROLE proteus_owner must be set by proteus_owner.
-- - Keep FORCE RLS, SECURITY DEFINER owners/search_path, and EXECUTE boundaries.

\set ON_ERROR_STOP on

-- ============================================================
-- SECTION A: Admin/CREATEROLE role (Neon project owner/admin)
-- ============================================================
BEGIN;

-- Login/maintenance roles
SELECT format('CREATE ROLE %I LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD %L', 'proteus_owner', :'owner_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_owner');
\gexec
SELECT format('CREATE ROLE %I LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD %L', 'proteus_app', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_app');
\gexec
SELECT format('CREATE ROLE %I LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD %L', 'proteus_maint', :'maint_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_maint');
\gexec
SELECT format('CREATE ROLE %I LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD %L', 'proteus_operator', :'operator_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_operator');
\gexec

-- CP5 NOLOGIN function-owner roles
SELECT 'CREATE ROLE proteus_cp5_quota_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_quota_fn_owner');
\gexec
SELECT 'CREATE ROLE proteus_cp5_idempotency_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_idempotency_fn_owner');
\gexec
SELECT 'CREATE ROLE proteus_cp5_reconcile_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_reconcile_fn_owner');
\gexec
SELECT 'CREATE ROLE proteus_cp5_ratelimit_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_ratelimit_fn_owner');
\gexec
SELECT 'CREATE ROLE proteus_cp5_recovery_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_recovery_fn_owner');
\gexec

-- Attribute hardening. On Neon, ALTER ROLE may raise
-- "Only roles with the SUPERUSER attribute may change the SUPERUSER attribute".
-- Skip only when the role is already safe (no superuser/createrole/createdb/bypassrls).
DO $$
DECLARE
  r text;
  rec record;
BEGIN
  FOREACH r IN ARRAY ARRAY[
    'proteus_owner','proteus_app','proteus_maint','proteus_operator',
    'proteus_cp5_quota_fn_owner','proteus_cp5_idempotency_fn_owner',
    'proteus_cp5_reconcile_fn_owner','proteus_cp5_ratelimit_fn_owner',
    'proteus_cp5_recovery_fn_owner'
  ] LOOP
    BEGIN
      IF r LIKE 'proteus_cp5_%_fn_owner' THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB', r);
      ELSE
        EXECUTE format('ALTER ROLE %I NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB', r);
      END IF;
    EXCEPTION WHEN insufficient_privilege THEN
      SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolcanlogin
        INTO rec FROM pg_roles WHERE rolname = r;
      IF rec.rolsuper OR rec.rolcreaterole OR rec.rolcreatedb OR rec.rolbypassrls THEN
        RAISE;
      END IF;
      IF r LIKE 'proteus_cp5_%_fn_owner' AND rec.rolcanlogin THEN
        RAISE;
      END IF;
      RAISE NOTICE 'Skipped Neon-restricted ALTER ROLE for %; attributes already safe', r;
    END;
  END LOOP;
END $$;

-- Ownership-transfer memberships required by migrations 0006+ (ALTER FUNCTION ... OWNER TO).
GRANT proteus_cp5_quota_fn_owner TO proteus_owner;
GRANT proteus_cp5_idempotency_fn_owner TO proteus_owner;
GRANT proteus_cp5_reconcile_fn_owner TO proteus_owner;
GRANT proteus_cp5_ratelimit_fn_owner TO proteus_owner;
GRANT proteus_cp5_recovery_fn_owner TO proteus_owner;

-- Database/schema privileges. ALTER DATABASE/SCHEMA OWNER may be denied on Neon.
-- If denied, record and continue; proteus_owner must still have CREATE on public.
GRANT CONNECT ON DATABASE :"dbname" TO proteus_owner, proteus_app, proteus_maint, proteus_operator;
GRANT USAGE, CREATE ON SCHEMA public TO proteus_owner;
GRANT USAGE ON SCHEMA public TO proteus_app, proteus_maint, proteus_operator;
GRANT USAGE ON SCHEMA public TO proteus_cp5_quota_fn_owner, proteus_cp5_idempotency_fn_owner,
    proteus_cp5_reconcile_fn_owner, proteus_cp5_ratelimit_fn_owner, proteus_cp5_recovery_fn_owner;

-- CP5 fn-owner CREATE on public is required only during migration ownership transfers.
-- Grant temporarily around migration window, revoke after (steady state USAGE only).
-- GRANT CREATE ON SCHEMA public TO proteus_cp5_quota_fn_owner, proteus_cp5_idempotency_fn_owner,
--     proteus_cp5_reconcile_fn_owner, proteus_cp5_ratelimit_fn_owner, proteus_cp5_recovery_fn_owner;
-- REVOKE CREATE ON SCHEMA public FROM proteus_cp5_quota_fn_owner, proteus_cp5_idempotency_fn_owner,
--     proteus_cp5_reconcile_fn_owner, proteus_cp5_ratelimit_fn_owner, proteus_cp5_recovery_fn_owner;

COMMIT;

-- ============================================================
-- SECTION B: Run as proteus_owner (table owner on Neon)
-- ============================================================
-- Neon: admin may not be able to GRANT on tables owned by proteus_owner.
-- Run this section connected as proteus_owner after migrations create tables,
-- and re-run after schema changes. Safe/idempotent.
--
-- psql "host=... dbname=... user=proteus_owner sslmode=require" -f - <<'SQL'
-- GRANT USAGE ON SCHEMA public TO proteus_app;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO proteus_app;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO proteus_app;
-- ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public
--   GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proteus_app;
-- ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public
--   GRANT USAGE, SELECT ON SEQUENCES TO proteus_app;
-- -- Re-apply CP5 least-privilege revokes (0006) because blanket ALL TABLES
-- -- grants above re-add privileges that migrations intentionally restrict.
-- REVOKE INSERT, UPDATE, DELETE ON public.organization_usage_counters FROM proteus_app;
-- REVOKE INSERT, UPDATE, DELETE ON public.user_usage_counters FROM proteus_app;
-- REVOKE ALL ON public.rate_limit_counters FROM proteus_app;
-- REVOKE DELETE ON public.ai_idempotency_records FROM proteus_app;
-- REVOKE UPDATE, DELETE ON public.ai_quota_audit_events FROM proteus_app;
-- REVOKE ALL ON public.ai_usage_recovery_audit FROM proteus_app;
-- REVOKE DELETE ON public.ai_usage_events FROM proteus_app;
-- REVOKE DELETE ON public.ai_provider_attempts FROM proteus_app;
-- REVOKE DELETE ON public.organization_ai_quotas FROM proteus_app;
-- REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.ai_plan_templates FROM proteus_app;
-- REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.ai_model_prices FROM proteus_app;
-- SQL
--
-- Do NOT grant proteus_app CREATE/ALTER/DROP/TRUNCATE/REFERENCES/GRANT OPTION,
-- do NOT grant BYPASSRLS/SUPERUSER/CREATEROLE/CREATEDB, and do not weaken FORCE RLS.

-- ============================================================
-- SECTION C: Verification (read-only)
-- ============================================================
-- SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls
--   FROM pg_roles WHERE rolname LIKE 'proteus%' ORDER BY rolname;
-- SELECT roleid::regrole, member::regrole FROM pg_auth_members
--   WHERE roleid::regrole::text LIKE 'proteus_cp5_%' ORDER BY 1,2;
-- SELECT grantee, privilege_type FROM information_schema.role_table_grants
--   WHERE table_schema='public' AND grantee='proteus_app' ORDER BY table_name, privilege_type LIMIT 50;
-- SELECT nspname, nspacl::text FROM pg_namespace WHERE nspname='public';
