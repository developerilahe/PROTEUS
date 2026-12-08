#!/bin/sh
# CP5.1 privileged role bootstrap (Spec §13.1).
#
# Runs once on first container initialization (after 01_roles.sh) and is safe
# to re-run for existing installations upgrading from migration 0005.
#
# Existing non-empty Docker volume / install at 0005 (REQUIRED before 0006):
#   docker exec -e POSTGRES_USER=<superuser> -e POSTGRES_DB=<db> \
#     -e PROTEUS_DB_MAINT_PASSWORD=... -e PROTEUS_DB_OPERATOR_PASSWORD=... \
#     <postgres-container> sh /docker-entrypoint-initdb.d/02_cp5_roles.sh
# Then verify roles and run: alembic upgrade head
#
# Requires a superuser/CREATEROLE identity (container POSTGRES_USER or equivalent).
# Alembic (proteus_owner) has no CREATEROLE and must never run this script.
# Idempotent: safe to rerun after fixing env/privilege failures. Do not run
# migration 0006 before bootstrap succeeds. Passwords come from environment only.
set -eu

: "${PROTEUS_DB_MAINT_PASSWORD:?set PROTEUS_DB_MAINT_PASSWORD}"
: "${PROTEUS_DB_OPERATOR_PASSWORD:?set PROTEUS_DB_OPERATOR_PASSWORD}"

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=maint_pw="$PROTEUS_DB_MAINT_PASSWORD" \
  --set=operator_pw="$PROTEUS_DB_OPERATOR_PASSWORD" <<'EOSQL'

-- Idempotent role creation. NOLOGIN function owners carry no login credential.
-- No role receives SUPERUSER, CREATEROLE, CREATEDB, or BYPASSRLS.
SELECT 'CREATE ROLE proteus_maint LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD ' || quote_literal(:'maint_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_maint')\gexec
SELECT 'CREATE ROLE proteus_operator LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD ' || quote_literal(:'operator_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_operator')\gexec
SELECT 'CREATE ROLE proteus_cp5_quota_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_quota_fn_owner')\gexec
SELECT 'CREATE ROLE proteus_cp5_idempotency_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_idempotency_fn_owner')\gexec
SELECT 'CREATE ROLE proteus_cp5_reconcile_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_reconcile_fn_owner')\gexec
SELECT 'CREATE ROLE proteus_cp5_ratelimit_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_ratelimit_fn_owner')\gexec
SELECT 'CREATE ROLE proteus_cp5_recovery_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_cp5_recovery_fn_owner')\gexec
SELECT 'CREATE ROLE proteus_demo_pool_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'proteus_demo_pool_fn_owner')\gexec

-- Re-assert attribute hardening on repeat runs (never grants privileges).
ALTER ROLE proteus_maint NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_operator NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_cp5_quota_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_cp5_idempotency_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_cp5_reconcile_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_cp5_ratelimit_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_cp5_recovery_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;
ALTER ROLE proteus_demo_pool_fn_owner NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEROLE NOCREATEDB;

-- Ownership-transfer memberships: proteus_owner must be a member of each
-- function-owner role to run ALTER FUNCTION ... OWNER TO in migration 0006.
-- Membership carries no login ability and no table privileges by itself.
GRANT proteus_cp5_quota_fn_owner TO proteus_owner;
GRANT proteus_cp5_idempotency_fn_owner TO proteus_owner;
GRANT proteus_cp5_reconcile_fn_owner TO proteus_owner;
GRANT proteus_cp5_ratelimit_fn_owner TO proteus_owner;
GRANT proteus_cp5_recovery_fn_owner TO proteus_owner;
GRANT proteus_demo_pool_fn_owner TO proteus_owner;

-- Schema usage only; no CREATE for any CP5 role.
GRANT USAGE ON SCHEMA public TO proteus_maint;
GRANT USAGE ON SCHEMA public TO proteus_operator;
GRANT USAGE ON SCHEMA public TO proteus_cp5_quota_fn_owner;
GRANT USAGE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner;
GRANT USAGE ON SCHEMA public TO proteus_cp5_reconcile_fn_owner;
GRANT USAGE ON SCHEMA public TO proteus_cp5_ratelimit_fn_owner;
GRANT USAGE ON SCHEMA public TO proteus_cp5_recovery_fn_owner;
GRANT USAGE, CREATE ON SCHEMA public TO proteus_demo_pool_fn_owner;

-- proteus_app and proteus_owner receive no new attributes or memberships here.
EOSQL