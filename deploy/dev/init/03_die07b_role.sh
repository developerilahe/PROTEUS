#!/bin/sh
# DIE-07B privileged role bootstrap for the narrow SECURITY DEFINER owner.
#
# Runs once on first container initialization / CI bootstrap after 01_roles.sh
# and 02_cp5_roles.sh. Requires a superuser or CREATEROLE identity; the
# Alembic application owner (proteus_owner) deliberately lacks CREATEROLE.
# Idempotent and safe to rerun. The role is NOLOGIN/NOBYPASSRLS and holds no
# privilege beyond what migration 0012 grants on its own RLS-protected tables.
set -eu

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  <<'SQL'
DO $bootstrap$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proteus_die07b_fn_owner') THEN
        CREATE ROLE proteus_die07b_fn_owner NOLOGIN NOSUPERUSER NOCREATEDB
            NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    -- The Alembic owner must be able to SET LOCAL ROLE while creating the
    -- narrow functions; membership is cluster metadata, not table access.
    GRANT proteus_die07b_fn_owner TO proteus_owner;
END
$bootstrap$;
SQL
