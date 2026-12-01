#!/bin/sh
# Runs once on first container initialization.
# Creates a non-superuser migration-owner role and a separate application role.
# Passwords come from the container environment; no credentials are stored here.
set -eu

: "${PROTEUS_DB_OWNER_PASSWORD:?PROTEUS_DB_OWNER_PASSWORD must be set}"
: "${PROTEUS_DB_APP_PASSWORD:?PROTEUS_DB_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=owner_pw="$PROTEUS_DB_OWNER_PASSWORD" \
  --set=app_pw="$PROTEUS_DB_APP_PASSWORD" \
  --set=dbname="$POSTGRES_DB" <<'EOSQL'
CREATE ROLE proteus_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE proteus_app LOGIN PASSWORD :'app_pw';

ALTER DATABASE :"dbname" OWNER TO proteus_owner;
ALTER SCHEMA public OWNER TO proteus_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT USAGE, CREATE ON SCHEMA public TO proteus_owner;
GRANT CONNECT ON DATABASE :"dbname" TO proteus_app;
GRANT USAGE ON SCHEMA public TO proteus_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proteus_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO proteus_app;
EOSQL
