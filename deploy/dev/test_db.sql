-- Dedicated CP1 test database and roles.
--
-- Run as a PostgreSQL superuser, for example:
--   psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres \
--     -v owner_password='...' -v app_password='...' \
--     -f deploy/dev/test_db.sql
--
-- No passwords are stored in this file. Use local-only values and export:
--   PROTEUS_TEST_MIGRATION_DATABASE_URL=postgresql+asyncpg://proteus_test_owner:...@127.0.0.1:55432/proteus_test
--   PROTEUS_TEST_DATABASE_URL=postgresql+asyncpg://proteus_test_app:...@127.0.0.1:55432/proteus_test

CREATE ROLE proteus_test_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE proteus_test_app LOGIN PASSWORD :'app_password';

CREATE DATABASE proteus_test OWNER proteus_test_owner;

\connect proteus_test

ALTER SCHEMA public OWNER TO proteus_test_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT USAGE, CREATE ON SCHEMA public TO proteus_test_owner;
GRANT CONNECT ON DATABASE proteus_test TO proteus_test_app;
GRANT USAGE ON SCHEMA public TO proteus_test_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proteus_test_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proteus_test_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proteus_test_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO proteus_test_app;
