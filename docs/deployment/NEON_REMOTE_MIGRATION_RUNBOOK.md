# PROTEUS — Neon Remote Migration Runbook (DRAFT)

**Date:** 2026-11-23  
**Status:** DRAFT — NOT EXECUTED. No Neon writes performed.  
**Requires:** Owner authorization Gate 3 (remote bootstrap/migration/import) and Gate 4 (cutover) separately.

## 1. Preflight checklist

- [ ] Owner confirms `proteus_cp1_test` (55432) is the intended source and data may be exported to Neon dev.
- [ ] Owner confirms backup/data handling for sensitive auth/session data.
- [ ] `NEON_DATABASE_URL` (direct, non-pooled, SSL) provided securely; target identity confirmed as `proteus-development` PG16.
- [ ] Read-only Neon verification completed (version, db, role, SSL, privileges, empty/expected state).
- [ ] Fresh disposable rehearsal passed from clean DB: bootstrap -> Alembic 0008 -> 0005 data import -> quota init -> validation.
- [ ] Authorized migration operator identified; app/maint/operator credentials prepared separately.
- [ ] Final source backup taken after write freeze; SHA-256 recorded.
- [ ] Rollback owner and communication channel confirmed.

## 2. Target identity verification (read-only)

Run only read-only SQL against Neon direct endpoint:

```sql
SELECT version(), current_database(), current_user, inet_server_addr()::text, inet_server_port();
SHOW server_version;
SHOW ssl;
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = current_user;
SELECT nspname, nspowner::regrole::text FROM pg_namespace WHERE nspname IN ('public');
SELECT extname FROM pg_extension ORDER BY 1;
SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1;
SELECT version_num FROM alembic_version; -- only if exists
```

Do not run DDL/DML. Confirm target is empty/intended dev DB. Record evidence outside repo.

## 3. Credential/role requirements

| Role | Type | Use |
|---|---|---|
| Neon admin/project role | LOGIN | Bootstrap only; never app runtime |
| `proteus_owner` | LOGIN, NOBYPASSRLS | Alembic migrations |
| `proteus_app` | LOGIN, NOBYPASSRLS | Runtime app only |
| `proteus_maint` | LOGIN, NOBYPASSRLS | Maintenance/reconciliation |
| `proteus_operator` | LOGIN, NOBYPASSRLS | Recovery/audit |
| `proteus_cp5_*_fn_owner` (5) | NOLOGIN, NOBYPASSRLS | SECURITY DEFINER function owners |

Store secrets in secret manager/env injection. No secrets in commands/history/repo.

## 4. Remote bootstrap sequence (Gate 3 required)

1. Confirm target identity and empty/prepared state.
2. Run `deploy/dev/neon/bootstrap_roles.sql` **Section A** as Neon admin/project role with secure password vars (`owner_pw, app_pw, maint_pw, operator_pw, dbname`). Do not paste secrets.
3. Verify:
   - all `proteus_%` roles exist with NOBYPASSRLS; LOGIN roles are LOGIN; fn-owner roles NOLOGIN; no SUPERUSER/CREATEROLE/CREATEDB/BYPASSRLS.
   - proteus_owner is member of each CP5 fn-owner role.
   - CONNECT granted on target DB to proteus_owner/app/maint/operator.
   - USAGE/CREATE on `public` for proteus_owner; USAGE on `public` for app/maint/operator/fn-owners.
4. **Run Section B as `proteus_owner`** after migrations create tables (and re-run after schema changes):
   - `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO proteus_app;`
   - `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO proteus_app;`
   - `ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proteus_app;`
   - `ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO proteus_app;`
   - **Re-apply CP5 least-privilege revokes (0006)** because the blanket grant above re-adds privileges migrations intentionally restrict: `REVOKE INSERT,UPDATE,DELETE ON organization_usage_counters,user_usage_counters FROM proteus_app; REVOKE ALL ON rate_limit_counters FROM proteus_app; REVOKE DELETE ON ai_idempotency_records FROM proteus_app; REVOKE UPDATE,DELETE ON ai_quota_audit_events FROM proteus_app; REVOKE ALL ON ai_usage_recovery_audit FROM proteus_app; REVOKE DELETE ON ai_usage_events,ai_provider_attempts,organization_ai_quotas FROM proteus_app; REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON ai_plan_templates,ai_model_prices FROM proteus_app;`
   This is required on Neon because table ownership belongs to proteus_owner and admin grants on owner tables may be silently ineffective.
5. Temporary migration window: grant CREATE on `public` to CP5 fn-owner roles only while running 0006+ ownership transfers; revoke immediately after migration.
6. Validate with an actual `proteus_app` connection: `SELECT 1`, table privilege checks, RLS behavior with GUCs. No app admin privileges. No RLS weakening.

## 4A. Neon grant semantics (C-003)

- **Table/sequence ownership:** objects created by `proteus_owner` migrations are owned by `proteus_owner`. On Neon, `neondb_owner`/admin cannot reliably grant privileges on objects it does not own; issue table/sequence grants as `proteus_owner` or a role with owner membership/appropriate authority.
- **Default privileges:** `ALTER DEFAULT PRIVILEGES FOR ROLE proteus_owner ...` must be executed by `proteus_owner` (or a member). Set before or after migrations, but always re-run after schema changes.
- **Schema ownership:** `ALTER SCHEMA public OWNER TO proteus_owner` may be denied on Neon. Acceptable if `proteus_owner` has `USAGE, CREATE` on `public`.
- **Role hardening:** Neon may reject `ALTER ROLE ... NOSUPERUSER/NOCREATEROLE/NOCREATEDB` with "Only roles with the SUPERUSER attribute may change the SUPERUSER attribute". Skip only when attributes are already safe; fail if any unsafe attribute remains.
- **Function ownership transfers:** migrations 0006+ do `ALTER FUNCTION ... OWNER TO proteus_cp5_*_fn_owner`; proteus_owner must be member of fn-owner roles and fn-owner roles need temporary CREATE on schema during transfer window. Revoke CREATE after migration.
- **RLS/definers:** keep FORCE RLS, SECURITY DEFINER owners, fixed `search_path`, REVOKE PUBLIC/GRANT EXECUTE as per migrations. Do not use `--disable-triggers` or `session_replication_role=replica` on Neon without authorized capability test.
- **Rollback:** if grants are incorrect, revoke specific privileges from proteus_app and re-apply as proteus_owner; do not grant broad PUBLIC or admin privileges as a workaround.

## 5. Alembic migration sequence (Gate 3 required)

```powershell
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:<SECRET>@<NEON_HOST>/<DB>?sslmode=verify-full'
$env:PYTHONPATH = '<repo>'
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic current
```

Expected head: `0008_cp53_quota_admission`. Verify CP5 tables/functions/triggers/policies/FORCE RLS present.

## 6. Source write-freeze procedure (Gate 4)

- Announce freeze; stop FastAPI/background jobs/reconciliation against source.
- Confirm no active writes (scan creation, AI usage, auth/session churn) or accept snapshot boundary.
- Record freeze timestamp and operator.

## 7. Final backup procedure

```powershell
# Source only. Do not overwrite old backup.
pg_dump --format=custom --no-owner --no-acl --file=<SECURE_PATH>\proteus_pre_neon_final.dump <SOURCE_URL>
Get-FileHash <SECURE_PATH>\proteus_pre_neon_final.dump -Algorithm SHA256
pg_restore --list <SECURE_PATH>\proteus_pre_neon_final.dump
```

Verify checksum, size, TOC. Keep outside repo, restricted access.

## 8. Data import procedure

Strategy B (rehearsed locally): schema already at 0008; data-only import of 0005 tables.

1. Generate TOC, exclude `alembic_version`:
   ```powershell
   pg_restore -l <backup.dump> > toc.list
   # filter out alembic_version entries
   pg_restore -L toc.filtered.list --data-only --no-owner --no-acl --disable-triggers --dbname="<NEON_MIGRATION_OR_ADMIN_URL>" <backup.dump>
   ```
2. Use privileged/admin connection for data import only if required (RLS/FORCE RLS). Do not permanently weaken RLS. Re-enable/verify triggers/security after.
3. Import order must respect FKs. `pg_restore --disable-triggers` was used in rehearsal; on Neon, superuser is unavailable - evaluate `session_replication_role=replica` only in isolated admin window if permitted, and restore to `origin` immediately; document actual capability before use.
4. Do not import `alembic_version` from 0005 backup.

## 9. Post-import quota initialization (required, C-002)

0006 backfill runs at migration time; orgs imported after 0006 backfill can lack `organization_ai_quotas` rows. proteus_owner cannot insert under FORCE RLS because owner backfill policy was dropped by 0006. Use a tightly controlled admin-window operation.

**Procedure (approved):** run `deploy/dev/neon/init_missing_org_quotas.sql` as an authorized Neon admin/controlled maintenance role in a recorded maintenance window. Do not run as proteus_app. Do not weaken FORCE RLS. Do not create a general-purpose quota bypass function.

**Controls:**
- Approved defaults only: `free, 100, 1000, 25, 2000000, 10000000`.
- Insert missing rows only; `ON CONFLICT (organization_id) DO NOTHING`; no UPDATE/DELETE/overwrite.
- Idempotent; rerun returns 0 rows.
- Audited: capture RETURNING rows, operator identity, target branch/DB, timestamp, and reason in change log/ticket. Keep evidence outside repo if it contains sensitive metadata.
- Verify after: `SELECT count(*) FROM organizations o LEFT JOIN organization_ai_quotas q ON q.organization_id=o.id WHERE q.organization_id IS NULL;` must be 0.

**Rollback:** if wrong rows inserted on disposable rehearsal, delete only the specific synthetic/test rows by organization_id with admin audit; on real migration, stop and escalate - do not mass-delete.

## 10. Data integrity checks

- Row counts per imported table (exact `COUNT(*)`).
- PK/ID checksums for critical tables.
- FK integrity checks.
- Alembic version == `0008_cp53_quota_admission`.
- Sequences/max IDs sane (UUID schema: no serial sequences expected).
- Every imported org has quota config.
- CP5 tables empty/defaulted as expected for 0005 source.

## 11. RLS/security checks

- FORCE RLS enabled on CP5 tables and expected 0005 tables.
- App role without GUCs sees 0 tenant rows.
- Cross-tenant/non-member user sees 0.
- App cannot insert/update/delete quota counters or forge markers.
- SECURITY DEFINER owners/search_path/EXECUTE grants match 0006/0008.
- No unintended PUBLIC grants.
- proteus_maint/operator separated.

## 12. Application smoke tests

- FastAPI starts with Neon env and SSL.
- `SELECT 1` and Alembic 0008 recognized.
- Existing user/org/scan visible under tenant context.
- AI quota config present; admission behavior sane (no live provider calls).
- No external side effects.

## 13. Cutover steps (Gate 4 required)

1. Pass sections 10-12.
2. Update runtime env vars to Neon direct URLs with SSL.
3. Restart app; smoke test.
4. Keep local source DB intact/read-only until owner-approved retirement.
5. Monitor logs, DB errors, quota/accounting behavior.

No dual-write. No silent divergence.

## 14. Rollback procedure

- **Before cutover:** abandon Neon target; local source remains authoritative.
- **After cutover, no Neon writes accepted as authoritative:** revert env to local source (owner decision).
- **After cutover with Neon writes:** do not discard Neon writes. Owner-approved reconciliation/recovery required.
- **RLS/security regression:** block/cut back; preserve evidence; fix forward.

## 15. Team onboarding prerequisites

- Gate 5 only after integrity+security pass.
- Developers get app-role Neon URL only via secure channel.
- Migration/admin creds restricted to authorized maintainer.
- Disposable local PG for destructive tests.
- Coordinate Alembic heads; consider Neon branches for schema experiments.