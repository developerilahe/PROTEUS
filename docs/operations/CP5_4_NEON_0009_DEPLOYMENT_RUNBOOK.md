# CP5.4 — Authoritative Neon Development Deployment Runbook (Migration `0009_cp54_idempotency`)

**Status:** PREPARATION ONLY — **NOT AUTHORIZED FOR EXECUTION**. No authoritative Neon write is permitted until the owner grants explicit deployment authorization.
**Version:** 2026-11-24
**Evidence basis:** `docs/validation/CP5_4_NEON_PG18_REMEDIATION_AND_REREHEARSAL_REPORT.md` (rehearsal decision B), `docs/validation/CP5_4_NEON_PG18_MIGRATION_FAILURE_RCA.md`, `docs/validation/CP5_4_NEON_DEPLOYMENT_READINESS_REPORT.md`, `migrations/versions/0009_cp54_idempotency.py`.

---

## 1. Owner deployment authorization gate (hard stop)

Before any action below that writes to authoritative Neon, obtain and record explicit owner authorization naming:

- project `wandering-sun-72716466` (`proteus-development`);
- authoritative branch `br-icy-meadow-bg6zkn75` (name `production`);
- endpoint `ep-floral-wildflower-bgjt7zkh`;
- migration `0008_cp53_quota_admission` → `0009_cp54_idempotency`;
- authorized migration operator, rollback owner, write-freeze window, and backup location.

If any element is missing or ambiguous: **STOP**. This document is not an authorization.

## 2. Authoritative branch and endpoint identity verification

Use the Neon control plane (API v2, `GET /projects/{project_id}/branches` and `/endpoints`) **and** direct SQL. Hostname or database name alone is not sufficient.

Expected control-plane values (read-only, verified during preparation):

| Field | Expected |
|---|---|
| Project | `wandering-sun-72716466` |
| Branch ID / name | `br-icy-meadow-bg6zkn75` / `production` |
| `default` | `true` |
| `current_state` | `ready` |
| Endpoint ID / host | `ep-floral-wildflower-bgjt7zkh` / `ep-floral-wildflower-bgjt7zkh.c-9.eu-central-1.aws.neon.tech` |
| Endpoint type / pooler | `read_write` / pooler disabled |
| Database / PostgreSQL | `neondb` / 18.7 |

Direct SQL identity check (read-only):

```sql
SELECT version(), current_database(), current_user, inet_server_addr()::text, inet_server_port();
```

**Gate:** abort if branch ID, endpoint ID, endpoint→branch mapping, default flag, database, or PostgreSQL major version differs. The disposable rehearsal branch (`br-lucky-cell-bga0rs8u` / `ep-odd-truth-bg1b79qd`) must never be substituted, and the authoritative DSN must never be used for rehearsal tests.

## 3. Current revision 0008 verification (read-only)

```sql
SELECT version_num FROM alembic_version;
```

Expected: `0008_cp53_quota_admission`. Also confirm the reservation function is absent (§6) and that no 0009 policies exist. If the revision is anything else, **STOP** — do not upgrade blindly.

## 4. Migration file SHA-256 verification

```powershell
Get-FileHash -Algorithm SHA256 C:\Users\hm\PROTEUS\migrations\versions\0009_cp54_idempotency.py
```

Expected: `BB144F9059798BA15F7FD3946A674CFAC49B94C205E91ED6C60EA383D3BDEE32`.

Also verify `down_revision = "0008_cp53_quota_admission"`, historical migrations `0006`/`0008` unchanged, and that no new Alembic revision was introduced. Hash mismatch ⇒ **STOP**.

## 5. Fresh backup creation and restoration verification

No backup or restore is executed by this preparation task. The existing dumps under `neon-migration/`, `neon-gate4a/`, and `neon-gate4b/` are **local source** (`proteus_cp1_test`) backups and are **not** a pre-0009 backup of the authoritative Neon branch.

**Required before deployment:**

1. **Scope:** full logical dump of `neondb` at `br-icy-meadow-bg6zkn75` (schema + data + ACLs/policies/function definitions), plus a separate catalog snapshot of roles, role memberships, and `public` schema ACL.
2. **Command pattern** (operator supplies credentials via secure env/secret store; no secrets in shell history or repo):
   ```powershell
   pg_dump --format=custom --no-owner --no-acl --file=<SECURE_PATH>\neon_pre_0009_<timestamp>.dump "<AUTHORITATIVE_DSN>"
   ```
   Capture role/schema baseline separately with the read-only queries in §7 and store as a signed-off text artifact.
3. **Destination:** outside the repository, access-restricted directory, encrypted at rest; record file owner, permissions, and retention.
4. **Integrity:** compute SHA-256; run `pg_restore --list <dump>` and verify expected table/function/policy entries; record size, checksum, and TOC summary.
5. **Restoration rehearsal expectation:** restore the dump to a **disposable** Neon branch or disposable PG instance and verify row counts, Alembic revision, function/policy inventory, and RLS state. A dump existing or listing successfully is **not** proof of usability.
6. **Recovery decision tree:**
   - Failure before migration commit → no authoritative change; abandon attempt, preserve evidence.
   - Failure after commit, app not switched → `alembic downgrade 0008_cp53_quota_admission` after owner approval; verify rollback (§6).
   - Failure after app switch / authoritative writes → **do not discard writes**; owner-approved reconciliation; use verified backup/PITR only as a last resort.
7. **RTO/RPO limitations:** RPO is bounded by the fresh backup / Neon PITR boundary; RTO depends on branch restore + verification time and has **not** been measured. Do not state an untested RTO/RPO number.

## 6. Application writer isolation and maintenance procedure

1. Stop or quiesce all FastAPI instances, background workers, reconciliation/maintenance jobs, and schedulers pointing at the authoritative branch. No dual writes.
2. Confirm no active write sessions (read-only):
   ```sql
   SELECT pid, usename, state, query_start, left(query, 120) AS query
   FROM pg_stat_activity
   WHERE datname = 'neondb' AND state <> 'idle'
   ORDER BY query_start;
   ```
3. Record freeze timestamp, operator, and ticket. Confirm no application role is writing during the window.
4. Confirm the migration DSN is the authoritative migration-owner DSN and that the rehearsal DSN is absent from the environment. Never use `proteus_app` as the migration identity.
5. After migration and verification, restart application instances in a controlled rollout; continue to block provider-facing traffic until smoke tests (§16) pass.

## 7. Current role/schema privilege baseline capture (read-only, before grant)

Record these values as the **prior baseline**; they determine what the temporary grant may change:

```sql
SELECT rolname, rolcanlogin, rolbypassrls, rolsuper, rolcreaterole, rolcreatedb
FROM pg_roles
WHERE rolname IN ('proteus_owner','proteus_app','proteus_maint','proteus_operator',
                  'proteus_cp5_idempotency_fn_owner','proteus_cp5_quota_fn_owner');

SELECT nspowner::regrole::text AS owner, nspacl::text
FROM pg_namespace WHERE nspname='public';

SELECT has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE') AS fnowner_create;
SELECT table_name, column_name, privilege_type
FROM information_schema.column_privileges
WHERE grantee='proteus_cp5_idempotency_fn_owner' AND table_schema='public'
ORDER BY 1,2,3;
```

Preparation baseline (read-only, 2026-11-24): `fnowner_create = false`; `public` owner `pg_database_owner`; ACL includes `proteus_owner=UC`, fn-owners `U`; fn-owner NOLOGIN/NOBYPASSRLS/non-superuser/non-CREATEROLE. **Never blindly REVOKE a privilege present in this baseline.**

## 8. Temporary admin-side CREATE grant (mandatory, audited)

Neon-specific finding: `proteus_owner` holds CREATE on `public` **without grant option**; its own `GRANT CREATE ... TO fn_owner` is a silent no-op. An authorized admin (schema-owner side, e.g. `neondb_owner`) must grant it effectively.

1. Re-read `fnowner_create` from §7; if already `true` **from a legitimate pre-existing grant**, do **not** grant and do **not** revoke afterward (preserve baseline).
2. Otherwise, as the authorized admin connection to the authoritative branch:
   ```sql
   GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner;
   SELECT has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE'); -- must be true
   ```
3. Record operator, timestamp, branch ID, prior value, and post value in the change log.
4. **Cleanup is mandatory even if the migration fails** (§11). Do not leave CREATE behind.

Do **not** grant SUPERUSER, BYPASSRLS, CREATEROLE, or any privilege to `proteus_app` beyond its approved EXECUTE.

## 9. Migration execution as `proteus_owner`

Use an explicitly selected migration DSN; assert the host is `ep-floral-wildflower-bgjt7zkh...` and that no rehearsal endpoint is present.

```powershell
$env:PROTEUS_MIGRATION_DATABASE_URL = 'postgresql+asyncpg://proteus_owner:<SECRET>@ep-floral-wildflower-bgjt7zkh.c-9.eu-central-1.aws.neon.tech/neondb?sslmode=verify-full'
.\.venv\Scripts\python.exe -m alembic upgrade head
```

The patched `0009` verifies the effective CREATE privilege, uses `SET LOCAL ROLE proteus_cp5_idempotency_fn_owner` for `CREATE FUNCTION`, `RESET ROLE`, verifies effective ownership and identity restoration, then applies the approved REVOKE/GRANT/policies. Transactional rollback is preserved. On any error: capture full output, proceed to §11 cleanup, then §17.

## 10. Verify revision 0009

```sql
SELECT version_num FROM alembic_version;  -- expect 0009_cp54_idempotency
```
Run `alembic current` and confirm a single head. Do not restart application until §11–§16 pass.

## 11. Mandatory temporary CREATE privilege cleanup

1. Re-check §7 baseline. If the migration introduced CREATE itself (`had_create=false`), it already revoked it — verify final state equals baseline.
2. If the admin grant in §8 was applied, the migration intentionally leaves it (`had_create=true`); the admin **must** revoke it immediately:
   ```sql
   REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner;
   SELECT has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE'); -- must equal baseline (false)
   ```
3. This step is mandatory on success **and** on failure. If cleanup cannot be confirmed, **deployment is not complete**: stop, escalate, and do not resume application traffic.
4. Re-capture `nspacl` and compare with §7 baseline. Any unexplained privilege expansion is an acceptance blocker.

## 12–15. Read-only PG18 verification queries

Run all as a read-only identity with the authoritative endpoint confirmed:

```sql
-- 12. Function existence, ownership, SECURITY DEFINER, search_path
SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proconfig,
       pg_get_function_identity_arguments(p.oid) AS args
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
WHERE n.nspname='public' AND p.proname='reserve_ai_idempotency_key';

-- 13. PUBLIC EXECUTE revocation and runtime role permission
SELECT has_function_privilege('public','public.reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)','EXECUTE') AS public_exec,
       has_function_privilege('proteus_app','public.reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)','EXECUTE') AS app_exec,
       has_function_privilege('proteus_maint','public.reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)','EXECUTE') AS maint_exec;

-- 14. RLS / FORCE RLS and new policies
SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
WHERE relname IN ('ai_idempotency_records','ai_usage_events') ORDER BY relname;
SELECT policyname, cmd, roles FROM pg_policies
WHERE schemaname='public' AND policyname IN ('cp5_idemp_reserve_insert','cp5_idemp_reserve_event_update');

-- 15. Schema CREATE cleanup and existing quota functions/grants
SELECT has_schema_privilege('proteus_cp5_idempotency_fn_owner','public','CREATE') AS fnowner_create;
SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proconfig
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
WHERE n.nspname='public' AND p.proname IN ('reserve_ai_request_quota','cleanup_ai_idempotency_records');
SELECT rolname, rolcanlogin, rolbypassrls, rolsuper, rolcreaterole FROM pg_roles
WHERE rolname='proteus_cp5_idempotency_fn_owner';
```

Expected: owner `proteus_cp5_idempotency_fn_owner`; `prosecdef=true`; `proconfig={search_path=pg_catalog, public}`; `public_exec=false`, `app_exec=true`, `maint_exec=false`; RLS+FORCE true; both reserve policies present; `fnowner_create` equals baseline (false); quota/cleanup definer functions unchanged; fn-owner NOLOGIN/NOBYPASSRLS. Any mismatch ⇒ no-go.

## 16. Application compatibility and smoke tests

- Restart application with the authoritative runtime DSN (`proteus_app`, TLS verify-full). Confirm startup, `SELECT 1`, Alembic `0009`, and existing org-scoped reads.
- Use the **role-correct** Neon test harness (fixture setup via admin, reservation calls via `proteus_app` with tenant GUCs), not the unchanged pytest file whose superuser DSN lacks EXECUTE on Neon.
- Rehearsal smoke evidence (7/7): valid key 200, duplicate 409, invalid key 400, quota denial 429, no provider call on conflict or denied admission, with `_generate_once` mocked. Repeat equivalent checks after deployment; no real provider calls.
- Confirm CP5.3 quota behavior (429 headers) and legacy 400/503 contracts unchanged.

## 17. Failure handling and recovery

- Migration failure: capture output; transactional rollback expected; verify Alembic still `0008`; perform §11 cleanup; **do not** retry blindly or escalate privileges; report exact SQLSTATE/statement.
- Privilege cleanup failure: block deployment, keep application stopped, escalate to owner; no partial-state operation.
- Post-commit failure with no authoritative app writes: owner-approved `alembic downgrade 0008_cp53_quota_admission`, then re-verify baseline objects/grants (rehearsal proved downgrade removes only 0009 objects and restores 0006 baseline grants).
- Post-commit failure with authoritative writes: preserve state, disable writes, owner-approved reconciliation; do not discard writes or perform destructive manual repair.
- Never hand-edit grants as a workaround; never use broad PUBLIC/admin grants, `--disable-triggers`, or session replication role changes.

## 18. Post-deployment independent acceptance

1. Alembic `0009`, single head; all §12–15 queries match expected values.
2. Privilege baseline diff shows only the approved 0009 grants/policies; §11 cleanup confirmed.
3. Role-correct harness: new key, T1–T6, N1–N6 (full G8 matrix where feasible), cross-tenant isolation, 5-way concurrency (1 winner), quota-denial rollback.
4. Application smoke (§16) passes with mocked providers; protected-branch write audit shows no unexpected writers.
5. Record evidence outside the repo; obtain independent acceptance sign-off.

## 19. Final go/no-go decision

**GO** requires all of: owner authorization (§1), identity gates (§2–§4), fresh verified backup + restore rehearsal (§5), writer freeze (§6), baseline capture (§7), audited grant (§8), successful migration (§9–§10), confirmed privilege cleanup (§11), all read-only verifications (§12–§15), smoke (§16), and no unexplained privilege expansion.

**NO-GO** if any gate fails, cleanup is unconfirmed, or an unexplained privilege/state change appears. This runbook does not itself authorize deployment.

---

### Exact rehearsal sequence that succeeded (reference)

1. Re-verify disposable branch identity via Neon API + SQL; revision `0008`.
2. Admin (`neondb_owner`) read prior `fnowner_create=false`, apply `GRANT CREATE ON SCHEMA public TO proteus_cp5_idempotency_fn_owner`, verify `true`.
3. Alembic `upgrade head` as `proteus_owner` with patched `0009` (SET LOCAL ROLE → CREATE FUNCTION → RESET ROLE + verification).
4. Admin `REVOKE CREATE ON SCHEMA public FROM proteus_cp5_idempotency_fn_owner`, verify `false`.
5. Read-only security audit, role-correct behavioral/concurrency harness, `downgrade 0008`, post-downgrade audit, re-upgrade with same grant/revoke cycle, final audit, app smoke, protected-branch read-only check.
