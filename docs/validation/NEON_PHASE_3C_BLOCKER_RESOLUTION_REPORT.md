# NEON Phase 3C — Pre-Write Blocker Resolution Report

**Date:** 2026-11-23  
**Classification:** **A — PRE-WRITE IDENTITY GATES VERIFIED**  
**Mode:** Read-only identity/TLS/evidence verification only. **No migrations, no bootstrap, no imports, no database writes performed.**

## 1. Verified project ID (no secrets)

- **Project:** `wandering-sun-72716466` (`proteus-development`)
- **Organization:** `org-steep-rain-91414193` (name: Proteus, plan: free)
- **Region:** `aws-eu-central-1`
- **Postgres version:** 18
- **API auth:** `NEON_API_KEY` present in `.env`; read-only Neon API requests succeeded after including `org_id` context. No credentials printed.

## 2. Verified primary branch ID

- **Branch:** `br-icy-meadow-bg6zkn75` (`production`)
- **Project:** `wandering-sun-72716466`
- **Default:** true
- **Protected:** false
- **Parent:** null (root/default)
- **State:** ready

## 3. Verified rehearsal branch ID

- **Branch:** `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`)
- **Project:** `wandering-sun-72716466`
- **Default:** false
- **Protected:** false
- **Parent:** `br-icy-meadow-bg6zkn75` (primary production)
- **State:** ready

## 4. Endpoint-to-branch mapping (masked)

| Role | Env var | Branch | Endpoint | Host (masked) | Pooler | Direct |
|---|---|---|---|---|---:|---:|
| Primary | `NEON_DATABASE_URL` | `br-icy-meadow-bg6zkn75` production | `ep-floral-wildflower-bgjt7zkh` | `ep-floral-wildfl....eu-central-1.aws.neon.tech` | false | yes |
| Rehearsal | `NEON_REHEARSAL_DATABASE_URL` | `br-lucky-cell-bga0rs8u` proteus-migration-rehearsal | `ep-odd-truth-bg1b79qd` | `ep-odd-truth-bg1....eu-central-1.aws.neon.tech` | false | yes |

**Verification:** each configured env host matched exactly one endpoint in the same project; matches map to different branches. Rehearsal is a child of primary and is not default/protected.

## 5. Role isolation evidence

**Official Neon documentation (fetched 2026-11-23):**
- Neon Manage Roles: “In Neon, roles belong to a branch... When you create a child branch, roles in the parent branch are duplicated in the child branch... The only time this does not occur is when you create a branch that only includes data up to a particular point in time. If the role was created in the parent branch after that point in time, it is not duplicated in the child branch.” (https://neon.com/docs/manage/roles)
- Neon Manage Branches: branch is copy-on-write clone; branch objects are branch-scoped in management model (https://neon.com/docs/manage/branches)

**Assessment:** Authoritative documentation supports branch-scoped roles with copy-on-branch-creation semantics. Creating roles on rehearsal branch should not mutate primary branch roles. A live write isolation test was not executed (no writes in this task); documentation is sufficient for pre-write gate with this caveat recorded.

## 6. TLS verification evidence (reused, connection settings unchanged)

Prior read-only TLS checks (asyncpg, `ssl.create_default_context()`, `check_hostname=True`):
- Rehearsal + primary: TLSv1.3, `TLS_AES_256_GCM_SHA384`, peer cert SAN `*.c-9.eu-central-1.aws.neon.tech`.
- Negative hostname test (`server_hostname=invalid.example.invalid`): rejected with `SSLCertVerificationError` on both endpoints.
- `pg_stat_ssl.ssl=false` observed; interpreted as Neon proxy/front-end TLS termination caveat (client transport verified).

## 7. Remaining blockers

- **None blocking identity/TLS gates.**
- **Operational caution (non-blocking):** live role-isolation write test not performed; Neon docs are authoritative evidence. Execute only on verified rehearsal branch if desired during Phase 3C.
- **Carried Phase 3C execution risks (not executed here):** PG18 migration/SECURITY DEFINER/FORCE RLS/import/quota-init/RLS smoke on rehearsal branch.

## 8. Whether existing Phase 3C limited-write authorization can now be exercised

**Yes, conditionally.** The previously authorized limited-write Phase 3C rehearsal may proceed **on the verified disposable branch `br-lucky-cell-bga0rs8u` (`proteus-migration-rehearsal`) in project `wandering-sun-72716466` (`proteus-development`) only**. Do **not** write to primary branch `br-icy-meadow-bg6zkn75` (`production`) or import real local data. This task did not execute Phase 3C.

## Exact evidence (no secrets)

- Neon API read-only: `GET /projects?org_id=...`, `GET /projects/{id}/branches`, `GET /projects/{id}/endpoints` (200). Initial `/projects` without org_id returned 400 "org_id is required"; `/users/me/organizations` identified org. Configured NEON_PROJECT_ID was a branch ID (`br-...`) causing 404; correct project resolved via org projects list.
- Env mapping: NEON_DATABASE_URL host matched primary endpoint; NEON_REHEARSAL_DATABASE_URL host matched rehearsal endpoint; both pooler-disabled direct endpoints.
- TLS: reused prior verified evidence (no connection setting changes).

## Files changed

- Updated: `docs/validation/NEON_PHASE_3C_BLOCKER_RESOLUTION_REPORT.md`