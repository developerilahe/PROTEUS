# NEON Development Migration — Formal Closure Report

**Date:** 2026-11-24  
**Decision:** **NEON DEVELOPMENT MIGRATION — OPERATIONALLY CLOSED WITH DOCUMENTED LIMITATIONS**  
**Mode:** Documentation and repository audit only. No migration rerun, no DB writes, no config changes, no app code changes, no CP5.4 implementation.

## 1. Executive summary

The PROTEUS development database migration from local PostgreSQL 16 to Neon PostgreSQL 18 is operationally complete for the development environment. Gate 4A migrated and verified data (B), Gate 4B executed owner-authorized cutover (B), and post-cutover stabilization verified runtime/security/smoke with documented limitations (B). Neon is the configured authoritative development database. Local PostgreSQL remains preserved for recovery. Seven limitations remain open and tracked in `docs/validation/NEON_MIGRATION_FOLLOW_UP_REGISTER.md`. No production deployment occurred.

## 2. Migration objective

Move PROTEUS development persistence from local PostgreSQL 16 (`proteus_cp1_test`, 127.0.0.1:55432) to Neon PostgreSQL 18 project `wandering-sun-72716466` (`proteus-development`), branch `br-icy-meadow-bg6zkn75` (branch name `production`, development environment scope only), endpoint `ep-floral-wildflower-bgjt7zkh`, db `neondb`, with `proteus_app` runtime role and TLS `verify-full`, preserving security boundaries (NOBYPASSRLS, RLS/FORCE RLS, 0006 privilege restrictions, tenant isolation).

## 3. Source and destination baseline

| Field | Previous development source | Current authoritative development DB |
|---|---|---|
| Provider/location | Local Docker `proteus-cp1-postgres` | Neon |
| Host/endpoint | `127.0.0.1:55432` | `ep-floral-wildflower-bgjt7zkh` |
| Database | `proteus_cp1_test` | `neondb` |
| PostgreSQL | 16.16 | 18.7 |
| Alembic | `0005_persistent_intelligence` | `0008_cp53_quota_admission` |
| Runtime role | CP1-era local roles (historical) | `proteus_app` (NOBYPASSRLS) |
| TLS | local disable/default | `verify-full` required |
| Status | Preserved for recovery; not configured authoritative dev DB | Configured authoritative dev DB |

**Scope note:** Neon branch is named `production` in Neon; this is the PROTEUS development environment. This report does not claim production deployment.

## 4. Chronological gate history

| Gate/Phase | Report | Decision | Key outcome |
|---|---|---|---|
| Phase 3A | `NEON_PHASE_3A_VERIFICATION_REPORT.md` | B | Local clean-room rehearsal passed; quota init needed admin step. |
| Phase 3B | `NEON_PHASE_3B_REMOTE_COMPATIBILITY_REPORT.md` | B | Direct Neon connectivity, PG18.7, empty target, TLS/proxy caveat. |
| Phase 3C | `NEON_PHASE_3C_EXECUTION_REPORT.md` | B | Disposable Neon branch rehearsal passed with conditions. |
| Phase 3D | `NEON_PHASE_3D_REMEDIATION_REPORT.md` | B | C-001..C-005 remediated on rehearsal. |
| Phase 3E | `NEON_PHASE_3E_REGRESSION_RECOVERY_REPORT.md` | A | 210/210 regressions pass twice on clean PG16. |
| Gate 3 | `NEON_GATE_3_FINAL_MIGRATION_READINESS_REPORT.md` | A | Ready for Gate 4 owner authorization. |
| Gate 4A | `NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md` | B | Dev data migrated to Neon; integrity/RLS/smoke pass; conditions recorded. |
| Gate 4B preflight | `NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md` | B | Security/sync/config/rollback preflight ready with conditions. |
| Gate 4B execution | `NEON_GATE_4B_CUTOVER_EXECUTION_REPORT.md` | B | Owner-authorized cutover complete; Neon authoritative dev runtime. |
| Stabilization | `NEON_POST_CUTOVER_STABILIZATION_REPORT.md` | B | Stabilized with documented limitations. |

## 5. Data migration results

- Fresh Gate 4A backup: SHA-256 `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46`, 156318 bytes, TOC OK.
- Strategy B: Alembic 0001–0008 on Neon, dependency-ordered data-only import of 0005 tables, no `alembic_version` import, no `--disable-triggers`, no `session_replication_role=replica`.
- Row counts matched: users/orgs/memberships/invitations/sessions/scans/summaries = 1; scan_findings = 251; clusters/url_inspections/org_invitations/password_reset_tokens = 0.
- PK/ID checks: scan_findings ID md5 `57a50f85f0388e86b9c13cbd63f5ace2`; Gate 4B PK MD5 inventories matched for all imported tables.
- FK/orphan checks: 0 for key relationships.
- Quota init: 1 missing `organization_ai_quotas` row inserted (approved defaults), rerun 0, missing 0, FORCE RLS preserved.

## 6. Application cutover results

- Owner explicitly authorized Gate 4B cutover ("yes").
- Fresh pre-cutover backup: SHA-256 `4B192D8FF565477E4E1FDC77AE48C688A6A1DBB57D144022D08868AAE7045294`.
- `.env` runtime `PROTEUS_DATABASE_URL` set to Neon `proteus_app` DSN (gitignored); `PROTEUS_DB_SSLMODE=verify-full`; previous env backup preserved outside repo.
- Smoke tests passed: `/docs` 200, auth 200, org-scoped scans 200, scan status/results 200, wrong-org 404. No live AI/email.
- Rollback: before authoritative Neon writes, restore env/local DSN; after authoritative writes, no connection-string-only rollback.

## 7. Post-cutover stabilization results

- Runtime config confirmed: Neon proteus_app, verify-full, no silent local fallback, no admin app creds, no tracked secrets.
- App smoke re-verified on normal .env startup; clean shutdown.
- Local 55432 showed 0 external connections during smoke (single-workstation observation).
- Gate 4A/4B backup checksums re-verified.

## 8. Security verification

- `proteus_app`: LOGIN, NOBYPASSRLS, NOSUPERUSER, NOCREATEROLE, NOCREATEDB.
- 0006 restrictions intact: no app UPDATE/INSERT/DELETE on usage counters; no rate_limit_counters access; no plan/model template writes; no recovery-audit app access.
- RLS + FORCE RLS enabled/forced on CP5 tables (`ai_usage_events`, `ai_quota_audit_events`, `ai_idempotency_records`, `organization_ai_quotas`, `organization_usage_counters`, `user_usage_counters`).
- Tenant isolation verified: no-GUC 0, correct tenant 1/251, non-member 0, wrong-org 404.
- No unintended post-Gate 4B grants observed in checked CP5 tables.

## 9. Backup and rollback status

| Artifact | Location (outside repo) | SHA-256 | Status |
|---|---|---|---|
| Gate 4A dump | `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4a\proteus_cp1_test_gate4a_20261124-132651.dump` | `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46` | Preserved |
| Gate 4B dump | `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4b\proteus_cp1_test_gate4b_20261124-140124.dump` | `4B192D8FF565477E4E1FDC77AE48C688A6A1DBB57D144022D08868AAE7045294` | Preserved |
| Gate 4B env backup | `C:\Users\hm\AppData\Local\Temp\opencode\gate4b_env_backup.env` | `E87C062A917977B3CB94F682FE756C7B7ECE43ED120E4A7E2B1F88B80FC15040` | Preserved, sensitive |

Local PostgreSQL 16 `proteus_cp1_test` remains preserved. No backup moved/deleted. Temp storage is a documented limitation (C-006).

## 10. Seven open limitations

Tracked in `docs/validation/NEON_MIGRATION_FOLLOW_UP_REGISTER.md`. None silently closed.

| ID | Title | Priority | Status |
|---|---|---|---|
| C-001 | Writer isolation not distributed-lock enforced | HIGH / procedural | OPEN |
| C-002 | Sync verified by counts+PK MD5, not full-row hash | MEDIUM / verification | OPEN |
| C-003 | Missing quota HTTP administration endpoint | MEDIUM / CP5 scope | OPEN |
| C-004 | Owner/admin direct DB quota UPDATE audit boundary | MEDIUM / security-design | OPEN |
| C-005 | Helper PUBLIC EXECUTE permissions remain | LOW / hardening | OPEN |
| C-006 | Sensitive backups in temp storage | HIGH / operational-security | OPEN |
| C-007 | Local PostgreSQL retirement pending owner approval | MEDIUM / operational | OPEN |

## 11. Operational responsibilities

- **Dev lead/owner:** enforce C-001 writer coordination; approve C-006 backup relocation and C-007 retirement; approve any future cutover/rollback/reconciliation.
- **DB/security owner:** inventory/review C-005 PUBLIC EXECUTE; review C-004 audit boundary.
- **CP5 backend owner:** reconcile C-003 with approved CP5 roadmap.
- **Migration owner:** decide C-002 additional comparison if needed before retirement/destructive actions.

## 12. Final migration decision

**NEON DEVELOPMENT MIGRATION — OPERATIONALLY CLOSED WITH DOCUMENTED LIMITATIONS**

Rationale: data migration, cutover, and stabilization evidence are consistent and verified; Neon is authoritative for dev; local source/backups preserved; no critical inconsistency found. Limitations are documented and open.

## 13. Evidence references

- `docs/validation/NEON_GATE_3_FINAL_MIGRATION_READINESS_REPORT.md`
- `docs/validation/NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md`
- `docs/validation/NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md`
- `docs/validation/NEON_GATE_4B_CUTOVER_EXECUTION_REPORT.md`
- `docs/validation/NEON_POST_CUTOVER_STABILIZATION_REPORT.md`
- `docs/validation/NEON_MIGRATION_FOLLOW_UP_REGISTER.md`
- `docs/deployment/NEON_DATA_MIGRATION_PLAN.md`
- `docs/deployment/NEON_REMOTE_MIGRATION_RUNBOOK.md`
- `docs/deployment/NEON_TEAM_DEVELOPMENT_SETUP.md`

## 14. Exact files changed

- `docs/validation/NEON_MIGRATION_FOLLOW_UP_REGISTER.md` (created)
- `docs/validation/NEON_DEVELOPMENT_MIGRATION_CLOSURE_REPORT.md` (created)
- `docs/validation/CP5_POST_NEON_CONTINUATION_READINESS_REPORT.md` (created)
- `docs/validation/PHASE_4_PROGRESS.md` (updated - Neon closure/CP5 status alignment)
- `docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md` (updated - cross-reference note only)

No application code, DB schema/data, or app config changed by this closure task.
