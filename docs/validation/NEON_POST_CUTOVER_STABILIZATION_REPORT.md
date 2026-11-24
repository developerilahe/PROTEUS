# NEON Post-Cutover Stabilization Report

**Date:** 2026-11-24  
**Classification:** **B — STABILIZED WITH DOCUMENTED LIMITATIONS**  
**Scope:** Post-cutover verification and documentation only. No reimport, no cutover reversal, no local DB deletion, no production deployment, no CP5.4, no commit/push/reset/stash.

## 1. Authoritative database identity

- **Neon project:** `wandering-sun-72716466` (`proteus-development`)
- **Branch:** `br-icy-meadow-bg6zkn75` (`production`)
- **Endpoint:** `ep-floral-wildflower-bgjt7zkh`
- **Database:** `neondb`, PostgreSQL 18.7
- **Alembic:** `0008_cp53_quota_admission`
- **Runtime role:** `proteus_app` (NOBYPASSRLS)
- **Local source (preserved, non-authoritative):** `proteus-cp1-postgres` `127.0.0.1:55432/proteus_cp1_test`, PG16.16, Alembic 0005

## 2. Runtime configuration verification

| Check | Result |
|---|---|
| `PROTEUS_DATABASE_URL` targets approved Neon endpoint | Yes — `postgresql+asyncpg://proteus_app:***@ep-floral-wildflower-bgjt7zkh.c-9.eu-central-1.aws.neon.tech/neondb?sslmode=require` (masked) |
| Runtime role is `proteus_app` | Yes |
| `PROTEUS_DB_SSLMODE=verify-full` | Yes |
| Silent fallback to local PostgreSQL | No — `db/config.py` requires `PROTEUS_DATABASE_URL`; no local fallback configured in `.env` |
| Admin Neon credentials used by app | No — app DSN is proteus_app; migration/maint/operator URLs unset in `.env` |
| Secrets in tracked files | No — `.env` gitignored (`.gitignore:8:.env`); `git ls-files .env` empty |

## 3. Application smoke results

Temporary uvicorn (`127.0.0.1:18768`) started with normal `.env`/dotenv load, stopped cleanly after tests. No live AI provider calls, no emails, no destructive scans.

| Check | Result |
|---|---|
| FastAPI startup / `/docs` | 200 |
| Auth (`/api/auth/me`, temp session) | 200 |
| Org-scoped scan list (`/api/scans`, X-Organization-Id) | 200 |
| Scan status (`/api/scan/{id}/status`) | 200 |
| Scan results (`/api/scan/{id}/results`) | 200 |
| Membership enforcement (wrong org) | 404 |
| DB connection lifecycle | App started and served requests against Neon; clean shutdown |

Temp smoke session created for verification and deleted afterward.

## 4. Writer-separation evidence

| Check | Result |
|---|---|
| Local 55432 active sessions during smoke | 0 (`pg_stat_activity` on `proteus_cp1_test`, excluding self) |
| Local 55432 active sessions post-check | 0 |
| App runtime DSN | Neon proteus_app endpoint only (masked) |
| Local source modified/deleted | No |

**Limitation:** Single-workstation observation. No distributed lock or cross-developer/process guarantee. Do not claim distributed writer isolation; owner must ensure no other dev instances/scripts point at local 55432 or create conflicting Neon writers outside controlled process.

## 5. Backup verification

| Artifact | Exists | SHA-256 | Matches report | Size |
|---|---:|---|---:|---:|
| Gate 4A dump | Yes | `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46` | Yes (Gate 4A) | 156318 |
| Gate 4B dump | Yes | `4B192D8FF565477E4E1FDC77AE48C688A6A1DBB57D144022D08868AAE7045294` | Yes (Gate 4B) | 156318 |
| Gate 4B env backup | Yes | `E87C062A917977B3CB94F682FE756C7B7ECE43ED120E4A7E2B1F88B80FC15040` | N/A (recovery artifact) | 1690 |

- Recovery config: `.env` backup outside repo at `C:\Users\hm\AppData\Local\Temp\opencode\gate4b_env_backup.env`; Gate 4A/4B dumps outside repo. No files relocated/deleted.
- **Risk:** All backups/recovery env backup are in user temp directory (`C:\Users\hm\AppData\Local\Temp\opencode\...`). Temp storage is not durable/managed backup policy; files may be cleaned by OS/user tooling and are sensitive. Recommend owner-authorized move to a secure, access-controlled, non-temp backup location with retention policy; do not relocate without authorization.

## 6. Database security checks (read-only, Neon)

| Check | Result |
|---|---|
| `proteus_app` role | LOGIN, NOBYPASSRLS, NOSUPERUSER, NOCREATEROLE, NOCREATEDB |
| 0006 counter restrictions | `organization_usage_counters`/`user_usage_counters` UPDATE=false; `rate_limit_counters` no app access; `ai_plan_templates`/`ai_model_prices` no write; `ai_usage_recovery_audit` no app access |
| RLS + FORCE RLS | Enabled+forced on `ai_usage_events`, `ai_quota_audit_events`, `ai_idempotency_records`, `organization_ai_quotas`, `organization_usage_counters`, `user_usage_counters` |
| Tenant isolation | Smoke confirmed org-scoped reads and wrong-org 404; prior Gate 4B RLS checks confirmed no-GUC/non-member isolation |
| Unintended post-Gate 4B grants | None observed in checked CP5 tables |

## 7. Remaining operational risks / follow-ups

- **C-001 Writer isolation (procedural):** Verified by observed sessions/processes on single workstation only; no distributed lock. Ensure no other dev instances write to local 55432 or Neon outside controlled process.
- **C-002 Sync confidence:** Gate 4B final sync used counts + PK MD5 inventories, not full-row content hash. Sufficient for observed frozen source; consider full-row checksums for future high-stakes migrations.
- **C-003 Quota HTTP admin endpoint:** Absent; quota changes require controlled DB/admin path.
- **C-004 Quota audit boundary:** Owner/admin direct DB quota UPDATE bypasses API audit trail by design (not tenant-isolation defect).
- **C-005 Helper PUBLIC EXECUTE:** Some helper functions retain PUBLIC EXECUTE as previously observed; review/lock down where appropriate.
- **C-006 Sensitive temp storage:** Gate 4A/4B dumps and env backup in temp dir; sensitive and not durable. Requires owner-authorized secure relocation/retention policy.
- **C-007 Local 55432 retirement:** Local source remains preserved intentionally. Do not delete until explicit owner retirement approval after confidence window.

## 8. Exact files changed

- `docs/validation/NEON_POST_CUTOVER_STABILIZATION_REPORT.md` — created

No commit/push/reset/stash. Existing dirty/untracked worktree files preserved.

## 9. Recommended next development checkpoint

1. **Owner review/closure:** Review Gate 4A/4B/stabilization reports; if accepted, mark Neon migration workstream formally closed with documented limitations C-001–C-007.
2. **Backup hygiene (owner-authorized):** Move Gate 4A/4B dumps and recovery env backup from temp to secure, access-controlled backup storage; record new locations/checksums; then delete temp copies only with authorization.
3. **Normal dev workflow:** Use Neon as authoritative dev DB; keep local 55432 read-only/preserved until retirement decision. 
4. **Next feature checkpoint:** Resume CP5.4 / next planned work only after explicit owner authorization and fresh preflight, separate from migration closure.
