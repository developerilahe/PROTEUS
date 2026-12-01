# PROTEUS — CP4 Persistent Intelligence Implementation Report

**Date:** 2026-11-22
**Checkpoint:** CP4 — Persistent Intelligence & Tenant-Owned Data
**Approved design:** `docs/architecture/CP4_PERSISTENT_INTELLIGENCE_DESIGN.md`
**Baseline:** `main` @ `abc75a4` plus CP1–CP3 working tree. No commits, pushes, resets, stashes, or discarded work.
**Decision:** **CP4 — PASS WITH LIMITATIONS** (no core ownership, atomicity, or persistence failure).

---

## 1. Approved design reference

Implementation follows the approved design: hybrid JSONB persistence, 1:1 summaries, `X-Organization-Id` creation, scan-UUID reads with membership revalidation, exactly three SECURITY DEFINER maintenance functions, BackgroundTasks execution, queued rescheduling/interrupted failure recovery, deferred screenshot durability, separate URL inspections with 180-day retention, and preserved response contracts.

Post-implementation confirmation is recorded in design §18 (RLS FORCE scope, policy hardening, payload versions, EXECUTE restriction).

---

## 2. Initial architecture findings

- Scans lived in `scan_jobs: dict[UUID, ScanJob]`; progress/results were in memory and lost on restart.
- `POST /api/scan` scheduled `run_scan_job` through FastAPI BackgroundTasks with no claim, lease, or persistence.
- Status/results/exports/takedown/screenshot were unauthenticated and had no tenant boundary.
- URL inspections were evaluated and returned but never stored.
- Findings/clusters are deeply nested engine outputs; normalizing every field would risk semantic drift.
- CP3 already provided organizations, memberships, transaction-local context, and RLS helpers.
- Screenshots are split between the app-level and orchestrator BrowserService instances and only resolvable in-process.
- The orchestrator's private browser was never stopped at app shutdown (fixed in CP4 to prevent orphan processes).

---

## 3. Migration details

`0005_persistent_intelligence` (down_revision `0004_tenancy`):

- Creates `scans`, `scan_findings`, `scan_clusters`, `scan_summaries`, `url_inspections`.
- Creates indexes/constraints including composite `(scan_id, organization_id)` FKs, unique `(scan_id, position)`, unique `(scan_id, cluster_key)`, one summary per scan, status/pass/progress checks, and JSONB size checks.
- Enables RLS on all five tables; FORCE on findings/clusters/summaries.
- Creates `recover_interrupted_scans(text,int)`, `list_queued_scans(int)`, `cleanup_url_inspections(timestamptz,int)`; revokes PUBLIC EXECUTE and grants only the runtime login role.
- No CP2/CP3 table was altered.
- Downgrade drops functions first, then URL/summary/cluster/finding/scan tables. The full suite exercises downgrade-to-base and upgrade.

Verified:

```
alembic current  -> 0005_persistent_intelligence (head)
alembic check    -> No new upgrade operations detected.
```

---

## 4. Schema and relationships

| Table | Key design |
|---|---|
| `scans` | organization, creator, scan config, status/progress, failure code/message, worker/lease, timestamps; unique `(id, organization_id)` |
| `scan_findings` | `position`, indexed domain/tier/score/status, `payload_version`, exact finding JSONB; composite FK to scan; capped at 1 MiB |
| `scan_clusters` | `position`, `cluster_key` (SHA-256 canonical JSON), summary columns, exact cluster JSONB; composite FK; capped at 1 MiB |
| `scan_summaries` | 1:1 with scan; generated count, tier counts, impact, geo JSONB; payload version; capped 1 MiB each |
| `url_inspections` | org/creator, submitted URL, normalized host, status, summary risk fields, exact evaluation JSONB or sanitized failure; capped 1 MiB |

Ownership is enforced by composite FKs (findings/clusters/summaries cannot disagree with the parent scan's organization) plus RLS on `organization_id`.

---

## 5. JSONB payload versioning

- `payload_version smallint NOT NULL DEFAULT 1` on findings, clusters, summaries, and URL inspections.
- Writes always use `PAYLOAD_VERSION = 1` and validate the serialized payload with the exact Pydantic model before insert.
- Reads require version 1 and revalidate with `FindingSchema` / `ClusterSchema` / `UrlRiskEvaluation`. Unknown versions raise a sanitized `500` (“Stored scan results cannot be read”); data is never silently interpreted under a newer schema.
- Payloads are stored as the complete model dump, so every engine field is retained; future schema changes must ship a reader/migration rather than relying on best-effort parsing.
- Future versions: keep readers for older versions or migrate payloads in a controlled maintenance step; no reinterpretation on read.

---

## 6. Scan state machine

States: `queued`, `running`, `completed`, `failed`, `cancelled` (reserved).

Allowed: `queued→running`, `queued→cancelled`, `running→completed`, `running→failed`, `running→cancelled`. Terminal states are immutable.

- DB check constrains the vocabulary.
- Claims/progress/completion use conditional `UPDATE … WHERE status=… AND worker_id=…`.
- Progress cannot overwrite a terminal scan (tested).
- `cancelled` has no endpoint in CP4.

API mapping preserves the existing enum: queued→`pending`, running→`running`, completed→`complete`, failed/cancelled→`failed`.

---

## 7. Execution and job claiming

1. Authenticate + CSRF + Origin + `X-Organization-Id`; validate active membership and role owner/admin/member.
2. Insert `scans(status=queued)` and commit.
3. Schedule `run_scan_job(scan_id, organization_id, worker_id)` through BackgroundTasks.
4. The worker sets organization context and atomically claims:
   `UPDATE … WHERE id AND organization_id AND status='queued'` → `running`, worker, lease, started.
5. Zero rows means another task won or the scan is no longer queued; the task exits.
6. Progress updates are throttled (default 2 s + stage changes), extend the lease, and are conditional on running/worker.
7. Engine work is unchanged: generation, resolution/enrichment, analysis, sort, geo, clusters, optional inspection, final reassessment.
8. Results are persisted transactionally and the scan becomes completed.

Worker identity is the process boot UUID; leases default to 120 s. No distributed worker/queue is introduced or claimed. Single-process execution remains the deployment model.

---

## 8. Atomic persistence behavior

One transaction writes:

- all findings (ordered),
- all clusters,
- the scan summary,
- the conditional transition to `completed` with final counters.

If any insert/validation/completion check fails, the transaction rolls back; the scan stays `running` and is then marked failed through a separate sanitized transaction. A completed scan can never lack its results.

Verified by fault injection: duplicate clusters cause a unique violation; afterwards the scan is `running`, with zero findings and no summary. Tests also verify completion is conditional on worker ownership.

---

## 9. Recovery implementation

On startup (after DB/browser start):

- `recover_interrupted_scans(current_worker, 0)` marks running scans whose worker differs from the new boot (or whose lease expired) as `failed` with `failure_code='interrupted'` and a fixed message.
- `list_queued_scans(100)` returns queued scan ids/org ids; each is scheduled through normal `run_scan_job`.
- Completed scans are untouched. Interrupted scans are never marked completed and are **not** resumed.
- Recovery is idempotent: already-failed scans no longer match `running`.

Verified after a real backend restart: a completed 282-finding scan and its URL inspection remained readable; queued/interrupted behavior is covered by tests.

---

## 10. RLS policies and evidence

| Table | ENABLE | FORCE | Policies |
|---|---|---|---|
| `scans` | ✅ | ❌ (maintenance exception) | SELECT: context+member OR active-membership list; INSERT: context + creator + member; UPDATE: context + member (or worker with no user); no DELETE |
| `scan_findings` | ✅ | ✅ | all operations: context + member (or worker with no user) |
| `scan_clusters` | ✅ | ✅ | same |
| `scan_summaries` | ✅ | ✅ | same |
| `url_inspections` | ✅ | ❌ (maintenance exception) | all operations: context + member (or worker with no user) |

Live catalog evidence:

```
scan_clusters       owner=proteus_cp1_owner rls=true force=true
scan_findings       owner=proteus_cp1_owner rls=true force=true
scan_summaries      owner=proteus_cp1_owner rls=true force=true
scans               owner=proteus_cp1_owner rls=true force=false
url_inspections     owner=proteus_cp1_owner rls=true force=false
app dml=true app create=false app super=false app bypass=false
```

RLS tests (real app role) confirm:

- No user/org context → zero rows in all five tables.
- User A sees only A's scans; guessed B scan is invisible.
- A with B's organization context cannot read B's scans/children/inspections.
- Worker-style context sees only the explicitly selected organization.
- Cross-tenant update/delete row counts are zero; cross-tenant child insert fails.
- App role cannot disable RLS; app role has no CREATE/BYPASSRLS.
- Tenant context survives neither rollback nor commit on a reused pooled connection (CP3 mechanism reused; CP4 tables tested through the app role).

The FORCE exceptions are the same pattern as CP3 memberships: the three narrow definer functions run as the migration owner; all application traffic uses the non-owner app role.

---

## 11. SECURITY DEFINER function security review

| Function | Owner | Safety controls | Data returned |
|---|---|---|---|
| `recover_interrupted_scans(text,int)` | migration owner | fixed `search_path=pg_catalog,public`; validates grace 0–86400; no dynamic SQL; only `running→failed` with fixed code/message; PUBLIC EXECUTE revoked | row count |
| `list_queued_scans(int)` | migration owner | fixed search path; limit 1–100; selects only id/organization id; revokes PUBLIC | ids only |
| `cleanup_url_inspections(timestamptz,int)` | migration owner | fixed search path; cutoff required and must not be in the future; batch 1–1000; bounded delete; returns count; revokes PUBLIC | deleted count |

ACL evidence:

```
cleanup_url_inspections  secdef=true owner=proteus_cp1_owner
  config=search_path=pg_catalog, public
  acl=owner=X/owner,proteus_cp1_app=X/owner
```

None can read result payloads, accept caller SQL, or bypass RLS for the app role. No generic organization-context bypass function exists.

---

## 12. URL inspection persistence and retention

- `POST /api/inspect-url` requires session + CSRF + Origin + `X-Organization-Id`; role owner/admin/member. Per-IP limiter retained plus a per-user limiter.
- The request-scoped transaction is rolled back before external evaluation; no DB transaction is held across network I/O.
- Success stores the exact `UrlRiskEvaluation` (provenance and unavailable states included) and returns the same body plus additive `inspection_id`.
- `UrlRiskError` stores a `failed` row with `failure_code='evaluation_error'` and a fixed message, then returns the original `422`. Oversized results store `payload_too_large` and return `422`.
- History endpoints require `X-Organization-Id` and active membership; detail is tenant-scoped with uniform `404`.
- Default retention: **180 days** (`PROTEUS_URL_INSPECTION_RETENTION_DAYS`), max payload 1 MiB, cleanup batch 500, interval 3600 s. Cleanup runs at startup and opportunistically after creation via the bounded definer function.
- Cleanup logs only count/date, never URLs. Scan data is not auto-deleted.

Tests cover persistence, history/detail isolation, failed persistence, payload limit, provenance-bearing retrieval, and retention deletion.

---

## 13. Screenshot lifecycle limitations

- Screenshot durability is **not implemented** (approved deferral). PNG files and reference→path maps remain process-local.
- `GET /api/screenshot/{scan_id}/{ref}` now requires authentication and scan membership and only accepts references belonging to that scan's persisted findings.
- After a backend restart, previously issued references return `404`; files may remain orphaned on disk.
- Scan and URL inspection screenshots still use different BrowserService instances; URL screenshots are not retrievable through the API.
- No screenshot durability claim is made. A follow-up checkpoint must add metadata, ownership, storage limits, authorized retrieval, retention, and orphan reconciliation.

---

## 14. API and frontend changes

### Changed endpoints (response success shapes preserved)

| Endpoint | Change |
|---|---|
| `POST /api/scan` | session + CSRF + Origin + `X-Organization-Id`; member+; persists queued scan; same `ScanResponse` |
| `GET /api/scan/{id}/status` | session + scan membership; persisted progress; sanitized failure |
| `GET /api/scan/{id}/results` | session + membership; rebuilt from JSONB; `409` until completed |
| `GET /api/export/csv`, `/json`, `/misp`, `/takedown` | session + scan membership; same bodies/formats |
| `GET /api/screenshot/...` | session + membership; live-process only |
| `POST /api/inspect-url` | session + CSRF + Origin + `X-Organization-Id`; member+; persists; additive `inspection_id` |

New: `GET /api/scans` (paginated summaries), `GET /api/url-inspections` (paginated), `GET /api/url-inspections/{id}`.

Errors: uniform `404` for missing/non-member scans; `403` role; `400` missing/invalid org header; `409` incomplete results; sanitized `500` for unreadable stored payloads.

### Frontend

- Scan launch and URL evaluation require sign-in + active organization; body uses the active org via headers and CSRF.
- Scan POST, polling, takedown fetch include organization/CSRF context.
- Launch view loads recent persisted scans (`/api/scans`) and links to `/scan/{id}`.
- Organization selector is available in the workspace header too; switching navigates out of a scan and clears scan state (“Data from the previous organization must not remain visible”).
- Refresh/deep links restore persisted status/results; failed scans show the sanitized `error`.
- URL evaluator lists recent saved inspections.
- No unrelated UI redesign; dossier/map/export/AI surfaces unchanged.

Live Firefox verification: after a backend restart, `/scan/{id}` loaded 282 persisted findings; recent history was visible; switching organizations navigated to `/` and removed the 282 data.

---

## 15. Performance and indexing

| Query | Index/strategy |
|---|---|
| Scan history | `(organization_id, created_at)` + `limit/offset`, summaries only |
| Status poll | PK |
| Results | summary PK + findings `(scan_id, position)` + clusters `(scan_id, position)`; no N+1 |
| Exports | findings by scan/position |
| Recovery/claim | `(status)` + conditional PK update |
| URL history | `(organization_id, created_at)` |
| URL retention | `(created_at)` + bounded delete |
| Creator queries | `created_by_user_id` |

Payloads capped at 1 MiB; progress writes throttled; result persistence is one bounded transaction after engine work; no transaction is held across DNS/HTTP/browser operations.

---

## 16. Test commands and actual results

```
python -m pytest -q
# 477 passed, 1 skipped, 2 warnings, 8 subtests passed
```

CP4-specific:

- `tests/test_persistence.py` — **10 passed**: scan persist/restart, JSONB fidelity, summary, payload version rejection, atomic rollback, claim/terminal immutability, recovery, history, viewer role, revoked membership, URL persistence/isolation/retention/failure, size limit.
- `tests/test_persistence_rls.py` — **5 passed**: missing context, user/org scoping, wrong context, FORCE/privileges, cross-tenant writes/deletes.

```
npm run lint   # tsc --noEmit clean
npm test       # 33 passed
npm run build  # success (pre-existing chunk-size warning)

alembic current  # 0005_persistent_intelligence (head)
alembic check    # No new upgrade operations detected.
```

Live checks:

| Check | Result |
|---|---|
| Create user + personal workspace | 201/200 |
| Offline scan (microsoft) | complete, 282 findings, persisted |
| Results/history before restart | 200 |
| Backend restart | completed scan remained complete |
| Results/history/inspection after restart | 282 findings; history 1; inspection completed |
| URL inspection (example.com) | `inspection_id`, risk 28, history 1 |
| CSV after restart | 200, 151,882 bytes |
| Firefox UI after restart | dashboard loaded persisted 282 findings |
| Organization switch in workspace | navigated to `/`; no previous data |
| Screenshot references after restart | not durable (documented) |
| AI without key | 503 (unchanged) |

Warnings are unclosed Playwright pipe transports in the existing browser tests; no test failed due to them.

---

## 17. Known limitations

1. **Single-process execution.** No distributed queue/workers. DB claiming prevents duplicate execution; queued recovery and interrupted failure are implemented.
2. **No resume.** Interrupted running scans fail; users start a new scan.
3. **Screenshots are not durable**; retrieval depends on the live process; orphan files/retention deferred.
4. **No scan retention/deletion/cancellation** endpoint; `cancelled` is reserved.
5. **No idempotency keys**; duplicate POSTs create separate scans (frontend disables while launching).
6. **Payload version 1 only**; unknown versions produce a sanitized error rather than automatic migration.
7. **FORCE exceptions:** `scans` and `url_inspections` are ENABLEd but not FORCEd so maintenance definers can operate as owner; the app role remains fully subject.
8. **Worker transactions carry no user context**; RLS allows the selected organization while a user context is absent. Application requests always carry a user context.
9. **No DB transaction is held across external work**, so progress is best-effort during execution; final results are atomic.
10. **Rate limits remain process-local** (scan creation, URL evaluation).
11. **No AI usage/conversation persistence, quotas, or billing** (explicit scope).
12. **URL retention cleanup is owner-run via a narrow definer**, not a scheduler; it is startup/opportunistic.
13. **Oversized payloads fail explicitly** rather than being truncated.
14. **Legacy test harness:** pre-CP4 scan tests use an authenticated shared client; no production bypass was added.

No unresolved core tenant-isolation, atomicity, or persistence defect is known.

---

## 18. CP5 requirements

- Replace process-local rate limiting with shared infrastructure; define multi-worker execution only with explicit approval.
- Screenshot durability: metadata table, ownership, quotas, authorized retrieval, retention, orphan reconciliation.
- Scan retention/deletion/cancellation and optional idempotency keys with DB uniqueness.
- AI usage/quota/conversation persistence, with the same RLS/tenant pattern (explicitly out of CP4).
- Optional result pagination/lazy loading if finding volumes grow; larger-object payload strategy if 1 MiB caps bind.
- Production mailer, audit trail for administrative/retention actions, and observability/metrics for scan recovery, failures, and cleanup.
- Consider extending payload-version migration tooling and a maintenance scheduler.

---

## Modified files

### Backend

| File | Change |
|---|---|
| `db/models.py` | `Scan`, `ScanFinding`, `ScanCluster`, `ScanSummary`, `UrlInspection` |
| `migrations/versions/0005_persistent_intelligence.py` | CP4 schema, RLS, maintenance functions |
| `persistence/__init__.py` | package marker |
| `persistence/config.py` | lease/retention/payload configuration |
| `persistence/service.py` | create/claim/progress/persist/read/recover/cleanup |
| `persistence/deps.py` | header tenant context + scan membership context |
| `persistence/routes.py` | scan/URL history endpoints |
| `app.py` | persistent scan lifecycle, authenticated scan/export/URL routes, startup recovery, task tracking |
| `core/schemas.py` | history/detail DTOs + additive `inspection_id` |
| `core/inspection/orchestrator.py` | `stop()` for browser lifecycle clean-up |
| `tests/conftest.py` | authenticated PostgreSQL harness for legacy scan tests |
| `tests/test_persistence.py` | 10 persistence/execution/URL tests |
| `tests/test_persistence_rls.py` | 5 RLS/role tests |
| `tests/test_screenshot_api.py` | persisted-scan screenshot tests |
| `tests/test_stage4_remediation.py` | no net change (temporary debug removed) |

### Frontend

| File | Change |
|---|---|
| `src/components/ProteusWorkbench.tsx` | org/CSRF headers, auth gating, history, org-switch reset |
| `src/components/UrlRiskEvaluator.tsx` | org/CSRF headers, auth gate, recent inspections |
| `src/app/pages/ScanPage.tsx` | leaves workspace on organization switch |
| `src/app/layouts/SiteHeader.tsx` | workspace organization selector + link |
| `src/components/SiteStickyHeader.tsx` | uses shared selector component |
| `src/app/organizations/OrganizationSwitcher.tsx` | shared selector |
| `src/proteus/workbench.css` | history/notice styles |
| `package.json` | CP4 frontend test |
| `tests/persistence.test.mjs` | CP4 frontend contract tests |
| `tests/proxy-live.test.mjs` | updated for authenticated scan proxy behavior |

### Documentation

- `docs/architecture/CP4_PERSISTENT_INTELLIGENCE_DESIGN.md` (implementation note)
- `docs/validation/CP4_PERSISTENT_INTELLIGENCE_IMPLEMENTATION_REPORT.md` (this report)
- `docs/architecture/PROTEUS_CURRENT_ARCHITECTURE.md`
- `docs/architecture/STAGE_2_API_SPECIFICATION.md`

No commits, pushes, resets, stashes, or discarded work.

---

## Acceptance criteria — pass/fail

| # | Requirement | Result |
|---|---|---|
| 1 | Approved entities persist in PostgreSQL | **PASS** |
| 2 | Findings/clusters preserve exact engine output | **PASS** (JSONB + model revalidation) |
| 3 | JSONB payload versions explicit | **PASS** |
| 4 | Scan ownership enforced | **PASS** |
| 5 | RLS protects every tenant-owned CP4 table | **PASS** (ENABLE all; FORCE findings/clusters/summaries; documented scans/URL exceptions) |
| 6 | SECURITY DEFINER functions pass security review | **PASS** |
| 7 | Job claiming prevents duplicate execution | **PASS** |
| 8 | Recovery follows the approved model | **PASS** (queued rescheduled; interrupted failed) |
| 9 | Results and completion commit atomically | **PASS** |
| 10 | URL inspections persist separately | **PASS** |
| 11 | Retention bounded and tested | **PASS** |
| 12 | All customer-data routes enforce authorization | **PASS** (scan/export/screenshot/URL) |
| 13 | Exports cannot bypass tenant isolation | **PASS** |
| 14 | Frontend refresh and org switching work | **PASS** |
| 15 | Screenshot limitations accurately documented | **PASS** (durability deferred) |
| 16 | Stage 4/5 intelligence behaviour unchanged | **PASS** (existing suites) |
| 17 | Full backend/frontend regression suites pass | **PASS** |

---

## Final decision

**CP4 — PASS WITH LIMITATIONS.**

All approved persistence entities and ownership boundaries are implemented and verified against PostgreSQL with the real application role. Results and completion commit atomically; duplicate execution is prevented; restart recovery follows the approved model; URL inspections persist separately with bounded retention; existing intelligence semantics and response contracts are preserved. The documented limitations (screenshots, single-process execution, scan retention/cancellation, idempotency, AI persistence) are explicit scope boundaries, not failures of the CP4 acceptance criteria.

## Scope compliance

No CP5 work started. No AI usage/billing/quota work, subscription, distributed queue, Redis/Celery, screenshot persistence, new identity/authorization model, scanner replacement, scoring/provenance/clustering changes, SSRF weakening, or commits/pushes/resets/stashes were introduced.
