# PROTEUS — Stage 2: Identity & Persistence Architecture

**Date:** 2026-11-22
**Status:** Design + partial implementation. Sections 1-19 remain the target architecture; **§20 records what was implemented on 2026-11-22, §21 reconciles §20 with a second source inspection, and §22 records CP2 (identity) implementation and supersedes the “identity deferred” statements in §20 where they conflict.** Three feature endpoints (URL risk, AI explanation, AI assistant) and their frontend surfaces were built out of checkpoint order; organizations, tenancy, and business-data persistence remain deferred.
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `abc75a4` (`0 0` vs `origin/main`)
**Working tree at time of writing:** Stage 1 frontend changes are present but **uncommitted** (modified: `frontend/src/App.tsx`, `frontend/src/components/ProteusWorkbench.tsx`, `frontend/src/index.css`, `frontend/src/main.tsx`, `frontend/src/proteus/scenario-data.js`; new: `frontend/src/app/`, `frontend/src/styles/`, `docs/architecture/`).
**Method:** Direct inspection of `app.py`, `core/*`, `core/**/*.py`, `requirements.txt`, the frontend source and tests, `docs/validation/*`, and `docs/architecture/FRONTEND_PRODUCT_AUDIT.md`. Claims about current behaviour cite file and line.

> **Evidence discipline.** This document distinguishes three things: (a) what the source demonstrably does, (b) what is proposed, and (c) what is uncertain and therefore flagged in §19. It does not assume Stage 1 behaves better than the source shows.
>
> **Implementation note.** This report was originally written as design-only. Since then a deliberately scoped slice was implemented (URL risk evaluation and Gemini-backed AI endpoints, plus the merged frontend). §20 is the authoritative current-status record; read it before treating any statement in §1–§19 as already built.

---

## 1. Executive summary

### 1.1 The problem in one paragraph

PROTEUS today is a single-process FastAPI application whose entire scan state lives in a module-level dictionary (`scan_jobs: dict[UUID, ScanJob] = {}`, `app.py:131`) with an explicit in-code warning that it is an MVP store that must not run with multiple workers (`app.py:133-135`). There is no user, session, organization, or ownership concept anywhere in the backend; every one of the nine HTTP routes is unauthenticated. The deployment-security review already states the consequence plainly: *"Knowing a scan/reference pair is not identity-based authorization"* (`docs/validation/DEPLOYMENT_SECURITY_REQUIREMENTS.md:11`). Persistence and identity are therefore not feature work — they are the prerequisite for every remaining stage, and the fix for an existing correctness and authorization gap.

### 1.2 What Stage 2 delivers

1. **PostgreSQL persistence** for users, tenancy, and the complete scan lifecycle, replacing `scan_jobs` without changing the intelligence engine.
2. **First-party authentication** in FastAPI (Argon2id passwords, opaque server-side sessions, CSRF protection, throttling) behind an SSO-ready `IdentityProvider` seam.
3. **Organization-scoped authorization** with four roles, one tenant boundary, uniform cross-tenant 404s, and PostgreSQL Row-Level Security as defence in depth.
4. **Scan durability**: `scan_id` remains the primary key, so `/scan/{id}` deep links survive refresh, restart, and multi-worker deployment.
5. **Compatibility preservation** for the existing nine endpoints, the four export formats, the provenance model, and the Stage 4/5 guarantees.

### 1.3 What Stage 2 explicitly does not deliver

Continuous monitoring, alerting, notification delivery, billing, API keys, SSO, MFA, scheduled reports, a normalized cross-scan evidence warehouse, and a durable job queue. Each is evaluated in §4.9 and deferred with a stated trigger.

### 1.4 Headline decisions (full rationale in the cited sections)

| # | Decision | Section |
|---|---|---|
| D-S2-1 | PostgreSQL 16 as the single database, in development and production. SQLite rejected for production (no RLS, weaker concurrency), accepted only as an optional developer convenience if RLS tests are skipped — not recommended. | §3.1 |
| D-S2-2 | **One tenant boundary: `organization_id`.** Every user gets a personal organization of `kind='personal'` at registration. There is no separate "individual account" authorization path. | §6, §11 |
| D-S2-3 | One identity type. Personal and business usage differ only by which organization the session is scoped to. | §6.1 |
| D-S2-4 | Relational columns for anything filtered, sorted, joined, or authorized; JSONB for nested, display-only, schema-volatile payloads. Findings are rows; geo points are JSONB on the scan. | §3.2, §12.3 |
| D-S2-5 | First-party authentication for MVP, with a provider-neutral identity seam for later OIDC/SSO. Opaque session cookies, not JWTs in browser storage. | §8 |
| D-S2-6 | Invite-only onboarding for the first release; self-service registration is a configuration flag that defaults to **off**. | §8.8 |
| D-S2-7 | Email is abstracted behind a `Mailer` interface. Development uses a log mailer; production must configure SMTP before external users. Reset/invite tokens are always hashed at rest. | §8.5, §15.6 |
| D-S2-8 | Every scan output is persisted **verbatim as produced**; the storage layer never recomputes scores, confidence, impact, clusters, or provenance. `engine_version` is recorded for traceability. | §12.9 |
| D-S2-9 | RLS enabled **and forced** on tenant tables, with the application connecting as a non-owner role. | §11.3 |
| D-S2-10 | Existing route paths and response shapes are preserved. Authentication is added, not redesigned. New list/delete operations use `/api/scans`. | §13 |
| D-S2-11 | Exports and takedown reports are **regenerated on demand** from stored findings; no export blobs are stored in MVP. | §12.3, §4.8 |
| D-S2-12 | A process restart marks orphaned `pending`/`running` scans as `failed` with an explicit message. No pretence of resumability until a durable queue exists. | §12.6 |

### 1.5 Estimated size

| Area | New/changed Python | New frontend | Migrations |
|---|---|---|---|
| DB foundation | ~600 lines + config | — | 1 (schema + RLS) |
| Identity | ~900 lines | ~700 lines (checkpoint 6) | 1 |
| Tenancy/authorization | ~700 lines | ~300 lines | 1 |
| Scan persistence | ~800 lines refactor | ~200 lines (restore path) | 1 |
| Hardening | ~300 lines | minimal | 0–1 |

Complexity is **high** overall, dominated by authorization correctness and by not breaking 212 existing backend tests (`tests/*.py`, 19 files).

---

## 2. Existing architecture assessment

### 2.1 Runtime and process model (verified)

| Property | Current reality | Evidence |
|---|---|---|
| Framework | FastAPI, one app object | `app.py:61` |
| ASGI server | Granian (`--interface asgi --workers 1`), per Stage 5 operations | Stage 5 report; `app.py` has no server config |
| Job execution | `BackgroundTasks.add_task(run_scan_job, scan_id)` — in-process, after the response | `app.py:551-561` |
| Job store | module dict `scan_jobs`, lost on restart, not shared across workers | `app.py:131-135` |
| Lifespan | starts a Playwright browser service and a second inspection orchestrator | `app.py:79-105` |
| State sharing | none; no Redis, no queue, no DB | `requirements.txt:1-6` |
| Concurrency control | none on scan creation | `app.py:551-561` |
| Static UI | legacy dashboard served at `/` from `static/` | `app.py:755-757` |
| Duplicate mount | `/static` mounted twice | `app.py:65`, `app.py:752` |

The Stage 5 responsiveness fix already moved blocking DNS work to `asyncio.to_thread` (`app.py:336-338`) and bounded live lookups (`core/resolver.py:34-35`, `LIVE_SCAN_BUDGET = 12.0`, `LIVE_DOMAIN_BUDGET = 3.0`; caps at `core/resolver.py:149-150`). Those guarantees must survive persistence unchanged: persistence adds writes, not latency in the intelligence path.

### 2.2 What a scan produces (authoritative list)

`_run_scan_job` (`app.py:308-533`) produces a `ScanResults` (`core/schemas.py:168-180`) containing:

| Group | Fields |
|---|---|
| Scan identity/config | `scan_id`, `brand`, `scan_pass`, `online_enrich`, `inspect_websites`, `generated`, `completed_at` |
| Aggregates | `tiers` (dict of tier→count), `impact` (`ImpactSchema`, `core/schemas.py:275-281`) |
| Per finding (`FindingSchema`, `core/schemas.py:112-138`) | `brand`, `candidate` (`CandidateSchema`, lines 62-71), `facts` (`DnsFactsSchema`, lines 74-109), `signals[]` (lines 54-59), `tier`, `score`, `similarity_pct`, `mutation_type`, `status`, `osint`, `osint_matrix`, `timeline`, `dna`, `drift`, `drift_data`, `inspection` (`InspectionResultSchema`, lines 225-239), `confidence_score`, `confidence_level`, `confidence_factors`, `confidence_missing`, `business_impact`, `signal_total`, `score_capped`, `initial_score`, `initial_tier`, `initial_signals` |
| Map | `geo[]` (`GeoPointSchema`, lines 242-249) |
| Clusters | `clusters[]` (`ClusterSchema`, lines 252-272) — 18 fields including nested `members`, `evidence`, `edges`, `cores`, `bridges`, `cohesion`, `pivot` |
| Transient progress | `status`, `progress_pct`, `current_step`, `domains_total`, `domains_processed`, `findings_so_far`, `started_at`, `updated_at`, `error` (module `ScanJob`, `app.py:115-128`; DTO `ScanProgress`, `core/schemas.py:155-165`) |

### 2.3 What is stored, retrieved, and discarded today

| Stage | Mechanism | Consequence |
|---|---|---|
| Created | `scan_jobs[scan_id] = ScanJob(...)` | Process memory only |
| Progress | mutated in place every candidate (`app.py:329-332`) | Lost on restart |
| Results | attached to `job.results` (`app.py:514-527`) | Lost on restart |
| Retrieved | dict lookup (`app.py:566`, `585`) | Only in the worker that ran it |
| Exported | recomputed from `job.results.findings` (`app.py:595-618`) | Lost with the job |
| Deleted | only by process death | No user-facing delete, no retention |
| History | none | No list endpoint, no cross-scan inventory |

### 2.4 Authentication and authorization today (verified)

A repository-wide search for `Depends`, `CORS`, `CORSMiddleware`, `jwt`, `oauth`, `cookie`, `password` (outside inspection form classification) and `rate limit` returns **no authentication, session, CORS, or throttling code**. The only authorization predicate in the codebase is the screenshot allowlist (`app.py:691-749`), which:

- verifies the reference belongs to the requested scan,
- distinguishes "belongs to another scan" (403) from "does not exist" (404),
- re-validates the resolved filesystem path is inside the screenshot directory (`app.py:738-743`).

That is the correct *shape* for object-level checks, but it is not identity-based. It cannot distinguish two users who both know a scan id.

### 2.5 API surface that must remain compatible

| # | Route | Response model / return |
|---|---|---|
| 1 | `POST /api/scan` | `ScanResponse` (`core/schemas.py:149-152`) |
| 2 | `GET /api/scan/{scan_id}/status` | `ScanProgress` |
| 3 | `GET /api/scan/{scan_id}/results` | `ScanResults` |
| 4 | `GET /api/export/csv?scan_id=` | `text/csv` |
| 5 | `GET /api/export/json?scan_id=` | `application/json` |
| 6 | `GET /api/export/misp/{domain}?scan_id=` | MISP JSON |
| 7 | `GET /api/takedown/{domain}?channel=&scan_id=` | report JSON |
| 8 | `GET /api/screenshot/{scan_id}/{reference_id}` | PNG |
| 9 | `GET /` | legacy static HTML |

`core/exporters.py` exposes deterministic generators operating on findings (`export_csv` line 82, `export_json` line 91, `generate_takedown_report` line 236, `generate_misp_event` line 296). Nothing in the current system stores an export; all four are recomputed per request.

### 2.6 Stage 1 frontend state (verified in the working tree, not assumed)

Present and working in source:

| Capability | Evidence |
|---|---|
| Route table with real 404, `/scan/{id}`, `/demo`→`/how-it-works`, `/dashboard` redirect | `frontend/src/App.tsx:31-64`, `frontend/src/app/router.tsx:76-104` |
| Global error boundary with recovery UI and dev-only diagnostics | `frontend/src/app/ErrorBoundary.tsx`; `App.tsx:70` |
| Public/app layouts, shared header, skip link | `frontend/src/app/layouts/*` |
| Document titles and scroll restoration hooks | `router.tsx:184-204` |
| Session-storage helpers for last scan id, launch prefs, per-scan context | `frontend/src/app/scanContext.ts:49-102` |
| Design tokens, reset, shell CSS; Tailwind CSS import removed | `frontend/src/styles/*`, `frontend/src/index.css` |
| `initialScanId` prop accepted by the workbench | `ProteusWorkbench.tsx:47,55` |

Verified gaps that Stage 2 must not assume away:

| # | Gap | Evidence |
|---|---|---|
| F-1 | **`/scan/{id}` does not restore a scan.** `initialScanId` only assigns `currentScanId`; `hasStartedScan` stays `false` and no status/results fetch occurs, so a refresh renders the launch form with an id set but no data. | `ProteusWorkbench.tsx:57,73,221-224` |
| F-2 | **View/filter state is not in the URL.** `useQueryParam` is exported but has **zero consumers**; `activeView`, `activeFilter`, `dossierTab`, `mapTab` remain local `useState`. | `router.tsx:152`; `ProteusWorkbench.tsx:63-68` |
| F-3 | **Context persistence is unwired.** Only `getLastScanId` is imported (dashboard redirect); `setLastScanId`, `loadScanContext`, `saveScanContext`, `loadLaunchPrefs`, `saveLaunchPrefs` have no callers. `/dashboard` therefore always redirects to `/` in practice. | `App.tsx:20`; `scanContext.ts:49-102` |
| F-4 | **19 inline styles remain** (18 in `ProteusWorkbench.tsx`, 1 in `ProteusBriefing3D.tsx`), mostly colour/spacing/type, e.g. `ProteusWorkbench.tsx:637,736,943,1005,1016,1163`. | source scan |
| F-5 | **Dead CSS.** `frontend/src/styles/inline-tokens.css` is imported but has one consumer (`className="width-100"`). | `index.css:10`; `ProteusWorkbench.tsx:608` |
| F-6 | **Tailwind is half-removed.** `index.css` no longer imports it, but `tailwindcss` and `@tailwindcss/vite` remain in `package.json`, and `vite.config.ts:1,16` still registers the plugin. | verified |
| F-7 | No Stage 1 validation report exists under `docs/validation/`. | directory listing |

**Implication:** Stage 2's backend design does not depend on F-1–F-7, but **checkpoint 6 cannot be called complete** until F-1 (restore), F-2 (URL state), and F-3 (context wiring) are finished, because those are exactly the behaviours that make persisted scans usable. They are listed as checkpoint 6 prerequisites.

### 2.7 Test surface that constrains the migration

| Fact | Evidence | Consequence |
|---|---|---|
| 212 test functions across 19 backend files | `tests/*.py` | The persistence change must not break intelligence tests |
| Several API tests use `TestClient(app)` with no auth | `tests/test_api.py:9,30`; `tests/test_inspection_pipeline.py:208` | Adding auth requires a shared authenticated fixture |
| Screenshot tests **mutate `scan_jobs` directly** | `tests/test_screenshot_api.py:84` | Must be re-pointed at a repository fixture |
| A test asserts screenshot reference loss after restart | `tests/test_screenshot_api.py:143` | Semantics change once persistence exists; test must be rewritten deliberately |
| Frontend contract tests scan `src/` for forbidden vocabulary, including the whole word `enrichment` | `frontend/tests/contract.test.mjs:438-444` | New source files must avoid that token |
| Frontend integration probe assumes unauthenticated `/api` | `frontend/tests/dev-integration.mjs:13-20` | Must log in after auth enforcement |

### 2.8 Constraints inherited from earlier stages

| Constraint | Source |
|---|---|
| FastAPI remains the only backend; no Node/Express | `frontend/README.md:28` |
| No FastAPI production static serving or `/legacy` switch without authorization | `frontend/README.md:32-34` |
| Provenance distinctions (fixture / live / stale / unknown / synthetic) are non-negotiable | `core/intel.py:26-121`; `frontend/src/lib/presentation.ts`; audit §3.3 |
| Live lookups stay bounded (12 s scan / 3 s domain) | `core/resolver.py:34-35` |
| Browser inspection is a documented security risk requiring deployment controls | `docs/validation/DEPLOYMENT_SECURITY_REQUIREMENTS.md:9-26` |
| `PROTEUS_API_TARGET` is server-side only; never `VITE_*` | `vite.config.ts:5-12` |

---

## 3. Recommended database architecture

### 3.1 Why PostgreSQL

| Criterion | PostgreSQL | SQLite | MySQL | Document store |
|---|---|---|---|---|
| Relational integrity for tenancy | Strong FKs, deferrable constraints, partial/expression indexes | FKs need `PRAGMA foreign_keys`, limited ALTER | Good | No FKs; enforcement in app |
| Row-Level Security (defence in depth) | Native policies, `FORCE ROW LEVEL SECURITY` | None | None (views only) | — |
| Structured + nested data | JSONB with indexing (`GIN`, expression) | JSON1, no GIN | JSON, weaker indexes | Native, but no relational guarantees |
| Concurrency | MVCC; concurrent readers during long writes | Single writer | Good | Varies |
| Operational maturity | Managed offerings everywhere; `pg_dump`, PITR | File-based | Good | Varies |
| Async Python driver | `asyncpg` mature, SQLAlchemy 2.0 async support | `aiosqlite` | `aiomysql` | Varies |
| Fit with existing code | scan UUIDs, ordered findings, nested JSONB fit exactly | Would force dialect divergence and skip RLS tests | No advantage over PG | Would lose referential tenancy |

**Decision:** PostgreSQL 16+ everywhere. SQLite is rejected for production; accepting it in development would mean RLS and partial-index tests never run in the environment developers use, which is precisely where tenant-isolation bugs need to surface. A local PostgreSQL container or service is a single dependency, not a complicated stack.

JSONB is not a substitute for schema: it is used only where the payload is (a) written and read whole, (b) never filtered on in SQL, and (c) allowed to evolve with the intelligence engine (e.g. `inspection`, `osint_matrix`, `cohesion`). Everything an authorization check, list query, filter, sort, or cross-scan analytics needs is a typed column.

### 3.2 Modeling principles

1. **Tenant column on every tenant-owned row.** `organization_id` is denormalized onto `scan_findings` and `scan_clusters` even though it is derivable through `scans`, because RLS predicates and query pruning need it locally.
2. **One authorization predicate.** There is no `user_id`-owned resource path. Personal data is owned by a personal organization. This removes a class of "which branch am I in?" bugs.
3. **Immutable results.** Once `scans.status='complete'`, findings and clusters are not updated. Re-scans create new scan rows. This preserves reproducibility and makes `engine_version` meaningful.
4. **Preserve identifiers.** `scans.id` is the existing `scan_id` UUID (`core/schemas.py:301-302`), so URLs, exports, and screenshot references keep working.
5. **Derive, don't duplicate.** Tier counts and export files are computed, not stored. Stored duplicates drift.
6. **JSONB is a last resort with a written justification**, one per column (see §12.3).
7. **Soft delete for user-visible objects, hard delete for secrets.** Scans are soft-deleted; sessions, reset tokens, and invitation tokens are revoked/purged.
8. **All timestamps `timestamptz`**, UTC, server-defaulted.

### 3.3 Schema map: MVP vs deferred

| Layer | MVP (Stage 2) | Deferred (with trigger) |
|---|---|---|
| Identity | `users`, `user_credentials`, `sessions`, `password_reset_tokens` | `user_mfa_methods` (MFA launch), `oidc_identities` (SSO launch) |
| Tenancy | `organizations`, `organization_memberships`, `organization_invitations` | `organization_settings` (until more than a handful of keys), `sso_configurations` |
| Scan | `scans`, `scan_findings`, `scan_clusters` (`scans.geo` JSONB) | `finding_evidence` (first cross-scan evidence query), `domains` (inventory/monitoring), `reports` (saved/scheduled artifacts) |
| Operations | `security_events` | `audit_logs` (compliance export), `rate_limits` (multi-worker throttling) |
| Commercial | — | `subscriptions`, `usage_counters`, `api_keys`, `alerts`, `notification_preferences`, `monitored_domains` |

The deferred list is not a backlog promise. Each entry names the trigger that would justify creating it, and §4.9 explains why creating it now would be unused structure.

---

## 4. Entity definitions

Conventions for every table: `id uuid PRIMARY KEY DEFAULT gen_random_uuid()`, `created_at timestamptz NOT NULL DEFAULT now()`, `updated_at timestamptz NOT NULL DEFAULT now()` unless stated. `gen_random_uuid()` is built into PostgreSQL 13+. Passwords and tokens are never stored in plaintext.

### 4.1 `users`

**Purpose:** the single identity record for every person, individual or business.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | referenced everywhere |
| `email` | citext NOT NULL | `citext` extension (one-line migration); case-insensitive uniqueness without lowercasing at call sites |
| `display_name` | text NOT NULL | 1–120 chars, trimmed |
| `status` | text NOT NULL | `CHECK (status IN ('active','deactivated'))`, default `active` |
| `email_verified_at` | timestamptz NULL | column now, enforcement later (§8.7) |
| `last_login_at` | timestamptz NULL | display only |
| `deactivated_at` | timestamptz NULL | set with `status` |

- **Unique:** `(email)`.
- **Indexes:** unique email; `(status)`.
- **Ownership:** global; not tenant-scoped. A user may belong to many organizations.
- **Retention:** deactivation is reversible and preserves history. Hard deletion (GDPR-style) requires anonymizing `email`, `display_name`, and cascading sessions/credentials while retaining `scans.created_by_user_id` as `NULL` plus a snapshot label if policy requires.

### 4.2 `user_credentials`

**Purpose:** isolate authentication material from the profile row and leave room for a second credential kind without reshaping `users`.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `user_id` | uuid NOT NULL FK → `users(id)` ON DELETE CASCADE | |
| `kind` | text NOT NULL | `CHECK (kind IN ('password','oidc'))` |
| `identifier` | text NOT NULL | `password` for local; `<issuer>|<subject>` for OIDC |
| `secret_hash` | text NULL | Argon2id PHC string; `NULL` for OIDC |
| `last_used_at` | timestamptz NULL | |

- **Unique:** `(user_id, kind, identifier)`; partial unique `(user_id) WHERE kind='password'` (one password credential).
- **Indexes:** `(user_id)`.
- **Retention:** cascade with user. No password history in MVP (stated limitation, §19).

> **Why a separate table when one column would work:** the brief explicitly requires an SSO-ready abstraction, and the migration cost later is higher than the join now. If reviewers prefer the simpler model, `users.password_hash` is an acceptable alternative with no security difference; the design does not depend on this choice. It is flagged as decision R-2 in §19.

### 4.3 `sessions`

**Purpose:** server-side session of record; enables revocation, "sign out everywhere", and workspace context.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | exposed to the client for session management |
| `user_id` | uuid NOT NULL FK → `users(id)` ON DELETE CASCADE | |
| `token_hash` | text NOT NULL | hex SHA-256 of a 32-byte CSPRNG token; the raw token exists only in the cookie |
| `csrf_token_hash` | text NOT NULL | hex SHA-256 of the CSRF token returned by `GET /api/auth/me` |
| `active_organization_id` | uuid NULL FK → `organizations(id)` ON DELETE SET NULL | default workspace for this session |
| `created_at` | timestamptz NOT NULL DEFAULT now() | |
| `last_seen_at` | timestamptz NOT NULL DEFAULT now() | updated at most once per minute |
| `idle_expires_at` | timestamptz NOT NULL | now + idle timeout |
| `expires_at` | timestamptz NOT NULL | absolute expiry |
| `revoked_at` | timestamptz NULL | |
| `revoked_reason` | text NULL | `logout`, `password_change`, `admin`, `reuse` |
| `ip` | inet NULL | informational |
| `user_agent` | text NULL | informational, truncated |

- **Unique:** `(token_hash)`.
- **Indexes:** unique token hash; `(user_id, revoked_at)`; `(expires_at)` for the purge job.
- **Retention:** purge revoked/expired rows 30 days after `expires_at`; keep the count of active sessions for the settings page.
- **Security:** the raw token is never logged or returned in JSON.

### 4.4 `password_reset_tokens`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `user_id` | uuid NOT NULL FK → `users(id)` ON DELETE CASCADE | |
| `token_hash` | text NOT NULL | SHA-256 of a 32-byte token |
| `expires_at` | timestamptz NOT NULL | 30–60 minutes |
| `used_at` | timestamptz NULL | single use |
| `requested_ip` | inet NULL | abuse investigation |

- **Unique:** `(token_hash)`; index `(user_id)`, `(expires_at)`.
- **Retention:** purge 7 days after use or expiry.
- **Behaviour:** requesting a reset revokes prior unused tokens for that user (prevents token pile-up).

### 4.5 `organizations`

**Purpose:** the tenant boundary, for both personal and business workspaces.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `kind` | text NOT NULL | `CHECK (kind IN ('personal','business'))` |
| `name` | text NOT NULL | 1–120 chars |
| `slug` | text NOT NULL | lowercase `[a-z0-9-]{2,48}`, reserved-word list |
| `personal_owner_user_id` | uuid NULL FK → `users(id)` ON DELETE CASCADE | non-null iff `kind='personal'` |
| `deleted_at` | timestamptz NULL | soft delete |

- **Unique:** `(slug)`; partial unique `(personal_owner_user_id) WHERE personal_owner_user_id IS NOT NULL` (exactly one personal workspace per user).
- **Check:** `(kind = 'personal') = (personal_owner_user_id IS NOT NULL)`.
- **Indexes:** unique slug; `(kind)`.
- **Ownership:** personal organizations are owned by their user; business organizations are owned collectively through memberships.
- **Retention:** business deletion is soft, with a 30-day recovery window, then hard delete cascading scans/findings/clusters. Personal org deletion follows user deletion.

### 4.6 `organization_memberships`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid NOT NULL FK → `organizations(id)` ON DELETE CASCADE | |
| `user_id` | uuid NOT NULL FK → `users(id)` ON DELETE CASCADE | |
| `role` | text NOT NULL | `CHECK (role IN ('owner','admin','analyst','viewer'))` |
| `invited_by_user_id` | uuid NULL FK → `users(id)` ON DELETE SET NULL | provenance of membership |

- **Unique:** `(organization_id, user_id)`.
- **Indexes:** `(user_id)` for workspace listing; `(organization_id, role)`.
- **Invariants (application-enforced inside a serializable/locked transaction):** a business organization always has ≥1 owner; a personal organization has exactly one membership, role `owner`, matching `personal_owner_user_id`; a user cannot be removed from their personal organization.
- **Retention:** cascade with organization/user.

### 4.7 `organization_invitations`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid NOT NULL FK → `organizations(id)` ON DELETE CASCADE | |
| `email` | citext NOT NULL | invited address |
| `role` | text NOT NULL | `CHECK (role IN ('admin','analyst','viewer'))`; owner is never invited |
| `token_hash` | text NOT NULL | |
| `invited_by_user_id` | uuid NULL FK → `users(id)` ON DELETE SET NULL | |
| `expires_at` | timestamptz NOT NULL | 7 days |
| `accepted_at` | timestamptz NULL | |
| `accepted_by_user_id` | uuid NULL FK → `users(id)` ON DELETE SET NULL | |
| `revoked_at` | timestamptz NULL | |

- **Unique:** `(token_hash)`; partial unique `(organization_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL` (one live invitation per address per org).
- **Indexes:** `(email)`, `(organization_id)`.
- **Retention:** purge 30 days after expiry/acceptance.
- **Note:** expiry is checked in application code because `now()` is not immutable and cannot appear in a partial index predicate.

### 4.8 `scans`

**Purpose:** durable scan job + summary. One row per scan request, lifecycle included.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | the existing `scan_id`, preserved |
| `organization_id` | uuid NOT NULL FK → `organizations(id)` ON DELETE CASCADE | tenant |
| `created_by_user_id` | uuid NULL FK → `users(id)` ON DELETE SET NULL | attribution |
| `brand` | text NOT NULL | as submitted (trimmed) |
| `brand_normalized` | text NOT NULL | lowercase registrable-ish form for list filtering |
| `scan_pass` | smallint NOT NULL DEFAULT 1 | `CHECK (scan_pass IN (1,2))` |
| `online_enrich` | boolean NOT NULL DEFAULT false | request config |
| `inspect_websites` | boolean NOT NULL DEFAULT false | request config |
| `allowlist` | jsonb NOT NULL DEFAULT '[]'::jsonb | request config |
| `status` | text NOT NULL | `CHECK (status IN ('pending','running','complete','failed'))` |
| `progress_pct` | smallint NOT NULL DEFAULT 0 | `CHECK (0..100)` |
| `current_step` | text NOT NULL DEFAULT 'initializing' | |
| `domains_total` | integer NOT NULL DEFAULT 0 | |
| `domains_processed` | integer NOT NULL DEFAULT 0 | |
| `findings_so_far` | integer NOT NULL DEFAULT 0 | |
| `generated` | integer NULL | candidate count |
| `impact` | jsonb NULL | `ImpactSchema` verbatim |
| `geo` | jsonb NOT NULL DEFAULT '[]'::jsonb | `GeoPointSchema[]` verbatim |
| `engine_version` | text NOT NULL | deployment identifier; never shown in API |
| `error` | text NULL | sanitized message |
| `started_at` | timestamptz NULL | |
| `completed_at` | timestamptz NULL | |
| `deleted_at` | timestamptz NULL | soft delete |

- **Indexes:** `(organization_id, created_at DESC) WHERE deleted_at IS NULL`; `(organization_id, brand_normalized)`; `(organization_id, status)`; partial `(status) WHERE status IN ('pending','running')` for the restart reaper.
- **Ownership:** organization; creator for attribution only.
- **Retention:** default retain until user deletes; purge job configurable (e.g. 180 days for Free plan, later).
- **Tier counts are not stored**; `ScanResults.tiers` is computed with `GROUP BY tier` and zero-filled for the four tiers. This prevents drift when a finding's tier is corrected.

### 4.9 `scan_findings`

**Purpose:** one row per finding, with relational columns for everything the product filters, sorts, lists, or authorizes on.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `scan_id` | uuid NOT NULL FK → `scans(id)` ON DELETE CASCADE | |
| `organization_id` | uuid NOT NULL FK → `organizations(id)` ON DELETE CASCADE | denormalized for RLS/pruning |
| `position` | integer NOT NULL | stable engine order |
| `domain` | text NOT NULL | Unicode form (`candidate.domain`) |
| `ascii_form` | text NOT NULL | Punycode form |
| `registrable` | text NOT NULL | eTLD+1 |
| `family` | text NOT NULL | e.g. `typosquat`, `homoglyph`, `combosquat`, `tld` |
| `rule` | text NOT NULL | generator rule |
| `technique` | text NOT NULL | display technique |
| `importance` | text NOT NULL | |
| `weight` | integer NOT NULL | |
| `candidate_provenance` | jsonb NOT NULL DEFAULT '{}'::jsonb | `CandidateSchema.provenance` |
| `tier` | text NOT NULL | `CHECK (tier IN ('CRITICAL','HIGH','WATCH','LOW'))` |
| `score` | smallint NOT NULL | `CHECK (0..100)` |
| `status` | text NOT NULL | `CHECK (status IN ('LIVE INFRA','FIXTURE','DRIFT DETECTED','UNRESOLVED'))` |
| `data_source` | text NOT NULL | `facts.source` (`OFFLINE FIXTURE`, `LIVE PUBLIC`, …); preserves provenance filtering |
| `drift` | boolean NOT NULL DEFAULT false | |
| `similarity_pct` | integer NOT NULL | |
| `mutation_type` | text NOT NULL | |
| `confidence_score` | smallint NULL | `CHECK (0..100)` when present |
| `confidence_level` | text NULL | |
| `confidence_factors` | jsonb NOT NULL DEFAULT '[]'::jsonb | ordered string array |
| `confidence_missing` | jsonb NOT NULL DEFAULT '[]'::jsonb | ordered string array |
| `signal_total` | integer NULL | |
| `score_capped` | boolean NOT NULL DEFAULT false | |
| `initial_score` | smallint NULL | |
| `initial_tier` | text NULL | |
| `facts` | jsonb NULL | `DnsFactsSchema` verbatim |
| `signals` | jsonb NOT NULL | `SignalSchema[]` verbatim (order preserved) |
| `initial_signals` | jsonb NULL | |
| `osint` | jsonb NOT NULL DEFAULT '{}'::jsonb | |
| `osint_matrix` | jsonb NOT NULL DEFAULT '{}'::jsonb | |
| `timeline` | jsonb NOT NULL DEFAULT '[]'::jsonb | |
| `dna` | jsonb NULL | |
| `drift_data` | jsonb NULL | |
| `inspection` | jsonb NULL | `InspectionResultSchema` verbatim |
| `business_impact` | jsonb NULL | per-finding impact, distinct from `scans.impact` |

- **Unique:** `(scan_id, position)`.
- **Indexes:** `(scan_id, position)`; `(scan_id, tier)`; `(scan_id, score DESC)`; `(organization_id, ascii_form)` for future inventory; `(scan_id) WHERE drift`.
- **Retention:** cascade with scan.

**What is deliberately not a column:**

| Payload | Why JSONB |
|---|---|
| `facts` | 27 fields, all read as a unit by the dossier; no cross-scan DNS query in MVP |
| `signals` | ordered list of variable length; displayed together |
| `inspection` | large, nested, schema-volatile, includes `visible_text` and screenshot references |
| `osint`, `osint_matrix`, `timeline`, `dna` | derived display payloads with evolving shape |
| `business_impact` | read as a unit |

If a future feature filters on `facts.country` or `facts.asn`, add promoted columns then, backfilled from JSONB — this is an additive migration, not a redesign.

### 4.10 `scan_clusters`

**Purpose:** cluster rows, separate from `scans` so the scan row stays small and clusters can be indexed for future pivot queries.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `scan_id` | uuid NOT NULL FK → `scans(id)` ON DELETE CASCADE | |
| `organization_id` | uuid NOT NULL FK → `organizations(id)` ON DELETE CASCADE | |
| `position` | integer NOT NULL | |
| `ip` | text NOT NULL | primary anchor |
| `ips` | jsonb NOT NULL DEFAULT '[]'::jsonb | |
| `asn`, `org`, `country`, `role` | text NOT NULL | |
| `threats` | integer NOT NULL | |
| `confidence` | integer NOT NULL | |
| `core_confidence` | integer NULL | |
| `relationship_level` | text NULL | |
| `data_source` | text NULL | provenance of cluster evidence |
| `highest_severity` | text NULL | |
| `caveat` | text NOT NULL | user-facing honesty text |
| `members`, `evidence`, `edges`, `cores`, `bridges` | jsonb NOT NULL DEFAULT '[]'::jsonb | nested model verbatim |
| `cohesion`, `pivot` | jsonb NULL | |

- **Unique:** `(scan_id, position)`.
- **Indexes:** `(scan_id, position)`; `(organization_id, ip)` for future cross-scan correlation.
- **Retention:** cascade with scan.

### 4.11 `security_events`

**Purpose:** append-only security telemetry used for audit, throttling evidence, and incident review. It is not a compliance audit log and is not user-editable.

| Column | Type | Notes |
|---|---|---|
| `id` | bigint GENERATED ALWAYS AS IDENTITY PK | append-only |
| `occurred_at` | timestamptz NOT NULL DEFAULT now() | |
| `event_type` | text NOT NULL | `login_success`, `login_failure`, `login_throttled`, `logout`, `password_reset_requested`, `password_reset_completed`, `password_changed`, `session_revoked`, `session_reuse_detected`, `membership_changed`, `invitation_created`, `scan_created`, `scan_deleted`, `authorization_denied` |
| `user_id` | uuid NULL FK → `users(id)` ON DELETE SET NULL | |
| `organization_id` | uuid NULL FK → `organizations(id)` ON DELETE SET NULL | |
| `ip` | inet NULL | |
| `user_agent` | text NULL | truncated |
| `metadata` | jsonb NOT NULL DEFAULT '{}'::jsonb | **never contains passwords, tokens, or full emails of other users** |

- **Indexes:** `(occurred_at DESC)`; `(event_type, occurred_at)`; `(user_id, occurred_at)`; `(ip, occurred_at)`.
- **Retention:** 90 days default, purge job; compliance retention is a later `audit_logs` design.
- **Use for throttling:** count `login_failure` rows for `(email-hash, ip)` in the last N minutes. At MVP volume this is a cheap indexed count and avoids a dedicated rate-limit table. Multi-worker throttling needs a shared counter store and is flagged (§18 R-6).

### 4.12 Future entities — evaluated, not created

| Entity | Why not in Stage 2 | Trigger to create |
|---|---|---|
| `domains` | Nothing in Stage 2 queries a cross-scan domain inventory. Findings already carry domain identity. | `/domains` inventory page or monitoring added |
| `monitored_domains` | Continuous monitoring is explicitly out of scope for this stage. | Monitoring stage; needs scheduler |
| `alerts`, `alert_rules`, `notification_preferences` | No delivery channel exists (no email/webhook infrastructure in scope). | After monitoring produces events |
| `api_keys` | No API consumers beyond the SPA. Session auth is sufficient. | First external integration |
| `subscriptions`, `usage_counters` | No billing provider, no plan enforcement. Adding tables now would encode imaginary entitlements. | Pricing launch |
| `reports` | CSV/JSON/MISP/takedown are deterministic regenerations from stored findings (`core/exporters.py:82,91,236,296`). Storing blobs would duplicate data and create staleness. | Saved/scheduled/PDF reports |
| `audit_logs` | `security_events` covers MVP security telemetry. Compliance-grade, immutable, exportable audit is a different product requirement. | Enterprise compliance |
| `finding_evidence` | Signals are per-finding attributes read together. A normalized evidence table is a 1:N write amplification with no MVP query behind it. | First "find all findings citing indicator X" query |
| `password_history` | No password-reuse policy is required yet. | Security policy requiring reuse prevention |
| `rate_limits` | Indexed `security_events` counts suffice at single-worker MVP. | Multi-worker or multi-node deployment |

---

## 5. Entity relationship diagram (MVP)

```mermaid
erDiagram
    users ||--o{ user_credentials : "authenticates with"
    users ||--o{ sessions : "owns"
    users ||--o{ password_reset_tokens : "requests"
    users ||--o{ organization_memberships : "joins"
    users ||--o{ organization_invitations : "is invited by"
    users ||--o| organizations : "personal workspace"
    users ||--o{ scans : "creates"

    organizations ||--o{ organization_memberships : "has members"
    organizations ||--o{ organization_invitations : "issues"
    organizations ||--o{ scans : "owns"
    organizations ||--o{ scan_findings : "scopes"
    organizations ||--o{ scan_clusters : "scopes"
    organizations ||--o{ security_events : "context for"

    scans ||--o{ scan_findings : "contains"
    scans ||--o{ scan_clusters : "contains"

    users {
        uuid id PK
        citext email UK
        text display_name
        text status
        timestamptz email_verified_at
        timestamptz created_at
    }
    user_credentials {
        uuid id PK
        uuid user_id FK
        text kind
        text identifier
        text secret_hash
    }
    sessions {
        uuid id PK
        uuid user_id FK
        text token_hash UK
        text csrf_token_hash
        uuid active_organization_id FK
        timestamptz idle_expires_at
        timestamptz expires_at
        timestamptz revoked_at
    }
    organizations {
        uuid id PK
        text kind
        text name
        text slug UK
        uuid personal_owner_user_id FK
    }
    organization_memberships {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        text role
    }
    organization_invitations {
        uuid id PK
        uuid organization_id FK
        citext email
        text role
        text token_hash UK
        timestamptz expires_at
    }
    scans {
        uuid id PK
        uuid organization_id FK
        uuid created_by_user_id FK
        text brand
        smallint scan_pass
        text status
        smallint progress_pct
        jsonb impact
        jsonb geo
        text engine_version
        timestamptz completed_at
        timestamptz deleted_at
    }
    scan_findings {
        uuid id PK
        uuid scan_id FK
        uuid organization_id FK
        integer position
        text domain
        text ascii_form
        text tier
        smallint score
        text status
        text data_source
        boolean drift
        jsonb facts
        jsonb signals
        jsonb inspection
        jsonb business_impact
    }
    scan_clusters {
        uuid id PK
        uuid scan_id FK
        uuid organization_id FK
        integer position
        text ip
        text asn
        integer confidence
        jsonb members
        jsonb edges
        jsonb cohesion
    }
    security_events {
        bigint id PK
        timestamptz occurred_at
        text event_type
        uuid user_id FK
        uuid organization_id FK
        inet ip
        jsonb metadata
    }
```

Deferred entities are intentionally absent from the diagram. When they arrive, `domains` will attach to organizations and become the anchor for `monitored_domains`, while `scan_findings.ascii_form` remains the historical record.

---

## 6. User and organization model

### 6.1 One identity, one tenant boundary

```
User ──< membership >── Organization (kind: personal | business)
                                 │
                                 └──< scans ──< findings / clusters
```

- A `User` is the only identity type. There is no `IndividualUser` vs `BusinessUser`.
- Every user has exactly one **personal organization** created in the same transaction as the user, with a single `owner` membership. Personal use is therefore tenant-scoped like everything else.
- Business usage is another organization with additional members.
- A user may belong to any number of organizations (personal + N business).
- All data belongs to an organization. A session selects the **active organization**; authorization always derives `organization_id` from the verified membership, never from request input.

This is the key simplification: it removes the dual authorization path (owner-or-org) that produces the most common IDOR bugs in multi-tenant SaaS.

### 6.2 Registration paths

| Path | When | Behaviour |
|---|---|---|
| **Bootstrap owner** | First deployment | CLI/script creates the first user + personal org, or provisions a business org directly. No HTTP route. Idempotent and refuses to run when any user exists. |
| **Invitation acceptance** | Default onboarding | Invitee receives a token (email or out-of-band), posts it with email/password/display name. Creates the user if needed, creates the personal org, adds membership to the inviting organization. Single-use, expiring. |
| **Self-service registration** | Only if `PROTEUS_ALLOW_SELF_REGISTRATION=true` | Creates user + personal org. **Defaults to false.** Requires email verification and abuse controls before being enabled in production. |

Invitation acceptance rules:
- Invite email must match the account email unless an owner/admin explicitly transfers the invitation.
- If the invited email already has an active account, accepting adds a membership rather than creating a second identity.
- If the invited email belongs to a deactivated account, the invitation cannot be accepted until an owner reactivates or a new invitation is issued.

### 6.3 Workspaces and switching

A **workspace** is a user-facing projection of an organization the user belongs to:

| Endpoint | Returns |
|---|---|
| `GET /api/workspaces` | every organization the caller belongs to: `id`, `kind`, `name`, `slug`, `role`, `is_active` |
| `POST /api/workspaces/{id}/switch` | verifies membership, updates `sessions.active_organization_id`, returns the new active workspace + role |

- Switching never changes identity; it changes the tenant scope of subsequent requests.
- The session stores the default workspace so a refresh keeps context. An optional `X-Workspace-Id` header may override it per request, validated against membership; without the header, the session default applies. Multi-tab use is therefore correct; a single tab can target another workspace without a global switch.
- The frontend exposes switching in the app bar (checkpoint 6) and must refetch all tenant-scoped data after a switch. It must never rely on clearing client state as the security mechanism — the server scopes every response.
- Personal and business capabilities are identical in the data model; only roles and membership lists differ.

### 6.4 Individual vs business capability map

| Capability | Personal organization | Business organization | Stage |
|---|---|---|---|
| Scan, view, export | ✅ (owner) | ✅ (role-dependent) | MVP |
| Multiple members | ❌ (exactly one) | ✅ | MVP |
| Invitations | ❌ | ✅ | MVP |
| Shared scan history | n/a | ✅ | MVP (via `GET /api/scans`) |
| Ownership transfer | ❌ | ✅ | MVP |
| Org profile editing | name only | ✅ | MVP |
| SSO / SCIM | ❌ | Deferred | F3 |
| Billing entity | ❌ | Deferred | F3 |

---

## 7. Roles and permissions matrix

Role ordering is fixed: `owner > admin > analyst > viewer`. A dependency `require_role(minimum)` compares rank. Roles are per organization; the same user can be `owner` of a personal org and `viewer` of a business org.

| Capability | Owner | Admin | Analyst | Viewer |
|---|---|---|---|---|
| View scans, findings, dossiers, map, clusters | ✅ | ✅ | ✅ | ✅ |
| Download CSV / JSON exports | ✅ | ✅ | ✅ | ✅ |
| View scan metadata/history list | ✅ | ✅ | ✅ | ✅ |
| Create a scan (`POST /api/scan`) | ✅ | ✅ | ✅ | ❌ |
| Run a drift check (`scan_pass=2`) | ✅ | ✅ | ✅ | ❌ |
| Generate takedown notice | ✅ | ✅ | ✅ | ❌ |
| Generate MISP export | ✅ | ✅ | ✅ | ✅ (read-only export) |
| Delete a scan | any | any | own scans only | ❌ |
| Create business organization | ✅ | ✅ | ✅ | ✅ (any user may own a new org) |
| Edit organization profile (name/slug) | ✅ | ✅ | ❌ | ❌ |
| View member list | ✅ | ✅ | ✅ | ✅ |
| Invite members | ✅ | ✅ (not owner) | ❌ | ❌ |
| Change member roles | ✅ | ✅ (analyst↔viewer, admin↔analyst; never grant/remove owner) | ❌ | ❌ |
| Remove members | ✅ | ✅ (never remove owner) | ❌ | ❌ |
| Transfer ownership | ✅ | ❌ | ❌ | ❌ |
| Delete organization | ✅ | ❌ | ❌ | ❌ |
| View `security_events` for the org | ✅ | ✅ | ❌ | ❌ |
| Manage billing (future) | ✅ | ❌ | ❌ | ❌ |
| Manage API keys (future) | ✅ | ✅ | ❌ | ❌ |
| Manage monitoring (future) | ✅ | ✅ | ✅ | ❌ |

Notes:
- "Delete own scans" compares `scans.created_by_user_id`; analysts cannot delete colleagues' scans. Admins/owners can.
- Viewers may export because export is read-only data access. If the product later treats exports as a data-loss risk, move CSV/JSON to analyst+ — flagged as decision R-9.
- Role checks are enforced in FastAPI dependencies and repeated in repository queries (defence in depth). The frontend hides controls for UX only.

---

## 8. Authentication architecture

### 8.1 Comparison

| Criterion | First-party in FastAPI | External OIDC provider |
|---|---|---|
| Development complexity | Medium: tables, hashing, cookies, CSRF, reset | Low for login, **high** for mirroring users/orgs and reconciliation |
| Security responsibility | You own hashing params, session fixation, reset entropy, enumeration resistance, throttling | Provider owns password storage, MFA, breach detection |
| Operational cost | One database you already need | Additional vendor, secrets, outage coupling, per-MAU pricing |
| Session management | Opaque cookies, instant revocation | Token validation, refresh, logout propagation; often still needs local session |
| Password recovery | You implement tokens + mail transport | Included |
| Email verification | You implement | Included |
| Future enterprise SSO | A seam must be designed (this document does) | Native |
| Multi-tenant authorization | Local, unified with data | Local anyway — the IdP proves identity, not org roles |
| Long-term maintainability | One model, no reconciliation | Two identity sources; migration risk |
| Fit with repo constraints | No new runtime service; matches "FastAPI only" | Adds a dependency the brief cautions about |

**Recommendation: first-party sessions, SSO-ready seam.** The authorization data that actually matters — organizations, memberships, roles, scans — must live locally regardless of the identity provider. Outsourcing identity would not remove that work; it would add a second source of truth and an operational dependency. The genuinely hard first-party pieces (reset delivery, verification email) are (a) deferrable via invite-only onboarding, and (b) isolated behind a `Mailer` interface.

### 8.2 The SSO-ready seam

```python
class IdentityProvider(Protocol):
    """Proves control of an email/identity. Never issues PROTEUS sessions."""
    async def authenticate(self, request: AuthRequest) -> VerifiedIdentity | None: ...

@dataclass(frozen=True)
class VerifiedIdentity:
    email: str
    email_verified: bool
    provider: str          # "password" | "oidc:<issuer>"
    subject: str           # stable provider subject
```

- `LocalPasswordProvider` implements `authenticate` against `user_credentials`.
- A future `OidcProvider` validates an authorization code and returns the same `VerifiedIdentity`.
- The **session service is provider-independent**: both paths call `sessions.issue(user_id)`. Protected routes never know which provider authenticated the caller.
- This is why the seam is credible: SSO changes one class and adds an `oidc` credential row, not every route.

### 8.3 Password hashing

- **Argon2id** via `argon2-cffi` (new dependency), PHC-format hash string stored in `user_credentials.secret_hash`.
- Baseline parameters: memory 19 MiB, iterations 2, parallelism 1 (OWASP minimum); tunable via environment; the stored hash records its own parameters so verification works after tuning.
- Verification uses constant-time comparison provided by the library. On successful login, if the stored parameters are below current policy, rehash and update.
- A dummy verification hash is computed when the email does not exist, so response timing does not reveal account existence.
- Password policy: minimum 12 characters, maximum 256, reject the top-1,000 common passwords (bundled list, no external call), reject passwords containing the user's email local-part. No forced composition rules (length beats composition). Never log or echo passwords.
- Password change revokes all other sessions and rotates the current session token.

### 8.4 Login, logout, registration flows

**Login** (`POST /api/auth/login`):
1. Validate content type, Origin/Sec-Fetch-Site, and CSRF policy (§10.6).
2. Look up user by normalized email; if absent, verify against the dummy hash, log `login_failure` with a hashed email key, return a generic 401.
3. Check `status='active'`; deactivated accounts receive the same generic 401 (prevents state disclosure) and a `security_events` row.
4. Verify Argon2id; on failure, increment throttling counters and return 401.
5. Create a **new** session row (never reuse the pre-login session id), set cookie, return user + workspaces + CSRF token.
6. Update `last_login_at`; log `login_success`.

**Logout** (`POST /api/auth/logout`): CSRF-protected; marks the current session revoked; clears the cookie; 204. Idempotent.

**Registration**: invitation acceptance or self-service flag (§6.2). On success, create user + personal org + owner membership + session in **one transaction**.

### 8.5 Password recovery

1. `POST /api/auth/password/forgot` accepts an email and **always returns 202** after the same work, whether or not the account exists.
2. If an active account exists: revoke prior unused tokens, create a single-use token (32 bytes), store only its SHA-256, expire in 45 minutes, send via `Mailer`.
3. `POST /api/auth/password/reset` verifies the token hash, expiry, and unused state inside a transaction, sets the new Argon2id hash, marks the token used, revokes **all** sessions, and logs `password_reset_completed`.
4. `Mailer` interface: `LogMailer` (development, writes the link to the server log at INFO with a clear warning), `SmtpMailer` (production). **Production must not run with `LogMailer` for external users** — enforced by startup refusal when `PROTEUS_ENV=production` and `PROTEUS_MAILER=log`.
5. No email enumeration via timing: send the mail asynchronously after the response is prepared; keep the observed work constant.

### 8.6 Session creation, expiration, revocation, deactivation

| Concern | Design |
|---|---|
| Creation | 32 random bytes from `secrets.token_bytes`, base64url in the cookie; SHA-256 in the DB; CSRF token generated with it |
| Idle expiry | 8 hours default (`PROTEUS_SESSION_IDLE_MINUTES`), refreshed at most once per minute |
| Absolute expiry | 30 days default (`PROTEUS_SESSION_ABSOLUTE_DAYS`), never extended |
| Rotation | On login, on password change, on privilege elevation detection; optional periodic rotation |
| Revocation | Logout; password change (all others); admin action; "sign out everywhere"; token reuse detection |
| Reuse detection | A revoked session presented again logs `session_reuse_detected` and revokes all sessions for that user |
| Deactivation | `status='deactivated'`, all sessions revoked immediately; data retained; reactivation restores access but not sessions |
| Cookie | `__Host-proteus_session` in production: `Secure; HttpOnly; SameSite=Lax; Path=/`, no `Domain`. Development over HTTP uses `proteus_session` without `Secure`; the name difference prevents a prod cookie being shadowed in dev |

### 8.7 Email verification stance

- The column exists from day one.
- With invite-only onboarding delivered **by email**, accepting an invitation proves control of the mailbox, so verification is not a separate security boundary for MVP.
- If invitations are delivered out-of-band, the invitee's email is not proven. Self-service registration must therefore require verification before login (or before org creation).
- Enforcement point (future): a dependency that requires `email_verified_at IS NOT NULL` for mutating endpoints. It is **not** enabled in Stage 2 unless self-service registration is enabled.

### 8.8 Why invite-only

| Concern | Open registration | Invite-only |
|---|---|---|
| Email infrastructure | Required immediately (verification) | Only reset/invite delivery, pluggable |
| Abuse (scan cost, browser inspection) | Anyone can consume CPU and outbound requests | Owner invitation is the gate |
| Deliverability work | Required to onboard at all | Deferred |
| Support burden | Password resets and verification failures | Owner-led onboarding |
| Product fit | No public pricing yet | Matches a controlled first release |

Self-service remains a one-flag change, not a redesign. The flag must be off by default and must not be enabled until verification and throttling are proven.

---

## 9. Session lifecycle

```
                 POST /auth/login (valid credentials)
   (none) ──────────────────────────────────────────────► active
                                                            │
        ┌───────────────────────────────────────────────────┤
        │                                                   │
        │ idle_expires_at passed                            │ POST /auth/logout
        ▼                                                   ▼
   idle_expired ──(presented)──► rejected 401          revoked(logout)
        │                                                   │
        │ absolute expires_at passed                        │ password change / admin / reuse
        ▼                                                   ▼
   absolute_expired ──(presented)──► rejected 401      revoked(reason)
                                                            │
                                                            ▼
                                                   purge after retention window
```

| Transition | Trigger | Storage effect |
|---|---|---|
| create | successful login/registration | new row, `idle_expires_at`, `expires_at`, hashed token + CSRF |
| refresh | authenticated request | `last_seen_at` + `idle_expires_at` (≤ once/minute) |
| revoke | logout, password change, admin, reuse detection | `revoked_at`, `revoked_reason` |
| expire | clock | no write; lookups treat expired as invalid |
| purge | scheduled job | delete rows with `expires_at < now() - 30 days` |

Session validity predicate (single SQL where-clause used by every request):

```sql
SELECT s.* FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = :hash
  AND s.revoked_at IS NULL
  AND s.expires_at > now()
  AND s.idle_expires_at > now()
  AND u.status = 'active';
```

---

## 10. Application security architecture

### 10.1 Threat model summary

| Threat | Surface | Primary control |
|---|---|---|
| Credential stuffing / brute force | `/auth/login` | Argon2id, generic errors, per-account + per-IP throttling, `security_events` |
| Session theft | Cookie | `HttpOnly`, `Secure`, `SameSite=Lax`, rotation, idle/absolute expiry, reuse detection |
| CSRF | State-changing `/api/*` | SameSite + Origin/Sec-Fetch-Site validation + per-session CSRF header |
| IDOR / cross-tenant reads | Every UUID in a path | Membership-scoped queries + uniform 404 + RLS |
| Privilege escalation | Role mutations | Ordered role checks; owner-only operations; cannot grant owner except transfer |
| Account enumeration | login/reset/register | Constant responses, dummy verification, uniform 202 |
| SSRF via inspection | Existing browser service | Unchanged existing controls; deployment controls remain mandatory (`DEPLOYMENT_SECURITY_REQUIREMENTS.md`) |
| Data exfiltration via exports | CSV/JSON/MISP | Role-gated exports, audit events, per-tenant scoping |
| Mass scan abuse | `POST /api/scan` | Auth required, per-org rate limit, plan quotas later |
| Evidence over-collection | Screenshots, `visible_text` | Retention policy, tenant scoping, no public paths |

### 10.2 Authentication controls

| Control | Implementation |
|---|---|
| Password storage | Argon2id, per-password salt, PHC format, rehash on login |
| Password policy | Length ≥12, common-password denylist, no composition theatre |
| Cookie flags | `HttpOnly`, `Secure` (prod), `SameSite=Lax`, `Path=/`, `__Host-` prefix (prod) |
| Session token | 256-bit CSPRNG, hashed at rest, never in logs/JSON |
| CSRF | Per-session token, `X-CSRF-Token`, Origin check, same-origin deployment |
| Session rotation | Login, password change, explicit revoke-all |
| Expiry | Idle 8 h, absolute 30 d (configurable) |
| Brute force | Failed-login counting per `(email, ip)` and per email; exponential backoff; 429 after threshold |
| Enumeration | Uniform 401/202 messaging; dummy hash verification |
| Reset tokens | 32 bytes, hashed, single-use, 45 min, prior tokens revoked |
| Invitation tokens | Same shape, 7 days, single-use, role-capped |
| Deactivation | Immediate revocation of all sessions |
| Logging | `security_events` with metadata that excludes secrets and tokens |

### 10.3 Authorization dependencies

```python
async def get_current_session(...) -> SessionContext:      # cookie → session → user
async def get_current_user(session = Depends(get_current_session)) -> User: ...
async def get_membership(user = Depends(get_current_user),
                         db = Depends(get_db)) -> MembershipContext: ...
def require_role(minimum: Role):                            # dependency factory
    ...
async def get_scan_for_org(scan_id: UUID,
                           membership = Depends(get_membership),
                           db = Depends(get_db)) -> Scan:      # 404 on miss
    ...
```

Rules:
- `get_membership` resolves the workspace from the session default or the validated `X-Workspace-Id` header, then loads the membership row. A missing membership is 403 (authenticated but not a member) — the response does not reveal whether the workspace exists.
- `get_scan_for_org` filters by `organization_id` in the query. A scan belonging to another tenant is indistinguishable from a nonexistent scan: **404**.
- Role checks return **403** only for same-tenant denials (e.g. viewer attempting a scan). This is the documented distinction from cross-tenant 404s.
- No endpoint accepts `organization_id` or `user_id` from the client for scoping. If present in a request body for compatibility, it is ignored or rejected with 400.

### 10.4 Object-level authorization and IDOR prevention

Every tenant-owned object access follows one of two shapes:

```python
# Read one scan by id — tenant-scoped query, uniform 404
scan = await scans.get(scan_id=scan_id, organization_id=ctx.organization_id)
if scan is None:
    raise HTTPException(404, "Scan not found")
```

```python
# Never this: trusts the path, then checks afterwards
scan = await scans.get_unscoped(scan_id)
if scan.organization_id != ctx.organization_id:
    raise HTTPException(403)   # leaks existence and invites timing analysis
```

Screenshot access keeps its existing 403/404 distinction **within a tenant** (a reference that belongs to another scan of the same organization is 403; an unknown reference is 404). Across tenants it is always 404. This preserves the existing behaviour that the screenshot tests assert (`tests/test_screenshot_api.py:123-141`) while closing the cross-tenant leak.

### 10.5 Secure vs insecure patterns (summary)

| Pattern | Insecure | Secure |
|---|---|---|
| Scan read | `scan_jobs.get(scan_id)` | `scans.get(scan_id, organization_id=ctx.org)` |
| Scan list | select all, filter in React | SQL `WHERE organization_id = :org` |
| Create scan | client sends `organization_id` | derive from membership; ignore body value |
| Export | `/api/export/csv?scan_id=` unchecked | same path, but scan must load under the tenant predicate |
| Member update | `PATCH /members/{id}` any authenticated user | `require_role('admin')` + target membership in same org + owner protection |
| Workspace switch | trust `X-Workspace-Id` | validate membership for that id |
| Error detail | `403 for other tenant's object` | `404` across tenants |

### 10.6 CSRF design

- All unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) require `X-CSRF-Token` matching the session's `csrf_token_hash`.
- The token is delivered by `GET /api/auth/me` (and login/register responses). It is not a cookie, so it cannot be sent automatically by a cross-site form.
- Additionally require `Origin` (or `Sec-Fetch-Site: same-origin`) for unsafe requests; reject `null`/foreign origins.
- `SameSite=Lax` means cross-site POSTs do not carry the cookie at all; the header requirement is defence in depth against same-site subdomain and browser quirks.
- Login is the exception to the token requirement (no session exists yet) but is protected by strict Origin validation and by issuing a fresh session id on success (prevents session fixation).
- JSON endpoints require `Content-Type: application/json`, which a cross-origin HTML form cannot send without a preflight.

### 10.7 Rate limiting

| Endpoint | Key | Limit (initial, configurable) |
|---|---|---|
| `POST /auth/login` | email hash + IP | 5 failures / 15 min → backoff; 429 |
| `POST /auth/password/forgot` | IP + email hash | 3 / hour |
| `POST /auth/password/reset` | IP + token | 10 / hour |
| `POST /auth/register` (if enabled) | IP | 5 / hour |
| `POST /api/scan` | user + org | e.g. 10 concurrent + 60/hour (plan-tunable later) |
| `GET /api/scans` | user | generous (e.g. 120/min) |
| Screenshot/export | user | moderate |

MVP implementation is in-process (single worker), backed by indexed `security_events` counts for authentication and a small in-memory sliding window for hot paths. Multi-worker correctness is flagged (§18 R-6).

### 10.8 Headers, CORS, transport

- **Same-origin deployment required** for MVP: SPA and API served from one origin (in development the Vite proxy already makes the browser see one origin, `vite.config.ts:49-54`). This keeps cookies first-party and avoids `SameSite=None`.
- If a split origin is ever required: explicit `allow_origins` list, `allow_credentials=True`, `SameSite=None; Secure`, and CSRF remains mandatory. The frontend must never use wildcard CORS with credentials.
- Security headers: `Content-Security-Policy` (no inline scripts; the 3D scenes are bundled modules), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY` / `frame-ancestors 'none'`, `Strict-Transport-Security` in production.
- No secrets in the bundle. `PROTEUS_API_TARGET` stays server-side (`vite.config.ts:5-12`).

### 10.9 Secret handling

| Secret | Storage | Notes |
|---|---|---|
| Database URL | `PROTEUS_DATABASE_URL` env | never logged |
| Session secret | not needed for opaque tokens; CSRF tokens are random and hashed per session | no signing key to leak |
| SMTP credentials | env / deployment secret store | `PROTEUS_SMTP_*` |
| `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY` | env (existing pattern, `core/enrichment/reputation.py:103-111`) | unchanged |
| Argon2 parameters | env with safe defaults | changing them does not invalidate hashes |

Rotating the database credential must not require code changes. Rotation of session material is achieved by revoking sessions, not by rotating a key.

---

## 11. Tenant isolation strategy

### 11.1 The single rule

> A request may only read or write rows whose `organization_id` equals the caller's verified active membership organization.

Every exception requires a written justification and a test. There are exactly two categories of non-tenant tables: global identity (`users`, `user_credentials`, `password_reset_tokens`) and platform telemetry (`security_events` with nullable tenant). Everything else is tenant-owned.

### 11.2 Query scoping

- Repositories accept `organization_id` as a mandatory keyword argument on every tenant method. A method without it fails code review and is impossible to call accidentally if the repository API is typed with `*, organization_id: UUID`.
- Joins from `scan_findings` do not need to re-join `scans` because `organization_id` is denormalized; this avoids a class of join-forgetting bugs.
- Aggregations (tier counts, dashboard stats) carry the same predicate.
- Bulk operations (`DELETE /api/scans/{id}`, member removal) include the predicate in the `UPDATE`/`DELETE`, not in a Python `if` after fetching.

### 11.3 Row-Level Security (defence in depth)

RLS is enabled **and forced**, with the application connecting as a role that is not the table owner (owners bypass RLS unless `FORCE` is set, and even then superusers bypass it).

```sql
-- One example; the migration applies the same pair to scans, scan_findings, scan_clusters.
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans FORCE ROW LEVEL SECURITY;

CREATE POLICY scans_tenant_isolation ON scans
  USING (organization_id = nullif(current_setting('app.current_organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_organization_id', true), '')::uuid);
```

Per-transaction context (never session-level, because connections are pooled):

```python
async with db.begin():
    await db.execute(
        text("SELECT set_config('app.current_organization_id', :org, true)"),
        {"org": str(ctx.organization_id)},
    )
    # all queries in this transaction are additionally filtered by RLS
```

Operational requirements:
- `set_config(..., true)` is transaction-local; a connection returned to the pool carries no tenant context.
- Startup checks that the connected role is **not** `SUPERUSER` and does not own the tables; otherwise the app refuses to start in production.
- Identity-only queries (`users`, `sessions`) run in transactions where `app.current_organization_id` is unset; their tables have no RLS policies.
- Tests must prove RLS independently of the repository: connect as the app role, set a wrong organization, assert zero rows.

### 11.4 Workspace switching

1. `POST /api/workspaces/{id}/switch` (CSRF-protected).
2. Load membership for `(user, organization)`; if absent → 403 (authenticated, not a member). Do not confirm whether the workspace exists.
3. Update `sessions.active_organization_id`.
4. Return `{workspace: {...}, role: "..."}`.
5. The frontend refetches tenant-scoped data; its cache must be keyed by workspace id to avoid showing stale cross-workspace data.

No other endpoint accepts an organization id from the client. The optional `X-Workspace-Id` header is validated identically and never trusted.

### 11.5 Isolation test matrix

| Test | Expected |
|---|---|
| User A reads user B's scan id | 404 |
| User A lists scans | only A's workspace scans |
| User A deletes B's scan id | 404, nothing deleted |
| Viewer creates scan | 403 |
| Analyst invites member | 403 |
| Admin removes owner | 409/403, owner retained |
| Owner transfers ownership | target becomes owner, caller becomes admin |
| Repository called without `organization_id` | TypeError at call site (typed signature) |
| Direct SQL with wrong RLS org | 0 rows |
| Screenshot reference from another tenant | 404 |
| Workspace switch to non-member org | 403 |
| Revoked session | 401 on every endpoint |

---

## 12. Scan persistence and migration

### 12.1 Current lifecycle (verified)

```
POST /api/scan ──► scan_jobs[id] = ScanJob(pending) ──► BackgroundTasks.run_scan_job
                                                              │
                                   progress mutated per candidate (app.py:329-332)
                                                              │
                              results attached (app.py:514-527) ──► state=complete
```

All state is process memory. There is no transaction, no durability, and no way to recover after a restart or to read from another worker.

### 12.2 Target lifecycle

```
POST /api/scan (authenticated, tenant-scoped)
   │
   ├─ TX1: INSERT scans(status='pending', organization_id, created_by)
   ├─ enqueue BackgroundTask(scan_id, organization_id)
   └─ 202/200 ScanResponse (unchanged shape, scan_id preserved)

Runner
   ├─ TX2: UPDATE status='running', started_at
   ├─ loop: resolve/score (unchanged engine)
   │    └─ throttled TX: UPDATE progress columns (≤2 writes/sec, always on step change)
   ├─ TX3 (atomic): INSERT findings (bulk) + clusters + UPDATE scan complete/impact/geo/completed_at
   └─ on exception: UPDATE status='failed', error (sanitized)

GET status / results
   └─ single MVCC read, tenant predicate, 404 if absent, 409 if not complete
```

### 12.3 Field-by-field storage mapping

| API output | Storage | Justification |
|---|---|---|
| `scan_id` | `scans.id` | preserves deep links and exports |
| `brand`, `scan_pass`, `online_enrich`, `inspect_websites` | `scans` columns | request config, list filters |
| `generated` | `scans.generated` | summary |
| `tiers` | **derived** `GROUP BY tier` | prevents drift; four keys zero-filled |
| `impact` | `scans.impact` JSONB | read as a unit, no SQL query |
| `geo[]` | `scans.geo` JSONB | rendered whole; never filtered; derived from findings |
| `findings[]` | `scan_findings` rows | filtered, sorted, listed, exported, authorized |
| `finding.brand` | derived from `scans.brand` | no duplication |
| `finding.candidate.*` | columns + `candidate_provenance` JSONB | queried by domain/tier/family; provenance preserved |
| `finding.facts` | JSONB | 27-field unit, dossier display |
| `finding.signals` | JSONB | ordered variable list |
| `finding.tier/score/status/drift/similarity_pct/mutation_type` | columns | list, filter, sort, analytics |
| `finding.data_source` | column (from `facts.source`) | provenance filtering without JSONB search |
| `finding.confidence_*` | columns + JSONB arrays | level/score filterable; factors are display text |
| `finding.initial_*` | columns + JSONB | explainability |
| `finding.osint`, `osint_matrix`, `timeline`, `dna`, `drift_data` | JSONB | display payloads |
| `finding.inspection` | JSONB | large nested evidence |
| `finding.business_impact` | JSONB | read as a unit |
| `clusters[]` | `scan_clusters` rows | list rendering + future pivot; nested parts JSONB |
| `completed_at` | `scans.completed_at` | |
| CSV/JSON/MISP/takedown | **not stored** | deterministic regeneration from findings |

### 12.4 Progress write strategy

The engine updates progress for every candidate (262 candidates in the verified offline scan; more in live runs). Persisting each update would produce hundreds of tiny transactions per scan.

- The runner keeps an in-memory `ScanProgressState` as the live source.
- A `ProgressWriter` flushes to the database at most every **500 ms**, and always on step change (`generating candidates` → `analyzing` → `enriching` → `inspecting` → `complete`).
- The final write is part of the atomic completion transaction.
- On restart, the last flushed progress may lag reality by ≤500 ms; since the scan is marked interrupted anyway, this is acceptable and honest.

### 12.5 Transaction boundaries

| Operation | Transaction |
|---|---|
| Create scan | one short TX, commit before enqueue |
| Mark running | one short TX |
| Progress | repeated short TXs (throttled) |
| Complete | **one atomic TX**: bulk insert findings, insert clusters, update scan row |
| Fail | one short TX |
| Read status/results | read-only, single statement (MVCC snapshot) |
| Delete | one TX, `UPDATE deleted_at` |
| Restart reaper | one TX with advisory lock |

Atomic completion guarantees a scan is never observable as `complete` with a partial finding set. A crash between the findings insert and the scan update would roll back both.

### 12.6 Restart and interrupted scans

In-process `BackgroundTasks` cannot survive a restart. The design states this plainly rather than pretending:

- On startup, acquire a PostgreSQL advisory lock and run:
  ```sql
  UPDATE scans
     SET status='failed',
         error='Scan interrupted by a server restart. Start a new scan.',
         completed_at=now(), updated_at=now()
   WHERE status IN ('pending','running')
     AND updated_at < now() - interval '30 seconds';
  ```
  The age guard prevents a second worker from reaping a scan another worker just started.
- `GET /status` then returns `failed` with a recoverable message; the frontend error state (already present) offers "Start a new scan".
- Completed scans are fully durable and survive restart — this is the core win.
- A durable queue (Arq/Redis, Celery, or a DB-backed worker loop) is the correct long-term fix and is deferred (§18 R-1). With a DB-backed queue, the same repository API works unchanged.

### 12.7 Retrieval, deep links, and ownership

- `GET /api/scan/{id}/status` and `/results` keep their paths and response models.
- Deep link `/scan/{id}`: the frontend requests status; if `complete`, requests results. After persistence these calls succeed after a refresh **and** after a backend restart, provided the caller is a member of the owning organization.
- Missing/soft-deleted/other-tenant scans return 404. The frontend shows the error state with a recovery action.
- Incomplete scans return 409 (unchanged semantics, `app.py:588-589`).
- Concurrent polls are safe under MVCC; the completion transition is atomic.
- Ownership is checked by the same tenant predicate as every other read; the scan id alone is never sufficient.

**Frontend prerequisite (F-1):** the workbench currently does not fetch a scan on mount. Checkpoint 6 must implement the restore path (status → results, `hasStartedScan` initialised from `initialScanId`) and map 404 to the error state. Without this, persistence is invisible to users.

### 12.8 Deletion and retention

- `DELETE /api/scans/{id}` sets `deleted_at`; reads exclude soft-deleted rows and return 404.
- Admin/owner may delete any scan in the org; analyst only their own; viewer never.
- A purge job hard-deletes rows after the retention window (configurable, default 30 days) cascading findings/clusters. Screenshot PNGs on disk are deleted by the existing inspection storage lifecycle; the API already returns 404 when the file is gone (`app.py:734-736`).
- Deleting a scan emits `scan_deleted` in `security_events` with the scan id (not the brand) in metadata.

### 12.9 Determinism and engine version

- The storage layer serializes outputs; it never recomputes risk, confidence, impact, clusters, or provenance.
- `scans.engine_version` records a deployment identifier (e.g. `git describe` supplied by the deployment, default `dev`). It is **not** added to the `ScanResults` response, because that would change the API contract.
- A golden round-trip test compares the JSON produced by an offline fixture scan before and after persistence, excluding timestamps and `scan_id`. Any difference is a storage bug, not an engine change.
- No edits are permitted to `core/scoring.py`, `core/analysis/*`, `core/intel.py`, or `core/exporters.py` as part of this stage.

### 12.10 Cutover

There is **no viable backfill**: in-memory jobs have no serialized form and vanish on restart. The cutover is therefore:

1. Deploy schema and code together (feature-flagged repository selection if desired).
2. New scans persist.
3. Any scan in flight during deployment is lost and must be re-run; the reaper reports it consistently.
4. No scan URLs from before the cutover exist to preserve, because they never survived a restart.

This is stated explicitly so that nobody plans a migration that cannot exist.

---

## 13. API architecture (summary; implemented contracts in §20.3)

> **Status note:** the separate `STAGE_2_API_SPECIFICATION.md` was not produced before implementation began. The contracts for the three routes actually built are documented in §20.3; the full planned route set remains the design below and is **not implemented**.

### 13.1 Conventions

- Base prefix `/api` for all new routes (the Vite proxy forwards `/api` unchanged, `vite.config.ts:49-54`).
- Existing paths are preserved exactly. New collection routes use the plural `/api/scans`.
- JSON only; `Content-Type: application/json`.
- Errors: `{"detail": "<human message>", "code": "<MACHINE_CODE>"}`; existing routes keep `detail` semantics for compatibility.
- Pagination: `?limit=25&cursor=<opaque>`; response `{"items": [...], "next_cursor": "..."|null}`.
- CSRF header on unsafe methods.
- Session cookie as described in §8.

### 13.2 Endpoint inventory

| Area | Method + path | Auth | Minimum role |
|---|---|---|---|
| Auth | `POST /api/auth/register` | none (invite token) | — |
| Auth | `POST /api/auth/login` | none | — |
| Auth | `POST /api/auth/logout` | session | any |
| Auth | `GET /api/auth/me` | session | any |
| Auth | `POST /api/auth/password/forgot` | none | — |
| Auth | `POST /api/auth/password/reset` | reset token | — |
| Auth | `POST /api/auth/password/change` | session | any |
| Auth | `GET /api/auth/sessions` | session | any |
| Auth | `DELETE /api/auth/sessions/{id}` | session | own |
| Auth | `POST /api/auth/sessions/revoke-all` | session | any |
| Workspaces | `GET /api/workspaces` | session | member |
| Workspaces | `POST /api/workspaces` | session | any (creates business org) |
| Workspaces | `GET /api/workspaces/{id}` | session | member |
| Workspaces | `PATCH /api/workspaces/{id}` | session | admin |
| Workspaces | `POST /api/workspaces/{id}/switch` | session | member |
| Organizations | `GET /api/organizations` | session | member (business only) |
| Organizations | `POST /api/organizations` | session | any |
| Organizations | `GET /api/organizations/{id}/members` | session | member |
| Organizations | `POST /api/organizations/{id}/invitations` | session | admin |
| Organizations | `GET /api/organizations/{id}/invitations` | session | admin |
| Organizations | `DELETE /api/organizations/{id}/invitations/{invitation_id}` | session | admin |
| Organizations | `PATCH /api/organizations/{id}/members/{member_id}` | session | admin |
| Organizations | `DELETE /api/organizations/{id}/members/{member_id}` | session | admin |
| Organizations | `POST /api/organizations/{id}/transfer-ownership` | session | owner |
| Scans | `GET /api/scans` | session | viewer |
| Scans | `GET /api/scans/{id}` | session | viewer |
| Scans | `DELETE /api/scans/{id}` | session | analyst (own) / admin (any) |
| Existing | `POST /api/scan` | session | analyst |
| Existing | `GET /api/scan/{id}/status` | session | viewer |
| Existing | `GET /api/scan/{id}/results` | session | viewer |
| Existing | `GET /api/export/csv` | session | viewer |
| Existing | `GET /api/export/json` | session | viewer |
| Existing | `GET /api/export/misp/{domain}` | session | viewer |
| Existing | `GET /api/takedown/{domain}` | session | analyst |
| Existing | `GET /api/screenshot/{scan_id}/{reference_id}` | session | viewer |
| Health | `GET /api/health` | none | — |
| Health | `GET /api/health/ready` | none | — (DB check, no internals) |

Deliberate omissions: no `GET /api/organizations/{id}/scans` (the list is `GET /api/scans?workspace=`-scoped by the session), no organization id in scan requests, no user-search endpoint (privacy).

### 13.3 Compatibility notes

- Response schemas for the nine existing routes are unchanged.
- Two new status codes become possible: **401** (unauthenticated) and **403** (insufficient role). This is a deliberate, documented breaking change required by the stage.
- `POST /api/scan` keeps its body exactly (`ScanRequest`), with `allowlist` retained.
- Exports keep their query parameters.
- `/api/export/misp/{domain}` and `/api/takedown/{domain}` keep `scan_id` as a query parameter (as the frontend already calls them, `DossierPane.tsx:245`, `ProteusWorkbench.tsx:270`).

---

## 14. Database migration strategy

### 14.1 Tooling

- **SQLAlchemy 2.0 async** + **asyncpg** + **Alembic**.
- Models live in `db/models.py`; the declarative base in `db/base.py`; the async engine/session in `db/session.py`.
- Alembic uses the async engine (`run_sync`) so migrations and the app share one driver.
- `alembic.ini` reads the URL from `PROTEUS_DATABASE_URL`; no credentials in the file.

### 14.2 Migration sequence (migrations are additive and ordered)

| Migration | Contents |
|---|---|
| `0001_extensions_and_identity` | `citext`/`pgcrypto`; `users`, `user_credentials`, `sessions`, `password_reset_tokens`; indexes |
| `0002_tenancy` | `organizations`, `organization_memberships`, `organization_invitations`; constraints/indexes |
| `0003_scans` | `scans`, `scan_findings`, `scan_clusters`; indexes |
| `0004_security_events` | append-only telemetry |
| `0005_rls` | enable + **force** RLS and policies; create the non-owner application role (or document that it is provisioned externally) |

Splitting RLS into its own migration makes policy review explicit; it must be applied in the same release as `0003` so no release ever serves tenant data without RLS.

### 14.3 Rollout and rollback

- Apply with `alembic upgrade head` as a separate deployment step, never on app startup (avoids races between workers).
- Before the first production migration: take a `pg_dump` (empty schema is cheap; the habit matters).
- Rollback for additive migrations: `alembic downgrade -1` drops only the new objects. Because Stage 2 introduces new tables rather than altering existing ones, downgrade is safe until real data exists.
- Once scans exist, downgrade destroys data. The documented policy: **restore from backup**, not downgrade, in production.
- Expansive/compatibility note for the future: use expand → migrate → contract; never rename a column in one release while old code runs.

### 14.4 Verification

| Check | Command |
|---|---|
| Fresh upgrade | `alembic upgrade head` on an empty database |
| Idempotence | `alembic upgrade head` twice (no-op) |
| Downgrade | `alembic downgrade base` on a scratch database |
| Drift | `alembic check` (autogenerate diff must be empty) |
| RLS enforced | SQL test as the app role with a wrong org context → 0 rows |

---

## 15. Infrastructure requirements

### 15.1 Proportionality

The minimum viable stack is: **one PostgreSQL instance + the existing FastAPI process + the existing Vite dev server**. No Redis, no Celery, no message broker, no container orchestrator is required for the first users. Those appear only when a concrete limitation is hit (multi-worker scans, scheduled monitoring, distributed rate limiting).

### 15.2 Development setup (concrete)

```
1. PostgreSQL 16 either as a local service or a single container, e.g.:
   docker run --name proteus-db -e POSTGRES_PASSWORD=... -e POSTGRES_DB=proteus \
     -p 5432:5432 -d postgres:16
2. Create the app role (non-owner) and database.
3. Set env in the shell that starts both servers:
   PROTEUS_DATABASE_URL=postgresql+asyncpg://proteus_app:...@127.0.0.1:5432/proteus
   PROTEUS_ENV=development
   PROTEUS_COOKIE_SECURE=false
   PROTEUS_MAILER=log
4. alembic upgrade head
5. Start FastAPI under Granian as today, and Vite on :3000 (proxy unchanged).
```

Docker is not assumed to be installed; a native PostgreSQL 16 service is equally valid. The repo currently has no Docker configuration, and this design does not require adding one.

### 15.3 Connection management

| Setting | Value | Rationale |
|---|---|---|
| Driver | `asyncpg` | native async, used with SQLAlchemy 2.0 |
| Pool size | 5 per process, overflow 5 | single worker MVP; adjust with workers |
| `pool_pre_ping` | true | survive DB restarts |
| `pool_recycle` | 1800 s | avoid stale connections |
| Statement timeout | 10 s | prevent runaway queries |
| Transaction isolation | default (READ COMMITTED) | MVCC sufficient; use explicit locks for membership invariants |

### 15.4 Development vs production separation

- Separate databases, separate roles, separate credentials.
- Production role: non-owner, no `SUPERUSER`, no `CREATEDB`; RLS applies.
- Migration role: owner, used only by the deployment migration step.
- No staging environment exists in the repository; the design recommends creating a disposable test database for migration rehearsal rather than claiming a staging tier.

### 15.5 Backup and recovery

| Concern | MVP approach |
|---|---|
| Backups | nightly `pg_dump -Fc` to off-host storage, 14-day retention |
| Point-in-time | not required at MVP scale; enable WAL archiving when data loss tolerance tightens |
| Restore drill | restore into a scratch database; run `alembic upgrade head`; verify row counts |
| Screenshots | not in the database; existing file lifecycle + deployment evidence policy |

### 15.6 Configuration and secrets

| Variable | Purpose | Default |
|---|---|---|
| `PROTEUS_DATABASE_URL` | async SQLAlchemy URL | required |
| `PROTEUS_ENV` | `development` / `production` | `development` |
| `PROTEUS_COOKIE_SECURE` | secure cookies | `true` when env=production |
| `PROTEUS_SESSION_IDLE_MINUTES` | idle timeout | 480 |
| `PROTEUS_SESSION_ABSOLUTE_DAYS` | absolute timeout | 30 |
| `PROTEUS_ALLOW_SELF_REGISTRATION` | open signup | `false` |
| `PROTEUS_MAILER` | `log` / `smtp` | `log` (production refuses `log`) |
| `PROTEUS_SMTP_*` | SMTP host/port/user/pass/from | required for `smtp` |
| `PROTEUS_PUBLIC_BASE_URL` | reset/invite links | required in production |
| `PROTEUS_ARGON2_MEMORY_KIB` etc. | hashing parameters | OWASP baseline |
| `PROTEUS_LOGIN_MAX_FAILURES` / window | throttling | 5 / 15 min |

All values are read server-side. None may be named `VITE_*`.

---

## 16. Implementation checkpoints

Checkpoint 0 is a gate; the rest are independently verifiable. Each checkpoint must end with its own tests and a short validation note. No checkpoint may modify `core/scoring.py`, `core/analysis/*`, `core/intel.py`, or `core/exporters.py`.

### Checkpoint 0 — Design approval and baseline capture

| Item | Detail |
|---|---|
| Scope | Approve D-S2-1…12 and decisions in §19; record HEAD, working-tree state, and the 212-test baseline |
| Files | This document, `STAGE_2_API_SPECIFICATION.md` |
| Dependencies | None |
| Acceptance | Written approval; no code changed |
| Tests | Baseline: `pytest`, `npm run lint`, `npm test`, `npm run test:integration`, `npm run build` all recorded |
| Rollback | n/a |
| Complexity | XS |

### Checkpoint 1 — Database foundation

| Item | Detail |
|---|---|
| Scope | Dependencies (`sqlalchemy[asyncio]`, `asyncpg`, `alembic`, `argon2-cffi`), `db/` package, session factory, Alembic environment, migrations 0001–0005, RLS role documentation, startup RLS assertions |
| Files | `db/__init__.py`, `db/base.py`, `db/models.py`, `db/session.py`, `alembic.ini`, `migrations/env.py`, `migrations/versions/0001…0005`, `requirements.txt`, `.env.example` (documentation-only), `app.py` (lifespan DB init, no route changes) |
| Dependencies | CP0 |
| Acceptance | Fresh DB upgrades to head; `alembic check` clean; downgrade to base works; app starts and existing endpoints still operate from memory; RLS blocks a wrong-org read as the app role |
| Tests | Migration up/down/up; RLS direct-SQL test; existing pytest suite unchanged |
| Rollback | `alembic downgrade base`; remove dependencies |
| Complexity | M |

### Checkpoint 2 — Identity

| Item | Detail |
|---|---|
| Scope | `User`, `UserCredential`, `Session`, `PasswordResetToken` repositories; Argon2id; session service; CSRF issuance; `security_events`; auth routes; `get_current_session`/`get_current_user`; CLI bootstrap; `Mailer` interface + log mailer; throttling |
| Files | `auth/__init__.py`, `auth/passwords.py`, `auth/sessions.py`, `auth/providers.py`, `auth/tokens.py`, `auth/mailer.py`, `auth/throttle.py`, `api/routes/auth.py`, `api/deps.py`, `scripts/create_user.py`, `tests/test_auth_*.py` |
| Dependencies | CP1 |
| Acceptance | Bootstrap user; login sets a secure cookie and returns CSRF; `me` returns user + workspaces + expiry; logout revokes; reset flow works with log mailer; expired/revoked sessions 401; enumeration-resistant responses; login throttling returns 429 |
| Tests | Unit: hashing, token hashing, expiry, rotation. Integration: login/logout/me/reset/session list/revoke-all. Security: timing/enumeration, CSRF missing, cookie flags |
| Rollback | Feature flag disables auth routes; tables dropped by downgrade |
| Complexity | L |

### Checkpoint 3 — Workspaces, organizations, authorization

| Item | Detail |
|---|---|
| Scope | Organization/membership/invitation models + repositories; personal-org creation on registration; workspace routes; role dependency; tenant-scoped repository base; RLS context dependency; membership invariants; ownership transfer |
| Files | `tenancy/models.py` (or extend `db/models.py`), `tenancy/repository.py`, `tenancy/invariants.py`, `api/routes/workspaces.py`, `api/routes/organizations.py`, `api/deps.py`, `tests/test_tenancy_*.py` |
| Dependencies | CP2 |
| Acceptance | Every user has exactly one personal org; business org creation; invite → accept; role matrix enforced; owner protection; switch updates session; cross-tenant 404 matrix passes; RLS context set per transaction |
| Tests | Role matrix table-driven; membership invariants (last owner, self-removal); workspace switch; isolation matrix §11.5 |
| Rollback | Disable new routers; downgrade tenancy migration |
| Complexity | L |

### Checkpoint 4 — Scan persistence

| Item | Detail |
|---|---|
| Scope | `ScanRepository`; replace `scan_jobs` reads/writes; progress writer; atomic completion; reaper; `GET/DELETE /api/scans`; authorize the nine legacy routes; soft delete; screenshot reference lookup via repository; engine version injection |
| Files | `scans/repository.py`, `scans/service.py` (runner), `app.py` (wire repository, remove dict), `api/routes/scans.py`, `api/routes/exports.py` (scope), `api/routes/screenshots.py` (scope), `tests/test_scan_persistence.py`, updates to `tests/test_api.py`, `tests/test_screenshot_api.py` |
| Dependencies | CP3 |
| Acceptance | Offline fixture scan persists 262 findings and 2 clusters; results identical to pre-persistence JSON (golden test, timestamps excluded); status/results survive restart; ownership enforced; exports/takedown/screenshot authorized; 409 for incomplete; 404 for missing/soft-deleted; `GET /api/scans` paginates |
| Tests | Golden round-trip; restart simulation; atomicity (inject failure before completion → no partial results); concurrency (parallel polls); delete permissions; progress throttle |
| Rollback | Re-enable in-memory repository behind a flag for one release; downgrade scans migration (data loss) |
| Complexity | L |

### Checkpoint 5 — Security hardening

| Item | Detail |
|---|---|
| Scope | Mandatory CSRF on all unsafe routes; Origin/Sec-Fetch-Site checks; security headers; cookie flag assertions; session rotation on password change; reuse detection; rate limits for auth + scan creation; authorization test matrix completion; dependency audit |
| Files | `api/middleware.py`, `auth/csrf.py`, `auth/throttle.py` (final), `tests/test_security_*.py` |
| Dependencies | CP4 |
| Acceptance | Missing/invalid CSRF → 403; foreign Origin → 403; login 6th failure → 429; headers present; password change revokes other sessions; reuse detection revokes all; no secrets in logs or API responses |
| Tests | Security matrix; header assertions; brute-force simulation; session fixation; enumeration timing bounds |
| Rollback | Each control behind config where practical; CSRF cannot be disabled in production |
| Complexity | M |

### Checkpoint 6 — Frontend integration and validation

| Item | Detail |
|---|---|
| Scope | Login/register/forgot/reset/settings pages; auth context; 401 handling; route guards (UX only); workspace switcher; **complete F-1/F-2/F-3**; auth-aware frontend tests; final regression |
| Files | `frontend/src/app/auth/*`, `frontend/src/app/pages/{Login,Register,ForgotPassword,ResetPassword,Settings}Page.tsx`, `frontend/src/app/layouts/*`, `ProteusWorkbench.tsx` (loadScan + URL state), `frontend/tests/dev-integration.mjs`, `frontend/tests/contract.test.mjs` (only if new vocabulary requires it), `docs/validation/STAGE_2_VALIDATION.md` |
| Dependencies | CP5 |
| Acceptance | Full auth journey works in the browser; refresh keeps session and scan; `/scan/{id}` restores after backend restart; workspace switch scopes data; 401 redirects to login; all backend + frontend tests pass; Stage 4/5 guarantees re-verified |
| Tests | Playwright/manual journey; deep-link refresh; restart; cross-tenant UI attempts; `npm run lint`, `npm test`, `npm run test:integration`, `npm run build`; `pytest` full suite |
| Rollback | Frontend revert; backend remains authoritative |
| Complexity | L |

### Dependency-adjusted ordering

CP1 → CP2 → CP3 → CP4 → CP5 → CP6 is the only safe order: tenancy must exist before scans can be scoped; authorization must exist before legacy routes are locked down; hardening must precede exposing auth to the browser; frontend integration depends on every contract being final.

---

## 17. Testing strategy

### 17.1 Layers

| Layer | Scope | Tooling |
|---|---|---|
| Unit | hashing, tokens, session predicate, role ordering, throttling windows, progress writer | `pytest` |
| Repository/contract | CRUD scoping, soft delete, pagination, golden JSON round-trip | `pytest` + test DB |
| API integration | auth flows, role matrix, 401/403/404/409, CSRF, headers | `pytest` + `httpx.AsyncClient` |
| Isolation | cross-tenant matrix, direct-SQL RLS | `pytest` + psycopg as app role |
| Regression | intelligence determinism, exports, inspection, Stage 4/5 | existing `pytest` suite |
| Frontend | type-check, contract, dev integration, auth journey | `npm run lint`, `node --test`, Playwright/manual |
| Migration | up/down/up, drift, data integrity | Alembic on scratch DB |

### 17.2 Fixtures

- One pytest fixture creates a fresh schema (or truncates tables) per test session, applies migrations once, and wraps each test in a transaction rollback.
- One authenticated-client fixture creates user + personal org + session cookie + CSRF token.
- A second fixture creates a business org with owner/admin/analyst/viewer users for the matrix.
- Existing tests that mutate `scan_jobs` (`tests/test_screenshot_api.py:84`) are migrated to seed through the repository.

### 17.3 Required tests before checkpoint acceptance

| Checkpoint | Minimum evidence |
|---|---|
| CP1 | upgrade/downgrade/upgrade; `alembic check` empty; RLS zero-rows test |
| CP2 | login/logout/me/reset/throttle; cookie flags; token hashing (DB contains no raw token) |
| CP3 | role matrix (table-driven, all four roles × all endpoints); personal-org invariants; isolation matrix |
| CP4 | golden round-trip; restart recovery; atomic completion; 404/409 semantics; export parity; frontend `test:integration` still passes with auth |
| CP5 | CSRF matrix; origin checks; brute force; session reuse; headers |
| CP6 | end-to-end browser journey; deep-link refresh and restart; workspace switch; full regression |

### 17.4 Compatibility tests (explicit)

1. **Golden scan JSON:** run the offline fixture scan on the pre-change commit and post-change branch; compare `ScanResults` JSON with `scan_id`, `completed_at`, and timing fields excluded. Byte-identical otherwise.
2. **Export parity:** CSV/JSON/MISP/takedown output for the same findings is identical before and after.
3. **Provenance assertions:** fixture findings still report `FIXTURE`, `formatRiskLevel` still returns "Fixture / Modeled" for fixtures, drift still requires live + past IPs, synthetic DNA still carries `synthetic: true`.
4. **Frontend contract:** `frontend/tests/contract.test.mjs` passes; new backend files are not scanned by it, but new frontend files must avoid the forbidden vocabulary.

---

## 18. Risks and mitigations

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R-1 | In-process BackgroundTasks lose running scans on restart/deploy | High (certain on restart) | Medium | Persist completed scans; reaper marks interrupted scans failed with a clear message; durable queue is the follow-up. Never claim resumability. |
| R-2 | RLS silently bypassed (table owner/superuser, missing `FORCE`, pooled session context leak) | Medium | High | Non-owner app role; `FORCE ROW LEVEL SECURITY`; startup assertion; transaction-local `set_config`; direct-SQL tests |
| R-3 | A repository method forgets the tenant predicate | Medium | Critical | Typed mandatory `organization_id`; code review checklist; integration matrix; RLS as backstop |
| R-4 | Session/cookie misconfiguration in production (no Secure, wrong SameSite, wildcard CORS) | Medium | High | Startup refusal when `PROTEUS_ENV=production` and insecure config; header tests; same-origin requirement |
| R-5 | CSRF regression through a new endpoint | Medium | High | Global middleware for unsafe methods; per-endpoint tests; login exception explicitly documented |
| R-6 | Rate limiting is per-process; multi-worker bypass | Medium (only when scaling) | Medium | Documented single-worker constraint; move to shared counters when workers > 1 |
| R-7 | Account enumeration via timing or messaging | Medium | Medium | Uniform responses; dummy hash; constant work; tests |
| R-8 | Password reset without reliable email in production | Medium | High | Startup refusal for `PROTEUS_MAILER=log` in production; SMTP configuration required |
| R-9 | Viewers can export sensitive findings | Low | Medium | Decision R-9 in §19; can be tightened without schema change |
| R-10 | JSONB schema drift breaks the dossier after engine changes | Medium | Medium | Golden round-trip test on every change; Pydantic re-validation on read for critical payloads; additive-only JSONB evolution |
| R-11 | Migration rollback after real data exists destroys it | Medium | High | Backups before migrations; restore-not-downgrade policy in production |
| R-12 | 212 existing tests break mid-stage | High | Medium | Incremental enforcement; authenticated fixture; update tests in the same checkpoint as the behaviour change |
| R-13 | Screenshot evidence retention/privacy | Medium | Medium | Tenant scoping; existing 403/404 discipline; deployment policy unchanged; document retention |
| R-14 | Scan creation used for resource abuse (CPU, browser egress) | Medium | Medium | Auth + org rate limits; existing inspection caps; plan quotas later |
| R-15 | Ownership transfer leaves no owner or two owners | Low | High | Transaction with `SELECT ... FOR UPDATE` on memberships; invariant test |
| R-16 | PII in logs (`security_events` metadata, error text) | Medium | Medium | Allowlist metadata fields; never log tokens/passwords/full request bodies; sanitize scan errors |
| R-17 | Frontend ships before backend auth is enforced | Low | High | CP6 gated on CP5; `PROTEUS_REQUIRE_AUTH` must be true in any shared environment from CP3 onward |
| R-18 | Dual sources of truth during migration (dict + DB) | Medium | High | One repository interface; the dict is removed in CP4, not kept alongside |

---

## 19. Unresolved architectural decisions

Each item states the recommendation and what approval is required. None blocks the schema shape except R-1 and R-4.

| # | Decision | Recommendation | Why it needs approval |
|---|---|---|---|
| R-1 | Durable job execution: DB-backed worker loop vs Arq/Redis vs Celery | **DB-backed worker loop after MVP**; keep BackgroundTasks for Stage 2 and document the restart semantics | Adds infrastructure; affects deployment |
| R-2 | Password hash on `users` vs separate `user_credentials` | Separate `user_credentials` (SSO-ready) | Slight complexity; either is secure |
| R-3 | Active workspace in session vs `X-Workspace-Id` header | Session default **plus** validated header override | Multi-tab behaviour and frontend complexity |
| R-4 | Same-origin production deployment | **Required** | Hosting/topology decision outside the repo |
| R-5 | Invite-only vs open registration for the first release | Invite-only (flag off) | GTM decision |
| R-6 | Email transport: SMTP relay vs transactional provider | SMTP interface with a provider pluggable | Vendor/ops decision |
| R-7 | Soft delete retention window for scans | 30 days recovery, then purge | Data-policy decision |
| R-8 | `/api/scan` singular vs `/api/scans` plural as canonical | Keep both: singular for the existing contract, plural for list/delete/metadata | API aesthetics vs compatibility |
| R-9 | May viewers export CSV/JSON/MISP? | Yes for MVP (read-only); revisit with plan policy | Product/security trade-off |
| R-10 | MFA timing | Not in Stage 2; design the session table to allow a `mfa_satisfied_at` column later | Security roadmap |
| R-11 | RLS role provisioning: migration-created vs externally provisioned | Migration documents and asserts; role creation is a deployment step | DBA/ops ownership |
| R-12 | Scan interruption UX: mark failed vs allow manual resume | Failed with explicit message; no resume | Product expectation |
| R-13 | Screenshot storage in object storage vs local disk | Unchanged for Stage 2; deployment controls remain mandatory | Infrastructure scope |

---

## 20. Implementation status addendum (2026-11-22)

> **Purpose.** This section is the current-status record. Sections 1–19 describe the approved target architecture and remain unchanged. Where the code now differs from the design, the difference is stated here with evidence.

### 20.1 Decisions that shaped this increment

| Decision | Outcome | Consequence |
|---|---|---|
| Identity | **Deferred** by explicit decision | No Firebase token verification, no first-party sessions, no users/organizations/memberships. All endpoints remain unauthenticated. |
| Persistence | **Not started** | `scan_jobs` is still a process-local dict (`app.py`); PostgreSQL, Alembic, RLS, and scan tables were not created. |
| AI provider | **Gemini / LLM approved** | Two AI endpoints implemented behind `GEMINI_API_KEY`; missing key returns 503. |
| Downloaded frontend | **Partially merged** | Landing/header/demo/About UI merged; Firebase auth, Express/Drizzle server, history/preferences, and URL inspector-as-shipped were not imported. |
| New dependencies | **None** | Gemini uses stdlib `urllib` in a worker thread. No `firebase-admin`, `google-genai`, Express, or Drizzle entered this repo. |

### 20.2 Status matrix

| Design area | Designed (§) | Implemented? | Current state / evidence |
|---|---|---|---|
| PostgreSQL schema, migrations, RLS | §3, §4, §14 | **No** | No database dependency or migration exists. |
| Users, credentials, sessions, reset tokens | §4.1–4.4, §8, §9 | **No** | No auth code. |
| Organizations, memberships, invitations, roles | §4.5–4.7, §6, §7 | **No** | No tenancy code. |
| Tenant isolation / IDOR closure | §10, §11 | **No** | Existing scan routes still accept an unauthenticated `scan_id`. |
| Scan persistence (`scan_jobs` → DB) | §12 | **No** | In-memory job store remains. Scans still vanish on restart. |
| Existing scan/export/screenshot routes | §12, §13 | **Unchanged** | Nine routes keep their paths and response models. |
| URL risk evaluation | §13 (planned list) | **Yes** | `POST /api/inspect-url`; `core/url_risk.py`. |
| AI domain explanation | §13 (planned list) | **Yes** | `POST /api/ai/explain-domain`; `core/ai_analyst.py`. |
| AI product assistant | §13 (planned list) | **Yes** | `POST /api/ai/assistant`; `core/ai_analyst.py`. |
| Preferences API | §13 | **No** | Requires identity + persistence. |
| Saved-scan history API | §13 | **No** | Requires persistence + ownership. |
| Frontend public shell / landing / demo / About | Stage 1 + design | **Yes (uncommitted)** | Sticky header, landing sections, example dashboard, About; see §20.5. |
| Frontend `/scan/{id}` restore | Stage 1 gap F-1 | **Yes (uncommitted)** | `loadScan` fetches status/results on mount; refresh verified with 262 findings. |
| Frontend URL-synced view/filter state | Stage 1 gap F-2 | **No** | `useQueryParam` still has no consumers. |
| Frontend context persistence wiring | Stage 1 gap F-3 | **No** | Only `getLastScanId` is used. |
| Monitoring, alerts, notifications, billing, API keys | §4.12 | **No** | Deferred with stated triggers. |

### 20.3 Implemented API contracts

All three routes are additive. The nine pre-existing routes are untouched. Rate limits are per client IP and per process (single Granian worker).

#### `POST /api/inspect-url`

- **Auth:** none (identity deferred).
- **Limits:** 10 requests/minute per IP (`PROTEUS_URL_RISK_RATE_LIMIT`).
- **Request:**

```json
{ "url": "https://portal.example/login", "brand": "example.com" }
```

  - `url`: required, 1–2048 chars; `http`/`https` only.
  - `brand`: optional, ≤253 chars; used for similarity/homoglyph/embedded-brand signals.

- **200 response:** `UrlRiskEvaluation`
  - `url`, `final_url`, `hostname`, `registrable`, `reference_brand`
  - `risk_score` (0–100), `severity` (`CRITICAL|HIGH|WATCH|LOW`)
  - `confidence_score`, `confidence_level`, `confidence_factors[]`, `confidence_missing[]`
  - `similarity_pct` (nullable)
  - `signals[]`: `{key, label, points, evidence, provenance}` where provenance is `lexical | static | observed`
  - `registration`: registrar, registration/expiration dates, age, abuse contact, statuses, nameservers
  - `infrastructure`: public IPs, MX/NS, SPF/DMARC, ASN/org, country, netblock, rDNS, TLS fields
  - `inspection`: the existing `InspectionResultSchema` (forms, redirects, title, screenshots, errors)
  - `business_impact`: existing impact model
  - `evaluated_at`

- **Errors:**
  - `422` — empty/malformed URL, non-http(s) scheme, localhost/internal name, private/loopback/link-local literal.
  - `429` — client rate limit.
  - `500` — unexpected evaluation failure (not currently mapped to a friendlier envelope).

- **Behaviour notes:**
  - Live DNS/RDAP/TLS/ASN collection reuses `DynamicResolver` and its existing budgets; collection failures become missing evidence, not crashes.
  - Browser inspection is optional. If the browser service is unavailable, the response carries `inspection.errors`; an inspection failure is never treated as a clean result.
  - **Non-public resolved addresses are filtered out of `infrastructure.ips`** so a hostname resolving to RFC1918/link-local space cannot echo those addresses back to the caller.
  - Scoring is URL-specific signal summation and does not touch brand-candidate scan scoring.

#### `POST /api/ai/explain-domain`

- **Auth:** none (identity deferred). **Limits:** 12 requests/minute per IP (`PROTEUS_AI_RATE_LIMIT`).
- **Request:**

```json
{
  "domain": "acmecorp-login.com",
  "question": "Why is this scored 80/100?",
  "finding": { "...the FindingDto from the scan..." },
  "history": [{ "role": "user", "text": "earlier question" }]
}
```

  - `domain` ≤253; `question` ≤600; `history` trimmed to the last 4 turns.
  - `finding` is bounded/sanitized server-side before entering the prompt (signals ≤14, string lengths capped, control characters stripped).

- **200 response:** `{provider, model, model_label, domain, in_scope, answer, executive_summary, key_risk_drivers[], infrastructure_and_registration_notes[], recommended_next_steps[]}`.
- **Refusal:** obvious injection/abuse prompts return `in_scope: false` with a fixed refusal, without calling the provider.
- **Errors:**
  - `422` — invalid domain/question or request shape.
  - `429` — local limiter or provider quota (`RESOURCE_EXHAUSTED`).
  - `503` — `GEMINI_API_KEY` missing or unusable (invalid key/permission).
  - `404` — configured model unavailable for the key.
  - `502`/`504` — provider error/timeout.
  - Upstream response bodies are **not** mirrored to the client.

#### `POST /api/ai/assistant`

- **Auth:** none. **Limits:** shares the 12/min AI limiter.
- **Request:** `{ "message": "What does PROTEUS do?", "history": [...], "context": { "route": "/" } }`; message ≤1000, history last 8 turns.
- **200 response:** `{provider, model, model_label, reply, in_scope}`.
- **Grounding constraint:** the system prompt enumerates only the capabilities that exist (four permutation families, fixture/live lookup, optional inspection, scoring/confidence/impact, exports/takedown, URL evaluator) and explicitly states there is **no** account system, saved history, monitoring, scheduled alerting, or billing. This prevents the assistant from advertising unimplemented product surfaces.
- **Errors:** same mapping as `explain-domain`.

#### Configuration (server-side only)

| Variable | Default | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | unset | Enables the AI routes; absent → 503. |
| `PROTEUS_AI_MODEL` | `gemini-4-hydrogen` | Primary model (matches the downloaded app; **unverified** against your key). |
| `PROTEUS_AI_FALLBACK_MODEL` | `gemini-3.1-flash-lite` | Used when the primary model is reported unavailable. |
| `PROTEUS_AI_TIMEOUT_SECONDS` | `30` | Provider request timeout. |
| `PROTEUS_AI_RATE_LIMIT` | `12` | Requests/minute/IP. |
| `PROTEUS_URL_RISK_RATE_LIMIT` | `10` | Requests/minute/IP for URL evaluation. |

None of these are `VITE_*`; nothing is embedded in the browser bundle.

### 20.4 Backend files added or changed

| File | Change |
|---|---|
| `core/url_risk.py` | New URL parsing, SSRF rejection, signal assembly, enrichment mapping, scoring/confidence/impact, response construction. |
| `core/ai_analyst.py` | New Gemini REST client, telemetry sanitizer, grounded prompts, injection refusal, rate limiting, error mapping. |
| `core/ratelimit.py` | New process-local sliding-window limiter. |
| `core/schemas.py` | Additive models: `UrlInspectRequest`, URL risk response models, AI request/response models. No existing model changed. |
| `app.py` | Registers the three routes, client-key helper, AI error mapping, URL limiter. Existing routes untouched. |
| `tests/test_url_risk_api.py` | 10 tests: unsafe targets, userinfo stripping, signal assembly, missing inspection, endpoint contract/422, private-IP filtering, rate limit. |
| `tests/test_ai_api.py` | 11 tests: missing key, grounding/injection, assistant, fallback, local rate limit, upstream/config mapping without leakage, validation. |

### 20.5 Frontend surfaces added

From the downloaded design, merged into this repo's Stage 1 router/shell:

- **Public experience:** `SiteStickyHeader`, `DemoDashboardPreview` + `data/demoExampleScan.ts`, `ProteusLandingSections`, `ProteusAboutUs`; `editorial.css` / `workbench.css` adopted; hero link removed in favour of the sticky nav; About Us jump added to the walkthrough.
- **URL Check:** `UrlRiskEvaluator.tsx`, rendered as a fifth workspace view with its own nav tab.
- **AI surfaces:** `DomainAiPanel.tsx` as an `AI Analyst` dossier tab (plus an “Ask Gemini AI” button), and `FloatingAiAssistant.tsx` mounted globally in `App.tsx`.
- **Styles:** `styles/ai.css` (floating assistant + URL/AI helpers); `styles/landing.css` (demo-shell compatibility, anchor offsets, mobile dashboard height).
- **Types:** `UrlRiskEvaluationDto`, `AiHistoryItemDto`, `DomainAiExplanationDto`, `ProteusAssistantResponseDto`.

Deliberately **not** imported: `firebase.ts`, `auth-context.tsx`, `account-context.tsx`, `SignInPage`, `UserProfileControl`, `server.ts`, `src/db/*`, `src/middleware/*`, Drizzle/Firebase dependencies, and the downloaded `scenario-data.js` (it re-introduced the four unbacked claims).

Product-integrity corrections retained/added:

- The four walkthrough claims remain corrected (`DETECTED ON RESCAN`, `On rescan`, `Takedown Report Draft`, `CSV + JSON`).
- The example dashboard is explicitly labelled “Illustrative example … not a live scan”, and its data was converted to `FIXTURE` / `OFFLINE FIXTURE` labels.
- Landing capability/pricing copy was rewritten to describe shipped behaviour only; unimplemented items are marked “Planned” and no prices are presented as purchasable.
- AI output carries a visible “AI-generated — verify against evidence” disclaimer.

### 20.6 Security controls actually present

| Control | State |
|---|---|
| URL scheme allowlist | Implemented; non-http(s) and dangerous schemes rejected. |
| Localhost/internal host rejection | Implemented (`localhost`, `.local`, `.internal`, `.lan`, `.home`, `.corp`, `.localhost`). |
| Private/reserved literal rejection | Implemented (v4/v6 loopback, link-local, private, multicast, reserved, unspecified). |
| Public-IP filtering in responses | Implemented; non-public resolved addresses are omitted. |
| Browser SSRF policy | Reused unchanged (`core/inspection/network.py`) for navigation and redirects. |
| URL/AI rate limiting | Implemented, per-process. |
| AI secret handling | Key read from env, sent in `x-goog-api-key`, never returned or logged by the route; upstream bodies not echoed. |
| AI prompt safety | Untrusted-data framing, bounded telemetry, injection refusal, capacity-accurate system prompt. |
| AuthN/AuthZ | **Absent by decision.** These three routes and the nine scan routes are public. |
| Tenant isolation | **Not applicable yet** (no tenants); the existing IDOR exposure remains. |
| CSRF/session cookies | Not applicable yet (no cookies/sessions). |

### 20.7 Known limitations and residual risks

1. **No identity or ownership.** Any client can call the URL/AI endpoints and any scan endpoint. This is a deliberate, temporary state; do not deploy to untrusted users.
2. **Scan jobs still disappear on restart.** The Stage 5 scan fix remains, but durability was not addressed.
3. **TLS data may be unavailable.** In this environment the certificate collector reported `SOURCE_UNAVAILABLE`, so URL results can show `tls_issuer: null`. This is reported honestly; it is not fabricated.
4. **AI model IDs are unverified.** `gemini-4-hydrogen` / `gemini-3.1-flash-lite` mirror the downloaded app. Without a key I could not confirm availability; an unavailable model returns 404/503. Override with `PROTEUS_AI_MODEL` / `PROTEUS_AI_FALLBACK_MODEL`.
5. **AI output can be wrong.** It is grounded and labelled, but it is not evidence and must not override the provenance model.
6. **Rate limits are process-local.** Multiple workers would each allow the full quota.
7. **The URL evaluator lives inside the workspace** (URL Check tab after a scan), matching the downloaded layout. It is not reachable from the landing page without starting a scan.
8. **Remaining Stage 1 gaps:** URL-synced view/filter state (F-2), sessionStorage context wiring (F-3), ~19 inline styles (F-4), unused `inline-tokens.css` (F-5), Tailwind dependency/plugin still installed though the CSS import is gone (F-6), and no Stage 1 validation report (F-7). F-1 (scan restore) is fixed.
9. **Residual unbacked metric:** `scenario-data.js` still contains a pre-existing `Prep Saved 14.2 hrs` at line 168 (not one of the four audit-flagged claims). It was left untouched; it should be reviewed before external demos.
10. **No commits or pushes.** All changes are in the working tree.

### 20.8 Verification evidence (fresh runs, 2026-11-22)

| Check | Command / method | Result |
|---|---|---|
| Backend full suite | `.venv\Scripts\python.exe -m pytest -q` | **351 passed, 1 skipped, 8 subtests passed** |
| New endpoint tests | `pytest tests/test_url_risk_api.py tests/test_ai_api.py -q` | **21 passed** |
| Frontend type-check | `npm run lint` (`tsc --noEmit`) | **pass** |
| Frontend unit tests | `node --test tests/*.test.mjs` | **18/18 pass** |
| Frontend integration | `node tests/dev-integration.mjs` | **12/12 PASS** |
| Production build | `vite build` | pass; ~1.15 MB JS / ~111 kB CSS, pre-existing chunk-size warning |
| Live URL endpoint | `POST /api/inspect-url` (`example.com`) | 200; real RDAP registrar/statuses, 4 public IPs, no inspection errors |
| Live suspicious URL | `http://examp1e-login.example/...` | 200; **62/HIGH**, 4 lexical signals, SSRF error surfaced for the `.example` host |
| AI without key | `POST /api/ai/*` + browser | **503** with a clear message; no fabricated answer |
| Browser surfaces | 1440 and 768 | Assistant opens; URL results render; dossier AI tab renders; no horizontal overflow; duplicate IDs absent |

### 20.9 Checkpoint status against §16

| Checkpoint | Status |
|---|---|
| CP0 — design approval | **Approved with decisions**: auth deferred, Gemini chosen, persistence deferred. |
| CP1 — database foundation | **Not started.** |
| CP2 — identity | **Not started.** |
| CP3 — workspace/authorization | **Not started.** |
| CP4 — scan persistence | **Not started.** |
| CP5 — security hardening | **Not started** (nothing to harden until auth exists). |
| CP6 — frontend auth integration | **Not started**; non-auth frontend integration and scan restore were completed early. |
| Out-of-sequence feature slice | **Completed:** URL risk + AI endpoints + frontend surfaces, with tests. |

### 20.10 Next required work, in order

1. **Configure and validate AI** — set `GEMINI_API_KEY`, confirm the primary/fallback model IDs, and decide whether to pin different defaults.
2. **CP1** — PostgreSQL + SQLAlchemy + Alembic + initial schema + RLS policies.
3. **CP2** — users, Argon2id, sessions, reset tokens, invite-only bootstrap.
4. **CP3** — organizations, memberships, roles, personal workspace, workspace switching.
5. **CP4** — persist scans/findings/clusters; replace `scan_jobs`; authorize the nine legacy routes and the three new routes.
6. **Preferences/history** — implement `/api/preferences` and `/api/history/scans` once CP2–CP4 exist.
7. **Harden** — per-user/org rate limits, shared counters for multi-worker, auth on URL/AI endpoints.
8. **Frontend completion** — URL-synced state (F-2), context wiring (F-3), inline-style cleanup (F-4), Tailwind cleanup (F-6), Stage 1 validation report (F-7).
9. **Docs** — produce the full `STAGE_2_API_SPECIFICATION.md` for the planned route set (the implemented subset is documented in §20.3).

### 20.11 What did *not* change

- Scoring, confidence, impact, clustering, evidence interpretation, and exporters.
- The provenance distinctions and the copy that enforces them.
- The nine existing route paths and response models.
- The live-lookup budgets and thread offload from Stage 5.
- `PROTEUS_API_TARGET` remaining server-side only.
- No commits, pushes, production static serving, or `/legacy` switch.

---

## 21. Reconciliation review — verified corrections (2026-11-22)

> This section reconciles §20 (and the original design) with a second, independent source inspection performed after the implementation increment. It supersedes §20 wherever they differ. The current authoritative overview is `PROTEUS_CURRENT_ARCHITECTURE.md`; endpoint contracts are in `STAGE_2_API_SPECIFICATION.md`; the full review is `docs/validation/ARCHITECTURE_RECONCILIATION_REPORT.md`.

### 21.1 Verified corrections to §20

| Claim in §20 / design | Verified reality | Correction |
|---|---|---|
| "Nine pre-existing endpoints" | The app registers **12 routes**: 8 under `/api` (scan create/status/results, 3 exports, takedown, screenshot) + `/` legacy static + 3 new `/api` routes. The audit's "nine" counted `/`. | Say **12 registered routes (11 under `/api`)**; "nine pre-existing" is audit numbering, not an `/api` count. |
| URL evaluator "SSRF protections" are sufficient | Scheme, localhost/internal suffixes, private/loopback/link-local/reserved literals, browser pre-flight validation, per-request redirect validation, post-navigation validation, and private-IP response filtering are present. **CGNAT `100.64.0.0/10` and the dead IPv6-literal branch were remediated in CP0.5**; DNS rebinding remains a TOCTOU. | CP0.5 closed the application-layer gaps; deployment egress controls remain required. §20's "SSRF controls present" was directionally true but incomplete. |
| TLS collector unavailable | Verified live: the certificate-transparency lookup (crt.sh) returned `SOURCE_UNAVAILABLE`; no TLS issuer data. The URL evaluator's `tls_*` fields are **CT metadata, not a direct TLS handshake**, and location fields come from **RDAP IP registration, not a GeoIP database**. | Correct as "unavailable"; clarify the source in documentation and UI copy. |
| Gemini model IDs unverified | `gemini-4-hydrogen` is publicly documented (launch 2026-11-12, model card and pricing) and is a valid-looking model ID. It is still **not verified against this account's key** (no key exists). The fallback `gemini-3.1-flash-lite` is unverified. | Distinguish **documented availability** from **account-verified operation**. |
| Browser inspection sandbox | Code sets `chromium_sandbox=True` and does not pass `--single-process` (`core/inspection/browser.py`). `docs/validation/DEPLOYMENT_SECURITY_REQUIREMENTS.md` (reviewed at `40f205f`) still says the opposite. | The **doc is stale**; effective sandboxing still requires runtime verification. `ignore_https_errors=True` remains. |
| Screenshot retrieval | `BrowserService.get_screenshot_path` resolves from an **in-memory** `_screenshot_refs` map per instance. Scan inspection uses a separate orchestrator `BrowserService`; the app-level service cannot resolve those references. Restart loses all refs; PNGs remain on disk. URL-inspection screenshots are not attached to any scan, so the scan screenshot route cannot serve them. | Add evidence-lifecycle finding; screenshot retrieval is **not durable** and URL-inspection screenshots are orphaned. |
| AI request bounds | URL/domain/question/message are bounded by Pydantic. **CP0.5 added a 1 MiB body cap and explicit finding/history/context limits**; sanitization still happens after validation, before provider calls. | Remaining: token/cost metering and quotas. |
| Stage 1 `F-1` fixed | `loadScan` fetches status/results on mount; browser refresh restored 262 findings. | Correct. |
| Stage 1 `F-2`/`F-3` fixed | `useQueryParam` still has no consumers; only `getLastScanId` uses `scanContext`; launch prefs/per-scan context helpers are unused. | **Not fixed.** |
| Tailwind removed | CSS import removed, but `tailwindcss` and `@tailwindcss/vite` remain in `package.json` and `vite.config.ts` still registers the plugin. | **Partially removed.** |
| Inline styles | 19 remain (18 in `ProteusWorkbench.tsx`, 1 in `ProteusBriefing3D.tsx`); the new URL/AI components have none. | Correct as a count; not zero. |

### 21.2 Additive data model for the new capabilities

The original core model (§4, §5) is unchanged. The new features add three durable entities and one deferred entity. They are **not** merged into scan findings: URL-specific risk and brand-candidate scoring are different evidence models.

| Entity | Purpose | MVP? | Ownership | Retention | Storage shape |
|---|---|---|---|---|---|
| `url_inspections` | Durable record of a URL evaluation when the product needs history, reports, or repeat comparison. | **Optional MVP / recommended** | Organization; `created_by_user_id` for attribution | Configurable (e.g. 90–365 days); hard delete with org; screenshots governed separately | Columns for `organization_id`, `created_by_user_id`, `input_url`, `final_url`, `hostname`, `registrable`, `risk_score`, `severity`, `confidence_score`, `evaluated_at`, `deleted_at`; JSONB for `signals`, `registration`, `infrastructure`, `inspection` |
| `ai_usage_events` | Per-request metering for quota, cost, abuse, and future billing. **Required before any paid or limited AI plan.** | **Yes (when AI is exposed)** | Organization + user + request id | 13 months default (billing-friendly); aggregate older data | Columns: org, user, endpoint, provider, model, input/output/total tokens, estimated cost, status, latency, error code, created_at. Index `(organization_id, created_at)`, `(user_id, created_at)` |
| `ai_analyses` | Optional durable record of an AI explanation for audit/reproducibility. | **Optional** | Organization + user; subject reference | 90 days default; opt-in save | Columns: org, user, subject_type (`finding`/`url_inspection`), subject_id, provider, model, prompt_version, in_scope, created_at; JSONB `output` |
| `ai_conversations` / `ai_messages` | Chat transcript history. | **No** | — | — | Deferred: no product requirement; privacy cost; add only with explicit opt-in and a retention policy |

**Operational vs customer-owned data**
- URL evaluations are **temporary operational data by default** (not persisted unless saved or needed for a report/history).
- AI usage events are **durable operational/metering data**, not customer content.
- AI analysis output is **customer-owned only if the user explicitly saves it**; otherwise ephemeral.
- Do not persist every URL check or every chat turn just because storage exists.

**Provenance rules for new records**
- `url_inspections.signals` stores `provenance` per signal (`lexical`, `static`, `observed`).
- `inspection.errors` is stored verbatim; an inspection failure is never recorded as a clean result.
- AI output is stored with `provider`, `model`, and `prompt_version`; it is **derived commentary**, never evidence, and must retain that label in any UI or report.

### 21.3 Updated entity relationship diagram (target model, including new entities)

```mermaid
erDiagram
    users ||--o{ user_credentials : "authenticates with"
    users ||--o{ sessions : "owns"
    users ||--o{ organization_memberships : "joins"
    users ||--o| organizations : "personal workspace"
    users ||--o{ scans : "creates"
    users ||--o{ url_inspections : "creates"
    users ||--o{ ai_usage_events : "generates"
    users ||--o{ ai_analyses : "requests"

    organizations ||--o{ organization_memberships : "has members"
    organizations ||--o{ scans : "owns"
    organizations ||--o{ scan_findings : "scopes"
    organizations ||--o{ scan_clusters : "scopes"
    organizations ||--o{ url_inspections : "owns"
    organizations ||--o{ ai_usage_events : "meters"
    organizations ||--o{ ai_analyses : "owns"

    scans ||--o{ scan_findings : "contains"
    scans ||--o{ scan_clusters : "contains"

    scan_findings ||--o{ ai_analyses : "may be explained by"
    url_inspections ||--o{ ai_analyses : "may be explained by"

    organizations {
        uuid id PK
        text kind
        text name
        text slug UK
    }
    scans {
        uuid id PK
        uuid organization_id FK
        text brand
        text status
        text engine_version
        timestamptz completed_at
    }
    scan_findings {
        uuid id PK
        uuid scan_id FK
        uuid organization_id FK
        text ascii_form
        text tier
        smallint score
        jsonb facts
        jsonb signals
    }
    url_inspections {
        uuid id PK
        uuid organization_id FK
        uuid created_by_user_id FK
        text input_url
        text final_url
        text hostname
        text registrable
        smallint risk_score
        text severity
        smallint confidence_score
        jsonb signals
        jsonb registration
        jsonb infrastructure
        jsonb inspection
        timestamptz evaluated_at
        timestamptz deleted_at
    }
    ai_usage_events {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        text endpoint
        text provider
        text model
        integer input_tokens
        integer output_tokens
        numeric estimated_cost_usd
        text status
        integer latency_ms
        timestamptz created_at
    }
    ai_analyses {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        text subject_type
        uuid subject_id
        text provider
        text model
        boolean in_scope
        jsonb output
        timestamptz created_at
    }
```

Deferred entities from §4.12 (domains, monitoring, alerts, billing, API keys, audit_logs, reports) remain intentionally absent. `ai_conversations` is not modeled.

### 21.4 Endpoint security matrix (target)

| Endpoint | Current | Target authentication | Minimum role | Ownership predicate |
|---|---|---|---|---|
| `POST /api/scan` | Public | Required | Analyst | Active org; creator attribution |
| `GET /api/scan/{id}/status` | Public | Required | Viewer | `scans.organization_id` |
| `GET /api/scan/{id}/results` | Public | Required | Viewer | `scans.organization_id` |
| `GET /api/export/csv` | Public | Required | Viewer | Scan org |
| `GET /api/export/json` | Public | Required | Viewer | Scan org |
| `GET /api/export/misp/{domain}` | Public | Required | Viewer | Scan org |
| `GET /api/takedown/{domain}` | Public | Required | Analyst | Scan org |
| `GET /api/screenshot/{scan_id}/{ref}` | Public | Required | Viewer | Scan org + reference ownership |
| `GET /` | Public | Public (static) | — | — |
| `POST /api/inspect-url` | Public | Required (or metered anonymous tier) | Analyst | Org; `created_by_user_id` |
| `POST /api/ai/explain-domain` | Public | Required | Analyst | Subject org |
| `POST /api/ai/assistant` | Public | Required | Viewer (message quota) | Org/user usage record |

Public-after-auth candidates: `GET /` only (and future health endpoints). No data endpoint should remain anonymous. A limited anonymous URL check is a product decision, not a default.

### 21.5 Roadmap adjustment

| Checkpoint | Change from §16 |
|---|---|
| CP0 | Now explicitly includes this reconciliation and sign-off on: URL-inspection persistence, AI usage/analysis persistence, SSRF remediation ownership, identity choice. |
| CP1 | **Completed in CP1:** async SQLAlchemy engine/session, Alembic baseline + RLS helper, separate owner/application roles, lifecycle tests. No business tables. DNS rebinding and egress isolation remain a pre-public deployment gate. |
| CP2 | Unchanged. |
| CP3 | Unchanged. |
| CP4 | Expanded: persist **scans + optional URL inspections**, preserving the separate evidence models. |
| CP5 | Expanded: AI usage attribution/quotas, shared rate limiting, security headers, auth on URL/AI endpoints, screenshot lifecycle. |
| CP6 | Unchanged, plus authenticated history/preferences and URL-state completion (F-2/F-3). |

### 21.6 Pointers

- Current system overview: `docs/architecture/PROTEUS_CURRENT_ARCHITECTURE.md`
- Endpoint contracts (implemented + planned): `docs/architecture/STAGE_2_API_SPECIFICATION.md`
- Full reconciliation and security findings: `docs/validation/ARCHITECTURE_RECONCILIATION_REPORT.md`
- CP0.5 remediation result: `docs/validation/CP0_5_SECURITY_REMEDIATION_REPORT.md` (**PASS**, no public-deployment authorization)
- CP1 PostgreSQL foundation: `docs/validation/CP1_POSTGRESQL_FOUNDATION_REPORT.md` (**PASS**, foundation only)

---

## Appendix A — Verified evidence index

| Claim | Evidence |
|---|---|
| In-memory job store | `app.py:131`; warning `app.py:133-135` |
| BackgroundTasks execution | `app.py:551-561`, `app.py:536-548` |
| Scan output structure | `core/schemas.py:112-180`, `252-281` |
| Nine routes, auth-free | `app.py:551-757`; repository-wide search for auth primitives |
| Exports regenerated | `core/exporters.py:82,91,236,296`; `app.py:595-688` |
| Screenshot allowlist precedent | `app.py:691-749` |
| Identity-based auth absent | `docs/validation/DEPLOYMENT_SECURITY_REQUIREMENTS.md:11` |
| Live budgets | `core/resolver.py:34-35,149-150` |
| Provenance refusal to fabricate | `core/intel.py:26-121` |
| Frontend route/404/error boundary | `frontend/src/App.tsx:31-70`; `frontend/src/app/router.tsx:76-104` |
| Frontend restore gap | `ProteusWorkbench.tsx:57,73,221-224` |
| URL-state helper unused | `router.tsx:152`; no consumers |
| Context helpers unused | `scanContext.ts:49-102`; only `App.tsx:20` imports `getLastScanId` |
| Test coupling to `scan_jobs` | `tests/test_screenshot_api.py:84,143` |
| Contract test vocabulary guard | `frontend/tests/contract.test.mjs:438-444` |
| Proxy contract | `vite.config.ts:41-60` |

## Appendix B — What must NOT change

1. `core/scoring.py`, `core/analysis/*`, `core/intel.py`, `core/exporters.py` behaviour.
2. The provenance distinctions (fixture / live / stale / unknown / synthetic) and the copy that enforces them.
3. The live-lookup budgets and the thread offload that fixed responsiveness.
4. The nine existing route paths and response models.
5. The `PROTEUS_API_TARGET` server-side-only convention.
6. The prohibition on production static serving and `/legacy` until authorized.

---

## 22. CP2 identity implementation (2026-11-22)

> Supersedes the “identity deferred” and “no users/sessions” statements in §20. Sections 1-19 remain the target design for organizations, tenancy, and persistence.

**Implemented in CP2**

| Area | Result |
|---|---|
| Identity | First-party email/password accounts; invite-only; no external IdP, no Firebase, no JWT browser sessions |
| Tables | `users`, `user_sessions`, `invitations`, `password_reset_tokens` only (migration `0003_identity`) |
| Sessions | Opaque 256-bit tokens, SHA-256 stored, DB-backed; 8 h idle / 30 d absolute; rotation on login |
| Passwords | Argon2id (19 MiB, t=2, p=1), rehash on policy change |
| CSRF | Session-bound double-submit token + trusted-origin validation |
| Reset | Single-use 45-minute token, prior tokens invalidated, all sessions revoked, uniform responses |
| Bootstrap | `scripts/invite_user.py` only; no registration/invitation HTTP route; no default account |
| Frontend | `/login`, `/register`, `/reset-password`, header account slot |

**Still not implemented (unchanged target):** organizations, workspaces, memberships, roles, tenant authorization/RLS policies, scan/URL/AI/screenshot/export persistence, password change, session management, production email delivery, distributed rate limiting.

**Authoritative evidence:** `docs/validation/CP2_IDENTITY_IMPLEMENTATION_REPORT.md`.

