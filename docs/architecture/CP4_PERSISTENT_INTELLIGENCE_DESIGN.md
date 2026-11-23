# PROTEUS — CP4 Persistent Intelligence & Tenant-Owned Data — Design

**Date:** 2026-11-22
**Status:** **DESIGN ONLY — awaiting approval.** No CP4 implementation has been started.
**Baseline:** `main` @ `abc75a4` plus the CP1/CP2/CP3 working tree. No commits, resets, stashes, or discarded work.
**Approval gate:** implementation must not begin until this document is approved. No Redis, Celery, RabbitMQ, broker, or external scheduler is proposed.

---

## 1. Mandatory inspection findings

### 1.1 Current scan lifecycle (verified in source)

| Concern | Current implementation |
|---|---|
| Job store | `scan_jobs: dict[UUID, ScanJob]` module global in `app.py` |
| Job model | `ScanJob` Pydantic model: request, state, progress counters, results, timestamps |
| Creation | `POST /api/scan` creates the dict entry and schedules `run_scan_job` via FastAPI `BackgroundTasks` |
| Claiming | None; the background task reads the dict entry |
| Progress | Mutated in memory during the candidate loop; polled via `GET /status` |
| Results | `ScanResults` assembled in memory; `GET /results` returns the object |
| Failure | `run_scan_job` sets `FAILED` and stores `Type: message` in memory |
| Restart | Everything is lost; no recovery |
| Multi-worker | Explicitly unsupported (code comment); one Granian worker today |
| Exports | Read `scan_jobs[scan_id].results`; no auth |
| Screenshot retrieval | Authorized against in-memory results; file path map lives in a `BrowserService` instance |
| Screenshot creation | Scan inspections use the orchestrator's own lazily-created `BrowserService`; URL inspections use the app-level `BrowserService` |
| URL inspection | `POST /api/inspect-url` evaluates and returns; nothing is stored; public + per-IP rate limit |
| Tenant model | CP3 organizations, memberships, roles, transaction-local context, RLS |
| Frontend | Raw `fetch`; scan launched from the landing/workbench; status polling; `/scan/{id}` restores by re-reading the API |

### 1.2 Persistence-relevant findings

- The scan engine (`generate`, resolver, `analyze_candidate`, `sort_findings`, `build_geo_data`, `build_campaign_clusters`, `assess_domain`, confidence/impact calculators) produces complete `FindingSchema` and `ClusterSchema` objects. Recomputing nothing on read is feasible by storing those exact payloads.
- Findings are deeply nested (candidate provenance, DNS facts, signals, OSINT, timeline, DNA, drift, inspection evidence, confidence, business impact). Normalizing every field would either lose fidelity or duplicate the engine schema in SQL.
- Clusters are structured JSON with members, evidence, edges, cores, bridges, cohesion, pivot, and summary metrics; there is no database identifier in the engine output.
- `ScanResults` additionally contains `generated`, `tiers`, `impact`, `geo`, and `completed_at`.
- Exporters accept `Finding`-shaped objects (duck-typed); a validated `FindingSchema` works exactly as today.
- Screenshot references are opaque IDs in `InspectionResultSchema.screenshots`; the files are written outside static directories; only the in-memory `BrowserService` can resolve a reference to a path.
- `POST /api/scan`, status, results, exports, takedown, and screenshot are unauthenticated; there is no organization boundary.
- The frontend relies on: `scan_id` in `ScanResponse`; `status`, `progress_pct`, `current_step`, `domains_total`, `domains_processed`, `findings_so_far`, `started_at`, `updated_at`, `error` in `ScanProgress`; and the exact `ScanResults` shape including `findings`, `clusters`, `geo`, `impact`, `tiers`.

### 1.3 In-memory vs proposed persistent model

| Aspect | In-memory (today) | Proposed CP4 |
|---|---|---|
| Source of truth | One process's `dict` | PostgreSQL rows |
| Ownership | None | `organization_id` + creator on every record |
| Authorization | None | CP3 tenant dependency + RLS |
| Restart | Jobs/results gone | Queued recover; running marked interrupted; completed reload |
| Duplicate execution | Not possible only because one dict/process | Atomic conditional claim + worker id + lease |
| Progress | In-memory mutation | Bounded DB updates (stage changes + throttled percent) |
| Results | Python objects | Findings/clusters/summary in PostgreSQL; API rebuilds identical Pydantic objects |
| Cross-worker | Unsupported | Still **not** claimed; single-process remains the deployment model. DB claim/lease makes duplicate execution safe and future workers possible |
| Exports | Dict lookup | Tenant-authorized DB retrieval, same exporters |
| Failure | `Type: message` in memory | Sanitized code/message persisted; full detail logged only |
| Screenshots | Process-local refs | **Deferred** (see §11) |

---

## 2. Proposed relational data model

All tenant tables carry `organization_id uuid NOT NULL` and `created_by_user_id uuid NOT NULL` where applicable, and are RLS-protected (§7).

### 2.1 `scans`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | `gen_random_uuid()` |
| `organization_id` | uuid NOT NULL | FK `organizations(id)` ON DELETE RESTRICT |
| `created_by_user_id` | uuid NOT NULL | FK `users(id)` ON DELETE RESTRICT |
| `brand` | varchar(253) | scan target |
| `scan_pass` | smallint | 1/2, DB check |
| `online_enrich` | boolean | config |
| `inspect_websites` | boolean | config |
| `allowlist` | jsonb | normalized list, bounded |
| `status` | varchar(16) | `queued`, `running`, `completed`, `failed`, `cancelled` |
| `progress_pct` | smallint | 0–100, check |
| `current_step` | varchar(80) | bounded stage label |
| `domains_total` | int | ≥0 |
| `domains_processed` | int | ≥0 and ≤ total |
| `findings_so_far` | int | ≥0 |
| `failure_code` | varchar(40) | machine code, sanitized |
| `failure_message` | varchar(500) | sanitized operator-safe message |
| `worker_id` | varchar(80) | boot id + task discriminator |
| `lease_expires_at` | timestamptz | claim heartbeat |
| `created_at` | timestamptz | server default |
| `started_at` | timestamptz | nullable |
| `completed_at` | timestamptz | nullable |
| `updated_at` | timestamptz | server default/on update |

Constraints/indexes:

- `ck_scans_status` valid states; `ck_scans_progress` 0–100; `ck_scans_pass`.
- `uq_scans_id_org UNIQUE (id, organization_id)` — enables composite child FKs that enforce organization consistency.
- `ix_scans_org_created (organization_id, created_at DESC)` — history pagination.
- `ix_scans_status (status)` — recovery/claim scans.
- `ix_scans_creator (created_by_user_id)`.
- `ix_scans_org_status (organization_id, status)` — active/history filters.

The request config is stored as explicit columns (`brand`, `scan_pass`, `online_enrich`, `inspect_websites`, `allowlist`) instead of one JSON blob because the frontend shows it and history filters on it.

### 2.2 `scan_findings`

**Decision: indexed relational identity + full JSONB payload.** Normalizing every nested field would duplicate the intelligence contract and risk semantic drift; storing only JSON would prevent tenant/scan enforcement and sorting. The hybrid keeps exact engine output and gives DB-enforced relationships.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `scan_id` | uuid NOT NULL | |
| `organization_id` | uuid NOT NULL | |
| `position` | int NOT NULL | deterministic result order |
| `domain` | varchar(253) | candidate domain |
| `ascii_form` | varchar(253) | |
| `registrable` | varchar(253) | |
| `tier` | varchar(16) | CRITICAL/HIGH/WATCH/LOW |
| `score` | smallint | 0–100 |
| `similarity_pct` | smallint | 0–100 |
| `status` | varchar(24) | LIVE INFRA / FIXTURE / DRIFT DETECTED / UNRESOLVED |
| `payload` | jsonb NOT NULL | exact `FindingSchema.model_dump(mode="json")` |
| `created_at` | timestamptz | |

- `FOREIGN KEY (scan_id, organization_id) REFERENCES scans(id, organization_id) ON DELETE CASCADE` — child cannot belong to a different organization than its scan; deleting a scan is not implemented in CP4, but the cascade is intentional for a future controlled delete.
- `UNIQUE (scan_id, position)` — stable ordering and duplicate-safe inserts.
- `ix_scan_findings_scan (scan_id, position)`; `ix_scan_findings_org (organization_id)`.
- `CHECK (octet_length(payload::text) <= 1048576)` — bounded per-finding payload; values above the limit fail the scan with a sanitized persistence error (never silently truncate evidence).
- Payload is revalidated with `FindingSchema.model_validate()` on read; database values are never trusted blindly.

### 2.3 `scan_clusters`

Hybrid like findings, because clusters are engine-defined structured evidence.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `scan_id` | uuid NOT NULL | |
| `organization_id` | uuid NOT NULL | |
| `position` | int NOT NULL | display order |
| `cluster_key` | char(64) | SHA-256 of canonical cluster JSON |
| `asn` | varchar(64) | summary |
| `ip` | varchar(45) | summary |
| `threats` | int | summary |
| `confidence` | smallint | summary |
| `highest_severity` | varchar(16) | summary |
| `member_count` | int | summary |
| `payload` | jsonb NOT NULL | exact `ClusterSchema.model_dump(mode="json")` |
| `created_at` | timestamptz | |

- Composite FK `(scan_id, organization_id)` → scans, same rationale.
- `UNIQUE (scan_id, position)`; `UNIQUE (scan_id, cluster_key)` (identical clusters produced twice would be a deterministic duplicate).
- Index `ix_scan_clusters_scan (scan_id, position)`.
- Payload bound 1 MiB with a DB check.

### 2.4 `scan_summaries` (1:1)

Separate from `scans` so history/list queries never load large JSON.

| Column | Type | Notes |
|---|---|---|
| `scan_id` | uuid PK | |
| `organization_id` | uuid NOT NULL | |
| `generated_count` | int | candidate count |
| `tier_counts` | jsonb | exact `tiers` |
| `impact` | jsonb | exact aggregate impact |
| `geo` | jsonb | exact `geo` list |
| `created_at` | timestamptz | |

- Composite FK `(scan_id, organization_id)` → scans ON DELETE CASCADE.
- `CHECK` on each JSON payload size (≤ 1 MiB).
- Only written in the **same transaction** that writes findings/clusters and marks the scan completed; absence means the scan is not completed.

### 2.5 `url_inspections`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid NOT NULL | FK organizations RESTRICT |
| `created_by_user_id` | uuid NOT NULL | FK users RESTRICT |
| `submitted_url` | text | ≤2048, validated by existing request schema |
| `hostname` | varchar(253) | normalized |
| `registrable` | varchar(253) | |
| `status` | varchar(16) | `completed`, `failed` |
| `risk_score` | smallint | 0–100 |
| `severity` | varchar(16) | Tier |
| `confidence_score` | smallint | |
| `confidence_level` | varchar(16) | |
| `result` | jsonb NULL | exact `UrlRiskEvaluation` dump (completed) |
| `failure_code` | varchar(40) | sanitized |
| `failure_message` | varchar(500) | sanitized |
| `evaluated_at` | timestamptz | |
| `created_at` | timestamptz | retention key |
| `updated_at` | timestamptz | |

- `CHECK (octet_length(coalesce(result::text,'')) <= 1048576)` — bounded snapshot; actual visible text is already capped at 256 KiB by the browser evidence extractor.
- `ix_url_inspections_org_created (organization_id, created_at DESC)`; `ix_url_inspections_created (created_at)` for retention.
- Provenance (`lexical`, `static`, `observed`) and unavailable/error states remain inside the preserved evaluation payload; nothing is flattened or reinterpreted.

### 2.6 Progress

No progress-event table. `scans` holds the latest bounded snapshot. This avoids unbounded writes and preserves the existing status contract. Updates are throttled (§5.4).

---

## 3. Scan state machine

```
                 claim (atomic)
   queued ───────────────────────► running
     │                               │
     │ cancel (reserved)             ├── results committed ──► completed (terminal)
     ▼                               ├── exception/interruption ► failed (terminal)
  cancelled (terminal)               └── cancel (reserved) ───► cancelled (terminal)
```

- States: `queued`, `running`, `completed`, `failed`, `cancelled`.
- Allowed: `queued→running`, `queued→cancelled`, `running→completed`, `running→failed`, `running→cancelled`.
- Terminal: `completed`, `failed`, `cancelled`; no transitions out.
- DB check enforces the state vocabulary; conditional `UPDATE … WHERE status = …` enforces transitions atomically.
- Progress updates are allowed only while `running`; completion/failure updates are allowed only while `running` with the matching `worker_id` (except the startup recovery function).
- CP4 exposes no cancellation endpoint; `cancelled` is reserved and documented. Adding it later needs only a conditional update + cooperative check in the candidate loop.

API mapping: `queued→ScanStatus.PENDING`, `running→RUNNING`, `completed→COMPLETE`, `failed→FAILED`, `cancelled→FAILED` with a sanitized message. The existing `ScanStatus` enum is unchanged, preserving the frontend contract.

---

## 4. Scan creation and ownership

- `POST /api/scan` requires:
  - valid CP2 session,
  - trusted `Origin` + `X-CSRF-Token` (existing CP2 protections),
  - `X-Organization-Id` header (UUID),
  - active membership in that organization,
  - role `owner`, `admin`, or `member` (**viewer is read-only**).
- The tenant dependency validates membership first and sets transaction-local organization context; only then is the scan row inserted.
- The client-supplied organization id is untrusted input; it is validated exactly like CP3 route ids. A missing/invalid header → `400`; unknown organization or non-membership → uniform `404`; insufficient role → `403`.
- The scan stores the validated `organization_id` and `created_by_user_id`; neither can be changed later (no update endpoint exposes them).
- One transaction creates the scan as `queued`; the background task starts only after commit. The response remains `ScanResponse` with status `pending`.

**Read/addressing model**

- Scan reads (`status`, `results`, exports, takedown, screenshot) are addressed by scan UUID without requiring an organization header. This keeps deep links, exports, and image URLs workable.
- The RLS `scans` SELECT policy exposes rows only for organizations where the current user has an active membership (or the current organization context). The handler therefore:
  1. loads the scan row (pre-context, membership-visible),
  2. loads the caller's active membership and role for `scan.organization_id`,
  3. sets transaction-local organization context,
  4. reads findings/clusters/summary under strict context-only policies.
- Missing scan and non-membership both return `404 Scan not found` (no enumeration).
- Revoked membership fails step 2 immediately, even for a previously fetched UUID.
- Frontend organization switching clears scan state; reads still authorize any organization the user belongs to (a user may legitimately open a scan link from another organization).

**Role matrix for CP4**

| Operation | Owner | Admin | Member | Viewer |
|---|---|---|---|---|
| Create scan / URL inspection | ✅ | ✅ | ✅ | ❌ |
| Read scan, results, findings, clusters | ✅ | ✅ | ✅ | ✅ |
| Exports / takedown / screenshot | ✅ | ✅ | ✅ | ✅ |
| List scan and URL history | ✅ | ✅ | ✅ | ✅ |
| Delete/cancel scan | not in CP4 | | | |

Process-local scan-creation rate limiting (e.g., 10/hour/user) will reuse `core.ratelimit`; not a distributed control.

---

## 5. Execution architecture (smallest reliable integration)

No new queue/broker. FastAPI `BackgroundTasks` remains the executor; PostgreSQL becomes the source of truth.

### 5.1 Create

1. Validate session/CSRF/org/role.
2. Insert `scans` row `status='queued'`, progress 0, `current_step='queued'`.
3. Commit.
4. Schedule `run_scan_job(scan_id, organization_id, worker_boot_id)` in-process.
5. Return existing `ScanResponse`.

### 5.2 Claim

Before any engine work, the task opens a short session, sets only the organization context (the worker is not a user), and conditionally claims:

```sql
UPDATE scans
SET status='running', worker_id=:worker, started_at=now(),
    lease_expires_at=now()+ :lease_seconds * interval '1 second',
    current_step='starting', updated_at=now()
WHERE id=:scan_id AND status='queued' AND organization_id=:organization_id
RETURNING brand, scan_pass, online_enrich, inspect_websites, allowlist;
```

Zero rows → another task already claimed it, or it was cancelled/deleted: exit silently (log at debug/info). This is the duplicate-execution guard; it does not depend on process locks.

### 5.3 Execute

The existing `_run_scan_job` body is retained verbatim in sequence:

- generate candidates, resolve/enrich, analyze, sort, geo, clusters,
- optional inspection orchestration + final reassessment,
- build `FindingSchema` list and final clusters.

The only changes are:
- state loaded from the claimed DB row rather than a dict,
- progress written to the DB instead of a dict,
- results persisted before terminal state.

Engine semantics, thresholds, budgets, provenance, scoring, and ordering are untouched.

### 5.4 Progress persistence

- Stage changes (`starting`, `generating candidates`, `analyzing`, `enriching findings`, `inspecting websites`, `persisting results`, `complete`) are written immediately.
- Percentage/domain counters are written at most every `PROTEUS_SCAN_PROGRESS_MIN_INTERVAL_SECONDS` (default 2 s) and on the final iteration; a monotonic in-memory guard prevents out-of-order writes.
- Every progress write extends `lease_expires_at` by `PROTEUS_SCAN_LEASE_SECONDS` (default 120).
- Each write is a short transaction with organization context; `WHERE status='running' AND worker_id=:worker` prevents overwriting terminal states or another worker's row.
- Write volume is roughly ≤ 1 update / 2 s + stage changes, independent of candidate count.

### 5.5 Persist results and complete (single transaction)

1. Open a session, set organization context.
2. Insert findings in one batch (`position` 0..n), clusters in one batch, then the summary row.
3. In the **same transaction**, conditionally update the scan:
   ```sql
   UPDATE scans SET status='completed', progress_pct=100, current_step='complete',
          findings_so_far=:n, completed_at=now(), updated_at=now(),
          lease_expires_at=NULL
   WHERE id=:id AND status='running' AND worker_id=:worker;
   ```
4. If the update affects zero rows, roll back (do not commit orphan results).
5. Commit. Results and completion are atomic: a scan can never be `completed` without its result rows.

### 5.6 Failure

`run_scan_job` catches unexpected exceptions, logs the full exception server-side, and persists a **sanitized** terminal failure in a separate short transaction:

- `failure_code` (e.g., `engine_error`, `persistence_error`, `interrupted`),
- `failure_message` (fixed generic text or a curated message; never `str(exc)` and never stack traces),
- `status='failed'`, `completed_at`, lease cleared, conditional on `status='running' AND worker_id=:worker`.

Partial results are never committed because result persistence is one transaction.

---

## 6. Job claiming, leases, and concurrency

- Claim is a single conditional `UPDATE … RETURNING`, atomic under PostgreSQL row locking.
- `worker_id` = process boot UUID + task discriminator; it distinguishes claims and prevents stale writers.
- `lease_expires_at` is refreshed by progress writes.
- A stale-claim sweep can mark `running` rows with expired leases as `failed` (`interrupted_lease`), tested directly.
- CP4 remains **single-process**: the FastAPI/Granian deployment runs one worker. The DB claim is still required for safety and tested under concurrent calls.
- Multi-worker execution is **not claimed**. If future deployment adds workers, a periodic stale-claim sweep and unique claiming are already in place, but no distributed scheduling is introduced now.
- Idempotency keys are **not** introduced. Double-submit protection is frontend-side (disable while launching); a duplicate POST creates a second scan, which is explicit and honest. Rationale: an idempotency table/expiry/uniqueness is not justified by current usage; documented as a limitation.

---

## 7. Organization ownership, authorization, and RLS

### 7.1 Access helper

- `get_scan_context(scan_id)` (new dependency): session → load scan (RLS membership-visible) → active membership check → set organization context → return `(scan, membership, role)`.
- `get_header_tenant_context()` for creation/list: reads `X-Organization-Id`, rejects missing/invalid (`400`), delegates to CP3 membership/organization validation (`404`/`403`).
- CP3 `get_tenant_context` remains unchanged for organization endpoints.
- No client-provided organization id is used without membership validation.

### 7.2 RLS policies

All new tables: `ENABLE ROW LEVEL SECURITY`; `FORCE` on all (no membership helper needed for CP4 tables).

**`scans`**

- SELECT: `organization_id = current_organization_id() OR organization_id IN (SELECT organization_id FROM organization_memberships WHERE user_id = current_user_id() AND status='active')` — supports resource-addressed reads before org context; still limited to the caller's active organizations.
- INSERT: `organization_id = current_organization_id() AND created_by_user_id = current_user_id()`.
- UPDATE: `organization_id = current_organization_id()` (USING and WITH CHECK). Workers set context from the trusted scan row; API may only update after authorization. No DELETE policy in CP4.

**`scan_findings`, `scan_clusters`, `scan_summaries`**

- SELECT/INSERT/UPDATE/DELETE: `organization_id = current_organization_id()`. No membership lookup in policies; handlers must establish context after authorization. Child rows additionally carry the composite FK to the parent scan, so organization consistency is database-enforced.
- No DELETE policy needed except cascade from a future controlled scan delete; explicit deletes are not exposed.

**`url_inspections`**

- SELECT/INSERT/UPDATE/DELETE: `organization_id = current_organization_id()`; API list/detail requires the organization header and CP3 tenant context.

**Privileges**

- App role remains non-owner, no `BYPASSRLS`, no `CREATE`; DML via CP1 default privileges.
- Worker runs as the same app role; it sets organization context from the claimed scan row, never owner credentials.

### 7.3 Narrow SECURITY DEFINER maintenance functions

Two maintenance paths cannot run under RLS without a user context:

1. **Startup recovery** must find `running`/`queued` scans across organizations.
2. **URL retention cleanup** must delete expired rows across organizations in bounded batches.

Proposed functions, owned by the migration role, `STABLE`/`VOLATILE` as appropriate, `SET search_path = pg_catalog, public`:

- `public.recover_interrupted_scans(current_worker text, grace_seconds int) RETURNS integer`
  Marks `running` scans with `lease_expires_at < now() - grace` **or** `worker_id <> current_worker` (single-process mode) as `failed` with `failure_code='interrupted'`, sanitized message, completed timestamp; returns row count. Returns no payloads.
- `public.list_queued_scans(limit int) RETURNS TABLE(scan_id uuid, organization_id uuid)`
  Returns queued scan ids/org ids for re-scheduling after restart; limit bounded (e.g., 100).
- `public.cleanup_url_inspections(cutoff timestamptz, batch int) RETURNS integer`
  Deletes at most `batch` expired URL inspection rows, returns count.

Threat model: they expose only control-plane ids/counts, take no caller-controlled SQL, and cannot read result payloads. EXECUTE is granted to the runtime role (or left PUBLIC in the current two-role deployment, documented). They are the only new privileged SQL surface; no broad table access is granted.

---

## 8. URL inspection persistence

- `POST /api/inspect-url` becomes authenticated:
  - session + CSRF + `X-Organization-Id`,
  - role owner/admin/member,
  - existing per-IP evaluator rate limit retained (add per-user limit).
- It still calls the existing `evaluate_url_risk` with the app-level BrowserService. SSRF policy, evidence extraction, and classification are unchanged.
- On success, the exact `UrlRiskEvaluation` dump is stored with summary columns and `status='completed'`.
- On `UrlRiskError`/evaluation failure, a `status='failed'` row is stored with a sanitized code/message, then the existing `422` response is returned. Source-unavailable signals remain inside successful payloads and are never converted to "clean".
- Response compatibility: the same `UrlRiskEvaluation` body plus an additive `inspection_id` field (or `X-Inspection-Id` response header) so the client can load the saved record. No existing field changes.
- New endpoints:
  - `GET /api/url-inspections?limit=&offset=` (requires `X-Organization-Id`; viewer+; newest first; bounded page size).
  - `GET /api/url-inspections/{id}` (requires `X-Organization-Id`; viewer+; uniform 404 across tenants).
- Payload validation/size: serialize with `model_dump(mode="json")`; enforce `PROTEUS_URL_INSPECTION_MAX_BYTES` (default 1 MiB) before insert; DB check as backstop. Oversized output fails the request explicitly rather than storing a truncated/misleading snapshot.
- No raw filesystem paths or prohibited internal addresses are added. The evaluator's existing response filtering is preserved.
- **Retention:** `PROTEUS_URL_INSPECTION_RETENTION_DAYS` default **180** (within the approved 90–365 range). Cleanup runs:
  - once at startup, and
  - opportunistically after an inspection creation, at most once per hour per process,
  - using the bounded definer function in batches of 500,
  - logging only count and cutoff, never URLs or payloads.
  Completions/failures are both eligible; no active operation is deleted because rows are written only after evaluation finishes.
- Scans are **not** auto-deleted in CP4.

---

## 9. Screenshot and browser evidence decision

**Decision: option 2 — screenshots remain outside CP4 persistence; the limitation is documented and a dedicated follow-up checkpoint is defined.**

Rationale:

- Scan screenshots are created by the orchestrator's private `BrowserService`; URL screenshots by the app-level service. The current reference→path maps are process-local and split.
- A safe implementation needs durable metadata + files/objects, organization ownership, authorized retrieval, path-traversal protection, quotas, file-size limits, orphan cleanup, and retention. Doing a partial version now would create a second unsafe evidence path and an unverifiable durability claim.
- CP4 already introduces a large execution/persistence surface; screenshots are independent evidence, not required for scan results to survive.

CP4 behavior:

- Persisted `FindingSchema.inspection.screenshots` keeps the exact opaque references produced today.
- `GET /api/screenshot/{scan_id}/{reference_id}` additionally requires authentication and scan membership (tenant boundary). It resolves only through the live `BrowserService`; after a restart, references from a previous process return `404` (or `503` if the browser service is unavailable).
- No API or documentation claims screenshot durability.
- Orphan PNG files on disk and their retention are explicitly deferred.
- Follow-up checkpoint (proposed CP4.5): screenshot metadata table (`scan_id`/`url_inspection_id`, org, kind, storage key, bytes, dimensions, checksum), object/file storage with quotas, authorized retrieval, retention + orphan reconciliation.

---

## 10. API changes and compatibility

### 10.1 Changed routes

| Route | Change |
|---|---|
| `POST /api/scan` | **Auth + CSRF + `X-Organization-Id` required**; role member+; persists queued scan; same `ScanResponse` |
| `GET /api/scan/{id}/status` | Auth + scan membership; DB-backed; same `ScanProgress` fields; sanitized `error` |
| `GET /api/scan/{id}/results` | Auth + membership; DB rebuild; same `ScanResults`; `409` until completed |
| `GET /api/export/csv` | Auth + membership; same CSV body/headers |
| `GET /api/export/json` | Auth + membership; same JSON body |
| `GET /api/export/misp/{domain}` | Auth + membership; same event JSON |
| `GET /api/takedown/{domain}` | Auth + membership; same response |
| `GET /api/screenshot/{scan_id}/{ref}` | Auth + membership; still live-process-only |
| `POST /api/inspect-url` | **Auth + CSRF + `X-Organization-Id`**, role member+; persists; same evaluation + additive `inspection_id` |

Errors become consistent JSON `{"detail": ...}` for new/auth failures; existing success bodies are byte-compatible in shape. `GET /` static legacy page remains public and contains no customer data.

### 10.2 New routes

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/scans` | session + `X-Organization-Id` | paginated scan history (summaries only) |
| GET | `/api/url-inspections` | session + `X-Organization-Id` | paginated URL inspection history |
| GET | `/api/url-inspections/{id}` | session + `X-Organization-Id` | stored URL evaluation |

`GET /api/scans` response: `{items:[{scan_id, brand, status, progress_pct, current_step, findings_count, created_at, started_at, completed_at}], next_offset}`; `limit` bounded 1–100, default 20.

### 10.3 Unchanged

- `ScanRequest`, `ScanResponse`, `ScanProgress`, `ScanResults`, `FindingSchema`, `ClusterSchema`, export formats, MISP/takedown generation.
- No finding/cluster field is renamed, recalculated, or reordered.

---

## 11. Frontend integration

1. **Auth/org gating**
   - `ProteusWorkbench` uses `useAuth` + `useOrganizations`.
   - Signed out or no active organization → launch form shows a sign-in/organization prompt instead of calling the API.
   - Scan/URL/takedown/export requests send `X-Organization-Id` (and CSRF for POSTs).
2. **Scan creation**
   - POST includes the active organization id; no org id in the body.
   - Launch button disabled while in flight (double-submit mitigation).
3. **History**
   - On launch view, load `GET /api/scans?limit=10` for the active org; show brand/status/time; clicking opens `/scan/{id}`.
4. **Refresh/restart**
   - `/scan/{id}` keeps using status/results; now served from PostgreSQL, so a backend restart no longer loses completed scans.
5. **Organization switching**
   - An effect keyed on the active organization id clears `currentScanId`, `currentData`, scan errors, and in-progress flags; reloads history.
   - Does not clear unrelated UI state.
6. **Progress/failure**
   - Polling logic unchanged; `failed` shows the sanitized message from the API; `pending` covers queued.
7. **URL evaluator**
   - Uses the same org/CSRF headers; requires sign-in; shows auth/authorization errors; optionally lists saved inspections (minimal: link/ID, not a redesign).
8. **No redesign** of dossier, map, clusters, filters, exports, or the 3D surfaces.

---

## 12. Performance, indexing, and query patterns

| Query | Index |
|---|---|
| History page for org | `scans (organization_id, created_at DESC)` |
| Status poll by id | PK (`id`) |
| Results: scan row + summary + findings + clusters | PKs + `scan_findings (scan_id, position)`, `scan_clusters (scan_id, position)` |
| Exports | findings by `scan_id, position` |
| Recovery/claim | `scans (status)`, conditional PK update |
| URL history for org | `url_inspections (organization_id, created_at DESC)` |
| URL retention | `url_inspections (created_at)` |
| Screenshot authorization | findings joined by scan; payload screenshot references (small) |

- Summary is loaded without findings; history loads no payloads.
- Findings/clusters load in one query each, ordered by `position` (no N+1).
- Response assembly is linear in result size.
- Results transaction is bounded by one scan’s output (≤2000 candidates; findings far fewer); no long-running transaction spans the scan.
- History/URL lists are paginated (`limit`/`offset`); maximum page size 100.
- Payload caps: 1 MiB per finding/cluster/URL evaluation, 1 MiB per summary JSON; oversized output fails explicitly.

---

## 13. Retention and cleanup

| Data | Policy |
|---|---|
| Completed/failed scans + findings/clusters/summaries | **No automatic deletion** in CP4 (explicit retention policy not approved) |
| URL inspections | Default **180 days**, configurable `PROTEUS_URL_INSPECTION_RETENTION_DAYS`; bounded batches of 500, startup + hourly-opportunistic; definer function; idempotent; logs counts only |
| Running scans on restart | Marked `failed: interrupted` (single-process) or after lease expiry; never completed |
| Queued scans on restart | Re-scheduled from `list_queued_scans` |
| Progress events | None (no event table) |
| Screenshots | Deferred (§9); no cleanup added |
| Membership revocation | Does **not** delete scans; access is denied through membership/RLS immediately |
| Organization deactivation | Existing CP3 behavior; scans retained but inaccessible through tenancy routes; deletion policy deferred |

Cleanup is safe under concurrency: `DELETE … WHERE id IN (SELECT … ORDER BY created_at LIMIT batch)`; repeated runs delete more; rows created during cleanup are newer than the cutoff.

---

## 14. Migration and rollback strategy

Migration `0005_persistent_intelligence` (down_revision `0004_tenancy`):

1. Create `scans`, `scan_findings`, `scan_clusters`, `scan_summaries`, `url_inspections` with constraints/indexes.
2. Enable + force RLS and create policies (§7.2).
3. Create the three narrow definer functions (§7.3) and document them.
4. No backfill from memory is possible or desirable; existing in-memory jobs disappear on deployment. CP3 data is untouched.
5. Grant DML via existing default privileges (owner-created objects); no schema ownership change.

Downgrade:

1. Drop policies/functions (dependency order).
2. Drop `url_inspections`, `scan_summaries`, `scan_clusters`, `scan_findings`, `scans`.
3. No CP2/CP3 table is altered.

Application rollback requires reverting the CP4 code (Git is not used to commit here); the previous in-memory scanner is restored from the working tree. CP4 does not migrate or rewrite CP2/CP3 data.

---

## 15. Testing strategy (real PostgreSQL 16)

### 15.1 Persistence

- Create scan → row `queued`; ownership columns set.
- Claim → `running`, worker/lease/started set; duplicate claim returns 0.
- Progress updates bounded, monotonic, terminal-protected.
- Findings/clusters/summary round-trip exactly (`model_validate` equals engine output; field-by-field and order checks).
- Results committed before completion; simulate a failure between inserts and completion → no completed scan, no partial results.
- Failure persistence: sanitized code/message; no exception text/stack.
- Retrieval after manager restart / new app lifecycle returns identical payloads.
- Migration upgrade/downgrade to/from `0004_tenancy`.

### 15.2 Tenant isolation

- Org A cannot read B’s scan, findings, clusters, summary, URL inspections (API `404` and direct RLS zero rows).
- Guessed UUIDs fail.
- Cross-tenant exports/screenshot/takedown return uniform errors.
- Revoked membership blocks subsequent reads immediately.
- Missing organization context sees zero CP4 rows.
- Wrong organization context sees zero rows.
- App role cannot bypass/disable RLS; FORCE flags asserted.
- RLS with the real app role (not owner).

### 15.3 Execution

- Concurrent `run_scan_job` invocations → one execution/one completed result.
- Duplicate claim race → one winner.
- Lease expiry recovery marks stale running scans failed.
- Startup recovery marks interrupted running scans failed (never completed) and re-schedules queued scans.
- Terminal states are immutable (late progress/completion writes rejected).
- Results transaction rollback leaves no children.
- Engine paths (fixture/live/online/inspection) remain unchanged via existing scanner tests.

### 15.4 URL inspections

- Durable retrieval equal to the live evaluation (provenance and errors preserved).
- Unavailable sources remain unavailable, not clean.
- Failed evaluation persisted with sanitized error.
- Retention cutoff deletes only expired rows, bounded batches, idempotent; active rows untouched.
- Payload limit behavior.
- SSRF regression tests remain green (no policy change).

### 15.5 API/frontend

- Unauthenticated scan/export/screenshot/url routes → 401.
- Viewer create → 403; member/admin/owner create → 201/200.
- Org header missing/invalid → 400/404.
- Existing success response shapes unchanged (golden comparisons).
- Refresh restore and history pagination.
- Org switch clears scan state (component/contract test; live Firefox flow).
- Failed/interrupted scan presentation.
- Frontend typecheck, contract tests, production build.

### 15.6 Regression

Full backend suite, existing scanner/Stage 4/5 intelligence tests, URL/AI tests, frontend tests, TypeScript, build. PostgreSQL tests run against the dedicated CP4 database; skipped only when credentials are absent, reported explicitly.

---

## 16. Security considerations

- Tenant IDs from clients are untrusted; creation requires a validated header, reads derive the organization from the row and re-check membership.
- RLS is the database backstop; application checks alone are not claimed.
- Failure messages are sanitized; exception detail stays in server logs.
- URL inspection payloads preserve existing SSRF filtering; no internal destinations or filesystem paths are added.
- Worker context is set from the trusted scan row, not request input; workers use the app role, never the migration owner.
- No secrets are stored in scan/URL payloads.
- Membership revocation and organization deactivation deny access immediately; records are retained.
- Screenshot retrieval now requires membership; durability is explicitly not claimed.
- Process-local rate limits remain; no distributed protection is claimed.
- Definition functions are narrow, search-path pinned, and return ids/counts only; documented ownership and threat model.
- Idempotency keys are not implemented; duplicate POSTs can create duplicate scans (documented; frontend disables the button).
- Single-process execution remains a documented limitation; DB claiming prevents duplicate execution but does not make the app horizontally scalable.

---

## 17. Scope and approval checklist

Included: scans, findings, clusters, summaries, durable progress/state, ownership/RLS, URL inspection persistence + retention, API auth, scan history, frontend compatibility, recovery/claiming, docs/tests.

Explicitly excluded: AI usage/conversation persistence, billing/quotas, SIEM, distributed queues/workers, new identity/authorization models, deployment changes, screenshot durability, scan deletion, cancellation endpoint, idempotency keys, automatic scan retention.

**Approval requested for:** the schema (§2), JSONB payload decision (§2.2/2.3), 1:1 summary table, header-based creation + row-derived reads, maintenance definer functions (§7.3), single-process recovery semantics (§6), screenshot deferral (§9), URL retention default 180 days, and the API changes (§10).

Implementation will not start until this design is approved.

---

## 18. Implementation note (2026-11-22)

CP4 was implemented from this design. Final deviations and clarifications:

- **RLS FORCE scope:** `scan_findings`, `scan_clusters`, and `scan_summaries` are ENABLE+FORCE. `scans` and `url_inspections` are ENABLEd but not FORCEd because the three narrow SECURITY DEFINER maintenance functions must read/update them as the migration owner. The application role remains a non-owner and is subject to every policy.
- **Policy hardening:** scans SELECT requires either an active membership (resource-addressed read) or organization context plus active membership; child and URL policies require organization context and, when a user context is present (`app.current_user_id` not null), an active membership. Worker-only transactions have no user context but remain scoped to the explicitly set organization.
- **Payload versions:** findings, clusters, summaries, and URL evaluations persist an explicit `payload_version` (1). Retrieval rejects unknown versions with a sanitized 500 rather than reinterpreting data.
- **EXECUTE privileges:** PUBLIC execute is revoked on the three maintenance functions; only the owner and the runtime login role receive EXECUTE.
- **URL retention:** default 180 days, configurable via `PROTEUS_URL_INSPECTION_RETENTION_DAYS`; cleanup at startup and at most hourly after creation, batches of 500 (`PROTEUS_URL_INSPECTION_CLEANUP_BATCH`). Payload cap defaults to 1 MiB (`PROTEUS_URL_INSPECTION_MAX_BYTES`).
- **Progress:** stage changes plus a 2-second throttle (`PROTEUS_SCAN_PROGRESS_MIN_INTERVAL_SECONDS`); lease default 120 s (`PROTEUS_SCAN_LEASE_SECONDS`).
- **Failure behavior:** result persistence is one transaction; failure states use fixed sanitized messages. `cancelled` remains reserved; no endpoint.
- **Test harness:** legacy scan API tests now run against PostgreSQL through an authenticated, organization-scoped client; no production auth bypass exists.

Authoritative evidence: `docs/validation/CP4_PERSISTENT_INTELLIGENCE_IMPLEMENTATION_REPORT.md`.
