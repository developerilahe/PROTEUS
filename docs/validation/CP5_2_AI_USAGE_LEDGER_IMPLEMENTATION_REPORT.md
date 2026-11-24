# CP5.2 — AI Usage Ledger & Provider Accounting Implementation

**Date:** 2026-11-23  
**Classification:** **B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED**  
**Final sequential verification:** Completed; fresh results and failure triage in §20.  
**Scope:** CP5.2 plus the owner's explicit two-route authentication/organization prerequisite exception. CP5.2 is not formally closed; CP5.3 is not started.

## 1. Repository baseline and preservation

- Branch `main`; HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`.
- Alembic head: `0006_ai_usage_quotas_rate_limits (head)`.
- Disposable PostgreSQL: `proteus-cp51-test`, image `postgres:16`, port 55433. All fixture setup, fault-injection SQL, and validation use this database. Persistent port 55432 and production databases were not used.
- Existing AI architecture: two routes in `app.py`; `core/ai_analyst.py` builds bounded prompts and calls Gemini REST through `urllib` in a worker thread; one primary and one model-unavailable fallback; existing Pydantic response models and AI body-limit middleware.
- Read the implementation specification, architecture, formal CP5.1 closure, final independent CP5.1 review, and final design clarification. Spec §30 governs checkpoint allocation; earlier independent-review labels do not move quota/idempotency/rate-limit implementation into CP5.2.

Pre-existing modified files:

```text
db/models.py
deploy/dev/.env.example
deploy/dev/README.md
docker-compose.dev.yml
docs/validation/PHASE_4_PROGRESS.md
docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md
tenancy/service.py
```

Pre-existing untracked files:

```text
deploy/dev/init/02_cp5_roles.sh
docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md
docs/architecture/CP5_IMPLEMENTATION_SPEC.md
docs/validation/CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md
docs/validation/CP5_1_FINAL_INDEPENDENT_CLOSURE_REVIEW.md
docs/validation/CP5_1_FORMAL_CLOSURE_REPORT.md
docs/validation/CP5_1_INDEPENDENT_ACCEPTANCE_REVIEW.md
docs/validation/CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md
docs/validation/CP5_FINAL_CHANGE_LEDGER.md
docs/validation/CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md
docs/validation/CP5_FINAL_IMPLEMENTATION_READINESS_REPORT.md
docs/validation/CP5_REVISION_3_DESIGN_REVIEW_REPORT.md
docs/validation/CP5_REVISION_4_DESIGN_REVIEW_REPORT.md
docs/validation/CP5_REVISION_5_DESIGN_REVIEW_REPORT.md
docs/validation/CP5_REVISION_6_DESIGN_REVIEW_REPORT.md
docs/validation/CP5_REVISION_7_CHANGE_LEDGER.md
docs/validation/CP5_REVISION_7_DESIGN_REVIEW_REPORT.md
docs/validation/CP5_REVISION_8_DESIGN_REVIEW_REPORT.md
migrations/versions/0006_ai_usage_quotas_rate_limits.py
tests/test_cp51_database_foundation.py
```

No commit, push, reset, stash, clean, checkout, or discarded work. No change to migration 0006, existing CP5.1 reports, bootstrap, ORM models, infrastructure, dependencies, or tenancy service in this task. SHA-256 comparison against the retained closure preservation manifest confirmed the eight protected implementation/historical files unchanged. New test-only trigger functions are removed in `finally` blocks; they are not migrations.

## 2. Requirements implemented

- Server-generated logical request and event UUIDs, actor/organization from validated server context.
- Admission, marker+attempt commit, finite fallback, transactional finalization, incomplete-accounting handling.
- Unknown transport outcomes retained without provider retry or false terminal failure.
- Per-attempt provider metadata and as-of-start model pricing.
- Maintenance-role reconciliation entry point and operator recovery runbook.
- Timing startup validation, legacy-timeout rejection, bounded provider waits.
- Owner-approved authentication/organization/CSRF/Origin prerequisite and minimal frontend compatibility.

## 3. Exact repository files changed by CP5.2

| File | Change |
|---|---|
| `app.py` | Startup timing validation; accounting dependency on the two existing AI routes; sanitized accounting 503 |
| `core/ai_analyst.py` | Metadata-returning provider adapter; durable lifecycle integration; bounded fallback and uncertain-outcome handling |
| `core/ai_config.py` | New validated provider timing settings |
| `core/ai_provider.py` | New typed provider reply and content-free usage metadata |
| `persistence/ai_usage.py` | New tenant-bound ledger transactions |
| `persistence/ai_deps.py` | New dependency reusing existing auth, header tenancy, CSRF and Origin checks |
| `persistence/ai_maintenance.py` | New bounded per-org maintenance command |
| `frontend/src/components/DomainAiPanel.tsx` | Auth/org/CSRF request compatibility; user/org-scoped cache and stale-response guard |
| `frontend/src/components/FloatingAiAssistant.tsx` | Auth/org/CSRF request compatibility; conversation reset and stale-response guard |
| `tests/test_cp52_ai_usage.py` | New real-PG16 lifecycle, security, fault, concurrency, configuration and route tests |
| `tests/test_ai_api.py` | Typed adapter mock return values; explicit dependency isolation for existing payload/error unit tests |
| `tests/test_ai_limits.py` | Explicit dependency isolation for body/schema unit tests |
| `docs/validation/CP5_2_AI_USAGE_LEDGER_IMPLEMENTATION_REPORT.md` | This report |

Temporary verification scripts/logs reside under `C:\Users\hm\AppData\Local\Temp\opencode`; they contain disposable test configuration and are not repository deployment artifacts.

## 4. Provider integration architecture and compatibility

Existing routes remain `POST /api/ai/explain-domain` (`explain_domain`) and `POST /api/ai/assistant` (`assistant`). Both pass a `UsageLedger` to their existing service path. No parallel endpoint or provider transport was introduced.

**Intentional breaking change, owner-authorized:** anonymous AI access is removed. The existing authenticated session, validated `X-Organization-Id`, active membership and organization, owner/admin/member creation role, CSRF and trusted Origin are required. Actor and organization body fields cannot set accounting identities. Viewer receives 403; missing/malformed organization header 400; inactive/missing/cross-tenant organization 404; invalid CSRF/Origin 403; unauthenticated access 401 with the configured database available, following the existing dependency architecture.

Frontend sends cookies, org and CSRF headers, retains its 28-second abort, and prompts sign-in/organization selection on attempted signed-out use. Caches/conversation state are scoped to user/org so the newly tenant-bound calls cannot send another active context's history. Request/response payloads, prompt construction, local rate limiter, response sanitization, body/field limits and SSRF controls are preserved. No dashboards, usage endpoints or quota UI were added.

Old AI payload/error tests explicitly override only the new dependency; the new PostgreSQL route matrix uses actual sessions, memberships and database roles without that override. No tests are disabled or quarantined.

## 5. Usage-event lifecycle

| Path | Persisted state |
|---|---|
| Accepted after existing validation/local limiter | 1: `pending/not_called/admitted` |
| Marker and started attempt committed | 2: `pending/unknown/admitted` |
| Provider result and accounting commit succeed | 3: `succeeded/succeeded/finalized` |
| Two finalization transactions fail; best-effort success classification commits | 4: `accounting_incomplete/succeeded/finalization_failed`, `persistence_error` |
| Confirmed HTTP/malformed response failure and finalization commit | 5: `failed/failed/finalized` |
| Stale marked execution reconciled | 6: `provider_outcome_unknown/unknown/finalized`, `interrupted` |
| Pre-provider injection refusal | 7: `refused_input/not_called/finalized` |
| Missing provider configuration | 8: `not_configured/not_called/finalized` |
| Stale unmarked admission reconciled | 10: `abandoned_pre_provider/not_called/finalized` |
| Marker transaction rolls back and best-effort classification commits | 11: `failed/not_called/finalized`, `persistence_error` |

State 9 quota denial belongs to CP5.3. No quota reservation or idempotency side effects are introduced.

Runtime operations use pending/admitted state predicates and row locks. Terminal records are never rewritten; same-outcome finalization after a lost COMMIT acknowledgement is a read-only no-op. A late result after reconciliation produces an investigation signal rather than overwriting state 6. Recovery 4→5 remains forbidden by the unchanged CP5.1 definer.

## 6. Marker-before-provider-I/O proof

`start_attempt` locks the event, validates the current state, inserts the upcoming started attempt, sets the first provider marker, and exits the transaction only after successful `commit()`. The adapter invocation occurs after this await returns.

Executed tests cover:

- An independent PostgreSQL connection inside the mocked provider observes the committed marker and started attempt.
- No application connection is idle in a transaction at that provider boundary.
- Injected marker COMMIT failure prevents reaching the provider and rolls back the attempt; state 11 records not-called.
- A lost marker COMMIT acknowledgement prevents provider execution but conservatively retains the actual committed state 2. It never overwrites the marker as not-called.
- Interruption after a committed marker leaves state 2/started evidence. Late worker-thread results cannot finalize or trigger fallback.

## 7. Transaction boundaries

1. Existing auth/tenancy dependency transaction finishes before provider work.
2. Admission inserts one state-1 event and commits (quota/idempotency integration is deferred).
3. Each marker/attempt transaction commits before its provider invocation; first marker is never reset for fallback.
4. Finalization writes terminal attempt metadata and event tuple atomically. A second fresh finalization transaction is allowed once; provider I/O is never repeated.
5. If confirmed-success finalization still fails, a separate best-effort event-only state-4 transaction runs. Failed attempts are not mislabeled as confirmed success; unrecoverable writes leave state 2 for reconciliation.

Transaction-local user/org context is established on every ledger transaction. Independent sessions are used; no database lock is intentionally held across external network I/O. Requests use the app role only.

## 8. Provider failure classification

- HTTP failures: `provider_http`; model-unavailable 404 or existing model-related 400 permits the existing one fallback. Attempt status `unavailable` distinguishes this case.
- Invalid provider envelope/text or invalid explanation JSON: `malformed_response`, known failed attempt.
- Missing key before I/O: pre-provider `not_configured`, no attempt.
- Transport timeout/connection loss: uncertain, never proof of provider failure. No fallback.
- Database failures: sanitized accounting 503; `persistence_error` only in the approved event tuples.

The existing HTTP error mapping is retained. Raw provider bodies, prompts and replies are not written to ledger rows or new log messages.

## 9. Unknown-outcome behavior

An ambiguous transport failure or request cancellation preserves state 2 and its started attempt until the maintenance definer's logical-deadline-plus-grace threshold. No terminal failed attempt is fabricated from a timeout. Reconciliation then classifies state 6. Cancellation of an asyncio wait does not prove the underlying `urllib` thread or remote provider stopped; late results are ignored. This deliberately sacrifices automatic outcome resolution rather than risking a duplicate invocation.

The crash-point tests simulate interruption around durable transactions and task cancellation; they are not a live-provider billing test or an OS-process-kill campaign.

## 10. Reconciliation and operator recovery integration

The command runs independently of HTTP application credentials:

```text
# Supply PROTEUS_MAINT_DATABASE_URL through the deployment secret environment.
python -m persistence.ai_maintenance ORGANIZATION_UUID --batch 100
```

Invoke it per explicitly selected organization at deployment startup and periodically using the existing operator/host scheduling mechanism. This task does not install a scheduler or silently discover organizations with an elevated application identity. The runtime application does not load maintenance/operator credentials.

Each call uses the existing `reconcile_stale_ai_usage_events` definer, configured admission grace 60 seconds, derived logical deadline 26 seconds, and reconciliation grace 120 seconds. Batch is validated 1..100. The existing definer independently limits each of its admission/provider CTEs, so one invocation can update at most **2 × batch** rows. Both server-side statement and idle-in-transaction timeouts are 5 seconds. SQLSTATE 40001/40P01 gets at most three fresh transactions with 10–50 ms jitter; other errors fail immediately.

**Operator runbook:**

1. Investigate state 4/6 without reissuing the provider request.
2. Check for a committed terminal attempt proving the requested outcome. In-memory responses and logs do not qualify.
3. Under `proteus_operator`, call `recover_ai_usage_event(event_id, target_outcome, reason, evidence_ref)` in a transaction; inspect its status and commit only the reviewed operation.
4. Verify event and append-only recovery audit. Repeated recovery must not create duplicate audit entries.
5. State 4 without a committed successful attempt remains unresolved for investigation. The state-4 best-effort write is not evidence that the failed terminal-attempt transaction committed.

No new runtime recovery API or application operator privilege exists. PostgreSQL tests inject failure into audit INSERT and prove event rollback, then successful recovery, no duplicate audit, DELETE denial, and GUC reset on the same physical connection.

## 11. Tokens and costs

`usageMetadata` maps prompt/candidate/total and optional cached tokens. Required fields all present → `provider`; some → `partial`; none → `unavailable`. Negative, boolean, non-integer or out-of-range token values are not accepted as counts. No heuristic token estimation.

The price is selected by provider/model with greatest `effective_from <= attempt.started_at`, at marker time. Terminal persistence retains the selected version/provider/model/effective timestamp. Cost uses integer micros with Decimal arithmetic and the approved rounded prompt/input plus candidate/output formula. Missing price or a missing required cost operand yields NULL/unavailable; an unrepresentable bigint cost is unavailable rather than wrapped or negative. Missing total-token metadata does not prevent computing a price when both billable input/output counts exist.

Fallback attempts remain separate rows; token/cost counters are not maintained. API usage aggregation remains CP5.6; future reads must sum all known attempt fields and preserve completeness classifications. This implementation does not expose an invented aggregate or billing amount.

## 12. Timing/configuration validation

Defaults: maximum 2 attempts, 12 seconds per attempt, 2 seconds overhead, derived 26-second logical deadline, shipped 28-second frontend abort, admission grace 60 seconds, reconciliation grace 120 seconds. Startup rejects the legacy `PROTEUS_AI_TIMEOUT_SECONDS` whenever present, non-integers, invalid bounds, an abort setting differing from the shipped constant, and any deadline ≥28 seconds.

Environment names are `PROTEUS_AI_MAX_ATTEMPTS`, `PROTEUS_AI_ATTEMPT_TIMEOUT_SECONDS`, `PROTEUS_AI_FALLBACK_OVERHEAD_SECONDS`, `PROTEUS_AI_FRONTEND_ABORT_SECONDS`, `PROTEUS_AI_ADMISSION_GRACE_SECONDS`, `PROTEUS_AI_RECONCILIATION_GRACE_SECONDS`.

The configured attempts value is a ceiling (1..3); the existing provider policy supplies at most two distinct models, not repeated retries of the same model. Setting 1 disables fallback. Per-attempt wait and remaining logical budget both constrain network waiting. TTL/safety-margin validation is deferred to CP5.4; quota caps to CP5.3; shared rate-limit/HMAC/emergency configuration to CP5.5. Complete G26 remains CP5.8 verification.

## 13. PostgreSQL security evidence

Actual `proteus_app` sessions execute ledger operations under existing FORCE RLS. Tests cover correct actor/org binding, cross-user/tenant marker denial, cross-tenant attempt insert denial, transaction-local context clearing on a reused connection, and unauthorized maintenance/recovery calls using actual app/operator/maintenance logins. Existing function grants and policies are not changed.

The existing shared app-role/GUC trust boundary is unchanged: browser clients cannot supply trusted context, but RLS does not distinguish arbitrary code sharing the app credential. This report does not claim a new protection against a compromised trusted application or database administrator.

## 14. Concurrency and fault evidence

- Five finalization contenders use separate sessions; a commit barrier holds the first event row lock while maintenance runs and SKIP LOCKED returns zero. Only one attempt is terminalized; later same-outcome calls are read-only no-ops.
- Two independent maintenance transactions produce one stale transition and one no-op.
- Maintenance-wins/late-finalization case preserves unknown state.
- Real PostgreSQL trigger failure after attempt writes rolls back the whole finalization; best-effort state 4 retains started evidence.
- Audit trigger failure rolls back recovery and audit together.
- Retryable SQLSTATE injection proves fresh transaction IDs and exactly three-attempt exhaustion.
- Real `pg_sleep` under the maintenance statement timeout is cancelled by PostgreSQL with 57014; no retry or partial event write.
- Lost marker/finalization COMMIT acknowledgement tests demonstrate conservative marker handling and idempotent terminal readback.

These are deterministic local PG16 tests, not multi-host load or live-provider crash certification.

## 15. Executed regression results

| Command | Result |
|---|---|
| `pytest tests/test_cp52_ai_usage.py tests/test_ai_api.py tests/test_ai_limits.py -q` | **66 passed**, 20.82 s |
| `pytest tests/test_cp52_ai_usage.py -q` | **46 passed**, 20.54 s; exit 0 |
| `pytest tests/test_cp51_database_foundation.py -q` | **22 passed**, 9.86 s; exit 0 |
| `pytest tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q` | **17 passed**, 10.03 s; exit 0 |
| `pytest -q` | **544 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests passed**, 137.53 s; exit 1 |
| Final strengthened marker-COMMIT test (`pytest tests/test_cp52_ai_usage.py::test_marker_commit_failure_never_calls_provider -q`) | **1 passed**, 0.78 s; explicitly flushes both marker/attempt SQL writes before injecting COMMIT failure, proving rollback as well as no provider invocation |
| Frontend `npm run lint` | PASS (`tsc --noEmit`) |
| Frontend `npm test` | **31 passed, 2 skipped**, 0 failed; live Vite/FastAPI proxy servers absent |
| Frontend `npm run build -- --outDir C:/Users/hm/AppData/Local/Temp/opencode/cp52-frontend-build` | PASS; existing large-chunk warning, external output-directory notice |
| Protected-file SHA-256 comparison / `git diff --check` | PASS |

Recorded sequential logs: `cp52-focused.log`, `cp52-foundation.log`, `cp52-postgres-regression.log`, `cp52-full.log` under the approved temporary directory. All database suites run sequentially against the same disposable database, never concurrently.
The final marker test was strengthened after the full run; only that test was rerun because no production code changed.

**Every full-suite failure:** the sole failure is `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`, line 253: `AssertionError: orphan browser processes: {8328, 32152, 10448}` after shutdown and its ten-second wait. This matches the already recorded FUP-QA-001 test/assertion/failure mode; no inspection/browser implementation was changed. It is classified as the existing unresolved browser-lifecycle finding, not concealed as a CP5.2 regression and not proven environmental-only. No new failing test appeared.

The two warnings occur in `test_scan_persists_and_survives_manager_restart`: unraisable Windows asyncio pipe/subprocess deallocator exceptions (`ValueError: I/O operation on closed pipe`). They are recorded, not counted as passing cleanup evidence. The one skipped backend test is reported as skipped, not passed.

## 16. Remaining limitations and findings

- FUP-QA-001 browser-process cleanup instability remains an existing open defect and the sole full-suite failure; final product acceptance still requires its resolution. No clean full-backend PASS is claimed.
- No paid/live Gemini calls. External responses are mocked, while accounting transactions, roles, RLS, locks, commit failures and recovery are exercised on PostgreSQL 16.
- Frontend live proxy checks were skipped and a manual Firefox AI flow was not executed. Typecheck/build and backend authenticated route tests are not represented as browser end-to-end proof.
- Maintenance must be scheduled explicitly by operations per organization; no scheduler is installed or application-role fallback enabled.
- The urllib worker may outlive an async timeout. No subsequent invocation or late finalization is allowed from that wait; durable unknown evidence remains for investigation.
- Accounting-incomplete without committed attempt evidence cannot be automatically recovered, by design. Full database outage can also prevent the best-effort state-4/11 write.

## 17. Deferred checkpoints

CP5.3 quotas/reservation and admission rollback matrix; CP5.4 request idempotency, TTL, reuse/cleanup races and client retry keys; CP5.5 shared rate limiting/multi-tier rollback/HMAC; CP5.6 broader hardening, usage aggregates and read endpoints; CP5.7 dashboards/quota visibility; CP5.8 exhaustive final security, observability and regression acceptance remain unimplemented here. The owner exception covers only prerequisites on the two existing routes and necessary frontend compatibility.

## 18. CP5.2 acceptance-gate matrix

| Gate | CP5.2 evidence / disposition |
|---|---|
| G1–G2 | Existing foundation; regression rerun recorded above, no migration/backfill redesign |
| G3–G4 | Actual-role isolation, maintenance/recovery execution denial and unchanged foundation |
| G5–G14 | Future quota/idempotency/shared-limiter checkpoints; NOT EXECUTED as complete gates |
| G15 | Independent committed-marker observation; commit-failure/no-call and interruption tests |
| G16 | State predicates, terminal immutability, uncertain outcomes, grace, recovery evidence/audit rollback, locking races |
| G17 | Complete/partial/missing/invalid metadata; as-of price change; NULL unknown pricing; no content storage |
| G18–G19 | Two-route prerequisite auth/role/error matrix passed; broader endpoints, headers and idempotency contracts DEFERRED |
| G20 | 544 backend passes but FUP-QA-001 fails; frontend 31 passes/2 live-proxy skips; PASS WITH LIMITATIONS, not complete final acceptance |
| G21–G22 | Actual app/maint/operator checks plus CP5.1 regression; full cross-checkpoint matrix remains CP5.8 |
| G23 | New logs exclude content/secrets; full metrics-label review DEFERRED to CP5.8 |
| G24 | No proxy/shared-limiter changes; DEFERRED to CP5.5 |
| G25 | Bounded reconciliation, actual server timeouts, cancellation and bounded fresh-transaction retry tests |
| G26 | CP5.2 timing/legacy configuration passed; later consuming-checkpoint validation explicitly deferred |

## 19. Independent review readiness

**B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED.**

**Ready for independent CP5.2 acceptance review**, with the full-suite/browser and frontend live-verification limitations above explicitly open. No unresolved CP5.2 ledger correctness or security defect was identified by the executed checks. This is not an independent audit result or a clean full-suite acceptance claim.

Review should inspect marker commit ordering, ambiguous COMMIT acknowledgement, the conservative unknown path, same-transaction attempt/event finalization, per-org maintenance scheduling, and the owner-authorized authentication breaking change. No live-provider call is required to reproduce the supplied PostgreSQL tests.

No CP5.2 formal closure or CP5.3 authorization is implied.

## 20. Final sequential verification — separate owner-requested pass

This pass preserves all original results in §15. At entry the report already contained completed runs and classification B, rather than the older “verification in progress” wording quoted in the assignment. Fresh verification is recorded separately below; previous failures are not replaced by rerun successes.

### 20.1 Preflight and isolation

- Branch/HEAD unchanged: `main` / `bc245cd06d1a372671845616279dc95bcb2e400f`; Alembic source and disposable live database both at `0006_ai_usage_quotas_rate_limits`.
- Docker confirms `proteus-cp51-test`, PostgreSQL **16.16**, host port **55433**. The persistent `proteus-cp1-postgres` also runs on 55432 and is excluded.
- At preflight no Python, pytest, PostgreSQL Windows process, Vite or frontend-test process was running. Three Node processes were the Firefox, memory and GitHub MCP servers; PostgreSQL runs in Docker. The disposable database had only the preflight postgres query session.
- All five test URLs are validated for host `127.0.0.1`, port 55433, database `proteus`, and the expected app/owner/maintenance/operator/postgres login. Actual credential login is checked without displaying passwords. Runtime application and migration URLs are explicitly overwritten for the test subprocesses.
- A temporary Python socket audit guard rejects connections to port 55432. The only literal 55432 test URLs found are parsing-only fixtures in `test_db_config.py`; they open no connections. The deliberate unavailable-database test uses 59999, not the persistent database.
- Live catalog: app/owner/maint/operator are LOGIN, NOSUPERUSER, NOBYPASSRLS; all five CP5 function owners are NOLOGIN, NOSUPERUSER, NOBYPASSRLS. All eight CP5 tenant tables have both RLS and FORCE RLS enabled.
- Complete dirty/untracked status is retained in `cp52-final-baseline.txt` in the approved temporary directory. The files listed in §1 plus the CP5.2 files in §3 already existed at this pass's entry. A SHA-256 manifest covers **283** tracked/untracked files, excluding this permitted report.
- CP5.3 has not started: no quota reservation or idempotency integration exists in the runtime persistence path; the previously implemented CP5.1 quota schema/initialization remains foundation work.

The four suites run sequentially in separate pytest processes with complete output retained as `cp52-final-A.log` through `cp52-final-D.log`. `-ra` is added to the requested `-q` commands to preserve skip/failure reasons. No source, migration or test is edited.

### 20.2 Evidence boundaries from source and test review

| Guarantee | Evidence level and limits |
|---|---|
| Marker/attempt commit before primary I/O | Executable PG16 test observes both through an independent connection; strengthened COMMIT-failure test flushes actual SQL then rolls back and proves no call |
| Lost marker COMMIT acknowledgement | Executable service test commits then raises and retains state 2 with one attempt; no duplicate network invocation follows by the awaited control-flow ordering |
| Separate fallback attempt | Executable lifecycle test checks two terminal attempt rows; ordering of the second marker commit before second I/O is additionally source-verified through the same `start_attempt` path |
| No transaction across provider wait | Executable primary-boundary test checks no idle app transaction; dependency commits auth context; ledger transaction exits before the worker invocation |
| 26/28/120 timing | Executable defaults/invalid-startup/grace tests plus source inspection; no wall-clock live-provider 26-second certification |
| Ambiguous timeout | Mocked uncertain timeout with real persisted state 2 and one invocation; no fabricated terminal failure |
| Worker cancellation and late result | Executable cancellation test blocks a real worker thread and observes state 2/started; late-worker inability to finalize follows from worker-only transport and cancelled await. Test does not synchronize an additional post-return observation or prove network termination |
| Late response after reconciliation | Executable PG16 test rejects normal finalization after state 6; no silent terminal rewrite |
| Finalization retry and incomplete accounting | Executable flushed COMMIT-fault and real PostgreSQL trigger-fault tests; each retry uses a new session/transaction by source inspection. Direct distinct transaction-ID assertions belong to the maintenance retry tests |
| Recovery/audit atomicity and GUC reset | Executable trigger-fault rollback, subsequent evidence-gated recovery, repeat rejection, audit DELETE denial, same-connection GUC reset; CP5.1 also supplies recovery transition/concurrency regressions |
| Metadata and pricing | Executable complete/partial/unavailable/invalid metadata, known/unknown pricing and as-of-start change tests. No raw content columns/writes by source inspection and fixture content checks; no live provider call |
| Authentication and payloads | Both real-session PG16 route matrices; existing payload/body-limit unit tests intentionally isolate the ledger dependency |
| Frontend compatibility | Source verifies cookies, organization/CSRF headers, 28-second abort, scoped state and stale-response guards. Prior typecheck/build and 31-pass/2-skip test outputs remain available in the execution record; no browser E2E claim |
| Maintenance batch ceiling | Inspection of the existing two `LIMIT p_batch` CTEs establishes at most 2×batch (200 at default), matching the two-path specification SQL. Boundary rejection is tested; a saturated 200-row batch is not tested |
| Maintenance timeouts | Both server settings are queried in tests; statement timeout actually cancels `pg_sleep` with 57014. Idle-transaction timeout setting is verified, but an actual idle-session termination is not exercised |

### 20.3 Operational readiness clarification

`deploy/dev/README.md` documents CP5 role/bootstrap installation, but does **not** provide a reconciliation schedule, assigned operator, overlap policy or maintenance failure runbook. This is a deployment prerequisite, not an automatic reconciliation capability.

Before deployment, the designated operations owner must:

1. Assign an operator and an explicit organization inventory; schedule the command at startup and at an owner-selected recurring interval. Neither assignment nor schedule was installed or verified here.
2. Supply only `PROTEUS_MAINT_DATABASE_URL` to the maintenance process through secrets. The command requires an organization UUID and has no application/migration credential fallback; the database definer enforces `session_user`.
3. Capture command exit status and `ai_reconciliation` / `ai_reconciliation_failed` logs. Alert on failure and on an accumulating stale-event backlog.
4. After resolving the cause, rerun the same per-org command. It is idempotent; 40001/40P01 are already retried up to three fresh transactions. Other errors terminate and roll back.
5. Configure the host scheduler to prevent simultaneous runs for the same organization (one running job or host-level job lock). No process lock is implemented by this command. Database SKIP LOCKED makes overlapping row transitions safe, but is not a scheduling policy.

No scheduler is installed by this verification, and no HTTP handler receives maintenance/operator credentials. Full quota/idempotency/rate-limit configuration and final cross-checkpoint acceptance remain deferred as recorded in §17.

### 20.4 Completed sequential runs and failure triage

All commands used the repository virtual environment, real disposable PostgreSQL 16 and actual role credentials. Complete stdout/stderr is retained in the named files under `C:\Users\hm\AppData\Local\Temp\opencode`.

| Run | Pytest arguments | Passed | Failed | Skipped | Warnings | Duration | Exit / evidence |
|---|---|---:|---:|---:|---:|---|---|
| A | `tests/test_cp52_ai_usage.py -q -ra` | 46 | 0 | 0 | 0 | 20.84 s | 0; `cp52-final-A.log` |
| B | `tests/test_cp51_database_foundation.py -q -ra` | 22 | 0 | 0 | 0 | 11.99 s | 0; `cp52-final-B.log` |
| C | `tests/test_db_postgres.py tests/test_tenancy_rls.py tests/test_persistence_rls.py -q -ra` | 17 | 0 | 0 | 0 | 10.54 s | 0; `cp52-final-C.log` |
| D | `-q -ra` | 544 | 1 | 1 | 2 | 134.58 s | 1; `cp52-final-D.log`; 8 subtests passed |
| Isolated failure rerun | `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes -q -ra` | 1 | 0 | 0 | 0 | 1.43 s | 0; `cp52-final-isolated.log` |
| Original-order neighbors | `tests/test_inspection_remediation_lifecycle.py -q -ra` | 5 | 0 | 0 | 0 | 3.98 s | 0; `cp52-final-neighbors.log` |

**Only failed test:** `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`.

Exact failing assertion from the fresh full run:

```text
tests/test_inspection_remediation_lifecycle.py:253
> assert not remaining, f"orphan browser processes: {remaining}"
E AssertionError: orphan browser processes: {6272, 23408, 26520}
E assert not {6272, 23408, 26520}
```

The complete traceback and warning stacks remain in `cp52-final-D.log`. The test starts a BrowserService, performs two inspections, captures browser descendants, calls `stop()`, and waits up to ten seconds. It fails because recorded processes are still alive.

**Classification: CONFIRMED PRE-EXISTING DEFECT — FUP-QA-001.** This test/assertion/failure mode was recorded in both CP5.1 independent full runs, the post-4→5-fix baseline, the original CP5.2 full run and this fresh full run. The browser implementation and lifecycle tests were not changed by CP5.2 or this verification. No new failed test was observed. The two passing reruns do not resolve or render the full-run failure harmless.

The neighboring tests were run in their original file order: sandbox launch, three sequential inspections, failed-then-successful inspection, orchestrator sequential findings, shutdown cleanup. All five passed.

Fixture/source investigation:

- This lifecycle module uses a module-scoped loopback HTTP server with teardown and per-test loopback-policy monkeypatches; it does not use PostgreSQL fixtures.
- `_own_browser_processes()` enumerates **all Chromium descendants of the pytest process**, not a uniquely identified BrowserService instance. Earlier suite activity could therefore affect its assertion; provenance of the surviving PIDs has not been established.
- `BrowserService.stop()` awaits browser/Playwright closure but suppresses shutdown exceptions. The test evidence does not establish whether an exception, a delayed shutdown or unrelated earlier descendants caused the remaining PIDs.
- The broader backend suite creates and tears down multiple application/inspection lifecycles. Its two unraisable Windows pipe/subprocess deallocator warnings remain consistent with the historical warning class, but are not causal proof.

**Root cause: INCONCLUSIVE.** Neither environmental-only cause nor a specific test-isolation mechanism is confirmed. CP5.2 did not originate this recorded failure; whether additional test lifecycles change its frequency is unestablished. A separately authorized investigation should capture instance-specific PID provenance and shutdown exceptions. No code/test change or quarantine was made.

The skipped test is `tests/test_live_dns.py:24`: live DNS requires `PROTEUS_LIVE_DNS=1`. The two warnings are `PytestUnraisableExceptionWarning` in `test_scan_persists_and_survives_manager_restart`, for `_ProactorBasePipeTransport.__del__` and `BaseSubprocessTransport.__del__`, both ending in `ValueError: I/O operation on closed pipe`.

### 20.5 Test integrity and post-run preservation

- All 46 CP5.2 tests executed; no PostgreSQL test was skipped for missing credentials. Provider transport is mocked; database transactions, roles, RLS, fault triggers and concurrency are real.
- The authenticated-route matrix uses actual login cookies, CSRF, memberships and app-role sessions. Existing AI unit tests override only the accounting dependency for payload/error/body-limit isolation; none were disabled to obtain these results.
- Finalization contenders use independently acquired sessions/transactions, with a commit barrier holding the winner's lock during reconciliation. Maintenance tests use independent database transactions; retry tests assert distinct transaction IDs.
- Post-run catalog queries found **zero** `cp52%` functions, triggers or relations/sequences. No fault-injection schema artifact remained.
- The disposable database retained one ordinary fixture user and zero usage events. Setup fixtures truncate before subsequent tests rather than promise an empty database after every module; this is explicitly not a pristine-database claim. No persistent/production database was touched.
- No application database connection remained after verification; the sole visible database session was the final catalog query.
- Final SHA-256 comparison confirmed **all 283 protected repository files unchanged**. No source, test, dependency, migration, historical report or frontend component was edited. The temporary connection guard was also exercised directly and rejected port 55432 before network connection.
- The only repository file changed in this verification pass is `docs/validation/CP5_2_AI_USAGE_LEDGER_IMPLEMENTATION_REPORT.md`.

### 20.6 Final gate disposition and independent-review readiness

The §18 matrix remains applicable, now supported by the fresh runs above:

- **G15:** PASS for executed marker-before-I/O/rollback checks, with fallback and lost-acknowledgement evidence boundaries identified in §20.2.
- **G16:** PASS for the executed state, recovery/audit, grace, terminal immutability and concurrency scenarios. No live-provider/process-kill completeness claim.
- **G17:** PASS for tested metadata/pricing cases; no fabricated tokens/cost or persisted prompt/response content found.
- **G18/G19 prerequisite subset:** PASS for both existing routes; intentional loss of anonymous access preserved. Broader future API/idempotency contracts remain deferred.
- **G20:** LIMITATION — full backend is **not green** because of confirmed pre-existing FUP-QA-001; live DNS and prior frontend proxy skips remain explicit.
- **G25:** PASS for tested bounded invocation, statement cancellation and fresh-transaction retries; operational scheduling and actual idle-timeout termination verification remain limitations.
- **G26 CP5.2 subset:** PASS for timing/startup validation. Future-checkpoint configuration remains deferred.

**Final classification: B — IMPLEMENTED WITH LIMITATIONS, REVIEW REQUIRED.**

**CP5.2 is ready for independent acceptance review**, with no confirmed CP5.2 acceptance-blocking correctness/security/durability defect identified in this pass. Open limitations are FUP-QA-001, explicit reconciliation deployment ownership/scheduling, and the inspection-only or unexecuted evidence boundaries above, including live browser/provider validation.

This is verification/report finalization, not independent acceptance itself or formal CP5.2 closure. **CP5.3 remains unstarted.**
