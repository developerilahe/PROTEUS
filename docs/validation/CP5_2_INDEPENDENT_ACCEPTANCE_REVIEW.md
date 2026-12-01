# CP5.2 — Independent Acceptance Review

**Date:** 2026-11-23  
**Decision: C — REMEDIATION REQUIRED**  
**Findings:** 0 CRITICAL, 1 HIGH, 2 MEDIUM, 1 LOW; 1 informational documentation observation.  
**Scope:** read-only source audit, disposable PostgreSQL testing, independent reporting. No formal checkpoint closure or CP5.3 authorization.

## 1. Executive decision

Do **not** close CP5.2 yet. Independent PostgreSQL probes reproduce a tenant-read isolation defect in the inherited foundation: with truthful user context and legitimate organization B context, `proteus_app` can read that user's events and attempts from organization A after their A membership is revoked. The own-user SELECT branch bypasses organization and membership restrictions. This contradicts G3 and the required tenant-context boundary.

This is a **database-policy defect**, not a demonstrated HTTP exploit. Both currently integrated POST routes validate membership and pass explicit tenant-bound ledger objects; those API controls passed. Its origin is migration 0006 from CP5.1, not a newly introduced CP5.2 policy change. Prior closure and passing foundation tests do not establish this previously untested same-user/multiple-organization case.

A second reproducible defect assigns the primary attempt the final request's completion timestamp, including time spent in fallback. Token/cost calculations and terminal outcomes passed their tested cases; attempt duration metadata is inaccurate.

Durable marker-before-I/O, real deferred-COMMIT rollback, cancelled worker completion after reconciliation, concurrent finalization, missing-evidence recovery denial and rejected-request zero-side-effect checks passed independent probes. The required existing suites reproduce their reported counts, including the unresolved FUP-QA-001 full-suite failure.

## 2. Repository baseline and preservation

| Item | Independently observed |
|---|---|
| Branch | `main` |
| HEAD | `bc245cd06d1a372671845616279dc95bcb2e400f` |
| Alembic head / live revision | `0006_ai_usage_quotas_rate_limits` |
| Disposable database | `proteus-cp51-test`, `postgres:16`, actual PostgreSQL **16.16**, host port **55433**, database `proteus` |
| Excluded persistent database | `proteus-cp1-postgres`, port **55432** |
| Preflight test processes | No Python/pytest process; three Node processes, no newly launched frontend test process |
| Preservation | SHA-256 manifest of **284** pre-existing repository files, including the implementation report; all unchanged after execution |

Pre-existing modified files:

```text
app.py
core/ai_analyst.py
db/models.py
deploy/dev/.env.example
deploy/dev/README.md
docker-compose.dev.yml
docs/validation/PHASE_4_PROGRESS.md
docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md
frontend/src/components/DomainAiPanel.tsx
frontend/src/components/FloatingAiAssistant.tsx
tenancy/service.py
tests/test_ai_api.py
tests/test_ai_limits.py
```

Pre-existing untracked files:

```text
core/ai_config.py
core/ai_provider.py
deploy/dev/init/02_cp5_roles.sh
docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md
docs/architecture/CP5_IMPLEMENTATION_SPEC.md
docs/validation/CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md
docs/validation/CP5_1_FINAL_INDEPENDENT_CLOSURE_REVIEW.md
docs/validation/CP5_1_FORMAL_CLOSURE_REPORT.md
docs/validation/CP5_1_INDEPENDENT_ACCEPTANCE_REVIEW.md
docs/validation/CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md
docs/validation/CP5_2_AI_USAGE_LEDGER_IMPLEMENTATION_REPORT.md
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
persistence/ai_deps.py
persistence/ai_maintenance.py
persistence/ai_usage.py
tests/test_cp51_database_foundation.py
tests/test_cp52_ai_usage.py
```

Exact preflight status and hashes: `cp52-audit-status.txt`, `cp52-audit-preserve.json` under `C:\Users\hm\AppData\Local\Temp\opencode`.

No commits, pushes, resets, stashes, checkouts or destructive Git operations. No application, frontend, dependency, migration, existing test or historical report edits. Only this new audit report was created inside the repository.

## 3. Independence, isolation and methodology

Read all six requested authoritative documents in full. Traced implementation and inspected the priority files, auth/session/tenant dependencies, database session/context helpers, relevant migration policies/functions and frontend organization context. Specification §30 governs scope; the owner-authorized two-route authentication exception remains in force.

This is a new evidence pass within the same assistant conversation, **not an organizationally separate human audit**. Conclusions below derive from fresh source inspection, independently authored assertions and fresh execution rather than assuming earlier conclusions.

Evidence notation:

- **S:** source inspected and execution path traced.
- **R:** existing repository tests executed during this audit; independently rerun, but assertions authored by the implementation team.
- **I:** new audit test assertions executed during this audit.
- **H:** historical result only; not rerun here.
- **U:** not independently verified.

The existing temporary runner was inspected before reuse. It validates five credential URLs against `127.0.0.1:55433/proteus`, checks expected app/owner/maint/operator/postgres logins and PG major version, and overrides application/migration URLs in each pytest process. Credentials were not printed. Its Python socket audit hook rejects connections to port 55432. PostgreSQL suites ran sequentially, never against a concurrently mutating suite.

New tests reside outside the repository:

```text
C:\Users\hm\AppData\Local\Temp\opencode\test_cp52_independent_audit.py
```

They reuse foundation fixtures only for disposable schema/user setup and real-role connections, not implementation-test acceptance assertions. Superuser is used for fault installation, artificial staleness, membership revocation setup and independent observation. Ledger operations and the failing isolation read execute as actual `proteus_app`; reconciliation and recovery use actual dedicated roles.

Deferred PostgreSQL constraint triggers fail **at transaction COMMIT**, rather than merely replacing `AsyncSession.commit` with a Python exception. Trigger/function cleanup runs in `finally`. Post-run catalogs contain no `audit_cp52%` or `cp52%` trigger/function. One ordinary disposable usage fixture remains; this is not a pristine-database claim. Only the final catalog query remained connected. Migration revision is still 0006.

## 4. Authoritative requirements matrix

| Requirement | Evidence | Assessment |
|---|---|---|
| §5.3.2 / G15 durable marker and attempt before I/O | S/R/I: deferred marker-COMMIT fault; independent observation at both primary/fallback boundaries | PASS on current HTTP paths |
| §5.3 / §28 / G16 unknown stays unknown | S/R/I: cancellation, late worker after state 6, terminal rewrite rejection | PASS in tested cases |
| §28.2 atomic event/attempt finalization | S/R/I: deferred COMMIT fault after provider success, state 4 and no terminal attempt | PASS |
| §10 / G3 current-tenant isolation | S/I: same-user revoked-organization reads | **FAIL — AR-001** |
| §10.3 / G4 privileged role separation | S/R plus live catalogs and actual role failures | PASS for integrated functions; not exhaustive every privilege combination |
| §6 / G17 honest tokens and cost | S/R/I: independently calculated fractional-price example | PASS for token/cost cases |
| §3.8 attempt end/duration | S/I: primary completion after fallback begins | **FAIL — AR-002** |
| Owner prerequisite exception / G18 subset | S/R/I: both routes, real sessions, rejection-side-effect probes | PASS |
| §26 / G26 timing subset | S/R: real startup rejection and settings matrix | PASS for configuration; no end-to-end latency certification |
| §15 / G25 bounded maintenance | S/R/I: identities, timeouts, failures, concurrency | Implemented; deployment prerequisite **AR-003** |
| G20 full regression | R: 544 passed, 1 failed | **Not green — AR-004/FUP-QA-001** |
| CP5.3–CP5.8 complete gates | No new quota/idempotency/shared limiter/UI implementation | Deferred by §30, not silently accepted |

## 5. Marker-before-provider-I/O assessment

Execution path:

1. `app.py:1055–1112`: two existing POST routes require `get_ai_ledger`.
2. `persistence/ai_deps.py:10–26`: validated tenant, CSRF/Origin and owner/admin/member role; auth transaction commits before service execution.
3. `core/ai_analyst.py:464–475,575–584`: existing local limiter and service validation precede admission; refusals finalize without invocation.
4. `persistence/ai_usage.py:61–71`: new event commits in state 1.
5. `:82–118`: event lock/state predicates, started-at DB time, attempt INSERT and first marker update share one transaction. `:54–59` awaits COMMIT before `start_attempt` returns.
6. `core/ai_analyst.py:389–398`: only then is `_generate_once` submitted to a worker.
7. `persistence/ai_usage.py:129–222`: terminal attempt writes and event update commit atomically.

**I:** a deferred constraint trigger on attempt INSERT rejects real COMMIT. Result: `AccountingError`, zero provider calls, zero attempts, event `failed/not_called`. **I:** fallback provider callback sees the second committed started row before returning. **R:** primary callback also checks no idle-in-transaction app connection; lost marker acknowledgement preserves state 2 and prevents invocation.

No alternate HTTP provider invocation path was found by call-site search. Service functions still permit `ledger=None` for isolated unit callers; that is a trusted internal capability, not an exposed current-route bypass. Do not generalize this to a guarantee against arbitrary in-process Python code.

**Verdict: PASS for current integrated routes.**

## 6. Provider outcomes, timeout and cancellation

`_generate_once` maps HTTP errors, malformed envelopes, connection loss and timeout (`core/ai_analyst.py:336–368`). `_generate` preserves the existing model-unavailable 404/model-related-400 fallback policy; uncertain outcomes never enter that fallback branch (`:418–437`). Maximum two distinct configured models, additionally limited by the settings ceiling; max-attempts=1 disables fallback.

**R:** success, confirmed failure, malformed response, missing configuration, refusal, bounded fallback, lost COMMIT acknowledgement and incomplete accounting all execute.

**I:** a worker is held on a thread event after its marker commits; the asyncio request is cancelled; the marked event is aged and reconciled to state 6; the worker is released and reaches its completion signal. The persisted event remains byte-for-byte equal, attempt remains started, and invocation count stays one. This extends the implementation test's pre-late-result observation.

The probe does **not** prove cancelling asyncio terminates urllib or the remote request. It proves the late result does not initiate a second invocation or silently finalize the cancelled request. Remote exactly-once execution and provider billing remain unverified.

## 7. Accounting state-machine assessment

Pending/admitted row locks plus provider-outcome predicates govern normal transitions. Finalization verifies terminal attempt status, updates attempts with `status='started'` predicates, requires exactly one changed row per attempt, and writes event state in the same transaction. On lost finalization acknowledgement, same-outcome readback is a no-op; a conflicting terminal outcome raises.

**I:** two separate ledger instances share the same logical IDs and evidence while acquiring independent database sessions. A held finalization COMMIT forces overlap; maintenance skips the held row; both contenders finish without duplicate terminalization. Invalid failure-after-success is rejected without changing the event.

**I:** a deferred event trigger rejects successful finalization COMMIT twice after a mocked successful provider response. Atomic attempt updates roll back; best-effort state 4 commits; API service raises accounting failure instead of returning successful accounting. Operator recovery without committed terminal evidence returns `rejected_no_evidence`, with zero audit rows.

**R:** maintenance-first/late-finalization, real audit INSERT failure rollback, same-connection GUC reset, state 4→5 prohibition and recovery concurrency pass.

**Verdict:** tested state transitions/atomicity pass. Attempt end/duration metadata does not satisfy its field contract (AR-002). No claim that every reachable scheduling/interruption interleaving was exhaustively checked.

## 8. PostgreSQL RLS and role assessment

Live catalog confirms eight ENABLE+FORCE RLS tables. App, maintenance and operator are distinct LOGIN/NOSUPERUSER/NOBYPASSRLS roles. Five function owners are NOLOGIN/NOSUPERUSER/NOBYPASSRLS.

Inspected/live functions use `SECURITY DEFINER`, dedicated owners and pinned `search_path=pg_catalog, public`. Recovery EXECUTE is operator-only; reconciliation EXECUTE maintenance-only; PUBLIC has no grant in the inspected ACLs. Function bodies use schema-qualified tables and identity validation. **R:** actual app/maint/operator unauthorized calls, reference-table write denial and context clearing tests pass.

`tenancy/db_context.py:16–29` uses transaction-local `set_config(..., true)`; each ledger transaction reapplies both contexts. **R:** reused-connection context reset is executed, not inferred solely from helper code.

**Contradicted claim:** FORCE RLS alone does not prove tenant filtering. Migration `:407–420` permits `user_id=current_user_id()` without an organization predicate or active membership. Attempt SELECT at `:458–477` inherits the same broad own-user visibility. **I:** former-org event and attempt each return count 1 after revocation while current org is a different legitimate personal organization.

The exact defect uses truthful user identity; it does not require impersonating another user through a forged GUC or invoking a privileged function. Existing HTTP handlers additionally scope their queries and no usage GET endpoint exists yet; no browser/API disclosure was demonstrated. **G3 nevertheless fails at the expressly required database boundary.**

## 9. Authentication and API integration

`auth/deps.py` checks session existence, revocation, expiry, idle expiry and active user; CSRF checks header/cookie equality and session-bound hash; trusted Origin is allowlisted. `persistence/deps.py:63–90` parses the header, derives user from the session, validates active membership/organization and sets tenant context. Viewer is denied by `get_ai_ledger`.

**R:** both routes return 401 unauthenticated; 400 missing/malformed org; 404 unknown/cross-org/revoked membership; 403 viewer/invalid CSRF/invalid Origin; 200 for member/admin/owner. **I:** both routes separately demonstrate zero provider calls, zero events and zero attempts across unauthenticated, missing/malformed/unknown org, invalid CSRF/Origin and viewer rejection. Existing route tests additionally cover cross-tenant and revoked memberships. Inactive organization status rejection is source-verified; no separate new inactive-organization API probe.

Provider errors are sanitized by existing route mappings; accounting errors return generic 503. Existing Pydantic response models, prompt construction, body limits and local limiter remain in place by diff inspection and executed payload tests. Body-size middleware can reject before dependency resolution; 401 is not claimed to override oversized-body 413 or malformed-JSON handling.

**Verdict: PASS for the prerequisite integration and executed API matrix**, separately from the failed database SELECT policy.

## 10. Token/cost and sensitive-content accounting

`core/ai_provider.py:17–34` counts required token fields for provider/partial/unavailable, rejects boolean/negative/noninteger/out-of-int32 token values and bounds correlation-ID length. No heuristic estimates. Optional cached-token presence alone does not turn missing required counts into complete usage.

`persistence/ai_usage.py:97–102` selects the latest price effective at attempt start. Finalization uses Decimal arithmetic and integer-micro rounding (`:196–208`); insufficient operands or price leave cost unavailable; bigint overflow is not persisted. Model constraints reject negative price/token/cost values.

**I known-price example:** 17 prompt tokens at 123456 input micros/million plus 29 output tokens at 654321 output micros/million:

```text
(17 × 123456 + 29 × 654321) / 1,000,000 = 21.074061 micros
round(...) = 21 micros
```

Persisted result is 21 / `computed` / `audit-v1`. **R:** changing pricing after attempt start retains old version; partial and unknown metadata cases pass. No independent maximum-bigint arithmetic probe was added.

Ledger ORM columns and write dictionaries contain metadata, not prompt/output/body/key/session/header fields. Provider reply text remains transient. Existing content checks execute; raw provider-request correlation IDs remain trusted provider metadata, not proven content-free against a malicious provider.

**Verdict:** token/cost cases pass; duration/timestamp accuracy fails independently under AR-002. No live Gemini or provider-invoice validation.

## 11. Maintenance and recovery

`persistence/ai_maintenance.py:26–75` requires explicit UUID organization and batch 1..100; CLI uses only `PROTEUS_MAINT_DATABASE_URL`. Actual definer validates `session_user`. Runtime routes import neither maintenance credentials nor operator credentials.

Each transaction sets server-side statement/idle-in-transaction timeouts to 5 seconds; retry is restricted to 40001/40P01, three total fresh transactions with jitter. **R:** distinct transaction IDs and exhaustion are asserted; actual `pg_sleep` is cancelled with 57014 and not retried. Idle timeout setting is tested, actual idle disconnection is not.

Definer `:1159–1222` uses separate admission and execution CTEs with SKIP LOCKED and configured 60 / (26+120) second thresholds. Bound is **2×batch**, at most 200 rows at default, consistent with the two-path SQL contract; a saturated 200-row test was not added. Overlapping calls are safe in executed cases.

Recovery `:1228–1329` checks operator identity, inputs, state, durable attempt evidence and state 4 success-only restriction, locks one event, updates and audits in one transaction. Accepted recovery visibility GUC is not authorization. **R:** audit-failure rollback and same-connection context behavior pass. **I:** recovery of incomplete accounting with only in-memory success is denied.

**Operationally not deployed:** no assigned operator, installed recurring schedule or verified secret deployment exists in the supplied evidence. The deployment README documents role/bootstrap setup, not reconciliation scheduling. Implementation report §20.3 supplies a proposed runbook including capture of exit status/logs and avoidance of overlapping per-org jobs. No required recurring interval is specified by the approved spec; operations must set one to meet a backlog/recovery SLO. Do not represent 146 seconds as an automatic execution schedule.

## 12. Timing/configuration

`AiSettings.from_env()` enforces defaults 2×12+2=26, fixed shipped abort 28, reconciliation grace 120, positive graces and valid attempts/timeouts; legacy timeout presence rejects startup. `app.py:142` actually invokes validation before database/browser initialization.

**R:** real TestClient startup rejects legacy timeout, plus invalid value/combination cases. `_generate` bounds each async wait by attempt timeout and remaining monotonic budget. A running urllib worker may continue after the wait ends; no termination claim.

The 26-second calculation is **not a proven whole-HTTP-request wall-clock bound**: auth/admission precede the provider budget, marker/finalization database operations are outside the `asyncio.timeout` block, and the runtime engine has no corresponding statement deadline. No load/lock-delay end-to-end timing certification was performed. This narrows the implementation's budget claim without demonstrating a duplicate-call defect.

TTL/quota/shared-rate configuration validation belongs to later consuming checkpoints. Those omitted later-checkpoint checks do not by themselves fail CP5.2.

## 13. Frontend compatibility

Source checks:

- Both components send `credentials: 'include'`, organization header, CSRF header and retain 28000-ms abort.
- Domain caches are keyed by user/org/domain; response handling checks the current key before populating caches.
- Floating conversation resets on user/org scope change and rejects responses from a different current scope.
- Signed-out submission produces an understandable sign-in/organization message.
- Existing payload shapes remain unchanged except authenticated headers/cookies.

**Fresh execution:** `npm run lint` exit 0; `npm test` 31 passed, 2 skipped, 0 failed. Skips are live proxy checks because Vite/FastAPI are absent. These tests are not a dedicated live AI org-switch race test.

Historical production build PASS is **H**, not rerun. No live Firefox/authenticated browser flow executed; source guards are not represented as browser end-to-end proof. No CP5.7 dashboard work.

## 14. Independent execution results

All backend logs below are under `C:\Users\hm\AppData\Local\Temp\opencode`. Required commands ran sequentially with `-ra` added for complete failure/skip reasons.

| Run | Result | Duration | Exit / log |
|---|---|---|---|
| CP5.2 standalone | **46 passed**, 0 failed/skipped/warnings | 21.22 s | 0; `cp52-final-audit-A.log` |
| CP5.1 foundation | **22 passed**, 0 failed/skipped/warnings | 8.26 s | 0; `cp52-final-audit-B.log` |
| CP1–CP4 PostgreSQL | **17 passed**, 0 failed/skipped/warnings | 10.79 s | 0; `cp52-final-audit-C.log` |
| Full backend | **544 passed, 1 failed, 1 skipped, 2 warnings; 8 subtests passed** | 143.69 s | 1; `cp52-final-audit-D.log` |
| Nine new independent audit cases | **7 passed, 2 failed**, none skipped | 5.61 s | 1; `cp52-final-audit-targeted.log` |
| AR-001 isolated reproduction | **1 failed**, same read leak | 1.91 s | 1; `cp52-final-audit-rls-repro.log` |
| AR-002 isolated reproduction | **1 failed**, same completion ordering | 1.81 s | 1; `cp52-final-audit-duration-repro.log` |
| Browser lifecycle file, original order | **5 passed** | 4.09 s | 0; `cp52-final-audit-browser-repro.log` |
| Frontend typecheck | PASS | — | 0; `cp52-audit-frontend-lint.log` |
| Frontend tests | **31 passed, 2 skipped, 0 failed** | 391.4022 ms | 0; `cp52-audit-frontend-test.log` |

External audit-test collection initially emitted one pytest-asyncio configuration deprecation notice because the external file did not pick up the repository's loop-scope setting. Isolated defect reproductions explicitly used `-c pytest.ini`; both failures persisted. This notice is audit-harness configuration, not a product failure.

Seven passing new cases: deferred marker COMMIT failure; cancelled worker after reconciliation; independent finalization contenders/reconciliation lock; successful provider then deferred finalization COMMIT failure/recovery denial; two route rejection-side-effect cases; fractional-price persistence.

The original repository full-suite failure is exactly:

```text
tests/test_inspection_remediation_lifecycle.py:253
AssertionError: orphan browser processes: {4840, 20224, 19856}
```

The skip is opt-in live DNS. Both warnings are unraisable Windows pipe/subprocess deallocator errors ending `ValueError: I/O operation on closed pipe`, reported during `test_scan_persists_and_survives_manager_restart`. Complete tracebacks are retained, not suppressed.

Both new audit failures were repeated individually and remain failures. The unchanged existing suites do not test their precise assertions. None of these failures was hidden through skip/xfail/quarantine or test modification.

## 15. Findings by severity

### AR-001 — HIGH — Own-user SELECT crosses revoked organization boundary

- **Affected:** migration 0006, `ai_usage_events_select` at lines 407–420; `ai_provider_attempts_select` at 458–477; live policies reproduced after ordinary migration-regression runs.
- **Expected:** G3 and §10 tenant context: an application session scoped to B cannot read tenant A's ledger, particularly after A membership is revoked.
- **Actual:** the own-user OR branch admits rows independently of current organization and membership. Attempt visibility follows the same broad parent visibility.
- **Reproduction:** create one user with personal org B and shared org A; create event/attempt in A through the ledger; revoke A membership; open actual app session with truthful user and B context; SELECT event/attempt rows for A.
- **Evidence:** `test_same_user_revoked_org_is_hidden_in_other_org_context` expects `(0,0)` and obtains **`(1,1)`**; both combined and isolated runs fail. Test asserts `session_user='proteus_app'` and correct current org before querying.
- **Impact:** required database tenant-read boundary fails for the same user's historical rows. No arbitrary-other-user leak or current HTTP exposure demonstrated. HIGH rather than CRITICAL reflects that bounded reachability; no forged identity/elevated read is needed.
- **Origin:** inherited CP5.1 foundation defect newly evidenced by integration audit, not evidence that CP5.2 edited policies. Spec's shorthand “own rows” must be read with its required org context and G3; no explicit approved exception permits revoked cross-org reads.
- **Minimal recommendation:** owner-authorize narrowing app event SELECT to current active organization plus active membership and own-user/admin visibility; align attempt SELECT to the same tenant-authorized parent. Preserve legitimate finalization and row-lock visibility. Add same-user/multi-org and revoked-membership regressions.
- **Deployment:** changing already-applied 0006 text alone does not update databases. Any policy correction/deployment mechanism requires separate authorization; no migration edit was performed.
- **Acceptance blocking:** **YES**, G3/G21 integration boundary.

### AR-002 — MEDIUM — Attempt completion/duration includes later fallback

- **Affected:** `persistence/ai_usage.py:_finalize`, lines 181–190; `Attempt` at 29–37 lacks completion capture; `core/ai_analyst.py:428–443` captures status but not attempt end.
- **Expected:** §3.8 `completed_at` is attempt end; a primary model-unavailable response precedes starting fallback. Each attempt's duration describes that attempt.
- **Actual:** all attempts receive the same finalization-time `now`, so the first includes fallback and persistence delay.
- **Reproduction:** primary returns model-unavailable; fallback succeeds; compare persisted primary completion against fallback start.
- **Evidence:** combined run: primary completed **16:31:22.951375Z**, fallback started **16:31:22.926963Z**; both completion timestamps identical. Isolated run repeats **16:31:59.132693Z > 16:31:59.103871Z**.
- **Impact:** inaccurate per-attempt timing/latency attribution; no demonstrated token/cost inflation or duplicate provider execution.
- **Minimal recommendation:** capture each observed attempt end/duration when the transport result/error arrives and persist that captured metadata in the existing atomic finalization transaction. Do not weaken commit ordering or invent end times for unknown attempts.
- **Acceptance blocking:** not independently a security/durability blocker; requires correction or explicit bounded owner disposition before closure. AR-001 already blocks acceptance.

### AR-003 — MEDIUM — Reconciliation command is not operationally scheduled

- **Affected:** `persistence/ai_maintenance.py:_main`; deployment README; implementation report §20.3.
- **Expected:** assigned operations responsibility and startup/periodic per-org invocation, isolated credential, observed failures and repeatable recovery.
- **Actual:** command/runbook exists; assigned owner, installed schedule, interval/SLO and deployed monitoring/secret isolation are unverified. No automated startup call is wired into HTTP application startup, consistent with credential separation.
- **Reproduction/evidence:** inspect CLI and deployment README; no reconciliation schedule present. Supplied report explicitly leaves assignment and installation open. External deployment systems were not audited.
- **Impact:** stale admitted/unknown rows can remain unresolved indefinitely without an operator.
- **Minimal recommendation:** assign operations owner, org inventory, recurring interval/SLO, singleton-per-org scheduling, secret delivery and exit/log/backlog monitoring; demonstrate one scheduled run. No new scheduler service is required.
- **Acceptance blocking:** deployment prerequisite; can be bounded owner-accepted checkpoint condition, not a demonstrated transaction defect.

### AR-004 — LOW — FUP-QA-001 remains a failing full-regression gate

- **Affected:** `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`; inspection lifecycle/infrastructure.
- **Expected:** captured browser processes exit within the test's ten-second wait.
- **Actual/evidence:** fresh full run fails with three remaining PIDs; entire five-test lifecycle file passes when rerun in original order. CP5.1 closure records the same test/assertion before CP5.2.
- **Classification:** confirmed pre-existing failure mode; exact cause **INCONCLUSIVE**, not confirmed environmental-only.
- **Impact:** full suite is not clean; no demonstrated CP5.2 ledger causality.
- **Minimal recommendation:** separately authorized instance-specific PID/shutdown tracing and lifecycle fix; retain failing evidence. Do not suppress the test.
- **Acceptance blocking:** owner-accepted baseline limitation may remain for CP5.2; must be resolved before final product acceptance.

### AR-005 — INFO — Progress tracker is stale

`PHASE_4_PROGRESS.md:43` still says CP5.2 not started, while implementation and this review exist. Historical architecture/spec design-only headers were already explained by formal closure. Update current checkpoint status only in a separately authorized documentation task; no security impact and no acceptance-blocking effect.

## 16. Existing limitations and deferred gates

- Source inspection and nine targeted probes are not exhaustive multi-process/load/OS-crash certification.
- No live provider or live authenticated browser testing; external provider outcomes are simulated, PostgreSQL behavior is real.
- Full fresh-cluster privilege bootstrap was not independently repeated; existing foundation suite includes disposable downgrade/upgrade and role tests.
- Recovery requires committed terminal evidence; state 4 without it remains for investigation. Never treat logs or a memory response as equivalent evidence.
- Whole-request latency under DB contention and actual idle-session timeout termination remain unverified.
- CP5.3 quotas; CP5.4 idempotency; CP5.5 shared limiting; CP5.6 usage endpoints/broader API hardening; CP5.7 dashboard/client-key work; CP5.8 exhaustive final gate review remain deferred. No runtime quota reservation/idempotency integration was added.

## 17. Acceptance conditions

1. **Required:** remediate AR-001 under separate owner authorization; execute same-user/current-org/revocation tests for both events and attempts under actual app role, then regression-test finalization/recovery and PostgreSQL isolation.
2. Correct AR-002 or obtain an explicit, narrowly bounded disposition of its inaccurate metadata; do not claim the current duration fields represent provider-attempt duration.
3. Assign/document AR-003 deployment ownership and demonstrate operational reconciliation before deployment.
4. Retain AR-004 as the pre-existing full-suite limitation with its final-product gate; retain live-browser/provider and latency evidence limits.
5. Publish a follow-up independent review of the authorized remediation. Passing existing suites alone is insufficient because AR-001/002 are outside their asserted cases.

## 18. CP5.2 closure recommendation

**C — REMEDIATION REQUIRED.** Marker, accounting transaction and API controls have meaningful positive evidence, but the confirmed tenant-read policy defect blocks safe acceptance. No formal closure performed. No remediation implemented.

## 19. CP5.3 readiness recommendation

Do not begin CP5.3 on the basis of this review. Resolve the blocking tenant isolation finding and obtain owner acceptance of CP5.2 first. This is a recommendation, not an authorization or a change to historical CP5.1 closure records.

**Only repository deliverable created:** `docs/validation/CP5_2_INDEPENDENT_ACCEPTANCE_REVIEW.md`.
