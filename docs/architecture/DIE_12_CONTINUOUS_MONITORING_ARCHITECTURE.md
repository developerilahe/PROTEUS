# DIE-12 — Continuous Monitoring Architecture

**Status:** controlled, additive, shadow-only implementation. No gate pass, no
policy promotion, no effectiveness claim, no provider activation, no live
request and no deployment. **Date:** 2026-11-30. **Baseline:**
`48fcbbb20a3233bf76b575af6e7e05abb9c87037` (final integrated SHA and CI are
recorded by the parent session).

## 1. Scope and boundary

DIE-12 turns the DIE-09 durable observations and DIE-11 stable
entity/cluster identities into a **bounded, tenant-scoped monitoring
workflow**: a caller-authored watchlist, a deterministic recurrence, a fenced
job, an evidence-backed qualitative alert, a deduplicated inbox, and an
append-only history. It is **not** internet-wide brand discovery, maliciousness
detection, attacker attribution, automated takedown or a continuous-protection
claim. G3-B/C/G4 remain NOT PASSED; DIE-06 production promotion remains
DEFERRED. No AI feature is implemented by DIE-12.

## 2. Components and data flow

| Layer | Module | Responsibility |
|---|---|---|
| Watchlist contract | `core/monitoring/watchlist.py` | `WatchlistItem`, `Lifecycle`, `AuthorizationState`, all collection options defaulting to `False`, `AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT = False`; transitions only through the injected store |
| Schedule | `core/monitoring/schedule.py` | `MonitoringSchedule`, `ScheduleOccurrence`, injectable `Clock`/`FixedClock`, `materialize()` with a bounded `DEFAULT_CATCHUP_LIMIT = 3`; no I/O |
| Job claiming | `core/monitoring/scheduler.py` | `Job`, `JobClaim` with store-issued fencing token, `JobClaimer` (FAIR/FIFO/CATCHUP), lease renewal, bounded exponential retry with deterministic jitter, `expire_leases()` |
| Quotas | `core/monitoring/quotas.py` | `MonitoringQuotaManager`, ten operational `QuotaKind`s, check-and-reserve, fail-closed on accounting error, gauge release |
| Alert identity/lifecycle | `core/monitoring/alerts.py` | `AlertCondition`, stable `condition_fingerprint` excluding investigation/collection time, `NEW/UNCHANGED/UPDATED/ACKNOWLEDGED/RESOLVED/RECURRED` transitions, authoritative-evidence-only resolution |
| Alert policy | `core/monitoring/policy.py` | `AlertPolicy.evaluate()`; qualitative `AlertCandidate`s with rule ids, evidence refs, uncertainty, family and severity; no score/probability/verdict |
| Orchestration | `core/monitoring/engine.py` | `MonitoringEngine`, explicit `ActivationContext`, `run_due`, `execute_job`, `recover`, `evaluate_alerts`; collection delegated to `store.collect` |
| Persistence | `persistence/monitoring_models.py`, `persistence/monitoring_store.py`, migration `0015_monitoring` | tenant-scoped watchlists, schedules, leased jobs with fencing tokens, quota windows, deduplicated alert conditions/occurrences, append-only audit; no SECURITY DEFINER bypass |
| HTTP API | `persistence/routes.py`, `core/schemas.py` | authenticated, CSRF/trusted-origin protected, tenant-scoped watchlist/schedule/job/alert/history/health routes; **no execution route by design** |
| In-process execution | `app.py::run_monitoring_target` | explicitly activated one-target execution; reuses the `/api/scan` investigation's already-collected observations; second authorization recheck before alerts |
| Frontend | `frontend/src/app/pages/MonitoringPage.tsx` | authenticated dashboard: watched entities, work queue, history, deduplicated alert inbox with ack; withheld/unavailable wording for uncalibrated claims |

`AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT = False` is a value, not a live
background worker. There is no `/api/monitoring/.../execute` or `run_due`
route; an activation context must be supplied in-process by the caller. A real
scan is never started by the benchmark or by the browser harness.

## 3. Determinism and recovery

Time is injected. `FixedClock` is used by the controlled benchmark and the
E2E harness records `fixed_observed_at = 2026-11-30T12:00:00+00:00`. Schedule
materialization emits at most `catchup_limit` occurrences per schedule,
oldest first, so a long outage produces a small explicit set rather than an
unbounded backlog. Claims are fenced: a lease that expires is requeued with a
new token and the stale worker's heartbeat/completion/failure is rejected.
Retries are bounded (`max_attempts = 3`) and use hash-derived, deterministic
jitter. A real process restart re-authenticates and reads the same durable
rows; no in-memory service is reused.

## 4. Evidence and alert contract

Alerts are derived only from admissible observations supplied by the caller.
The policy erases uncalibrated legacy scores (`R095_LEGACY_SCORE_IGNORED`),
suppresses unsupported/unavailable/unchanged comparisons, never infers removal
from a timeout (`R011_DNS_TIMEOUT_NOT_REMOVAL`), treats an added auth form as
informational and explicitly not credential theft (`R042`/`R043`), and treats
cluster membership and shared CDN as contextual with no threat inheritance
(`R052`/`R053`/`R097`). Operational conditions (timeout, budget exhaustion,
job failure, overdue, storage failure) live in the operational family and can
never become security alerts.

## 5. Verification evidence

- `die12_controlled_benchmark.json`: 23 frozen scenarios, 23/23 match, 20/20
  mandatory invariants pass with numerators/denominators, 10/10 real
  `AlertPolicy` cross-check agreements, 0 unexplained disagreements.
- `die12_scheduler_concurrency.json`: 9 real-module scenarios (pause/resume,
  revocation, duplicate occurrences, concurrent claims, termination, stale
  fencing, restart, catch-up, retry exhaustion).
- `die12_alert_dedup.json`, `die12_quota_enforcement.json`: real lifecycle and
  quota-manager scenarios.
- `die12_performance.json`: 10/100/1000 target measurements with scheduler
  overhead separated from investigation cost; disposable-PostgreSQL query and
  index measurement with verified cleanup; explicit-assumption projections.
- `die12_browser_e2e.json`: real FastAPI + Vite/React + Playwright on verified
  disposable PostgreSQL — PARTIAL, 15 PASS / 5 UNAVAILABLE / 0 FAIL.
- `die12_application_restart.json`: real process restart — PARTIAL, 2 PASS /
  2 UNAVAILABLE / 0 FAIL.
- `die12_migration_rls.json`: migration `0015_monitoring`, overall PASS.

**Known integration seam gap (observed, not fixed here):**
`persistence.monitoring_store` exposes async `record_alert_occurrence` /
`list_alerts`, while `AlertLifecycle` requires `get_alert_state`,
`save_alert_state`, `append_alert_occurrence` and `list_alert_states`. With no
adapter, evaluated alerts remain process-local and `alert_occurrences` has 0
durable rows. DIE-12 therefore makes **no durable-alert, acknowledgement or
recurrence claim** in the live application; those semantics are verified only
in the offline controlled artifacts. This is handed to the parent, not patched
by this documentation/benchmark agent.

## 6. Immediate order and DIE-13 handoff

Authoritative immediate order: **DIE-12 → DIE-13–16**. DIE-13 receives a
stable event/observation vocabulary, versioned alert identities and lineages,
tenant-scoped history/read routes and bounded resource limits as inputs for
**evidence-grounded AI analysis** of investigations, historical changes,
relationship clusters and monitoring alerts. No AI feature is implemented by
DIE-12, and no policy, threshold or effectiveness decision is promoted.
