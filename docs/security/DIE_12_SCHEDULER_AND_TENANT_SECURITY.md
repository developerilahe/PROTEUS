# DIE-12 — Scheduler and Tenant Security

**Status:** controlled, additive. No production-policy change, no deployment,
no provider activation. **Baseline:** `48fcbbb20a3233bf76b575af6e7e05abb9c87037`.

## 1. Execution boundary

Automatic external monitoring execution is disabled by default. There is no
HTTP route that can run schedules or claim jobs: `run_due`, `execute` and
`recover` are in-process methods requiring an explicit `ActivationContext`
token whose scopes must match `MONITORING:EXECUTE`, the item id or the tenant.
`ManualInvestigationRequest` is context only; the server supplies activation
from `app.state`. The real-HTTP E2E confirms a manual investigation without
server activation is denied with `EXPLICIT_ACTIVATION_REQUIRED` and performs no
collection. `/health` reports `automatic_execution_enabled = false`.

No benchmark, browser harness or test starts a live scan or a provider
request. The controlled local fixture website is a loopback-only, deterministic
`http.server` page; zero non-loopback browser requests are allowed and zero
external responses are received.

## 2. Atomic claims, leases and fencing

`JobClaimer` claims only due, non-cancelled, non-exhausted jobs whose
`not_before` has passed and whose target is not already active. `claim_job` is
an atomic store operation issuing a fencing token; a competing worker receives
no token. Leases are renewed by `heartbeat_job` only while the token is still
current. `expire_leases` requeues lapsed jobs and invalidates the old token;
the stale worker's heartbeat/completion/failure is rejected. Retries are
bounded at `max_attempts = 3` with hash-derived jitter, and after exhaustion
the job is terminal with `MAX_ATTEMPTS_REACHED` and no requeue.

Verified in `die12_scheduler_concurrency.json` against the real
`schedule`/`scheduler` modules:

- duplicate scheduled occurrences: 3 unique occurrences → 3 unique claims,
  0 duplicate claims;
- concurrent claims: 4/4 jobs have exactly one winner, 4 competing claims
  rejected, 0 overlapping target claims;
- worker termination: 1 reclaimed job, stale completion rejected (0 accepted),
  1 final execution;
- lease expiry: stale heartbeat and completion both rejected (0/1 each), new
  fencing token issued;
- restart: 5/5 jobs preserved, 0 duplicate executions, 0 lost, 2 reclaimed;
- downtime catch-up: 3 occurrences, bounded by cap 3, 0 beyond cap;
- retry exhaustion: terminal, 0 requeues.

## 3. Tenant isolation

Every monitoring call sets a transaction-local tenant context and scopes each
statement by `organization_id`. There is no `SECURITY DEFINER` helper and no
RLS bypass. The only cross-tenant operations (`materialize_due`,
`recover_expired`) require an explicit scheduler authorization and run one
tenant at a time. The store rejects raw provider bodies, credentials, tokens
and filesystem paths before DML; alert rows carry only opaque evidence and
relationship references. The application has no DELETE path for alert rows.

Verified: cross-tenant activation attempts are denied 5/5 with 0 leaked fields;
foreign-tenant `condition_fingerprint` does not collide with the owner's (0/1).
The real-HTTP E2E confirms a foreign tenant's watchlist listing never contains
the owner's item id. Migration `0015_monitoring` is `PASS` in
`die12_migration_rls.json` with 3 FORCE-RLS tables, versioned upgrade,
downgrade and re-upgrade.

## 4. Quota and failure safety

Quota checks and reservations fail closed when the store cannot supply a
counter (`QUOTA_ACCOUNTING_UNAVAILABLE`); over-reservations release units and
deny. All quota decisions are category `operational`. Budget exhaustion and
job failure never become security alerts. Evidence unavailability is never
resolved into a clean state, and a resolution must cite evidence refs.

## 5. Observed integration gap (not patched by this agent)

`core.monitoring.alerts.AlertLifecycle` expects store methods
`get_alert_state`, `save_alert_state`, `append_alert_occurrence` and
`list_alert_states`; `persistence.monitoring_store` implements async
`record_alert_occurrence`, `list_alerts` and `acknowledge_alert` instead. No
adapter exists, so in-process alert evaluation is process-local and the
durable `alert_occurrences` table contains 0 rows; the live acknowledgement
request did not return in the E2E and is recorded UNAVAILABLE, not PASS.
This gap is handed to the parent with the exact seam names. No production code
was modified by the benchmark/documentation agent.

## 6. Residual risk

Harness subprocess stdout is started with `PIPE`/`stderr=STDOUT` and drained
only on early-startup failure in several existing harnesses; the DIE-11
follow-up (`die12_die11_closure.json`, track D) records
`continuous_drain_verified = false`. No deployment, live provider, Neon,
empirical detection rate or attacker-attribution claim is made.
