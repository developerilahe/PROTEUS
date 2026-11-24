# CP5 AI Usage Reconciliation Runbook

**Status:** Command implemented; recurring scheduling **PENDING DEPLOYMENT** unless an operator has installed and verified an actual scheduler/monitor outside this repository.

This runbook covers the existing CP5.2 maintenance command only. It does not introduce Redis, Celery, a queue, a new scheduler service, or CP5.3+ behavior.

## Command

```powershell
$env:PROTEUS_MAINT_DATABASE_URL='postgresql+asyncpg://proteus_maint:...@HOST:5432/proteus'
.\.venv\Scripts\python.exe -m persistence.ai_maintenance <ORGANIZATION_UUID> --batch 100
```

- `ORGANIZATION_UUID` is required and must be a UUID.
- `--batch` is optional, default `100`, allowed range `1..100`.
- The command uses only `PROTEUS_MAINT_DATABASE_URL`. It must not use `PROTEUS_DATABASE_URL`, `PROTEUS_OPERATOR_DATABASE_URL`, or superuser credentials.
- Exit `0` means the command completed the requested bounded reconciliation pass. Nonzero exit means the pass failed and must be investigated/retried.

## Responsible operational role

- **Service owner:** Platform/Operations owner for the PROTEUS deployment (assign a named team/person before production use).
- **Database credential owner:** DBA/security owner who provisions `proteus_maint` and keeps it isolated from app/operator credentials.
- **On-call investigator:** Operator with access to logs, monitoring, and the operator recovery procedure; not the same routine as app runtime credentials.

## Organization enumeration

Enumerate organizations safely from an administrative/ops inventory source, not by scanning tenant data through app runtime:

1. The deployment owner must assign an authorized read-only DBA inventory export. No such automated inventory integration is established by this repository.
2. Controlled SQL (privileged admin/DBA session, not the app or maintenance role):

```sql
SELECT id, status
FROM organizations
ORDER BY created_at, id;
```

3. Run reconciliation per organization UUID, including inactive organizations with retained ledger data: deactivation does not eliminate in-flight or stale work. Validate each exported UUID. Do not pass user-supplied identifiers directly from untrusted input. Do not grant the maintenance identity additional inventory-table privileges.

## Schedule and grace periods

CP5.2 defaults (from `core/ai_config.py`):

- Provider attempt timeout: 12s
- Max attempts: 2
- Logical deadline: 26s
- Reconciliation grace: 120s
- Pre-provider abandonment threshold: `started_at` at least 60s old.
- Unknown-state threshold: `provider_started_at` at least 146s old (logical deadline + grace).

Recommended schedule:

- Run one bounded pass per inventoried organization at deployment startup and every **5 minutes**.
- Rationale: bounds stale admitted/unknown backlog to roughly one schedule interval after the 146s threshold, without creating excessive database load. Adjust only with measured backlog/DB load evidence.
- Do not run more aggressively than every 1 minute without load review; do not run less frequently than every 15 minutes without an explicit accepted backlog SLO.

## Overlap prevention

Reconciliation must not overlap for the same organization.

- For the documented Windows environment, use the built-in Windows Task Scheduler after deployment-owner approval. No task is installed by this remediation. Select **Do not start a new instance** and use a single scheduled task which iterates the DBA-approved UUID inventory serially.
- The deployment owner must supply the deployed Python path, working directory, inventory location, restricted task account, and log destination before registering the task. These deployment values are not known from the repository.
- Do not create duplicate task registrations or run a manual job alongside that scheduled loop. Pause scheduling and confirm the previous run exited before a manual pass.
- The command itself is bounded and safe for concurrent different-org runs; same-org overlap is operationally wasteful and should be prevented.

## Credential provisioning and isolation

- Provision `PROTEUS_MAINT_DATABASE_URL` as a secret in the deployment environment/secret manager.
- The role must be `proteus_maint` only. It must not be superuser, table owner, `proteus_app`, or `proteus_operator`.
- Do not expose maintenance credentials to the FastAPI process, browser, CI logs, or application env files distributed to developers.
- Rotate credentials per organization/environment policy and audit access.

## Success/failure recording and monitoring

Record for every run:

- UTC timestamp start/end
- organization UUID
- batch size
- exit status
- stdout/stderr log
- reconciled row count if emitted by logs/metrics
- scheduler job ID/run ID

Monitor:

- Nonzero exit status: alert immediately.
- Job missing past expected schedule window: alert.
- Repeated failures for same organization: page/on-call after threshold.
- Duration near or above 5s statement timeout / operational window: investigate.
- Backlog: periodic privileged query/metric for stale admitted rows older than threshold and unresolved `provider_outcome_unknown` / `accounting_state=finalization_failed` rows. Exact dashboard wiring is a deployment responsibility.

The CLI emits `ai_reconciliation org=... batch=... count=... duration_ms=...` at INFO on success. Capture stderr as well as stdout. The scheduled wrapper must retain each per-org exit code, continue collecting failures, and exit nonzero if any pass fails; Task Scheduler's last-run status alone is not an alert delivery system. Alert transport, recipient and missing-run detection are **unassigned deployment decisions**, not verified capabilities.

Each pass has two independent limits: up to `batch` pre-provider rows plus up to `batch` marked rows, so `--batch 100` changes at most **200** events. Saturation or rising oldest-row age requires operator review of the run interval/capacity; no unbounded draining loop is authorized.

## Backlog detection

Privileged/DBA read-only checks (not app role):

```sql
SELECT outcome, accounting_state, count(*)
FROM ai_usage_events
WHERE organization_id = '<org_uuid>'
  AND (
    (accounting_state = 'admitted' AND provider_outcome = 'not_called'
      AND provider_started_at IS NULL
      AND started_at <= clock_timestamp() - interval '60 seconds')
    OR (accounting_state = 'admitted' AND provider_outcome = 'unknown'
      AND provider_started_at <= clock_timestamp() - interval '146 seconds')
    OR outcome = 'provider_outcome_unknown'
    OR accounting_state = 'finalization_failed'
  )
GROUP BY 1,2;
```

Investigate any persistent backlog after scheduled runs complete successfully.

## Retries

- Scheduler should retry nonzero runs with bounded backoff (for example 1m, 5m, 15m, then alert) while preserving the no-overlap-per-org rule.
- Do not blindly hot-loop retries. A DB connectivity or credential failure needs operator attention.
- The command already performs bounded fresh-transaction retries for serialization/deadlock SQLSTATEs; external retries are for process/scheduler/environment failures.

## State 4 / state 6 investigation and manual recovery

- **State 6 / `provider_outcome_unknown`:** provider outcome is unknown. Do not guess. Investigate provider logs/billing/correlation IDs outside the ledger, but those are not sufficient inputs to the current recovery function. It requires a matching committed terminal attempt.
- **State 4 / `accounting_state=finalization_failed`, `failure_category=persistence_error`:** finalization failed after provider outcome was established. Only the operator recovery function may resolve it, and only with durable evidence.

Manual recovery (operator role only):

```sql
-- Example shape; use actual approved reason/evidence and operator procedure.
SELECT recover_ai_usage_event(
  '<usage_event_uuid>'::uuid,
  '<succeeded|failed>',
  '<reason_code>',
  '<durable_evidence_ref>'
);
```

Before running recovery:

1. Confirm a committed terminal attempt exists: `succeeded` for success, or `failed`/`unavailable` with an allowed failure category for failure. External evidence alone cannot satisfy this predicate. If all attempts remain `started`, leave the event unresolved and escalate for a separately approved investigation; do not manually fabricate/update an attempt.
2. Confirm event is in the expected state and belongs to the intended organization.
3. Use `PROTEUS_OPERATOR_DATABASE_URL` / operator role only.
4. Record who ran recovery, when, reason, evidence, and result.
5. State 4 permits only recovery to success. State 6 permits success/failure only with the corresponding durable attempt. Inspect the function's returned text: only `recovered` signifies success; `rejected_no_evidence`, `rejected_transition`, `not_found`, and `invalid_input` do not. Verify the recovery audit entry within the committed transaction. Never fabricate completion timestamps or mark confirmed success as failure.

## Verification performed for AR-003

- The maintenance command exists and was reviewed.
- A real CLI subprocess against disposable PostgreSQL 16 using `proteus_maint` exited 0 with `batch=1 count=1`; it left the second eligible row and the other organization's row untouched. Substituting `proteus_app` exited nonzero with function permission denied and no event changes.
- This verifies command/role/bounded execution only. It is **not** proof that recurring scheduling or monitoring is deployed.

## Deployment decisions still required

- Named operations owner/team.
- Actual scheduler installation and per-org overlap lock.
- Secret-manager provisioning for `PROTEUS_MAINT_DATABASE_URL`.
- Monitoring/alert routing and run-log retention.
- Accepted backlog SLO and escalation path.
