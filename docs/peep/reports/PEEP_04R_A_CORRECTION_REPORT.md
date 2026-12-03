# PEEP-04R-A Targeted Correction Report

## Scope

This correction addresses only the PEEP-04R-A deviations. It does not retune the
frozen classifier, acquire visual data, open the sealed acceptance populations,
enable production monitoring, or begin PEEP-05.

## 1. PostgreSQL integration

The previous PEEP-04R-A commit (`76c244d2`) introduced a new SQLite monitoring
store as a shortcut to bridge the synchronous DIE-12 engine to the
experimental workflow. That was wrong: it duplicated persistence and bypassed
the existing tenant/RLS/outbox architecture.

Correction:

- Removed `core/experimental/monitoring_store.py` and the SQLite acceptance
  test.
- Removed the SQLite `Controller` from the monitoring path.
- Added `core/experimental/monitoring_postgres.py`, an async facade over the
  existing `persistence.monitoring_store.MonitoringStore`.
- Added only the tenant-scoped reads the scheduler needs:
  `list_due_schedules`, `list_watchlist_items`,
  `update_watchlist_item_evidence` (existing `evidence_ref`/`updated_at`
  columns only).
- Reused the existing `scans` investigation table, `evidence_observations`
  durable store, `monitoring_jobs` fenced lifecycle, `monitoring_accounting`
  quota rows, `alert_conditions`/`alert_occurrences`, `monitoring_audit`, and
  the transactional notification outbox (`security_events` +
  `notification_deliveries`).

No SQLite store remains in the monitoring path.

The prior commit also changed `core/monitoring/scheduler.py` target-overlap
dedup from `target` to `(tenant_id, target)`, which broke the existing
`test_scheduler_fairness_no_overlap_and_ordering` contract. That change was
reverted; two tenants may not claim the same target concurrently.

## 2. Complete scheduled workflow

`MonitoringScheduler` now performs:

1. Candidate discovery from a caller-supplied discovery result.
2. Canonical deduplication (`parse_domain_identity`).
3. Infrastructure verification (`resolve_public`; private/reserved addresses
   are rejected; unverified candidates are rejected).
4. Inspection eligibility (`inspection_policy.eligibility` + approved scope).
5. Watchlist/schedule registration.
6. Due-schedule materialization, fenced claim, quota reservation.
7. Screenshot + HTML capture through the existing `BrowserService`.
8. URL/HTML inference through the pinned `Detector` and frozen
   `fusion_with_url_fallback:0.575` refinement.
9. OCR over the captured screenshot (`Windows.Media.Ocr` when supplied by the
   local research/acceptance harness).
10. CLIP embedding over the same screenshot (pinned ONNX, 512-d, supplied by
    the same harness). Production `core` code does not import the
    `experiments` package; the seam is dependency-injected.
11. Tenant-scoped experimental evidence storage (screenshot + HTML; retention).
12. Durable observation write under a stable investigation id (`scans` +
    `evidence_observations`) and investigation create/update audit.
13. Escalation classification and, only for material transitions, an alert
    occurrence plus outbox notification.
14. Fenced completion/failure and schedule advancement.

## 3. Notification escalation and idempotency

The acceptance test exercises six genuine scheduler-triggered cycles:

| Cycle | Observation | Escalation | Notification |
|---|---|---|---|
| 1 | initial BENIGN page | INITIAL | 1 |
| 2 | identical page | UNCHANGED | 0 |
| 3 | changed page, same BENIGN severity | INSIGNIFICANT_CHANGE | 0 |
| 4 | ABSTAIN / WARNING | MATERIAL_ESCALATION | 1 |
| 5 | PHISH / CRITICAL | MATERIAL_ESCALATION | 1 |
| 6 | identical PHISH page (retry) | UNCHANGED | 0 |

Result: 4 durable observations, 1 investigation created and updated, 3 alert
occurrences, 3 `security_events`, 3 `notification_deliveries`. The retry did not
add a fourth event/delivery. The occurrence key is derived from
tenant/entity/policy/escalation/severity/content hash, so a repeated execution
of the same material transition upserts the same occurrence; the existing
outbox delivery uniqueness then prevents duplicate delivery rows.

## 4. Acceptance execution

Environment:

- Disposable local PostgreSQL container `proteus-peep04-test`
- loopback `127.0.0.1:55440`
- marker `peep04-local-20261203`
- `db_safety.py`: PASS mode=B
- no shared Neon access

Evidence:

- `tests/test_peep04_monitoring_postgres.py`: 1 passed
- Real `BrowserService` capture against a controlled loopback fixture.
- Screenshot PNG integrity verified; HTML artifact contains the fixture text.
- OCR: `AVAILABLE` on the local Windows runtime, text collected.
- CLIP: `AVAILABLE`, 512-d embedding under the pinned model checksum.
- Tenant isolation: foreign-tenant evidence read raises; foreign-tenant
  PostgreSQL lists are empty.
- Quota enforcement: second job denied with `quota_exceeded`.
- Lease recovery: claimed job with a 1-second lease recovered as `EXPIRED`.
- Retention: TTL=1 evidence purged and no longer readable.
- Stop: all active schedules paused; zero active schedules remain.

## 5. Regression results

- Evaluation: 219 passed.
- Frontend tests: 156 passed.
- Frontend TypeScript lint: passed.
- Frontend production build: passed.
- Backend full suite: 2824 passed, 50 skipped.
- Targeted persistence/outbox suites: 11 passed.

## 6. Remaining limitations

- Empirical PEEP-04 acceptance remains FAIL: development FPR is 5.70% (>5%),
  the visual diagnostic is 75% on 4 known-brand images (<80%), and a qualified
  joined multimodal population is not available.
- The acceptance capture used a controlled loopback fixture, not a live HCD5
  website. This is permitted replay for this correction.
- OCR and CLIP are explicitly `UNAVAILABLE` when their local runtime/model is
  absent; the production workflow records that state instead of fabricating an
  observation.
- The CI backend job skips this acceptance test when the pinned external
  PEEP-04 model bundle is not present on the runner. Local disposable-PG
  execution used the pinned bundle.
- No classifier retuning, sealed-population access, SMTP/email, deployment,
  production monitoring activation, external AI inference, or PEEP-05 work was
  performed.
