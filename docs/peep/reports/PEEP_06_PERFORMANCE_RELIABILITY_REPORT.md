# PEEP-06 — Performance and Reliability Report

## Scope and method

Measurements use a local disposable PostgreSQL 16 container, real FastAPI backend, real Vite/React frontend and headless Chromium. The provider is a deterministic loopback fixture. No production, Neon, Railway or live-provider request was made.

This is a capstone demonstration environment, not an enterprise capacity test.

## Measured results

| Measurement | Result |
|---|---:|
| Backend + frontend ready (DIE13) | 538.8 ms |
| Backend + frontend ready (DIE14) | 534.9 ms |
| Restart and persisted-evidence recovery | 1,858.6 ms |
| Executive PDF | 47,015 bytes, `%PDF` validated |
| Detailed PDF | 48,104 bytes, `%PDF` validated |
| Full backend regression | 3,064 collected; 3,043 passed / 21 skipped / 0 failed / 0 errors (858.41 s) |
| Frontend tests | 156 total / 154 passed / 2 skipped |

The browser harness also verified login, scan creation, evidence navigation, AI explanation, report creation, persistence, both PDF downloads and zero unexpected JavaScript errors.

## Reliability scenarios

| Scenario | Result | Evidence |
|---|---|---|
| Fresh install and migration head | PASS | Restricted-role PostgreSQL, Alembic `0023_demo_pool_function_owner` |
| Backend restart with persisted scan/evidence | PASS | DIE14 `restart_recovery_of_persisted_evidence` |
| Duplicate scan submission | PASS | Scan idempotency/duplicate tests |
| Foreign-tenant scan access | PASS | DIE13 `foreign_tenant_denial_ui`; 403/404 events |
| Provider timeout / malformed / failure | PASS | Provider contract and degradation suites |
| Demo quota exhaustion / concurrency | PASS | PEEP-05E atomic reservation and final-slot tests |
| Report persistence across reload | PASS | DIE13/DIE14 report flows |
| Browser refresh and back/forward | PASS | DIE13 refresh check; ScanPage URL state tests |

## Concurrency

The local suite covers concurrent demo quota reservation and final-slot competition, plus tenant-isolation tests. No ten-user enterprise load generator was added; doing so would not establish production capacity and was outside the capstone scope.

## Known gaps

- Scan execution time, historical retrieval latency and AI gateway overhead were not separately instrumented in this checkpoint. The browser readiness/restart timings above are the measured wall-clock values.
- No long-duration soak or multi-node test.
- Controlled provider latency is not live-model latency.
- PDF size and generation success are verified; typography/layout quality was not independently typeset-reviewed.

## Conclusion

The application starts, serves, restarts and recovers persisted data within the measured local environment. There is no evidence of a presentation-critical performance or recovery defect. No enterprise-scale claim is made.
