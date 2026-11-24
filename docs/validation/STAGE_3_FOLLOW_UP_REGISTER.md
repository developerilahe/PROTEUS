# Stage 3 Follow-Up Defect Register

**Date:** 2026-11-21
**Source:** `docs/validation/STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md`, `docs/validation/STAGE_3_REMEDIATION_REPORT.md`, `docs/validation/STAGE_3_INDEPENDENT_REVIEW.md`
**Status:** open backlog. None of these items is fixed or closed by the Stage 3 closure. They must be scheduled as separate approved work.

**Related registers:** Neon development migration limitations are tracked separately in [NEON_MIGRATION_FOLLOW_UP_REGISTER.md](NEON_MIGRATION_FOLLOW_UP_REGISTER.md) (C-001..C-007, OPEN). This Stage 3 register remains unchanged.

| ID | Title | Severity | Status |
|---|---|---|---|
| FUP-3-001 | Blocked redirect reason lost in API schema | MEDIUM | OPEN |
| FUP-3-002 | Browser crash recovery | MEDIUM | OPEN |
| FUP-3-003 | Chromium Network Service sandbox limitation | SECURITY LIMITATION | OPEN |
| FUP-3-004 | DNS resolution inside interception handler | MEDIUM / SECURITY HARDENING | OPEN |
| FUP-3-005 | Service worker interception gap | SECURITY LIMITATION | OPEN |
| FUP-3-006 | In-memory screenshot references | RELIABILITY LIMITATION | OPEN |
| FUP-3-007 | TLS certificate errors ignored | SECURITY / EVIDENCE LIMITATION | OPEN |
| FUP-3-008 | Sensitive information visible in screenshots | PRIVACY LIMITATION | OPEN |
| FUP-3-009 | Frontend evidence presentation | PRODUCT LIMITATION | OPEN |
| FUP-3-010 | Stale local server | OPERATIONAL | OPEN |
| FUP-QA-001 (FCR-002) | Full-suite browser cleanup instability | LOW / TEST STABILITY | OPEN — must be resolved before final product acceptance |

---

## FUP-3-001 — Blocked redirect reason lost in API schema

- **Severity:** MEDIUM
- **Finding:** The inspection service preserves blocked redirect evidence and its error, but `RedirectHopSchema` has no `reason` field, so the API drops `reason: "ssrf_blocked"`.
- **Impact:** API consumers may see an ordinary HTTP redirect plus a timeout without understanding that the redirect was explicitly blocked by the SSRF policy.
- **Required future action:** Preserve the blocked reason and relevant security evidence through the schema, API response, and frontend.
- **Acceptance:** An API consumer can distinguish an SSRF-blocked redirect from an ordinary navigation timeout.
- **Evidence:** `STAGE_3_INDEPENDENT_REVIEW.md` §2/§6; runtime check showed `redirects` contains the hop and `errors` contains the timeout but no blocked marker after schema conversion.

## FUP-3-002 — Browser crash recovery

- **Severity:** MEDIUM
- **Finding:** An externally terminated Chromium process leaves `BrowserService` in a stale started state (`_started=True`, `_browser` non-`None`); the next inspection fails with "browser has been closed" until explicit `stop()`/restart.
- **Impact:** Subsequent inspections fail until the service is explicitly restarted.
- **Required future action:** Implement or formally define safe browser lifecycle recovery (e.g., health check/`is_connected()` detection, bounded restart, actionable error).
- **Acceptance:** A crashed browser is detected, stale state is handled, and subsequent inspections either recover safely or fail with a clear actionable error.
- **Evidence:** `STAGE_3_INDEPENDENT_REVIEW.md` §2 (external kill test).

## FUP-3-003 — Chromium Network Service sandbox limitation

- **Severity:** SECURITY LIMITATION
- **Finding:** Renderer sandboxing is verified (Untrusted integrity), but `chrome://sandbox` reports the Chromium Network Service as "Not Sandboxed" in the installed build (`NetworkServiceSandbox` disabled).
- **Required future action:** Evaluate whether the deployment environment can provide stronger process isolation and network-level egress restrictions.
- **Acceptance:** Document the actual process isolation boundary and deployment controls. Do not claim full Chromium process-tree sandboxing.

## FUP-3-004 — DNS resolution inside interception handler

- **Severity:** MEDIUM / SECURITY HARDENING
- **Finding:** `is_destination_allowed()` performs synchronous `getaddrinfo` inside the asynchronous request-interception path.
- **Required future action:** Evaluate safe asynchronous or pre-resolved DNS validation without weakening SSRF protections.
- **Acceptance:** No event-loop blocking under slow DNS while preserving fail-closed destination validation.

## FUP-3-005 — Service worker interception gap

- **Severity:** SECURITY LIMITATION
- **Finding:** Playwright `context.route` does not intercept requests handled by service workers in all circumstances.
- **Required future action:** Evaluate service-worker handling and ensure the chosen strategy does not bypass request validation.
- **Acceptance:** Documented interception boundary; no validation bypass through service workers.

## FUP-3-006 — In-memory screenshot references

- **Severity:** RELIABILITY LIMITATION
- **Finding:** `BrowserService._screenshot_refs` is in memory; after a process restart, authorized retrieval returns 404 even though scan results still reference the screenshot.
- **Required future action:** Evaluate persistent reference storage and authorization-preserving retrieval.
- **Acceptance:** Documented persistence/retention behavior; no path traversal or cross-scan exposure.

## FUP-3-007 — TLS certificate errors ignored

- **Severity:** SECURITY / EVIDENCE LIMITATION
- **Finding:** Browser contexts use `ignore_https_errors=True`; invalid certificates are accepted and the certificate failure is not recorded in evidence.
- **Required future action:** Evaluate whether certificate validation can be enforced or whether certificate failures should be recorded explicitly in inspection evidence.
- **Acceptance:** A documented decision with supporting evidence fields or an explicit deployment constraint.

## FUP-3-008 — Sensitive information visible in screenshots

- **Severity:** PRIVACY LIMITATION
- **Finding:** Form values are no longer read by the extractor, but screenshots can still capture visible prefilled text (password inputs render masked).
- **Required future action:** Evaluate screenshot redaction or exclusion of sensitive page regions without compromising evidence integrity.
- **Acceptance:** Documented privacy handling for captured screenshots.

## FUP-3-009 — Frontend evidence presentation

- **Severity:** PRODUCT LIMITATION
- **Finding:** The frontend displays an inspection badge rather than the extracted inspection evidence.
- **Required future action:** Evaluate evidence presentation as part of future product/UI work (not in Stage 3 closure).
- **Acceptance:** Product decision recorded; no security regression.

## FUP-3-010 — Stale local server

- **Severity:** OPERATIONAL
- **Finding:** The local uvicorn server on port 8000 was launched before the Stage 3 remediation (no `--reload`) and may still serve pre-remediation code.
- **Required action:** Restart the server before any further manual validation. Documented here; not performed during closure.
- **Acceptance:** Operator restarts the server from the current tree and verifies the remediation is loaded.

## FUP-QA-001 (FCR-002) — Full-suite browser cleanup instability

- **Severity / impact:** LOW / TEST STABILITY. Does not block CP5.1 closure; blocks final product acceptance if unresolved. Reproducible full-suite failure reduces confidence in CI green status.
- **Affected test:** `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`
- **Reproduction evidence:** CP5.1 Final Independent Closure Review (2026-11-23, disposable PG16 `proteus-cp51-test:55433`, same env): full-suite run 1 => 497 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests (`cp51_full1.out`); full-suite run 2 => 497 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests (`cp51_full2.out`). Same failure both runs: `AssertionError: orphan browser processes: {...}` at `tests/test_inspection_remediation_lifecycle.py:253` after `BrowserService.stop()` + 10s wait. Isolated reruns of this test (as part of 7-test set) passed twice; 6 CP5.1 tests previously co-failing in an earlier full suite passed in both controlled runs and isolation.
- **Current investigation status:** Reproducible in full-suite context; exact root cause unconfirmed. Not attributed to CP5.1. Not proven environmental-only.
- **Subsequent evidence:** After the authorized CP5.1 4→5 recovery correction, `pytest -q` again failed only this test: **498 passed, 1 failed, 1 skipped, 2 warnings, 8 subtests passed**, 111.39 s. CP5.1 separately passed 22 tests and CP1–CP4 PostgreSQL regressions passed 17. See [formal closure report](CP5_1_FORMAL_CLOSURE_REPORT.md). The owner accepts this as a non-CP5.1 closure limitation, not a resolved defect or proof of an environmental root cause.
- **Recommended remediation:** Investigate Playwright/Chromium descendant-process cleanup on Windows under full-suite load; add deterministic teardown/diagnostics; consider bounded process-tree kill in test/service teardown only if safe and scoped. Do not disable/skip/quarantine without owner-approved CI policy.
- **Owner / responsible workstream:** Test infrastructure / inspection-runtime maintainers (owner to assign).
- **Required closure checkpoint:** Before final product acceptance (and before declaring full-suite CI stable). Not a CP5.1 blocker.
