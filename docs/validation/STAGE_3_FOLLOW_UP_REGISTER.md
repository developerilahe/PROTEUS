# Stage 3 Follow-Up Defect Register

**Date:** 2026-11-21
**Source:** `docs/validation/STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md`, `docs/validation/STAGE_3_REMEDIATION_REPORT.md`, `docs/validation/STAGE_3_INDEPENDENT_REVIEW.md`
**Status:** open backlog. None of these items is fixed or closed by the Stage 3 closure. They must be scheduled as separate approved work.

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
