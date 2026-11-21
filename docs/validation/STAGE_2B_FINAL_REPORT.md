# PROTEUS — Phase 4 Stage 2B Final Report

**Date:** 2026-11-21
**Scope:** Live enrichment validation and the Playwright request-interception remediation
**Commit under test:** `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` (`main`) + approved working-tree remediation
**Decision:** **COMPLETE WITH LIMITATIONS** (see §13)

---

## 1. Executive summary

Stage 2B validated the enrichment providers against live services and validated website inspection end-to-end after remediating two confirmed HIGH defects (plus one latent defect found during remediation).

- **Providers:** DNS (partial), RDAP, Certificate Transparency, IP registration, and PTR produced live results that matched independent provider responses. VirusTotal and URLhaus remain **blocked** (no credentials; URLhaus also fails TLS from this runner) and were never misclassified as "no records".
- **Website inspection:** the original live attempt failed deterministically. The remediation corrected the Playwright route handler and frame-navigation detection. The final authorized live retest of `https://example.com/` succeeded: navigation in 0.81 s, title/text/metadata extracted, screenshot generated and integrity-verified, cleanup confirmed, SSRF policy unchanged.
- **Independent review:** PASS WITH LIMITATIONS; no route can be silently permitted and no protection was weakened.
- **Tests:** full suite **216 passed / 0 failed / 0 skipped / 8 subtests** (112.48 s), including 27 new interception cases and two real-Chromium tests.
- **Open items:** VirusTotal/URLhaus credentials, DNS A/DMARC live parsing, and one LOW defect (`brand=None` breaks brand-mention extraction) — none blocks the core workflow.

This report does **not** claim production readiness or detection accuracy.

---

## 2. Repository state and commit under test

| Property | Value |
|---|---|
| Branch / HEAD | `main` / `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` (merge commit) |
| Remote tracking | `main...origin/main [ahead 3]` — unpushed: `e425e43`, `0f3e6c1`, `7cdfd2b` |
| Working tree at validation time (tracked) | `M .gitignore`, `M core/inspection/browser.py`, `M static/app.js`, `M tests/test_enrichment_collectors.py`, `M tests/test_inspection_browser.py` |
| Untracked at validation time | `docs/validation/ENRICHMENT_IMPLEMENTATION_AUDIT.md`, `docs/validation/LIVE_ENRICHMENT_VALIDATION_REPORT.md`, `docs/validation/STAGE_2B_REMEDIATION_REVIEW.md`, `docs/validation/STAGE_2B_FINAL_REPORT.md`, `tests/test_inspection_request_interception.py` |
| `.env` | untracked and git-ignored (placeholder values only; never loaded) |
| Python / browser | 3.14.7 · Playwright 1.65.2 · Chromium build 1255 |
| Clock | Host UTC verified earlier against an HTTP `Date` header; all evidence uses UTC |

Diff summary (tracked files):

```
 2  +  1 -  .gitignore
68  + 19 -  core/inspection/browser.py          (remediation)
20  +  6 -  static/app.js                       (unrelated frontend bug fix; see §12)
80  +  2 -  tests/test_enrichment_collectors.py (Stage 2A, unchanged here)
 9  +  5 -  tests/test_inspection_browser.py    (remediation test adjustment)
```

The running dev server on `127.0.0.1:8000` was started before the remediation (2026-11-21 04:16 local). Unless it was started with `--reload`, it must be restarted to load the updated `core/inspection/browser.py`.

---

## 3. Original live provider validation results (Stage 2B, 02:13Z–03:05Z)

| Provider | Result | Notes |
|---|---|---|
| DNS (`example.com`) | **Partial pass** | AAAA/MX/NS/TXT/SPF matched the independent Windows resolver; NXDOMAIN→`NO_RECORDS` confirmed; A and DMARC returned `lookup_failed` (resolver timeouts), never `no_records` |
| RDAP domain | **Pass** | Registered/expiry/status/nameservers/registrar matched raw Verisign RDAP; provenance `rdap.verisign.com` |
| Certificate Transparency | **Pass** | 42 entries; all 41 unique certificates present in the raw crt.sh response; sample fields exact |
| VirusTotal | **Blocked** | No `VIRUSTOTAL_API_KEY`; unauthenticated probe returned HTTP 401; PROTEUS returned `source_unavailable` with no request sent |
| URLhaus | **Blocked** | No `URLHAUS_AUTH_KEY`; API fails TLS chain verification from this runner; `source_unavailable` |
| IP registration (`1.1.1.1`) | **Pass** | APNIC range/name/handle/country matched raw RDAP |
| PTR | **Pass** | `one.one.one.one` matched independent lookup |
| Website inspection | **Failed** | Navigation timed out; see §4 |

Full detail and raw evidence references: [`LIVE_ENRICHMENT_VALIDATION_REPORT.md`](LIVE_ENRICHMENT_VALIDATION_REPORT.md) §4–§9.

---

## 4. Playwright defects and root causes

| ID | Root cause | Impact |
|---|---|---|
| DEFECT-2B-001 | `on_request` read `request.url` on a Playwright `Route`; `Route` exposes only `.request` | `AttributeError` on every intercepted request |
| DEFECT-2B-002 | Permitted requests were never resolved (no `continue_()`); only blocked paths acted, via a fire-and-forget task | Every navigation hung until the 15 s timeout |
| DEFECT-2B-003 (latent) | `on_framenavigated` used `context.main_frame`, which does not exist on `BrowserContext` | Redirect-history listener raised on every frame navigation; redirect tracking broken |

The three defects together made **all** live website inspection fail deterministically, while tests passed because mocks accept any attribute and the only real-browser tests stopped at pre-flight blocks.

---

## 5. Remediation summary

Changed in `core/inspection/browser.py`:

- Added `_intercept_request(route, *, blocked_redirects, navigation_history)`:
  - reads `route.request.url`;
  - `await route.continue_()` for permitted requests;
  - `await route.abort()` for prohibited requests, recording the existing blocked-evidence schema (`from_url`, `to_url`, `redirect_type=http`, `reason=ssrf_blocked`);
  - aborts on unexpected validation errors (**fail closed**).
- `BrowserService.inspect` delegates to it via `context.route("**/*", on_request)`; unused inline handler removed.
- `on_framenavigated`: main frame is now `frame.parent_frame is None`.
- `_cancel_download` extracted (identical behaviour) so the download blocker is directly testable.

Tests:

- **New** `tests/test_inspection_request_interception.py`: 18 functions / **27 cases**, using minimal fake `Route`/`Request` objects (no `MagicMock`), including fail-closed and exactly-once assertions, two real-Chromium tests, and download-cancellation coverage.
- `tests/test_inspection_browser.py`: `test_inspect_allows_public_ip` now asserts the policy directly instead of performing a live navigation to `8.8.8.8` (the suite stays offline).

No scoring, detection, provider, API, or architecture changes.

---

## 6. Independent security review

[`STAGE_2B_REMEDIATION_REVIEW.md`](STAGE_2B_REMEDIATION_REVIEW.md) — **PASS WITH LIMITATIONS**.

Confirmed: correct `Route` API usage; exactly-once continue/abort; fail-closed exceptions; context-wide subresource interception; redirect and subresource validation retained; private/loopback/link-local/reserved/metadata blocking retained; blocked-evidence schema unchanged; no test-only code in production; contexts/browser/Playwright closed on success and failure; downloads blocked; sandbox flags unchanged; main-frame detection correct.

Non-blocking weaknesses recorded:

| # | Weakness | Class |
|---|---|---|
| R1 | Synchronous DNS resolution inside the interception handler can block the event loop | Future hardening |
| R2 | Unexpected validation failures abort silently (no log/evidence) | Future hardening |
| R3 | Playwright route interception does not cover service-worker requests | Known framework limitation |
| R4 | `abort()`/`continue_()` raising is untested; exception propagates to Playwright | Low |
| R5 | `from_url` evidence attribution can lag for concurrent subresources | Low |
| R6 | Transient DNS failure over-blocks permitted subresources (fail closed) | Environment-dependent |

---

## 7. Controlled real-browser test results

| Check | Result |
|---|---|
| Browser startup | Pass |
| Permitted document/subresource | Loaded; title `Interception Test Page` extracted |
| Prohibited subresource | `http://10.255.255.1/x.css` aborted by the real handler and recorded as blocked evidence |
| Route handler executed | Yes (unit + real-browser tests) |
| Cleanup | `is_started=False`, refs cleared, no lingering processes |
| Failure-path cleanup | Verified with an unreachable loopback port (`InspectionError`, resources cleared) |

The loopback policy exception is applied with `monkeypatch` **inside the test only**; production SSRF policy is unchanged.

---

## 8. Final authorized live website-inspection results

Target: `https://example.com/` only (operator-authorized). Implementation: committed `BrowserService.inspect()`; screenshot directory outside the repository; raw evidence at `...\Temp\opencode\stage2b_evidence\` (redacted excerpts below).

| Test | Result |
|---|---|
| Browser startup | **Pass** — started |
| Navigation | **Pass** — completed in 0.81 s (20 s limit), final URL `https://example.com/`, `blocked=False` |
| Page title | **Pass** — `Example Domain` |
| Visible text | **Pass** — 917 characters |
| Metadata | **Pass** — `viewport=width=device-width,initial-scale=1` |
| Request interception | **Pass** — no event-listener errors in stderr (0 bytes) |
| Redirect handling | **NOT TESTED** — no redirect on `example.com`; redirects evidence `not_found` / `[]` |
| Subresources | **NOT TESTED** — page has no images/forms beyond an implicit favicon; document continuation proves permitted requests ran |
| Blocked destination | **Pass** — `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `[::1]`, `ftp://` blocked by policy (no connection) |
| Screenshot | **Pass** — viewport PNG, 36,642 bytes, stored outside `static/` and outside the repository |
| Screenshot integrity | **Pass** — recomputed SHA-256 matches `400bd0d9…c35bbe`; valid PNG; opaque `reference_id` (`0f115db062b7c0dd_1795231890297_viewport`) |
| Cleanup | **Pass** — stopped, browser/Playwright refs cleared, 0 lingering processes |

**DEFECT-2B-004 (LOW, open, discovered during the retest):** `_extract_brand_mentions` interpolates Python `None` into evaluated JavaScript (`const brand = {brand!r}`), so calling `inspect()` with the default `brand=None` yields `ReferenceError: None is not defined` for that evidence item. The scan pipeline always passes a brand string (`orchestrator.py:88`), so the production scan path is unaffected; the retest was run without a brand. Not fixed here (validation-only scope).

---

## 9. Provider validation matrix (reconciled)

| Provider | Status | Evidence basis | Re-test in finalization |
|---|---|---|---|
| DNS (AAAA/MX/NS/TXT/SPF, NXDOMAIN) | **Validated live** | Matched independent resolver; NXDOMAIN→`NO_RECORDS` | Preserved |
| DNS A, DMARC | **Unvalidated** | Only `lookup_failed` (resolver timeouts) observed | Not re-tested |
| RDAP domain | **Validated live** | Matched raw Verisign RDAP | Preserved |
| Certificate Transparency | **Validated live** | 41/41 unique certs in raw crt.sh response | Preserved |
| VirusTotal | **Blocked** | No credential (401 without key); `source_unavailable` | Not re-tested |
| URLhaus | **Blocked** | No credential + TLS verification failure | Not re-tested |
| IP registration | **Validated live** | Matched raw APNIC RDAP | Preserved |
| PTR | **Validated live** | Matched independent lookup | Preserved |
| Website inspection | **Validated live (post-remediation)** | §8 | Yes — final retest |

Unavailable providers are explicitly **not** reported as having returned no records.

---

## 10. Test suite results

| Suite | Collected | Passed | Failed | Skipped | Subtests | Warnings | Runtime |
|---|---|---|---|---|---|---|---|
| Request interception | 27 | 27 | 0 | 0 | 0 | 0 | 1.61 s |
| Inspection network | 34 | 34 | 0 | 0 | 4 | 0 | 7.87 s |
| Inspection browser | 20 | 20 | 0 | 0 | 0 | 0 | 1.49 s |
| Inspection pipeline | 23 | 23 | 0 | 0 | 0 | 0 | 2.09 s |
| **Full suite** | **216** | **216** | **0** | **0** | **8** | **0 counted** | **112.48 s** |

Matches the previous baseline of 216 passing tests and 8 passing subtests; finalization added no tests. The pytest-asyncio **startup deprecation warning** (`asyncio_default_fixture_loop_scope` unset) still prints and is **not** included in the counted warning total. The two `PytestUnraisableExceptionWarning`s recorded in Stage 2A did not reproduce (full suite and browser-only run: 0).

---

## 11. Remaining limitations register

| # | Limitation | Classification |
|---|---|---|
| L1 | VirusTotal requires an operator-supplied API key | **Blocking** for VT validation · environment-dependent |
| L2 | URLhaus requires credentials **and** working TLS to its API from the runner | **Blocking** for URLhaus validation · environment-dependent |
| L3 | DNS A and DMARC parsing not observed live (resolver timeouts) | Non-blocking limitation |
| L4 | DNS resolver reliability/timeout sensitivity (3 s default; only one configured resolver responsive) | Environment-dependent |
| L5 | DNS rebinding TOCTOU; no OS-level egress enforcement in this environment | Future hardening (documented) |
| L6 | Synchronous DNS resolution inside the browser interception path (R1) | Future hardening |
| L7 | In-memory scan store and in-memory screenshot reference map (single process) | Non-blocking limitation (MVP) |
| L8 | Playwright process-cleanup warning follow-up (not reproduced this run) | Non-blocking limitation |
| L9 | Pytest asyncio fixture-loop configuration warning | Non-blocking limitation |
| L10 | No end-to-end scan/export (CSV/JSON/MISP/takedown) validation in Stage 2B | Non-blocking limitation |
| L11 | `DEFECT-2B-004`: `brand=None` breaks brand-mention extraction only | Non-blocking (LOW) |
| L12 | Live redirect recording and explicit subresource loading not exercised on the authorized target | Non-blocking validation gap |
| L13 | Running dev server predates the remediation; restart required unless `--reload` | Operational |

---

## 12. Security and scope compliance

- **No new providers**, no scoring changes, no detection-technique changes, no API contract changes, no architecture redesign.
- **SSRF protections unchanged**: pre-flight validation, per-request redirect/subresource validation, final-URL revalidation, blocked-evidence schema, sandbox launch flags, download blocking. The loopback exception exists only inside tests.
- **No unauthorized network testing**: provider egress checks and the single authorized `https://example.com/` inspection; browser regression tests use `127.0.0.1` or a private literal with pre-connection abort.
- **No SSRF exploitation** and no internal-resource access.
- **No secrets** read, printed, copied, or fabricated; `.env` contains placeholders and was never loaded.
- **Nothing committed or pushed.**
- **Out-of-scope change committed separately (disclosed):** `static/app.js` received minimal bug fixes because the dashboard did not run at all (unclosed template literal `SyntaxError`, nonexistent `String.prototype.title`, and a missing `domain` normalization). A headless Chromium check confirmed the dashboard now renders a full scan (262 findings, dossier populated, zero console/page errors). This is a bug fix, not a redesign; it is unrelated to Stage 2B and is recorded in [`FRONTEND_RUNTIME_FIX.md`](FRONTEND_RUNTIME_FIX.md).

---

## 13. Final Stage 2B decision

**COMPLETE WITH LIMITATIONS**

Justification:

- Core live enrichment was validated for DNS (partial), RDAP, CT, IP registration, and PTR, with independent value comparison and correct unavailable-vs-`NO_RECORDS` separation.
- Website inspection was validated live on the authorized target after remediation; all required checks passed, with redirects/subresources explicitly marked NOT TESTED rather than assumed.
- No unresolved HIGH/CRITICAL defect remains. The open items are documented provider/environment limitations plus one LOW extraction defect.
- VirusTotal and URLhaus remain blocked by explicit, documented credential/connectivity limits, as permitted for a conditional closure.

Phase 4 Stage 3 is **not** started. Awaiting operator approval.
