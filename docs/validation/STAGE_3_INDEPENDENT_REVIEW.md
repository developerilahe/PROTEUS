# PROTEUS — Stage 3 Remediation: Independent Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — `main` @ `9e39d81` (unchanged; no new commits)
**Reviewed:** working-tree remediation described in `docs/validation/STAGE_3_REMEDIATION_REPORT.md`
**Method:** independent code inspection, runtime process/token measurements, controlled local servers, and test execution. No production code or tests were modified during this review.

## 1. Executive verdict

**PASS WITH LIMITATIONS**

All four HIGH defects are independently verified as fixed:

- **Sandbox:** runtime verification (not just launch flags) shows the service's renderer runs at **Untrusted integrity (S-1-16-0)**, while an unsandboxed launch runs at Medium (SID RID 8192). `chrome://sandbox` reports renderers as sandboxed with Lockdown.
- **Lifecycle:** 4/4 sequential inspections on one `BrowserService`, 4/4 findings through `InspectionOrchestrator`, browser connected throughout, and no orphan browser processes after shutdown.
- **Screenshot API:** authorized retrieval returns the exact PNG (no path leakage); unknown scan/reference and missing files return 404; cross-scan and outside-directory references return 403; traversal is rejected.
- **Redirects:** relative, absolute and protocol-relative `Location` values produce one correct absolute hop with preserved 301/302/307/308 status; chains produce no duplicates; JS and meta-refresh keep their own types; blocked redirects remain blocked and are recorded.

Two non-blocking limitations were found, plus documentation discrepancies:

1. **Blocked-redirect reason is lost at the schema/API boundary** (MEDIUM): the raw service evidence carries `reason: "ssrf_blocked"`, but `RedirectHopSchema` has no such field, so the API shows an ordinary 302 hop plus a timeout error. Evidence is not “lost” entirely, but the explicit blocked marker is not exposed.
2. **Crash recovery leaves stale service state** (MEDIUM): killing the browser process externally leaves `_started=True`/`_browser` non-`None`; the next inspection fails with “browser has been closed” until `stop()`/restart. `_ensure_started()` does not check `is_connected()`.

Additionally, `chrome://sandbox` reports the Chromium **Network Service as “Not Sandboxed”** (build feature `NetworkServiceSandbox` disabled). Renderer sandboxing — the control this defect concerned — is active.

Stage 3 is **not declared ready for MVP**; this is an evidence-based review verdict only.

---

## 2. Defect-by-defect assessment

### DEFECT-3-004 — Chromium sandbox (HIGH) — **FIXED (runtime-verified)**

**Code inspected.** `core/inspection/browser.py`: `_CHROMIUM_LAUNCH_ARGS` (no `--single-process`), `BrowserService.start` (`chromium_sandbox=True`), error path (no fallback). Grep confirms the only sandbox-related code is `chromium_sandbox=True`; no `--no-sandbox` and no unsandboxed retry exist.

**Runtime evidence (this Windows host):**

| Configuration | Renderer process integrity | `--no-sandbox` in service browser cmdline |
|---|---|---|
| `BrowserService` (product path, `chromium_sandbox=True`), page held open | **RID 0 = S-1-16-0 Untrusted** | absent |
| Direct launch with `chromium_sandbox=False` (comparison) | RID 8192 = S-1-16-8192 Medium | present |
| Full Chromium `chrome://sandbox` | Renderer: **Sandbox = Renderer, Lockdown, S-1-16-0 Untrusted**; GPU S-1-16-4096 Low; Storage Untrusted | n/a |

`chrome://sandbox` additionally lists the **Network Service as “Not Sandboxed”** (Chromium feature disabled in this build) — documented as a limitation, not a regression.

**Fail-safe.** Code inspection: launch failures are caught and re-raised as `InspectionError` after `_close_browser_only()`; there is no fallback to an unsandboxed browser. This is code-verified, not failure-simulated.

**Versions:** Playwright 1.65.2, Chromium headless shell build 1255, Chrome for Testing 159.0.8154.6 (Windows 11 26H2).

**Assessment:** the launch configuration change is backed by runtime integrity evidence. HIGH fixed.

### DEFECT-3-001 — Browser dies after first inspection (HIGH) — **FIXED; crash-recovery limitation**

**Independent runtime checks (local servers only):**
- Four sequential `inspect()` calls on one `BrowserService`: 4/4 titles correct, `browser.is_connected() == True`.
- `InspectionOrchestrator` with four distinct findings: 4/4 keys returned, 4/4 titles, zero errors.
- After `stop()`: 3 browser PIDs captured before shutdown, **none remain** after shutdown.
- External crash test: killed the main browser process; `is_connected()` became `False`; the next inspection failed with `TargetClosedError`; `stop()` then cleared state cleanly.

**Assessment:** the original deterministic failure is fixed. **Limitation (MEDIUM):** no automatic recovery from an externally crashed browser — the service stays “started” and every subsequent inspection fails until an explicit restart. `_ensure_started()` only checks `_started`/`_browser is None`, not `is_connected()`.

### DEFECT-3-003 — Screenshot API (HIGH) — **FIXED**

**Code inspected.** `app.py::get_screenshot`; `ScreenshotRefSchema` (`path` holds the opaque reference); `BrowserService.get_screenshot_path`; path-containment check.

**Independent runtime checks (TestClient + temporary directories):**

| Case | Result |
|---|---|
| Authorized reference | **200**, exact PNG bytes, `image/png`, no filesystem path in headers |
| Unknown scan | 404 |
| Unknown reference on valid scan | 404 |
| Cross-scan reference | **403** (owner scan still 200) |
| Traversal (`..%2F..%2F…`, backslashes) | 404 |
| Registered reference pointing outside screenshot dir | **403** (“Screenshot path outside authorized directory”) |
| Missing file (authorized ref, file deleted) | 404 |
| Simulated restart (in-memory map cleared) | 404 |

Authorization is evaluated before any file lookup; the containment check is an additional layer. No path is exposed. **Assessment:** fixed.

### DEFECT-3-002 — Redirect evidence (HIGH) — **FIXED at service level; API loses blocked reason**

**Code inspected.** `on_response` (`urljoin` resolution, dedupe), `_intercept_request` (dedupe), post-navigation hop construction (target-aware suppression of `client_side`), `_meta_refresh_target`.

**Independent test results (focused suite, 12 tests):**
- `/rel`, `/abs`, `/proto`, `/code/301|302|307|308` → exactly one hop, absolute `to_url`, correct status, no `ssrf_blocked`.
- Chain → exactly two HTTP hops, no `client_side` duplicate.
- Loop → `InspectionError` (`ERR_TOO_MANY_REDIRECTS`).
- JS → one `client_side` hop, status `None`.
- Meta refresh (below) → one `meta_refresh` hop, status `None`.
- Blocked redirect → result returned with one hop to `http://10.255.255.1/`, status 302, `errors` observed, title `not_found`.

**Assessment:** the HIGH evidence defect is fixed in the service result. **Limitation (MEDIUM):** `RedirectHopSchema` has no `reason` field, so the orchestrator/API JSON drops `ssrf_blocked` (`json_roundtrip` check = false). Through the API, a blocked hop looks like a normal 302 plus a timeout error. The remediation report’s “blocked evidence preserved” claim is true for the raw service result but not fully true at the API boundary.

### DEFECT-3-005 — Blocked redirect evidence (MEDIUM) — **PARTIALLY FIXED**

The service now returns a partial `NavigationResult` with the blocked hop and the navigation error instead of discarding evidence (verified). The orchestrator persists the hop and error list (verified: 1 redirect, `errors=["Navigation timed out after 4.0s"]`, title `null`). The explicit blocked marker is lost at the schema/API boundary (see above). The frontend does not display inspection evidence at all, so it neither confirms nor misrepresents the block.

### DEFECT-3-006 — Meta refresh (MEDIUM) — **FIXED**

Parsed from the main response body; recorded as `redirect_type: "meta_refresh"` with `status_code: None`; duplicate client-side hop suppressed; bounded wait yields the final document (title `Final Destination` verified).

### DEFECT-3-008 — Sensitive form values (LOW/security) — **FIXED; residual screenshot caveat**

- `_extract_forms` no longer reads `el.value` (source-level assertion test; grep shows no value collection).
- Raw `NavigationResult` and `InspectionResultSchema` contain no field values (tests with a prefilled password `TOP-SECRET-VALUE`; neither raw forms nor schema JSON contain it).
- No logging in `core/inspection`; exceptions carry stack text, not field data.
- Screenshots may still visually show prefilled **non-password** fields (rendering, not extraction); password fields render masked. Documented residual.

### Low defects — **FIXED**

- `brand=None` → `not_found`, no error (safe `json.dumps` interpolation).
- Failed/blocked images: `loaded: false`, `is_logo_candidate: false`; loaded image remains a candidate.
- Forms: `registration` distinguished from `login`; password-only form → `unknown` (5-form classification test).

---

## 3. Files and functions inspected

- `core/inspection/browser.py`: `_CHROMIUM_LAUNCH_ARGS`, `BrowserService.start`, `stop`, `_close_browser_only`, `_ensure_started`, `inspect`, `_failure_result`, `_intercept_request`, `_meta_refresh_target`, `on_response`, `on_framenavigated`, `_extract_forms`, `_extract_images`, `_extract_brand_mentions`, `_capture_screenshots`, `_store_screenshot`, `get_screenshot_path`, `navigation_result_to_schema`.
- `app.py`: `get_screenshot`, scan job/result handling, `_to_finding_schema`.
- `core/schemas.py`: `ScreenshotRefSchema`, `RedirectHopSchema`, `FormFieldSchema`, `InspectionResultSchema`, `FindingSchema`.
- `core/inspection/network.py`: scheme/destination/redirect validation.
- Tests: `test_inspection_remediation_lifecycle.py`, `test_inspection_redirect_evidence.py`, `test_inspection_forms_images.py`, `test_screenshot_api.py`, `test_live_dns.py`, plus the modified `test_inspection_evidence.py` and `test_inspection_network.py`, and `pytest.ini`.

---

## 4. Tests executed and results

| Command | Result |
|---|---|
| `pytest tests/test_inspection_remediation_lifecycle.py -q` | 5 passed, 3.36 s |
| `pytest tests/test_inspection_redirect_evidence.py -q` | 12 passed, 8.79 s |
| `pytest tests/test_inspection_forms_images.py -q` | 6 passed, 2.31 s |
| `pytest tests/test_screenshot_api.py -q` | 6 passed, 0.61 s |
| `pytest tests/test_inspection_browser.py tests/test_inspection_evidence.py tests/test_inspection_network.py tests/test_inspection_pipeline.py tests/test_api.py -q` | 136 passed, 26.19 s |
| `pytest tests/ -q -rs` | **245 passed, 1 skipped, 8 subtests, 122.79 s, 0 warnings** |
| `$env:PROTEUS_LIVE_DNS=1; pytest tests/test_live_dns.py -q` | 1 passed (0.20 s) — confirms the skip is opt-in, not silent |

Collected total: **246** (245 + 1 opt-in skip). The skip reason reported by pytest: `live DNS; set PROTEUS_LIVE_DNS=1 to run`. The previous remediation run reported 245/1 in 126.67 s, so the result is reproducible.

**Test-integrity review:**
- No security test was deleted: blocked loopback/private/metadata/IPv6 tests remain.
- `test_inspection_network.py` replaced a vacuous hostname test (`try/except pass`) with a public IP-literal assertion; hostname resolution moved to the opt-in live module. This is a coverage relocation, not a weakening.
- The `test_inspection_evidence.py` fixture allows only `example.com`/`www.example.com`; all other hosts use the production validator, so blocked-destination assertions still exercise real policy.
- `pytest.ini` registers the `live_dns` marker and sets `asyncio_default_fixture_loop_scope = function`; the deprecation warning is gone.

---

## 5. Repository and documentation

- HEAD unchanged: `9e39d81`; branch `main...origin/main [ahead 6]`; no commits created.
- Working tree: modified `app.py`, `core/inspection/browser.py`, `tests/test_inspection_evidence.py`, `tests/test_inspection_network.py`; untracked remediation review/report and new tests/`pytest.ini`. No `.env`, screenshots, keys, or certificates tracked; `.env` and `data/screenshots/` are git-ignored.
- **Original Stage 3 report**: SHA-256 `263EA1DE7C0FA693289CEBD05BFB3A8BBFB2A1288395DF5E0214F017E1711B51`; last modified 08:01:18, before the remediation code edits (`browser.py` 08:06:34). It contains the original NOT READY findings and was not modified by this review.
- `STAGE_3_REMEDIATION_REPORT.md` matches the implementation except for the discrepancies below.

---

## 6. Discrepancies between the remediation report and actual behavior

1. **Blocked redirect through the API.** The report says blocked evidence is preserved. It is preserved in the raw service result, but `RedirectHopSchema` drops `reason: "ssrf_blocked"`, so API consumers see an ordinary 302 plus an error. Severity: MEDIUM.
2. **Failure recovery.** The report says failure recovery is covered; the tests cover navigation failures, not an externally crashed browser. Crash recovery leaves stale service state until restart. Severity: MEDIUM.
3. **Sandbox proof.** The report relied on the absence of `--no-sandbox`; this review provides stronger runtime proof (untrusted renderer integrity, `chrome://sandbox`). The report did not mention the Network Service sandbox gap.
4. **“All MEDIUM/LOW addressed.”** DEFECT-3-005 is only partially addressed at the API boundary (1) and 3-008 retains the screenshot-visibility caveat for non-password fields.

No other claim discrepancies found.

---

## 7. Remaining limitations (non-blocking)

- Blocked-redirect reason not exposed in `InspectionResultSchema`/API (MEDIUM).
- No automatic recovery from an externally crashed browser (MEDIUM).
- Chromium Network Service reports “Not Sandboxed” in this build (renderer is sandboxed).
- Synchronous DNS resolution inside request interception (pre-existing).
- Service-worker requests are not intercepted (framework limitation).
- In-memory screenshot references and scan state; restart returns 404.
- TLS certificate errors remain ignored (`ignore_https_errors=True`) and unrecorded.
- Visible text cap applied in characters; frontend shows only an inspection badge.
- Server on :8000 was not restarted (still pre-remediation code).

---

## 8. Final decision

**PASS WITH LIMITATIONS**

All HIGH defects (3-001, 3-002, 3-003, 3-004) are independently verified as fixed at runtime, with the two MEDIUM limitations and the documentation discrepancies above. Stage 3 readiness is **not** declared, and no Stage 4 work was started. No commit or push was performed, and no production code or tests were modified during this review.
