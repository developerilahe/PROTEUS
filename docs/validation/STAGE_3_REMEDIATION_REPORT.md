# PROTEUS — Phase 4 Stage 3 Remediation Report

**Date:** 2026-11-21
**Commit baseline:** `9e39d814e556e5b20a489205a449c672425131ac` (`main`, 6 ahead of origin) + this working-tree remediation
**Original validation:** `docs/validation/STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md` — **preserved unchanged** as historical evidence
**Status:** all four HIGH defects remediated and covered by regression tests; medium/low defects addressed. **No production code was committed or pushed.** Readiness is not self-declared.

---

## 1. Summary of outcomes

| ID | Severity | Status | Regression coverage |
|---|---|---|---|
| DEFECT-3-004 — sandbox disabled | HIGH | **Fixed** (effective `--no-sandbox` absent on this host) | `test_effective_browser_launch_has_no_no_sandbox` |
| DEFECT-3-001 — browser dies after first inspection | HIGH | **Fixed** (`--single-process` removed) | 5 lifecycle tests (sequential, contexts, orchestrator, failure recovery, orphan check) |
| DEFECT-3-003 — screenshot API 500 | HIGH | **Fixed** (`ref.path` authorization; 404/403 split) | 6 screenshot API tests |
| DEFECT-3-002 — redirect evidence wrong/duplicated | HIGH | **Fixed** (`urljoin` resolution, hop-aware dedupe) | 12 redirect/meta evidence tests |
| DEFECT-3-005 — blocked redirect evidence lost | MEDIUM | **Fixed** (partial result preserves blocked evidence) | `test_blocked_redirect_preserved_in_result` |
| DEFECT-3-006 — meta refresh evidence missing | MEDIUM | **Fixed** (`meta_refresh` hop, no fabricated status) | `test_meta_refresh_distinct_and_has_no_status` |
| DEFECT-3-007 — `brand=None` | LOW | **Fixed** (`json.dumps` interpolation) | `test_brand_none_is_safe` |
| DEFECT-3-008 — prefilled form values in memory | LOW (security review) | **Fixed** (values never read) | raw-output + schema + source assertions |
| DEFECT-3-009 — failed images as logo candidates | LOW | **Fixed** (`loaded` flag; candidates require load) | `test_failed_and_blocked_images_are_not_logo_evidence` |
| DEFECT-3-010 — form classification ambiguity | LOW | **Improved** (`registration` vs `login`; password alone → unknown) | `test_form_classification_distinguishes_registration_and_login` |
| Test baseline DNS dependency | MEDIUM (reliability) | **Fixed** (deterministic mocks; live DNS opt-in) | full suite runs without external DNS |

---

## 2. DEFECT-3-004 — Chromium sandbox disabled

**Root cause (evidence).** `BrowserService.start()` called `chromium.launch(headless=True, args=...)` without `chromium_sandbox=True`. Playwright adds `--no-sandbox` by default, so the effective command line contained it despite the code comment claiming sandboxing was enabled. A WMI command-line capture of the test process's own browser (ancestry-filtered) confirmed `--no-sandbox` before the fix.

**Files changed.** `core/inspection/browser.py` — `BrowserService.start` (adds `chromium_sandbox=True`); `_CHROMIUM_LAUNCH_ARGS` (no conflicting sandbox flag).

**Fix description.** Enable the renderer sandbox through Playwright's supported option. No `--single-process`.

**Verification.** With the fix, the same ancestry-filtered WMI capture shows **no `--no-sandbox`** and navigation succeeds (headless shell and full Chromium both tested on this Windows host; full Chromium via `channel="chromium"` also has no `--no-sandbox`).

**Regression test.** `tests/test_inspection_remediation_lifecycle.py::test_effective_browser_launch_has_no_no_sandbox` starts the service, finds browser processes descending from the test process, asserts `--no-sandbox` is absent in each command line, and then navigates to a local page.

**Limitations.** Sandbox support depends on the host; if a deployment cannot support it (e.g., root in a container), the service must fail rather than silently disabling the sandbox. This was not observed on the current Windows host.

---

## 3. DEFECT-3-001 — Browser dies after first inspection

**Root cause (evidence).** Chromium was launched with `--single-process`. Direct Playwright experiment (`stage3/cycle_repro.py`): with the project args, cycle 1 succeeded and cycle 2 raised `TargetClosedError`; the same args **without** `--single-process` completed three cycles. At the `BrowserService` level, the second inspection either raised "browser has been closed" or hung for >180 s.

**Files changed.** `core/inspection/browser.py` — `_CHROMIUM_LAUNCH_ARGS`.

**Fix description.** Remove `--single-process`. Per-inspection isolated contexts are unchanged; closing a context no longer closes the shared browser.

**Verification.** Sequential repro after the fix: 4/4 inspections succeed, browser connected throughout. Orchestrator with three distinct local findings returns three successful results (title `Sequential Page`, no errors).

**Regression tests** (`tests/test_inspection_remediation_lifecycle.py`):
1. `test_three_sequential_inspections_share_one_browser` — three inspections, three distinct recorded contexts, browser connected between calls.
2. `test_failed_inspection_then_successful_inspection` — failure does not poison the browser.
3. `test_orchestrator_three_sequential_findings` — three distinct ports through `InspectionOrchestrator`.
4. `test_shutdown_leaves_no_orphan_browser_processes` — descendant browser PIDs are gone after `stop()`.
5. Sandbox test also exercises start/navigate/stop.

**Focused result.** 5 passed.

---

## 4. DEFECT-3-003 — Screenshot retrieval API returns 500

**Root cause (evidence).** `app.get_screenshot` iterated `ScreenshotRefSchema` objects and called `ref.get("reference_id")`. Pydantic models have no `.get`, and the reference is stored in `.path`; the endpoint raised `AttributeError` → HTTP 500 for every authorized reference (and for unknown references on a valid scan).

**Files changed.** `app.py` — `get_screenshot`.

**Fix description.** Authorize on `ref.path == reference_id`. If not authorized, distinguish a reference owned by another scan (403) from an unknown reference (404). Filesystem containment and opaque filenames are unchanged.

**Verification.** TestClient with fabricated in-memory scan jobs and a temporary screenshot directory:
- authorized → **200**, exact PNG bytes, `image/png`, no filesystem path in headers;
- unknown scan → 404;
- unknown reference on a valid scan → 404;
- cross-scan reference → 403 (owner scan still returns 200);
- traversal attempts → 403/404, no file contents;
- after clearing the in-memory reference map (restart simulation) → 404.

**Focused result.** 6 passed.

**Limitation.** The reference map is in memory, so retrieval after a process restart correctly returns 404 (documented and tested).

---

## 5. DEFECT-3-002 — Incorrect redirect evidence

**Root cause (evidence).** `on_response` passed the raw `Location` header value (e.g. `/final`) to `is_redirect_destination_allowed()`, which requires an absolute http(s) URL. Every relative redirect was therefore recorded as `reason: "ssrf_blocked"`. Separately, `navigation_history` emitted a synthesized `client_side` hop for the same server-side redirect, duplicating evidence.

**Files changed.** `core/inspection/browser.py` — `on_response`, `_intercept_request` (dedupe), post-navigation hop construction.

**Fix description.**
- Resolve `Location` with `urljoin(response.url, location)` before validation and evidence.
- Validate only the resolved absolute URL.
- Record blocked evidence once per destination (dedupe against interceptor entries).
- Add `client_side` hops only when not already explained by an HTTP/meta hop (target-aware), so HTTP redirects are never mislabeled client-side.

**Verification (controlled local server):**
- `/rel`, `/abs`, `/proto` and 301/302/307/308 → exactly **one** `http` hop, absolute `to_url`, correct `status_code`, no `ssrf_blocked`.
- `/chain` → exactly two hops, no duplicate `client_side`.
- `/blocked` → one blocked entry to `http://10.255.255.1/` with `status_code 302`, and the inspection result is returned (see DEFECT-3-005).
- `/js` → one `client_side` hop, status `None`.
- `/loop` → `InspectionError` (browser `ERR_TOO_MANY_REDIRECTS`).

**Focused result.** 12 passed.

---

## 6. DEFECT-3-005 — Blocked redirect evidence lost

**Root cause (evidence).** When a redirect target was prohibited, the follow-up request was aborted and `page.goto` timed out; `inspect()` raised, discarding the already-collected `blocked_redirects`.

**Files changed.** `core/inspection/browser.py` — navigation exception paths; new `_failure_result`.

**Fix description.** If navigation fails and blocked evidence exists, return a `NavigationResult` that records the blocked hops (OBSERVED) and the failure in `errors` (OBSERVED); other observations are `not_found`. Non-blocked navigation failures still raise `InspectionError`.

**Verification.** `test_blocked_redirect_preserved_in_result` asserts the blocked hop, status code, `errors` evidence, and absence of fabricated title data. The orchestrator persists the schema (errors preserved).

**Limitation.** The inspection is reported as a result with errors rather than an exception; callers must consult `errors` (the orchestrator does).

---

## 7. DEFECT-3-006 — Meta refresh evidence incomplete

**Root cause (evidence).** Meta refreshes were not recorded at all (`redirects: not_found`), while `final_url` changed; title extraction raced the refresh.

**Files changed.** `core/inspection/browser.py` — new `_meta_refresh_target`, main-response capture, bounded wait after meta refresh.

**Fix description.** Parse the main document response body (≤512 KiB, quoted `content` attribute) for `<meta http-equiv="refresh">`; resolve its target absolutely; record `redirect_type: "meta_refresh"` with `status_code: None`; suppress the duplicate client-side hop; wait (bounded 2 s) for the target navigation so extraction observes the final document.

**Verification.** `test_meta_refresh_distinct_and_has_no_status` asserts exactly one `meta_refresh` hop, `status_code is None`, correct target, final URL, and title `Final Destination`.

**Limitation.** Regex-based HTML parsing (not a full parser) and only the main document; unquoted `content` attributes are not matched.

---

## 8. DEFECT-3-007 — `brand=None`

**Root cause.** Python `repr(None)` produced `const brand = None;` in evaluated JavaScript → `ReferenceError`.

**Fix.** `json.dumps(brand)` (None → `null`, strings quoted safely). **Test:** `test_brand_none_is_safe` (status `not_found`, no error) and `test_brand_present_is_detected`.

---

## 9. DEFECT-3-008 — Prefilled form values retained in memory

**Investigation.**
- **Were values read?** Yes: the forms extractor executed `value: el.value || null` for every field and returned it in the raw `NavigationResult`.
- **Did they remain in Python objects?** Yes — in the raw `NavigationResult` until discarded; the schema conversion dropped them.
- **Logs / exceptions / screenshots / API?** No logging of form data; exceptions contain stack text only; screenshots render password fields masked; API schema (`FormFieldSchema`) has no value field. Risk was confined to in-memory raw evidence.
- **Retention?** The raw result is returned to the caller and converted; no persistence.

**Fix.** Removed `value` from the extractor entirely — values are **never read**, not merely dropped later. Raw evidence and schema contain no field values.

**Verification.**
- `test_form_values_are_never_read`: a page with a prefilled password (`TOP-SECRET-VALUE`) yields no `value` key and no secret in raw forms or `InspectionResultSchema` JSON.
- `test_form_extractor_source_does_not_read_field_values`: source-level assertion that `_extract_forms` contains no `el.value`/`value:`.
- Existing API/schema tests still pass.

**Residual.** Screenshots may still visually show non-masked prefilled fields (e.g. an email); that is page rendering, not extraction. Documented as a limitation.

---

## 10. DEFECT-3-009 — Failed images as logo candidates

**Fix.** The extractor records `loaded = el.complete && el.naturalWidth > 0` and only sets `is_logo_candidate` when the image loaded. Unloaded/blocked images remain in evidence with `loaded: false`, `is_logo_candidate: false` (the schema still exposes only `src/alt/width/height/is_logo_candidate`; `loaded` is raw-only, so the API contract is unchanged).

**Test.** `test_failed_and_blocked_images_are_not_logo_evidence` — loaded image true/true; 404 image false/false; blocked external image false/false.

---

## 11. DEFECT-3-010 — Form classification ambiguity

**Fix.** A password field alone is no longer login proof. Added registration indicators (confirm/repeat password, name fields, terms/consent, register/signup action) and username detection; classification order: payment → otp → password (registration → login if email/username, else unknown) → verification.

**Test.** `test_form_classification_distinguishes_registration_and_login` asserts `["login", "registration", "unknown", "payment", "otp"]` for the five controlled forms (login, registration, password-only, payment, otp).

**Limitation.** Heuristic classification; not a phishing determination.

---

## 12. Test reliability — no external DNS dependency

- `tests/test_inspection_evidence.py`: autouse fixture maps the synthetic hostname `example.com` to an allow decision; all other hosts use the production validator. The suite no longer performs live DNS for mocked pages.
- `tests/test_inspection_network.py`: public-hostname allow tests replaced with public **IP literal** assertions; hostname resolution moved to an opt-in module.
- `tests/test_live_dns.py`: clearly labelled live-DNS test, skipped unless `PROTEUS_LIVE_DNS=1`.
- `pytest.ini`: registers the `live_dns` marker and sets `asyncio_default_fixture_loop_scope = function` (removes the long-standing startup deprecation warning).
- Production SSRF policy was not weakened; the browser tests inject loopback-only policy in test scope.

---

## 13. Test results

| Run | Result |
|---|---|
| New remediation tests (redirect 12, forms/images 6, lifecycle 5, screenshot API 6) | **29 passed**, 14.9 s |
| Existing inspection + API suites (`browser`, `evidence`, `network`, `pipeline`, `api`) | **136 passed**, 26.1 s |
| Full suite (`tests/`) | **245 passed, 1 skipped (live DNS), 8 subtests passed, 126.67 s, 0 warnings** |

Baseline was 216 passed / 8 subtests. The suite now collects 246 (245 + 1 opt-in skip); no existing test was removed or weakened. The skipped test is the explicitly opt-in live-DNS check. The pytest-asyncio startup deprecation warning is gone (configuration set).

---

## 14. Remaining limitations

- No live external website inspection was performed during remediation; all browser evidence is from controlled local servers. The original Stage 3 live-validation gap is unchanged.
- Sandbox enablement depends on host policy; deployment must fail rather than disable it.
- Meta-refresh detection is main-document, regex-based, ≤512 KiB.
- `client_side` hop suppression is target-aware; a JS navigation landing exactly on an HTTP hop target is treated as explained.
- Blocked-redirect results are returned with `errors` rather than raised.
- Synchronous DNS resolution inside request interception remains (pre-existing).
- Service-worker requests are not intercepted (Playwright limitation).
- In-memory screenshot refs and scan state; retrieval after restart returns 404.
- TLS certificate errors are still ignored (`ignore_https_errors=True`) and not recorded as evidence.
- Visible text cap is applied in characters (name says bytes).
- The frontend still shows only an inspection badge, not evidence details.
- The server on :8000 was not restarted (still running pre-remediation code).
- The first Stage 3 raw harness file in the temp evidence directory was overwritten by the remediation harness run; the unchanged Stage 3 report remains the historical record, and remediation evidence is in `stage3/browser_harness2_remediated.json`.

---

## 15. Independent verification instructions

```powershell
cd C:\Users\hm\PROTEUS
git status --short --branch
git rev-parse HEAD

# Focused remediation tests
.venv\Scripts\python -m pytest tests/test_inspection_remediation_lifecycle.py -q
.venv\Scripts\python -m pytest tests/test_inspection_redirect_evidence.py -q
.venv\Scripts\python -m pytest tests/test_inspection_forms_images.py -q
.venv\Scripts\python -m pytest tests/test_screenshot_api.py -q

# Existing inspection + API suites
.venv\Scripts\python -m pytest tests/test_inspection_browser.py tests/test_inspection_evidence.py tests/test_inspection_network.py tests/test_inspection_pipeline.py tests/test_api.py -q

# Full suite (deterministic; live DNS skipped)
.venv\Scripts\python -m pytest tests/ -q

# Optional live DNS (explicit opt-in)
$env:PROTEUS_LIVE_DNS = "1"
.venv\Scripts\python -m pytest tests/test_live_dns.py -q
Remove-Item Env:PROTEUS_LIVE_DNS
```

Manual sandbox confirmation (while a browser is running) is encoded in `test_effective_browser_launch_has_no_no_sandbox`, which filters descendant processes by ancestry and asserts `--no-sandbox` is absent.

**Files changed:** `core/inspection/browser.py`, `app.py`, `tests/test_inspection_evidence.py`, `tests/test_inspection_network.py`; **new:** `tests/test_inspection_redirect_evidence.py`, `tests/test_inspection_forms_images.py`, `tests/test_inspection_remediation_lifecycle.py`, `tests/test_screenshot_api.py`, `tests/test_live_dns.py`, `pytest.ini`.

**Nothing committed or pushed.** The Stage 3 validation report is unchanged.
