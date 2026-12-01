# Stage 2B Remediation — Independent Security Review

**Date:** 2026-11-21
**Reviewer:** independent review pass (code read against the running implementation, not the authoring notes)
**Commit under review:** `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` + working-tree remediation in `core/inspection/browser.py`, `tests/test_inspection_browser.py`, `tests/test_inspection_request_interception.py`
**Method:** read-only. No production code was modified during this review. Findings were verified by reading the final diff, the interception/validation modules, and the tests, and by observing the live retest evidence.

## 1. Files and functions inspected

| File | Reviewed |
|---|---|
| `core/inspection/browser.py` | `_intercept_request`, `_cancel_download`, `BrowserService.inspect` (context creation, `on_framenavigated`, `on_request`, `on_response`, navigation, extraction, `finally` cleanup), `BrowserService.start/stop/_close_browser_only`, `_store_screenshot`, `get_screenshot_path`, `_extract_brand_mentions` |
| `core/inspection/network.py` | `validate_url_scheme`, `is_destination_allowed`, `is_redirect_destination_allowed`, `_is_private_or_reserved`, `_is_hostname_blocked` |
| `tests/test_inspection_request_interception.py` | all 18 functions / 27 cases |
| `tests/test_inspection_browser.py` | changed `test_inspect_allows_public_ip`, plus real-browser tests |
| `tests/test_inspection_network.py`, `tests/test_inspection_pipeline.py` | unchanged, re-run for regression coverage |
| `core/inspection/orchestrator.py` | `inspect(..., brand=brand)` call site |

## 2. Confirmed controls

### 2.1 Request interception

| Requirement | Verdict | Evidence |
|---|---|---|
| `route.request.url` used, not `route.url` | **Pass** | `browser.py:142`; `_TrapUrlRoute` unit test proves `route.url` is never read and fails if the old code returns; the fake `Route` exposes only `request` |
| Permitted request continued exactly once | **Pass** | `browser.py:159`; unit tests assert `continued == 1`, `aborted == 0`; real-browser test loads a page end-to-end |
| Prohibited request aborted exactly once | **Pass** | `browser.py:153`; unit tests assert `aborted == 1`, `continued == 0` |
| Prohibited request never continued | **Pass** | `continue_()` is only in the `else` branch; test asserts mutual exclusion |
| Unexpected validation errors fail closed | **Pass** | `browser.py:154-157` aborts on any `Exception` (including an unreadable `request.url`); tests for both validator crash and broken `request.url` |
| No exception path silently permits a request | **Pass** | only the success path reaches `continue_()`; `BaseException`/cancellation propagates (teardown, not permission) |
| Subresources intercepted | **Pass** | `context.route("**/*")` at `browser.py:801` is context-wide; unit sequence test and real-browser blocked-stylesheet test |

### 2.2 Redirect and SSRF protection

| Requirement | Verdict | Evidence |
|---|---|---|
| `is_redirect_destination_allowed()` active | **Pass** | called for every intercepted request (`browser.py:143`) and for 3xx `Location` headers (`browser.py:820`) |
| Redirect destinations validated | **Pass** | per-request validation + `on_response` revalidation; unchanged network tests (`test_redirect_destination_*`) pass |
| Subresource destinations validated independently | **Pass** | each request carries its own URL into validation; unit test with three routes (allowed/blocked/allowed) |
| Private/loopback/link-local/reserved/metadata blocked | **Pass** | `network.py:56-67`, `129-170`; 7-case parametrized handler test; live policy check blocked `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `[::1]`, `ftp://` |
| No test-only exception in production | **Pass** | `grep` of `core/**` finds no `test_only`/monkeypatch hooks; the loopback exception exists only inside the test via `monkeypatch` |
| DNS rebinding limitation documented | **Pass** | `network.py:22-29` and module docstring retain the TOCTOU caveat |
| Blocked evidence schema retained | **Pass** | `from_url`, `to_url`, `redirect_type`, `reason` (plus `status_code` for 3xx responses), matching the pre-remediation schema |

### 2.3 Browser lifecycle

| Requirement | Verdict | Evidence |
|---|---|---|
| Contexts closed on success and failure | **Pass** | `finally` closes page and context (`browser.py:898-908`); real-browser cleanup test also covers a failed navigation |
| Browser and Playwright processes stopped | **Pass** | `stop()` clears `_browser`/`_playwright`; live retest reported `stopped=True`, both refs cleared, 0 lingering `ms-playwright` processes |
| Download blocking effective | **Pass** | `context.on("download", _cancel_download)` (`browser.py:774`); `_cancel_download` schedules `download.cancel()`; new unit test asserts cancellation; existing structural test retained |
| Chromium sandbox unchanged | **Pass** | launch args unchanged (`browser.py:69-96`); no `--no-sandbox` anywhere |
| Frame main-frame detection | **Pass** | `frame.parent_frame is None` (`browser.py:782`) matches the Playwright API; the old `context.main_frame` access (which does not exist) is gone |

## 3. Potential regressions or weaknesses

| # | Observation | Severity | Notes |
|---|---|---|---|
| R1 | The route handler performs **synchronous DNS resolution** (`socket.getaddrinfo` inside `is_destination_allowed`) on the event loop for every intercepted request. A slow/unresponsive resolver blocks all async work, not just the inspection. | **Non-blocking hardening** | Pre-existing in `network.py`; the remediation makes the path reachable on every request, so it is now operationally relevant. Recommendation: run validation in a thread (`asyncio.to_thread`) or pre-resolve per URL |
| R2 | Unexpected validation failures are **aborted silently**, with no log or evidence entry. Fail-closed is correct, but an operator cannot distinguish a policy block from a validator bug. | **Non-blocking** | Consider a debug log or a `reason: "validation_error"` evidence entry (would need a schema decision) |
| R3 | Playwright `context.route` does not intercept requests made by **service workers** (framework limitation). | **Non-blocking** | Already covered by the defense-in-depth caveat; OS-level egress filtering remains required |
| R4 | If `route.abort()`/`route.continue_()` itself raises, the exception propagates to Playwright's event loop. The request is not silently allowed, but no test covers this path. | **Non-blocking** | Hard to trigger; consider a defensive log |
| R5 | `blocked_redirects` attributes `from_url` to `navigation_history[-1]`, which is the last main-frame URL and may lag the true origin of concurrent subresource blocks. | **Low / evidence fidelity** | `to_url` is always the blocked request itself; acceptable for evidence purposes |
| R6 | Resolver failure is treated as "prohibited" (fail closed), so a transient DNS outage can over-block permitted subresources. | **Environment-dependent** | Security-correct; availability trade-off. Documented |

No regression to the two remediated defects was found. No test-only behaviour can reach production: the loopback policy exception exists only in the test module and is applied with `monkeypatch`.

## 4. Test coverage gaps

1. **Live redirect recording** was not exercised: `example.com` returns 200 and does not redirect, so the redirect-hop evidence path remains covered by mocked/unit tests only.
2. **Service-worker requests** are not covered (framework limitation, R3).
3. **`abort()`/`continue_()` raising** is not covered (R4).
4. The real-browser test uses a **test-only loopback policy exception**; the production policy for subresources is proven at unit level (and by the live policy checks), not by a real browser block against an internal address (correctly, to avoid internal access).
5. **Download cancellation** is tested at callback level; no real download event is generated (cannot be observed reliably without adding a test-only seam).
6. **Live brand-mention extraction with `brand=None`** fails (`DEFECT-2B-004`, see the final report). This is outside the interception remediation but was observed during the live retest; the pipeline always passes a brand string, so the scan path is unaffected.

## 5. Review verdict

**PASS WITH LIMITATIONS**

The two confirmed defects and the third latent frame-navigation defect are correctly remediated. Request interception, SSRF/redirect validation, evidence schema, lifecycle cleanup, download blocking, and sandbox settings are preserved and covered by tests that exercise the real Playwright handler. The remaining weaknesses (R1–R6) are pre-existing or defence-in-depth/availability concerns; none permits a prohibited request, weakens policy, or invalidates the remediation. `DEFECT-2B-004` is a separate, low-severity extraction defect and does not affect this verdict.
