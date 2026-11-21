# PROTEUS — Phase 4 Stage 3: Website Inspection Validation Report

**Date:** 2026-11-21
**Commit under test:** `9e39d814e556e5b20a489205a449c672425131ac` (`main`, 6 commits ahead of origin, working tree clean)
**Validation type:** controlled local servers (127.0.0.1), existing automated tests, and code-level security review. **No live external website was inspected in Stage 3**; local controlled pages were used so that every case is reproducible and no third-party infrastructure is involved.
**Decision:** **NOT READY** — four HIGH defects remain (§11, §15).

---

## 1. Executive summary

The inspection pipeline navigates, extracts, classifies forms, records redirects, captures screenshots, and preserves evidence through the schema in most controlled cases. However, validation exposed four HIGH-severity defects that block a readiness decision:

1. **Browser dies after the first inspection** — the launch args include Chromium's unsupported `--single-process`; the second `inspect()` on the same `BrowserService` fails with "browser has been closed" or hangs indefinitely. `InspectionOrchestrator` inspects up to 20 findings on one service, and a two-finding run confirmed only the first succeeds.
2. **Redirect evidence is materially wrong** — every relative `Location` value is validated as if it were an absolute URL, so benign relative redirects are recorded as `reason: "ssrf_blocked"`, and each server-side redirect is duplicated (raw HTTP hop + synthesized `client_side` hop).
3. **Screenshot retrieval API is broken** — `GET /api/screenshot/{scan_id}/{reference_id}` returns **500** for authorized references (`.get()` called on a Pydantic `ScreenshotRefSchema`).
4. **Browser sandbox is effectively disabled** — the effective Chromium command line contains `--no-sandbox`, although the code and its documentation state that sandboxing remains enabled (`chromium_sandbox` is never set to `True`).

Also found: blocked redirects end in a navigation timeout (MEDIUM), meta-refresh navigations are not recorded and yield inconsistent title/final-URL evidence (MEDIUM), and the previously known `brand=None` extraction defect persists (LOW).

Positive results: 301/302/307/308 and chains are followed and the status codes are preserved; redirect loops, timeouts, TLS failures, connection failures, downloads, 204 responses, empty and malformed pages fail safely; 10/10 form scenarios were extracted with correct actions/external destinations and no sensitive values in the API schema; **19/19 screenshots** passed SHA-256, PNG-magic, opaque-reference and outside-repository checks; schema → JSON → app conversion preserved all evidence (including dropping raw form values); the orchestrator records inspection failures as error evidence rather than treating them as safe.

---

## 2. Repository and test baseline

| Property | Value |
|---|---|
| Branch / HEAD | `main` / `9e39d814e556e5b20a489205a449c672425131ac` |
| Working tree | clean before this report (`## main...origin/main [ahead 6]`); no tracked file was modified during validation — the only new file is this report |
| Stage 2B remediation | present (`route.request.url`, `continue_`/`abort`, `parent_frame is not None`) |
| Server on :8000 | **stale**: launched 2026-11-21 04:16 local as `uvicorn app:app --port 8000` **without `--reload`**, before the remediation. Not restarted; all Stage 3 browser work used fresh processes. |
| Python / Playwright | 3.14.7 / 1.65.2 (Chromium headless shell 1255) |

**Baseline test runs** (`.venv\Scripts\python -m pytest tests/ -q`):

| Run | Result | Notes |
|---|---|---|
| 1 | 214 passed, **2 failed**, 8 subtests, 135.24 s | `test_simple_page_with_mock_browser`, `test_form_detection_login_form` |
| 2 | 215 passed, **1 failed**, 8 subtests, 123.82 s | `test_simple_page_with_mock_browser` |
| 3 | **216 passed, 8 subtests**, 112.49 s | Healthy resolver; matches the expected baseline exactly |

Both failures were `NavigationBlocked: Hostname 'example.com' resolves to a prohibited address`. The tests call `inspect("http://example.com/...")`, so pre-flight validation performs live DNS; during runs 1–2 the resolver intermittently returned a prohibited address or failed (fail-closed). `tests/test_inspection_evidence.py` passes in isolation (36/36), `socket.getaddrinfo("example.com")` immediately afterwards returned the public Cloudflare addresses, and **run 3, with a healthy resolver, matched the expected 216/8 baseline exactly**. This is environment-dependent baseline instability, not a code regression, but two of three runs would have failed a CI gate on a degraded/blocking resolver.

### Commands used

```powershell
git -C C:\Users\hm\PROTEUS status --short --branch
git -C C:\Users\hm\PROTEUS rev-parse HEAD
C:\Users\hm\PROTEUS\.venv\Scripts\python -m pytest tests/ -q
C:\Users\hm\PROTEUS\.venv\Scripts\python -u C:\Users\hm\AppData\Local\Temp\opencode\stage3\browser_harness2.py
C:\Users\hm\PROTEUS\.venv\Scripts\python -u C:\Users\hm\AppData\Local\Temp\opencode\stage3\api_schema_checks.py
C:\Users\hm\PROTEUS\.venv\Scripts\python -u C:\Users\hm\AppData\Local\Temp\opencode\stage3\orchestrator_checks.py
C:\Users\hm\PROTEUS\.venv\Scripts\python -u C:\Users\hm\AppData\Local\Temp\opencode\stage3\seq_repro.py
C:\Users\hm\PROTEUS\.venv\Scripts\python -u C:\Users\hm\AppData\Local\Temp\opencode\stage3\cycle_repro.py
```

---

## 3. Inspection architecture and data flow

```
Scan request ──► app.run_scan_job (app.py:258)
                     │  eligibility = A/AAAA present (orchestrator.py:43-53)
                     ▼
              InspectionOrchestrator.inspect_findings (orchestrator.py:55-115)
                     │  one BrowserService, sequential loop, max 20
                     ▼
              BrowserService.inspect (browser.py:724-990)
                     ├─ pre-flight: validate_url_scheme / is_destination_allowed (network.py:107-170)
                     ├─ fresh context, download blocker, framenavigated, context.route("**/*")
                     ├─ page.goto(domcontentloaded), timeout, final-URL revalidation
                     └─ extractors → NavigationResult (EvidenceItem per observation)
                     ▼
              navigation_result_to_schema (browser.py:911+)
                     ▼
              InspectionResultSchema (core/schemas.py:215-229) → FindingSchema.inspection (108-129)
                     ▼
              ScanResults (158-170) → GET /api/scan/{id}/results → frontend (badge only, app.js:457)
```

Key evidence model facts: each observation carries `source`, UTC-ish epoch `timestamp`, `status` (`observed`/`not_found`/`unavailable`/`failed`) and a value; missing evidence is `not_found`, never a negative claim.

---

## 4. Browser navigation results (controlled local server)

Method: one fresh `BrowserService` per case (to isolate DEFECT-3-001), `navigation_timeout=3 s`, `extraction_timeout=5 s`, viewport screenshot enabled. Test-only policy injection allowed only `127.0.0.1`/`localhost`; all other destinations used the production validator.

| # | Case | URL | Result | Final URL | Notes |
|---|---|---|---|---|---|
| 1 | HTTP success | `/ok` | ok | `/ok` | title/text/metadata/screenshot |
| 2 | HTTPS success | `https://.../ok` | ok | `/ok` | self-signed cert; `ignore_https_errors=True` |
| 3 | Redirect 301 | `/redirect/301` | ok | `/final` | status 301 preserved |
| 4 | Redirect 302 | `/redirect/302` | ok | `/final` | status 302 preserved |
| 5 | Redirect 307 | `/redirect/307` | ok | `/final` | status 307 preserved |
| 6 | Redirect 308 | `/redirect/308` | ok | `/final` | status 308 preserved |
| 7 | Redirect chain | `/chain` | ok | `/final` | two 302 hops recorded |
| 8 | Redirect loop | `/loop` | error | — | `net::ERR_TOO_MANY_REDIRECTS` → `InspectionError` |
| 9 | Redirect to blocked host | `/redirect-to-blocked` | error | — | **timeout after 3 s** (see DEFECT-3-005) |
| 10 | Meta refresh | `/meta-refresh` | ok | `/final` | title `not_found`, redirects `not_found` (DEFECT-3-006) |
| 11 | JS navigation | `/js-redirect` | ok | `/final` | recorded as one `client_side` hop |
| 12 | Empty 200 | `/empty` | ok | `/empty` | title `not_found`; screenshot captured |
| 13 | 204 No Content | `/204` | error | — | `net::ERR_ABORTED` (Chromium behavior) |
| 14 | Malformed HTML | `/malformed` | ok | `/malformed` | visible text observed; title `not_found` |
| 15 | Large page (3 MB) | `/large` | ok | `/large` | visible text capped at 262,144 chars |
| 16 | Slow response (6 s) | `/slow` | error | — | `Navigation timed out after 3.0s` |
| 17 | Synchronous JS content | `/sync-js` | ok | `/sync-js` | `SYNC-MARKER` extracted |
| 18 | Delayed JS content (1.2 s) | `/delayed-js` | ok | `/delayed-js` | `DELAYED-MARKER` **not** extracted (DCL-only) |
| 19 | Frames | `/frames` | ok | `/frames` | main-frame title/text only; no redirect pollution |
| 20 | TLS handshake failure | `https://` to HTTP port | error | — | `net::ERR_SSL_PROTOCOL_ERROR` |
| 21 | Connection refused | closed port | error | — | `net::ERR_CONNECTION_REFUSED` |
| 22 | DNS failure (pre-flight) | `.invalid` | blocked | — | `NavigationBlocked` (fail-closed); not run in the timed harness because synchronous DNS can stall this environment |

Every case cleaned up: `stopped=True`, browser/Playwright refs cleared, **0** lingering `ms-playwright` processes.

---

## 5. Evidence extraction results

| Evidence | Result |
|---|---|
| Title | Correct on `/ok` (`Acme Secure Portal`), `/final`, `/sync-js`, `/large`, `/frames`; `not_found` on empty/malformed/meta-refresh pages |
| Visible text | Rendered `innerText` (not raw HTML); main-frame only (`/frames` → `main frame text`, iframe excluded); 262,144-char cap on the 3 MB page; delayed JS content absent (DOMContentLoaded boundary) |
| Metadata | `description` and `og:title` extracted from `/ok`; `not_found` when absent |
| Brand mentions | `observed: ["Acme"]` when present, `not_found` when absent; **`failed` with `brand=None`** (`ReferenceError: None is not defined`) — DEFECT-3-007 |
| Image URLs | Relative `src` resolved to absolute (`http://127.0.0.1:PORT/img/logo.png`); blocked image also listed with layout dimensions 67×18; both small images flagged `is_logo_candidate` (1×1 heuristic) — DEFECT-3-009 |
| Logo candidates | Heuristic only (alt/src contains "logo"/"brand", or ≤200×200); no authenticity claim; false positives observed |
| Form fields | 10/10 forms extracted with names/types/autocomplete/placeholder/required; hidden field included; unnamed submit button surfaced as a field (name `null`, type `button`) |
| External form actions | `action=http://external.example/submit` → `external_destination=true`, `destination_domain=external.example` |
| HTTP redirects | Recorded with actual status codes; **contaminated by false blocked evidence and duplicates** (DEFECT-3-002) |
| Client-side redirects | JS navigation recorded once as `client_side`; meta refresh not recorded (DEFECT-3-006) |
| Screenshots | Captured; 19/19 integrity checks passed (§8) |

---

## 6. Form inspection results

Controlled page with 10 forms; extraction is DOM-based, never submitted.

| # | Scenario | Extracted `form_type` | External | Action normalization |
|---|---|---|---|---|
| 1 | Login (email + password) | login | false | absolute `/login` |
| 2 | Payment (card/cvv/expiry) | payment | false | absolute `/pay` |
| 3 | Registration (name/email/password) | **login** (password heuristic) | false | absolute `/register` |
| 4 | External action | unknown | **true** (external.example) | absolute external |
| 5 | Relative action | unknown | false | resolved to absolute |
| 6 | No `action` attribute | unknown | false | **resolved to current page URL** (indistinguishable from explicit self-action) |
| 7 | JS submission button | unknown | false | current page URL; button captured as a field |
| 8 | Hidden field | unknown | false | `csrf: hidden` present; email |
| 9 | Password-only | login | false | absolute `/pw` |
| 10 | OTP field | otp | false | absolute `/otp` |

Sensitive values: the raw `NavigationResult` includes `value` for every field, including a prefilled password (`SHOULD-NOT-LEAK`). The schema/API drops `value` (`FormFieldSchema` has no value field), and the serialized JSON contained no leaked value. Raw in-memory capture remains a privacy consideration (DEFECT-3-008).

No login form is treated as phishing merely by presence; `form_type` is a heuristic and is presented as such.

---

## 7. Redirect and request behavior

| Observation | Evidence |
|---|---|
| 301/302/307/308 preserved | `status_code` values 301/302/307/308 in `redirects` |
| Redirect chain recorded | `/chain` → `/chain2` → `/final` (two hops plus duplicates) |
| Redirect loop fails safely | `net::ERR_TOO_MANY_REDIRECTS` → `InspectionError` |
| Relative `Location` misclassified | `{to_url: "/final", status_code: 301, reason: "ssrf_blocked"}` for a benign redirect — DEFECT-3-002 |
| Duplicate hops | one server redirect yields 3 entries: raw HTTP hop, synthesized `client_side` hop, false blocked entry |
| JS navigation distinguished | `redirect_type: "client_side"`, `status_code: null` (one entry) |
| Meta refresh | final URL `/final`, but `redirects: not_found` and title `not_found` — DEFECT-3-006 |
| Blocked subresource | `{to_url: "http://10.255.255.1/x.png", reason: "ssrf_blocked"}`; page still loads |
| Blocked redirect destination | request aborted (safe) but navigation times out; no result evidence returned — DEFECT-3-005 |
| Download | navigation aborts with "Download is starting"; download cancelled (blocked) |
| Final-URL revalidation | present after navigation (`is_destination_allowed(page.url)`) |

Subresource interception is context-wide (`context.route("**/*")`), and the real-browser regression test plus this harness confirm permitted subresources load while prohibited ones are aborted.

---

## 8. Screenshot integrity and storage

| Check | Result |
|---|---|
| Capture on successful navigation | 19/19 cases with screenshots produced a viewport PNG |
| SHA-256 integrity | **19/19** recomputed hashes match recorded hashes |
| PNG validity | 19/19 valid PNG magic |
| Opaque reference | 19/19 reference IDs contain no path separators |
| Storage location | 19/19 outside `static/` and outside the repository |
| Retrieval API (authorized ref) | **HTTP 500** — DEFECT-3-003 |
| Unknown reference on valid scan | **500** (should be 404/403) |
| Unknown scan | 404 |
| Cross-scan reference | 403 |
| Path-traversal reference | 404 (rejected before any path resolution) |
| After simulated restart | 500 (endpoint bug); code-level: the in-memory `_screenshot_refs` map is empty after restart, so retrieval would 404 — the limitation is real but cannot be observed past the 500 |

The API never returns a filesystem path: `ScreenshotRefSchema.path` carries the opaque `reference_id`, and the API serves bytes with that filename.

---

## 9. Security validation

| Control | Status | Evidence |
|---|---|---|
| HTTP/HTTPS-only scheme policy | Pass | 34 network tests; harness `ftp`/`file`/`data` aborts |
| Private IPv4, loopback, link-local, metadata blocking | Pass | `network.py:56-90`; parametrized interception tests; live policy check blocked 127.0.0.1, 10.0.0.1, 169.254.169.254 |
| IPv6 restrictions | Pass | `[::1]` blocked by hostname resolution path |
| Redirect destination validation | Pass (but evidence bug) | per-request validation; blocked redirect aborted; DEFECT-3-002 affects recorded evidence only |
| Request interception | Pass | `context.route("**/*")`; 27 regression tests; blocked subresource abort observed |
| Fail-closed behavior | Pass | unexpected validator/URL-read errors abort; unit tests |
| Download blocking | Pass | navigation aborts on attachment; callback cancels download |
| **Browser sandboxing** | **FAIL** | effective command line contains `--no-sandbox`; `chromium_sandbox=True` is never passed — DEFECT-3-004 |
| Isolated contexts | Pass | fresh context per inspection; no shared cookies/storage |
| Navigation timeouts | Pass | slow page → `InspectionError` at 3 s |
| Concurrency limits | Code-level pass | semaphore; not stress-tested |
| Context cleanup | Pass | per-case `stopped=True`, refs cleared; 0 lingering processes |
| Screenshot access controls | **FAIL** | endpoint 500 on authorized refs; traversal/cross-scan/unknown-scan rejected — DEFECT-3-003 |
| **Sequential inspection reliability** | **FAIL** | browser dies after first context (`--single-process`) — DEFECT-3-001 |

Known/existing limitations confirmed: DNS rebinding TOCTOU and lack of OS-level egress enforcement (documented in `network.py:22-29`); Playwright route interception does not cover service-worker requests; synchronous DNS resolution runs inside the interception handler (can stall the event loop); fail-closed aborts are silent (no log/evidence); resource-heavy pages are only partially mitigated (text cap 256 KiB, no full-page screenshot cap, no per-page resource budget).

No claim of complete SSRF protection is made.

---

## 10. End-to-end evidence preservation

Traced path: `BrowserService.inspect` → `NavigationResult` → `navigation_result_to_schema` → `InspectionResultSchema` → `FindingSchema.inspection` → JSON → `app._to_finding_schema` → API model.

Results (test-only synthetic result plus a real local inspection):

| Check | Result |
|---|---|
| Title/text/metadata/brand mentions survive conversion | Pass |
| Forms: action, method, external flag, destination domain, type, field attributes | Pass |
| Form field `value` dropped at schema boundary | Pass (raw in-memory only) |
| Redirects: from/to/status/type preserved | Pass |
| Screenshot `path` = opaque `reference_id` | Pass |
| Images preserved (src/alt/dimensions/logo flag) | Pass |
| `FindingSchema.model_dump` / JSON | inspection present, all fields intact, no value leak |
| `app._to_finding_schema` attaches inspection | Pass (title and forms preserved) |
| Orchestrator success path | Pass (`Orchestrator Page`, form type `login`, screenshot ref) |
| Orchestrator failure path | Pass — recorded as `Inspection failed: ...` error evidence, never as safe |
| Orchestrator multi-finding | **Fail** — second finding fails ("browser closed") after the first succeeds (DEFECT-3-001) |
| Frontend rendering | Code-level only: `static/app.js:457` shows a "LIVE INSPECTION" badge when `f.inspection` exists; **no inspection evidence (title/forms/redirects/images/screenshots) is displayed**. No screenshot retrieval is used by the frontend. |

---

## 11. Defect register

### DEFECT-3-001 — Browser dies after the first inspection (`--single-process`)

| Field | Detail |
|---|---|
| Severity | **HIGH** |
| Component | `core/inspection/browser.py` — `_CHROMIUM_LAUNCH_ARGS` (line ~95), `BrowserService.inspect`, `start` |
| Reproduction | `seq_repro.py`: start one `BrowserService`, run `inspect()` twice against a local page. First succeeds (0.08 s), second hangs >180 s. `cycle_repro.py` (direct Playwright): with the project launch args, cycle 1 succeeds, cycle 2 raises `TargetClosedError: BrowserContext.new_page: Target page, context or browser has been closed`; the same args minus `--single-process` complete 3 cycles. |
| Expected | Consecutive inspections on one long-lived `BrowserService` (as used by the orchestrator for up to 20 findings). |
| Actual | First inspection succeeds; the browser process exits; the next call either fails with "browser closed" or hangs indefinitely (both observed). |
| Evidence | `browser_harness.json` (first run: 25/26 cases failed after case 1), `seq_repro.py` output, `cycle_repro.py` output, `orchestrator_checks.json` multi result (first title "Orchestrator Page", second "browser closed"). |
| Root cause | Established: the unsupported Chromium flag `--single-process` (in `_CHROMIUM_LAUNCH_ARGS`) makes the browser exit when the first context closes. Removing that flag makes repeated cycles succeed. |
| Recommended remediation | Remove `--single-process` (retain the other hardening args) or launch a fresh browser per inspection; add a regression test performing two sequential inspections on one service; add a health check/restart on `TargetClosedError`. |
| Blocks Stage 3 | **Yes** |

### DEFECT-3-002 — Benign relative redirects recorded as SSRF-blocked; redirect hops duplicated

| Field | Detail |
|---|---|
| Severity | **HIGH** (materially incorrect evidence) |
| Component | `core/inspection/browser.py` — `on_response` (lines 804-834), `on_framenavigated` (779-788) |
| Reproduction | Inspect a page returning `302 Location: /final`. |
| Expected | One HTTP hop, target resolved to an absolute URL, no blocked evidence. |
| Actual | Three entries: the raw HTTP hop (`to_url: "/final"`), a synthesized `client_side` hop to the absolute URL, and a false `{reason: "ssrf_blocked"}` entry for the same relative location. |
| Evidence | `browser_harness2.json` → `redirect_301`, `redirect_302`, `redirect_307`, `redirect_308`, `redirect_chain`. |
| Root cause | Established: `on_response` passes the raw relative `Location` to `is_redirect_destination_allowed()`, which requires an absolute http(s) URL and raises `NavigationBlocked`; `navigation_history` additionally emits a `client_side` hop for server-side redirects. |
| Recommended remediation | Resolve `Location` against `response.url` before validation and evidence; suppress the synthetic `client_side` hop when the same hop is already recorded as HTTP; never record `ssrf_blocked` when the resolved target is permitted. |
| Blocks Stage 3 | **Yes** |

### DEFECT-3-003 — Screenshot retrieval API returns 500 for authorized references

| Field | Detail |
|---|---|
| Severity | **HIGH** (broken API endpoint) |
| Component | `app.py` — `get_screenshot` (lines 606-650) |
| Reproduction | Build a completed scan containing a finding with `inspection.screenshots = {"viewport": ScreenshotRefSchema(path=<ref>, ...)}` and call `GET /api/screenshot/{scan_id}/{ref}`. |
| Expected | 200 with the PNG (authorized by scan + reference). |
| Actual | **500 Internal Server Error** for the authorized reference and for an unknown reference on a valid scan. Unknown scan → 404, cross-scan → 403, traversal → 404. |
| Evidence | `api_schema_checks.json` → `api`. |
| Root cause | Established: the authorization loop calls `ref.get("reference_id")` on a Pydantic `ScreenshotRefSchema` (no `.get`; the reference is stored in `.path`). |
| Recommended remediation | Compare `ref.path == reference_id`; test authorized retrieval, unknown ref, cross-scan, restart and traversal. |
| Blocks Stage 3 | **Yes** |

### DEFECT-3-004 — Browser sandbox disabled despite documentation

| Field | Detail |
|---|---|
| Severity | **HIGH** (security weakness) |
| Component | `core/inspection/browser.py` — `BrowserService.start` (lines ~190-206), launch args (69-96) |
| Reproduction | Launch through `BrowserService` (or Playwright with the same args) and inspect the effective process command line. |
| Expected | Renderer sandbox enabled, as documented ("Never launches Chromium with `--no-sandbox`; sandboxing remains enabled"). |
| Actual | Effective args contain **`--no-sandbox`** (Playwright adds it unless `chromium_sandbox=True` is passed; the code never passes it). `--single-process` is also present. |
| Evidence | Effective `chrome-headless-shell` command line captured via WMI; `orchestrator_checks.json` error log shows the same launch line. |
| Root cause | Established: `chromium.launch(headless=True, args=...)` is called without `chromium_sandbox=True`. |
| Recommended remediation | Pass `chromium_sandbox=True` (and remove `--single-process`); correct the documentation; add a test asserting the effective args. |
| Blocks Stage 3 | **Yes** |

### DEFECT-3-005 — Blocked redirect destination ends in a navigation timeout

| Field | Detail |
|---|---|
| Severity | **MEDIUM** |
| Component | `core/inspection/browser.py` — `_intercept_request` + navigation |
| Reproduction | `302 Location: http://10.255.255.1/`. |
| Expected | Fail fast with a blocked-navigation error and/or return evidence describing the blocked redirect. |
| Actual | `Navigation timed out after 3.0s`; the inspection returns no result, so `blocked_redirects` evidence is discarded. |
| Evidence | `browser_harness2.json` → `redirect_to_blocked`. |
| Root cause | Not established beyond the observation: the follow-up request is aborted, and `page.goto` waits until the navigation timeout. |
| Recommended remediation | Detect the blocked hop, abort navigation promptly, and surface blocked evidence (or a `NavigationBlocked` error). |
| Blocks Stage 3 | No (safe, but poor behavior) |

### DEFECT-3-006 — Meta refresh not recorded; inconsistent title/final URL

| Field | Detail |
|---|---|
| Severity | **MEDIUM** |
| Component | `core/inspection/browser.py` — redirect capture + extraction timing |
| Reproduction | Page with `<meta http-equiv="refresh" content="0;url=/final">`. |
| Expected | A `meta_refresh` hop (schema supports it) and consistent evidence for the loaded page. |
| Actual | `final_url=/final`, `redirects=not_found`, `title=not_found` (the final page has a title). |
| Evidence | `browser_harness2.json` → `meta_refresh`. |
| Root cause | Not established; likely the refresh occurs after DOMContentLoaded and extraction races the navigation. |
| Recommended remediation | Wait for navigation stability or capture meta-refresh separately; record the hop type. |
| Blocks Stage 3 | No |

### DEFECT-3-007 — `brand=None` breaks brand-mention extraction (inherited)

| Field | Detail |
|---|---|
| Severity | **LOW** |
| Component | `core/inspection/browser.py` — `_extract_brand_mentions` (lines 412-452) |
| Reproduction | `inspect(url)` without `brand`. |
| Expected | Empty `not_found` (no brand to look for). |
| Actual | Evidence `failed` with `ReferenceError: None is not defined` (Python `None` interpolated into JS). The scan pipeline always passes a brand string, so the product path is unaffected. |
| Evidence | `browser_harness2.json` → `brand_none`; previously recorded as DEFECT-2B-004. |
| Recommended remediation | Serialize the brand with `json.dumps` or return early when `brand is None`. |
| Blocks Stage 3 | No |

### DEFECT-3-008 — Raw form evidence captures field values (in-memory only)

**LOW.** `_extract_forms` includes `value: el.value` in the raw `NavigationResult`; a prefilled password appeared in raw evidence (`SHOULD-NOT-LEAK`). `navigation_result_to_schema` drops it, and API JSON contained no value. Risk exists only if raw evidence is later logged/exported. Recommended: omit `value` in the extractor (it is not needed).

### DEFECT-3-009 — Image/logo heuristics include failed images and small non-logos

**LOW.** The blocked image (`http://10.255.255.1/x.png`) is listed with layout dimensions 67×18 and flagged `is_logo_candidate`; a 1×1 decorative image is also flagged. `is_logo_candidate` is a heuristic, not an authenticity claim, but failed requests should not be presented as loaded images. Recommended: check `naturalWidth > 0` / `complete` and separate "requested" from "loaded".

### DEFECT-3-010 — Missing `action` indistinguishable; registration classified as login

**LOW.** A form without an `action` resolves to the current URL with no "implicit action" flag, and a registration form with a password is classified `login`. Both are documented heuristic behaviours, not security conclusions.

---

## 12. Untested behavior

1. **Live external website inspection** — none performed in Stage 3 (local controlled pages only). No claim about real third-party sites is made.
2. **Mixed content** (HTTPS page loading HTTP subresources) — not tested.
3. **Service-worker request interception** — framework limitation; not tested.
4. **Full-page screenshots** — disabled; only viewport tested.
5. **Concurrency limit under load** — code-level only.
6. **Real download event** — navigation aborts on an attachment, but the download-cancel callback was tested at unit level only.
7. **API scan with `inspect_websites=true` end-to-end** — not run (would require authorized external candidates); orchestrator and schema paths tested separately.
8. **Frontend rendering of inspection evidence** — code-level review only; the UI does not display evidence beyond the badge.
9. **IPv6 link-local/other IPv6 literals** — `[::1]` covered; broader IPv6 matrix not exhaustively tested.
10. **Resource-exhaustion stress** — only a 3 MB page; no adversarial resource budget test.

---

## 13. Known limitations

| Limitation | Classification |
|---|---|
| VirusTotal/URLhaus credentials (Stage 2B carry-over) | Environment-dependent, non-blocking for Stage 3 |
| DNS resolver reliability; fail-closed pre-flight can block legitimate `example.com` tests | Environment-dependent (baseline instability) |
| DNS rebinding TOCTOU; no OS-level egress enforcement | Future hardening (documented) |
| Synchronous DNS inside request interception can stall the event loop | Future hardening |
| Silent fail-closed aborts (no log/evidence) | Future hardening |
| Service-worker interception gap | Framework limitation |
| Delayed JavaScript content after DOMContentLoaded is not captured | Design limitation |
| 204 responses produce a navigation error | Browser behavior |
| TLS validation is disabled (`ignore_https_errors=True`): self-signed/invalid certificates are accepted and the certificate status is not recorded as evidence | Evidence-fidelity limitation (by design for hostile sites, but not surfaced) |
| Text cap is applied in characters, not bytes despite the `_MAX_VISIBLE_TEXT_BYTES` name | Minor documentation issue |
| In-memory screenshot reference map and scan state (lost on restart) | Non-blocking MVP limitation |
| Frontend does not surface inspection evidence (only a badge) | Product limitation (no feature work in Stage 3) |
| Running server on :8000 predates the remediation (no `--reload`) | Operational |

---

## 14. Recommended remediation priorities

1. **DEFECT-3-001** — remove `--single-process` (or use a browser per inspection) and add a sequential-inspection regression test. This is the first blocker for any multi-candidate scan.
2. **DEFECT-3-004** — pass `chromium_sandbox=True`, verify effective args, correct the documentation.
3. **DEFECT-3-003** — fix screenshot authorization (`ref.path`) and add retrieval/restart/traversal tests.
4. **DEFECT-3-002** — resolve `Location` headers before validation; stop synthesizing duplicate hops; never mark permitted destinations as blocked.
5. **DEFECT-3-005 / 3-006** — fail fast and preserve blocked-redirect evidence; record meta-refresh transitions.
6. **DEFECT-3-007 / 3-008 / 3-009 / 3-010** — small fidelity/privacy fixes.
7. **Baseline stability** — decouple inspection tests from live DNS (inject policy) so the 216-test baseline is reproducible offline.
8. Restart the :8000 server from the corrected tree before any demonstration.

None of these were applied: Stage 3 is validation-only.

---

## 15. Final readiness decision

**NOT READY**

Four HIGH defects remain (browser lifecycle, redirect evidence integrity, screenshot retrieval API, sandbox disabled), and the core multi-finding inspection workflow demonstrably fails after the first candidate. The single-inspection paths are largely functional and evidence preservation is sound, but the HIGH findings meet the definition of NOT READY. Remediation requires explicit approval before any production change.

**No production code was modified during Stage 3.** No tracked file was changed; the only new file is this report. All harnesses and evidence live outside the repository under `C:\Users\hm\AppData\Local\Temp\opencode\stage3\`.

### Evidence files

`browser_harness.json` (first run, failure cascade), `browser_harness2.json` (26 per-case results), `api_schema_checks.json`, `orchestrator_checks.json`, `seq_repro.py` / `cycle_repro.py` outputs, `browser_harness2.partial.json`, and screenshots under `stage3/screenshots2/`.
