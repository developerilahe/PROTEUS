# CI-7 — Meta-Refresh Evidence Investigation and Remediation Report

**Date:** 2026-11-25
**Final decision:** see final response after PR creation/CI observation.

## 1. Executive summary

The post-merge backend CI failure on `main` (`c02b66f…`) was reproduced deterministically in a CI-equivalent Linux container: the zero-delay HTML meta-refresh test failed in 13 of 20 runs. Root cause confirmed: Playwright releases the original response body when the meta-refresh navigation occurs before `Response.body()` is read; the resulting `Network.getResponseBody: No resource with given identifier found` exception caused the specific `meta_refresh` evidence to be discarded, so the generic `client_side` classifier won. The fix adds a narrow fallback that re-reads the same already-validated document with a non-following API request (`max_redirects=0`) and never fabricates evidence. After the fix, the focused test passed 20/20 in the same failing environment; new deterministic unit tests cover fallback recovery and failure paths; security/inspection suites and the full backend suite showed no new regressions (only the known FUP-QA-001 flake, which passed on isolated retry).

## 2. Repository baseline

- Pre-merge/main baseline: `c02b66f9fc3279d436ba67bd511dd67a10483b02` (PR #7 squash merge), `origin/main` unchanged.
- Hotfix worktree: `C:\Users\hm\AppData\Local\Temp\opencode\ci7-meta-refresh-evidence`, branch `fix/ci7-meta-refresh-evidence`, created from `origin/main`.
- PR #7 merged; PR #6 open at `a56d56d…`; PR #3 open at `c122323…`; protected workspaces untouched.

## 3. Original failed CI run

Backend run `45585658030`, check `139106473088`, commit `c02b66f…`: 869 passed, 1 failed, 2 skipped. Steps 1–12 (including Chromium sandbox verification) succeeded; step 13 `Run backend test suite` failed.

## 4. Exact assertion failure

```
FAILED tests/test_inspection_redirect_evidence.py::test_meta_refresh_distinct_and_has_no_status
E   AssertionError: assert 'client_side' == 'meta_refresh'
tests/test_inspection_redirect_evidence.py:163
```

## 5. Relevant source files

- `core/inspection/browser.py` — `_meta_refresh_target` (lines 167–186), navigation/redirect handling (lines 871–1044), classification precedence (lines 1017–1037).
- `tests/test_inspection_redirect_evidence.py` — local HTTP fixture serving `/meta` with `<meta http-equiv='refresh' content='0;url=/final'>` and assertions at lines 159–167.
- `tests/test_inspection_evidence.py` — redirect conversion/schema tests.
- `core/inspection/network.py` — `is_destination_allowed`, `NavigationBlocked`.

## 6. Redirect-classification architecture

HTTP 3xx hops are recorded in `on_response` with real status codes. `framenavigated` records main-frame URL changes. Meta refresh is detected by reading the original document body and parsing the `<meta http-equiv=refresh>` tag; when found it is recorded as `meta_refresh` with `status_code=None`. Generic client-side hops are appended only for navigation-history pairs not already explained by an HTTP or meta-refresh hop. Therefore missing meta evidence causes a `client_side` classification, exactly as observed.

## 7. Reproduction environment

- Local Windows: Python 3.14.7, Playwright 1.65.2, Chromium 159 (sandboxed), PG16 disposable.
- CI-equivalent Linux container: `mcr.microsoft.com/playwright/python:v1.65.2-noble`, Python 3.12.3, Playwright 1.65.2, Chromium 159 (`chromium-1255`), non-root user `pwuser`, seccomp profile allowing user namespaces so `chromium_sandbox=True` succeeds.

## 8. Reproduction attempts

- Local Windows, focused test, 20 iterations: **20 passed / 0 failed** — not reproducible there.
- Linux container, first attempt as root: browser launch failed (root without `--no-sandbox`); invalid test condition, discarded.
- Linux container as `pwuser` with sandbox, before fix, 20 iterations: **7 passed / 13 failed** — reproduced intermittently with the exact assertion.
- Temporary diagnostics (removed before fix) on failing iterations showed:
  `DBG_META_EXC Error: Response.body: Protocol error (Network.getResponseBody): No resource with given identifier found`.
  Passing iterations showed the body available (`body_len=119`, `main_url=/meta`, `page_url=/meta`, `target=/final`).

## 9. Root-cause hypotheses

| Hypothesis | Supporting | Contradicting | Conclusion |
|---|---|---|---|
| A — event ordering | `framenavigated` may append final URL before meta evidence | Specific hop is skipped only because `meta_target` is None, not because ordering overwrites it | Contributing, not primary |
| B — classification precedence | Generic `client_side` wins when specific evidence missing | No code overwrites an existing `meta_refresh` hop | Rejected as primary |
| C — browser timing / response body availability | Diagnostic exception exactly shows body unavailable after navigation; fail rate environment-dependent | Local Windows never reproduced | **Confirmed** |
| D — test fixture defect | Fixture uses 0-delay meta refresh | Fixture serves correct HTML and assertion is valid; behavior is a real browser race | Rejected |
| E — browser version behavior | Only Linux/Chromium environment failed | Same Chromium 159 revision; difference is timing/sandbox environment | Partial contributor, not distinct cause |
| F — other | none | none | n/a |

## 10. Confirmed root cause

A zero-delay meta refresh can navigate the page before Playwright releases the original response body. `Response.body()` then raises `No resource with given identifier found`; the old code set `meta_target=None`, losing specific evidence and allowing the generic `client_side` classification. This is an application classification defect exposed by browser timing, not a CI configuration defect.

## 11. Code changes

`core/inspection/browser.py`: added `_meta_refresh_target_from_response(response, context)`. It first reads `response.body()`; on failure it revalidates the destination with `is_destination_allowed`, fetches the same URL via `context.request.get(..., max_redirects=0, timeout=2000)` with a hard 2 s async timeout, rejects `status >= 400`, parses the body with the existing `_meta_refresh_target`, and returns `None` on any failure. The inspection call site now uses this helper instead of the inline body-read/except block.

## 12. Test changes

New `tests/test_meta_refresh_evidence_fallback.py` (5 deterministic async unit tests): fallback recovers target from same validated document and passes `max_redirects=0`; primary body avoids fallback; fallback failure returns `None`; error status returns `None`; blocked destination returns `None` without any request. No existing test was modified, skipped, xfailed, or weakened.

## 13. Security impact

SSRF protection preserved: destination revalidated before fallback; `max_redirects=0` prevents any new redirect destination; only the originally inspected URL is re-read; no external/unvalidated host is contacted. No evidence fabrication (returns `None` when unavailable). No change to interception, DNS checks, navigation timeouts, status-code accuracy, or provenance. Chromium sandbox untouched.

## 14. Focused test results

Local Python 3.14.7: focused test + redirect module = **17 passed** (including 5 new tests). CI-equivalent Linux container after fix: focused test **20/20 passed** (same environment that failed 13/20 before).

## 15. Repeated test results

Before fix (Linux container, `pwuser`, sandboxed): 20 iterations, 7 pass / 13 fail. After fix: 20 iterations, 20 pass / 0 fail. Counts recorded without retry plugins.

## 16. Redirect suite results

`tests/test_meta_refresh_evidence_fallback.py`, `tests/test_inspection_redirect_evidence.py`, `tests/test_inspection_request_interception.py`, `tests/test_inspection_evidence.py`, `tests/test_stage4_remediation.py` in the CI-equivalent container: **80 passed, 81 skipped** (skips are DB-dependent tests without a database), exit 0.

## 17. Security regression results

Same group as §16 includes SSRF/interception/redirect-security tests; no new failures. No unsandboxed browser used.

## 18. Full backend suite results

Local Python 3.14.7 with disposable PG16 (`127.0.0.1:55435`, DB `proteus`, CI roles): **874 passed, 2 skipped, 1 failed** — the sole failure is FUP-QA-001 (`test_shutdown_leaves_no_orphan_browser_processes`, orphan browser processes), which passed on isolated retry (1 passed, exit 0). Alembic upgrade head exit 0. No new regression attributable to the fix.

## 19. CI-equivalent results

Python 3.12.3 in the Playwright noble image (same Playwright 1.65.2 and Chromium 159 as GitHub, non-root, sandbox active): focused 20/20, inspection group 80 passed/81 skipped. Python version differs from GitHub (3.14.10); GitHub PR run will provide final confirmation.

## 20. Hotfix branch and commit

Branch `fix/ci7-meta-refresh-evidence`; commit recorded in final response. Three files staged: `core/inspection/browser.py`, `tests/test_meta_refresh_evidence_fallback.py`, this report. `git diff --check` exit 0; no secrets/debug remnants.

## 21. Hotfix PR URL

Recorded in final response after creation.

## 22. GitHub CI results

Recorded in final response after bounded observation of the new PR's runs.

## 23. Remaining risks

- FUP-QA-001 intermittent browser-cleanup failure remains documented and unsuppressed.
- GitHub runner uses Python 3.14.10 while container reproduction used 3.12.3; PR CI is the definitive check.
- The fallback issues one additional request to the already-validated URL only when the original body is unavailable; it is bounded by timeouts and refuses redirects.

## 24. Final decision

See final response.

## 25. Recommended next checkpoint

After GitHub CI passes on the hotfix PR: independent review, owner-authorized merge of the hotfix into `main`, then post-merge backend CI verification. PR #6 remains untouched until CI is established and its own owner authorization is granted.

---

**Confirmation:** no protected workspace, PR #6, PR #3, GitHub main, branch protection, or repository settings were modified. No Neon/production database or unsandboxed browser was used.
