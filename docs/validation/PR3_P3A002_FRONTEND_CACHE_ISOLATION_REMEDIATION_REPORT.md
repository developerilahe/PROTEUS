# PR #3 P3A-002 Frontend Cache Isolation Remediation Report

**Date:** 2026-11-25
**Role:** owner-authorized local frontend security remediation (React/TypeScript + frontend application security + quality)
**Mode:** local implementation only — no commit, push, PR, approval, merge, or publication
**Final decision:** **A — P3A-002 REMEDIATED; READY FOR INDEPENDENT VERIFICATION**

## 1. Executive summary

P3A-002 (HIGH) is remediated. The module-level AI analysis and Q&A-turn caches in `DomainAiPanel.tsx` were keyed only by user/organization/domain, so switching between two scans of the same domain in the same organization could display a prior scan's cached `evidence_context` (including `verified=true` / `live_telemetry`) for the current fixture or unresolved scan.

The fix makes cache identity scan-aware and adds an explicit request-sequence + abort guard so an in-flight response from a prior scan cannot update the newly selected scan's UI. Cache identity now includes user, organization, domain and scan ID, built by a single pure helper used for every cache read/write. A sentinel key keeps no-scan (unverified) answers isolated from verified scan-specific answers. Same-scan caching, org/CSRF headers, tenant guards, disclaimers, model fallback and quick questions are preserved. All frontend validation is green: 15/15 new regression tests, 67 passed / 2 skipped overall, lint and build exit 0.

## 2. Exact Git baseline

- Remote: `https://github.com/developerilahe/PROTEUS.git`; authenticated account `hikmat-m`.
- `git fetch origin main` → `origin/main = 2d6ee4c6fd448d777cdaecfccec8927250203143` — **unchanged**, no material advance.
- Branch/worktree: `fix/pr3-ai-grounding-provenance-security` @ `C:\Users\hm\AppData\Local\Temp\opencode\pr3-ai-grounding-provenance-security`, HEAD `2d6ee4c…`, uncommitted.
- Original implementation worktree `pr3-ai-grounding-targeted` @ `d651203…` unchanged; protected `C:\Users\hm\PROTEUS` @ `bc245cd…` (96 dirty entries) and `C:\Users\hm\PROTEUS-clean` @ `d651203…` (one untracked PR4 report) untouched.
- PR #3 open @ `c122323…`; PR #5 closed/merged (`2d6ee4c…`). No staged changes before or after the fix.
- Reports read: `PR3_P3A001_PROVENANCE_SECURITY_REMEDIATION_REPORT.md` (worktree) and `PR3_P3A001_INDEPENDENT_REACCEPTANCE_REPORT.md` (audit workspace, decision C with P3A-002 blocker). Both preserved unchanged.

## 3. Changed-file inventory

Modified in this task:
- `frontend/src/components/DomainAiPanel.tsx` — scan-aware cache identity, request-sequence guard, abort on identity change/unmount.
- `frontend/package.json` — added `tests/ai-cache-isolation.test.mjs` to the test script.

New in this task:
- `frontend/src/lib/ai-cache.ts` — pure `aiCacheKey()` and `isCurrentRequest()` helpers.
- `frontend/tests/ai-cache-isolation.test.mjs` — 15 regression tests.
- `docs/validation/PR3_P3A002_FRONTEND_CACHE_ISOLATION_REMEDIATION_REPORT.md` — this report.

Not changed in this task: `app.py`, `core/ai_analyst.py`, `core/schemas.py`, `persistence/ai_deps.py`, `persistence/deps.py`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/src/types/proteus-api.ts`, existing tests, migrations, CP5, tenancy, Domain Discovery. `frontend/node_modules/` is local-only install output.

## 4. P3A-002 root cause

Confirmed by source trace before editing:
- `DomainAiPanel.tsx:24–25` module-level `analysisCache` and `turnsCache` are shared across mounts.
- Old `:69` key `${user?.id}:${organizationId}:${finding.domain}` omitted scan identity; `:91–92` reads and `:159–186` writes used that key.
- Old `:85–89` effect reset only local UI state (`error`, `questionInput`, `loading`) on key change — no cache invalidation and no scan identity in the key.
- `:195–206` derives fixture/unverified disclaimers from the **cached** `evidence_context`, so a stale cache entry directly controls the displayed provenance.
- `ProteusWorkbench.tsx:220,384` changes `currentScanId` when starting/loading a scan, which `DossierPane.tsx:645` passes to the panel — making same-domain scan switching reachable.
- The old `activeDomainRef` guard compared only the old domain-based key, so it could not detect a scan change with the same domain.

## 5. Cache identity before and after

Before: `user:organization:domain` (collision across scans of the same domain).

After (`frontend/src/lib/ai-cache.ts:20–24`):
```
aiCacheKey({ userId, organizationId, domain, scanId })
  = JSON.stringify([userId ?? null, organizationId ?? null, domain, scanId || 'no-scan'])
```
- Structured JSON prevents delimiter collisions (e.g. `u:1` vs `u` + `1`).
- `scanId || 'no-scan'` is a conservative sentinel: no-scan answers (which the backend always classifies `verified=false`, `data_origin=unverified`) can never share a key with a verified scan-specific answer, while same-scan caching still works.
- `DomainAiPanel.tsx:70–75` uses this single helper for `cacheKey`; all `analysisCache`/`turnsCache` reads and writes use `cacheKey`/`targetKey`, so identity is consistent across both caches.
- User and organization components remain in the key, preserving isolation.

## 6. Async response race analysis

Correcting the key alone is insufficient because an in-flight response can resolve before React re-renders with the new scan. Added (`DomainAiPanel.tsx:84–85, 96–103, 116–119, 131, 156, 182, 190, 199–200`):
- `requestSeqRef` increments on every identity change (`:97`) and on every request start (`:116`).
- `isStillCurrent()` combines `isCurrentRequest(requestSeqRef.current, requestSeq)` with the existing `activeDomainRef` identity check, and is applied after `await res.text()` (`:156`), before Q&A input reset (`:182`), in the error path (`:190`), and before `setLoading(false)` (`:200`). A scan-A response arriving after switching to scan B returns early — no cache write, no error, no loading change.
- `activeRequestRef` stores the `AbortController` (`:131`); the identity effect (`:98`) and unmount cleanup (`:92`) abort in-flight work. Aborted responses are swallowed by the guarded catch.
- The 28-second timeout and all loading/error behavior remain intact.

## 7. Cache invalidation behavior

Scan switch: new `cacheKey` → identity effect increments the sequence, aborts in-flight work, resets `error`, `questionInput`, `loading`; the panel reads the new scan's own cache entry (normally empty) and displays no stale analysis. Switching back to scan A deterministically regenerates scan A's key and reuses its own cached answer. Organization or user change also changes the key. Caching is not disabled.

## 8. Same-domain scan-switch test

`frontend/tests/ai-cache-isolation.test.mjs` uses a `Map` to simulate the real cache with production `aiCacheKey()`:
- Scan A key ≠ Scan B key; `JSON.parse(key)[3]` equals the respective scan ID.
- A verified-live answer cached under scan A is `undefined` when read with scan B's key (fixture and unresolved variants both covered).
- Switching back to A returns A's answer, and B's answer remains separately retrievable.
- Missing scan ID key uses the `no-scan` sentinel and cannot read A's verified answer.
- Delimiter-like characters in user/org cannot produce colliding keys.

## 9. Cross-organization and cross-user tests

Tests assert distinct keys for differing `organizationId` and for differing `userId` with all other identity components fixed. Since all cache reads/writes go through the same helper, isolation applies to both `analysisCache` and `turnsCache`.

## 10. Fixture / unverified disclaimer tests

Tests assert the component still derives disclaimers from backend provenance (`verified === false`, `data_origin === 'unresolved'`, `is_offline_fixture`, `has_synthetic_display_data`) and retains the "Offline fixture or synthetic sample telemetry" and "Unverified evidence" messages. Neutral `AI model` fallback and evidence-focused quick questions are asserted unchanged, as are `X-Organization-Id`, `X-CSRF-Token`, `credentials: 'include'` and `scan_id` submission.

## 11. Frontend test results

Commands from `frontend/`:
```
node --test tests/ai-cache-isolation.test.mjs   -> exit 0 ; 15 tests, 15 pass, 0 fail
npm ci                                          -> exit 0
npm test                                        -> exit 0 ; 69 tests, 67 pass, 0 fail, 2 skipped
npm run lint                                    -> exit 0 (tsc --noEmit)
npm run build                                   -> exit 0
```
The 2 skips are the pre-existing live-proxy tests. Baseline before this fix was 54 tests (52 pass, 2 skipped); the increase is exactly the 15 new tests. No test was weakened or removed.

## 12. Lint/build results

`npm run lint` (TypeScript `tsc --noEmit`, TS 7.0.2) and `npm run build` (Vite 8) both exit 0 with no errors. Node v24.21.0 type-stripping executes the `.ts` helper directly in `node:test`, so no new test dependency was required.

## 13. Backend preservation evidence

No backend file was edited in this task (verified by diff-stat: `app.py` 54, `core/ai_analyst.py` 232, `core/schemas.py` 14, `persistence/ai_deps.py` 3, `persistence/deps.py` 10 lines changed — identical to the independently reviewed state). The API request body is unchanged: `scan_id: scanId || undefined` is still submitted (`DomainAiPanel.tsx:151`). Backend sanity suites rerun: `pytest tests/test_p3a001_provenance_security.py tests/test_pr3_targeted_grounding.py tests/test_ai_api.py tests/test_ai_limits.py -q` → **48 passed, exit 0**. Full backend suite was not rerun because the change is strictly frontend and touches no API contract, auth, quota, ledger, or data path.

## 14. Security and scope audit

- Only the frontend files listed in §3 changed; no migration, CP5, tenancy, RLS, Domain Discovery, workflow, or existing test file modified.
- No security assertion removed; original `ai-analyst-contract.test.mjs` untouched.
- No `dangerouslySetInnerHTML`/`innerHTML` in `DomainAiPanel.tsx` (0 matches).
- Local diff secret scan: 0 token patterns, 0 private-key headers, 0 API-key patterns, 0 credential-bearing DSNs. Nothing transmitted externally.
- Protected worktrees, PR #3, PR #5, and GitHub main untouched; no commit/push/PR/approval/merge, no Neon access, no real provider calls.

## 15. Remaining limitations

- The new tests are behavioral for the pure cache-identity/request-guard logic and source-level for React wiring; there is no runtime DOM rendering test. Adding one would require jsdom + React testing-library and lockfile changes; this was deliberately avoided as an unnecessary dependency addition for a narrow fix. Independent verification may add one if desired.
- Same-scan caching intentionally still reuses prior answers; correctness relies on the backend's scan-specific provenance (P3A-001), which remains independently verified.
- P3-002 (unvalidated model-generated evidence references) and FUP-QA-001 remain pre-existing documented limitations and were out of scope.

## 16. Recommended independent verification steps

1. Confirm `origin/main` is still `2d6ee4c…` and no backend/P3A-001 file changed.
2. Verify every `analysisCache`/`turnsCache` read/write uses `aiCacheKey()` including `scanId`, and that missing scan IDs use the isolated `no-scan` sentinel.
3. Reproduce same-domain scan switch (live A → fixture/unresolved B) and confirm no stale provenance/disclaimer; confirm switching back to A reuses A's own answer.
4. Verify in-flight responses and follow-ups from A cannot write cache or UI state after switching to B (sequence guard + abort).
5. Re-run `node --test tests/ai-cache-isolation.test.mjs`, `npm test`, `npm run lint`, `npm run build`, plus targeted backend suites.
6. Confirm org/user isolation, CSRF/org headers, disclaimer strings and no unsafe rendering.

---

**Confirmation:** no commit, push, PR, approval, merge, protected-workspace change, Neon write, P3-002 implementation, or modification to the independently accepted P3A-001 backend remediation occurred. The next step is independent verification and final PR #3 security acceptance; publication remains unauthorized.
