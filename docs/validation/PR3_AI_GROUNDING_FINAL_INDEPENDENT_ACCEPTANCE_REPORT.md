# PR #3 AI Grounding — Final Independent Security Acceptance Report

**Date:** 2026-11-25
**Reviewer role:** independent application-security / React-TypeScript / FastAPI / PostgreSQL-RLS / AI-security / quality reviewer
**Mode:** READ-ONLY FINAL ACCEPTANCE — no production edits, commits, pushes, PRs, approvals, merges, or Neon writes
**Final decision:** **A — FINAL INDEPENDENT ACCEPTANCE PASSED; READY FOR PUBLICATION AUTHORIZATION**

## 1. Executive decision

All mandatory acceptance criteria are independently verified. P3A-001 (backend provenance forgery) remains fixed; P3A-002 (cross-scan AI cache contamination) is independently verified as fixed, including **runtime React browser testing** of all 18 required adversarial scenarios using the real `DomainAiPanel` component in an isolated audit harness. Cache identity consistently includes user, organization, domain and scan identity; in-flight responses and follow-ups cannot contaminate another scan's UI, cache, loading or error state. CP5 accounting/quota/idempotency/tenancy/RLS, API compatibility, prompt-injection defenses and both AI endpoints are unchanged. No new CRITICAL or HIGH defect was found. P3-002 and FUP-QA-001 remain accurately documented pre-existing limitations and do not block acceptance.

## 2. Exact GitHub main SHA and implementation baseline

- Remote: `https://github.com/developerilahe/PROTEUS.git`; account `hikmat-m`.
- `git fetch origin main` → `origin/main = 2d6ee4c6fd448d777cdaecfccec8927250203143` — **unchanged**; no material advance, no new commits to assess.
- Implementation branch/worktree: `fix/pr3-ai-grounding-provenance-security` @ `C:\Users\hm\AppData\Local\Temp\opencode\pr3-ai-grounding-provenance-security`, HEAD `2d6ee4c…`, uncommitted.
- Previous targeted implementation `fix/pr3-ai-grounding-targeted` @ `d651203…` unchanged; protected `C:\Users\hm\PROTEUS` @ `bc245cd…` with 96 dirty entries untouched; `C:\Users\hm\PROTEUS-clean` @ `d651203…` with one untracked PR4 report untouched.
- PR #3 open @ `c122323…` (author `mmaykhan`); PR #5 closed/merged (`merged_at 2026-11-24T19:15:09Z`, merge commit `2d6ee4c…`). No staged changes.

## 3. Complete change inventory

Tracked modifications (9): `app.py`, `core/ai_analyst.py`, `core/schemas.py`, `frontend/package.json`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/src/types/proteus-api.ts`, `persistence/ai_deps.py`, `persistence/deps.py`.
Untracked: `docs/validation/PR3_P3A001_PROVENANCE_SECURITY_REMEDIATION_REPORT.md`, `docs/validation/PR3_P3A002_FRONTEND_CACHE_ISOLATION_REMEDIATION_REPORT.md`, `frontend/src/lib/ai-cache.ts`, `frontend/tests/ai-analyst-contract.test.mjs`, `frontend/tests/ai-cache-isolation.test.mjs`, `tests/test_p3a001_provenance_security.py`, `tests/test_pr3_targeted_grounding.py`; local-only `node_modules/` (workspace-hoisted dependency install).
No migration, CP5 quota/idempotency/usage, tenancy/RLS, Domain Discovery, auth, rate-limit, GitHub workflow, existing test, or PR #3 source-branch change. Additive API changes only: `AiExplainRequest.scan_id`, `AiEvidenceContext.verified`, `AiEvidenceContextDto.verified`. All untracked files inspected.

## 4. Source reports inspected

`PR3_AI_ANALYST_CP5_COMPATIBILITY_AND_SECURITY_REVIEW.md`, `PR3_TARGETED_AI_GROUNDING_IMPLEMENTATION_REPORT.md`, `PR3_TARGETED_AI_GROUNDING_INDEPENDENT_ACCEPTANCE_REPORT.md`, `PR3_P3A001_PROVENANCE_SECURITY_REMEDIATION_REPORT.md`, `PR3_P3A001_INDEPENDENT_REACCEPTANCE_REPORT.md`, `PR3_P3A002_FRONTEND_CACHE_ISOLATION_REMEDIATION_REPORT.md`. Each was treated as a claim and reproduced; none was modified. CP3/CP4/CP5 architecture and `migrations/versions/0005_persistent_intelligence.py`, `0006_ai_usage_quotas_rate_limits.py` were inspected directly.

## 5. P3A-001 regression assessment — remains fixed

Production trace: `core/schemas.py:495–502` (`scan_id` selector) → `app.py:1078–1117` → `persistence/deps.py:110–139` `load_authorized_scan`/`_load_scan_context` (user GUC, scan lookup, active-membership verification against the scan's organization, org GUC) → `persistence_service.load_results` → persisted finding replaces `req.finding` (`app.py:1100`) → `trusted_provenance()` (`core/ai_analyst.py:152–185`) → `_evidence_context` trusted override (`core/ai_analyst.py:261–270`) → `AiEvidenceContext.verified` → frontend. `get_ai_ledger` attaches the authorized tenant (`persistence/ai_deps.py:23–32`). RLS: `0005_persistent_intelligence.py:355–367` ENABLE/FORCE, `:371–390` scan policy, `:428–442` tenant result policies.

Independent audit script `cp5-audit-reports/reaccept_adversarial.py` (production handlers + mocks) rerun: **17/17 PASS, exit 0** — forged live origin/fixture flag/synthetic flag/timestamp, fixture with realistic data, cross-org/cross-scan/nonexistent IDs (404, zero ledger/provider calls), missing scan (unverified + prompt warning), failed/partial scans, conflicting/malformed provenance, website injection, client-vs-persisted finding conflict, malformed provider response, P3-002 fabricated reference, real membership-helper denial and real `get_ai_ledger` tenant attachment. P3A-002 frontend changes did not touch any P3A-001 backend file (diff-stat unchanged).

## 6. P3A-002 root cause and remediation verification

Original defect: module-level `analysisCache`/`turnsCache` keyed `user:organization:domain`, no scan identity, no invalidation on scan switch; disclaimers derived from cached `evidence_context`.

Current production code verified:
- `frontend/src/lib/ai-cache.ts:19–26`: `aiCacheKey()` = `JSON.stringify([userId, organizationId, domain, scanId || 'no-scan'])` — structured, collision-resistant, includes all four identity components; sentinel isolates no-scan (always backend-unverified) answers.
- `DomainAiPanel.tsx:70–75` builds one `cacheKey`; both caches read (`:105–106`) and write (`:174–186`) with that key; `ProteusWorkbench.tsx:220,384` → `DossierPane.tsx:645` passes the active `currentScanId`, and the request body sends the same `scanId` (`:151`).
- `DomainAiPanel.tsx:84–85,96–103` request sequence + abort on identity change; `:116–119` per-request `isStillCurrent()`; boundaries at `:156` (post-response), `:182` (input reset), `:190` (error), `:200` (loading).

## 7. Cache identity analysis

Every cache read/write uses the complete identity; analysis and follow-up caches share identity and cannot collide across scans. User/org isolation preserved. Domain is used verbatim from `finding.domain` consistently for key and request body. Missing scan IDs use the `no-scan` sentinel and cannot read verified scan-specific entries. Switching scans regenerates a different key and resets visible state; switching back to the same scan deterministically reuses that scan's own entry. Runtime tests FE-01–FE-07 confirmed all of these.

## 8. Asynchronous race analysis

Sequence guard (`isCurrentRequest`) is checked together with `activeDomainRef` at every asynchronous boundary, so identity changes invalidate older requests even if the domain string matches again (rapid A→B→A). `AbortController` is an additional cancellation, not the sole guard. Runtime tests FE-08–FE-14 confirmed no stale analysis, disclaimer, loading, error, cache write, follow-up append, or cross-org/cross-user contamination.

## 9. Runtime React testing assessment

Existing project tests are Node-based with no DOM library. Without changing `package.json` or installing project dependencies, an isolated audit harness was created at `cp5-audit-reports/react-harness`: byte-identical **copy** of `frontend/src` (SHA-256 verified for `DomainAiPanel.tsx`), a junction to the existing workspace `node_modules`, stub modules only for `useAuth`, `useOrganizations` and `readCsrfToken`, and a mocked `window.fetch` with deferred responses. Vite served the harness on `127.0.0.1:5199`; Firefox WebDriver BiDi drove the **real** component. This is genuine runtime React behavior testing of the component, with context providers stubbed (not production auth/API services). No implementation file was modified.

## 10. Adversarial frontend results (runtime, real component)

| ID | Scenario | Method | Result |
|---|---|---|---|
| FE-01 | Same user/org/domain, scan A vs B | runtime cache read | PASS — separate identities; no live answer on B |
| FE-02 | Live A → fixture B | runtime render + response | PASS — fixture disclaimer; no A leak |
| FE-03 | Live A → unresolved B | runtime response with `data_origin=unresolved` | PASS — unverified disclaimer |
| FE-04 | A → B → A | runtime switch-back | PASS — only A's answer reused |
| FE-05 | Same scan, different org | runtime `setContext` | PASS — isolated |
| FE-06 | Same scan, different user | runtime `setContext` | PASS — isolated |
| FE-07 | Missing scan ID | source + helper behavior | PASS — `no-scan` sentinel; cannot inherit verified answer |
| FE-08 | A resolves after switch to B | deferred response | PASS — no stale UI/update |
| FE-09 | A follow-up resolves after switch | deferred follow-up | PASS — no stale conversation |
| FE-10 | A rejects after switch | network rejection | PASS — no stale error |
| FE-11 | A abort after switch | AbortError | PASS — no stale loading/error |
| FE-12 | Rapid A→B→A | deferred response | PASS — stale response rejected |
| FE-13 | Org change while pending | runtime `setContext` | PASS — no cross-org contamination; new request header `org-2` |
| FE-14 | User change while pending | runtime `setContext` | PASS — no cross-user contamination |
| FE-15 | Cached fixture disclaimer | runtime render | PASS — fixture text visible |
| FE-16 | Cached unverified disclaimer | runtime render | PASS — unverified text visible |
| FE-17 | Missing provenance | runtime response with `{}` | PASS — generic disclaimer, no verified-live claim |
| FE-18 | Multiple follow-ups | two deferred Q&A turns | PASS — ordering and history preserved |

Runtime request inspection also confirmed `X-Organization-Id: org-1`, `X-CSRF-Token`, `credentials: include`, URL `/api/ai/explain-domain`, and `scan_id` matching the rendered scan on every request. All 18 scenarios were runtime-verified except FE-07, which was verified by production helper behavior plus source-level cache-key inspection.

## 11. Backend / CP5 regression results

Commands (implementation worktree; Neon env vars cleared; disposable PG16 `127.0.0.1:55433`; `PYTHONDONTWRITEBYTECODE=1`, `-p no:cacheprovider`):
```
python cp54_backend_target.py
  -> {'version':'16.16 (Debian 16.16-1.pgdg13+1)','db':'proteus','user':'proteus_owner','alembic':'0009_cp54_idempotency'} ; GATE=PASS ; exit 0
python cp5-audit-reports/reaccept_adversarial.py                     -> 17/17 ; exit 0
pytest tests/test_p3a001_provenance_security.py tests/test_pr3_targeted_grounding.py tests/test_ai_api.py tests/test_ai_limits.py -q  -> 48 passed ; exit 0
pytest -q --tb=line                                                  -> 898 passed, 2 skipped, 0 failed, 8 subtests, 2 warnings ; exit 0 (197.24s)
```
Both AI POST endpoints unchanged; `ledger.admit() → reservation/quota → provider → finalize`, auth/membership/scan authorization/CSRF, idempotency/quota/accounting, rate limits, timeouts, model fallback and response validation intact. Full backend suite was rerun fresh in this review (not merely cited). FUP-QA-001 did not recur; remains documented.

## 12. Frontend test / lint / build results

A transient failure occurred because the audit harness's detached Vite process held a native `rolldown` binding, so the first `npm ci` failed with `EPERM (-4048)` and the subsequent test/lint/build runs failed with missing binaries. Root cause was identified (detached harness PID 22056), the harness process was terminated, and validation was rerun cleanly:
```
npm ci            -> exit 0
node --test tests/ai-cache-isolation.test.mjs -> exit 0 ; 15 tests, 15 pass, 0 fail
npm test          -> exit 0 ; 69 tests, 67 pass, 0 fail, 2 skipped
npm run lint      -> exit 0 (tsc --noEmit)
npm run build     -> exit 0
```
No implementation source was changed to resolve the environmental issue. The 2 skips are pre-existing live-proxy tests; no security test skipped.

## 13. P3-002 residual-risk assessment

Unresolved and accurately documented. The adversarial script again confirmed a mocked fabricated evidence reference (`93.184.215.14`) is returned unchanged. The new cache does not grant unsupported model references additional authority: cached responses are still backend-produced, and the frontend never independently labels them verified live (FE-17). No validator was implemented.

## 14. Test-integrity findings

Adversarial backend tests exercise real handlers/helpers with mocked provider/DB; frontend runtime harness exercises the real component with mocked context/fetch. Cache-isolation tests are behavioral for `aiCacheKey`/`isCurrentRequest` and source-level for React wiring — the runtime harness closes that gap. No skipped negative case, no weakened assertion, no global-state contamination between scenarios (page reloaded between race groups). No live-provider validation was performed or claimed.

## 15. Scope / secret audit

Diff-stat confirms backend/P3A-001 files unchanged by the P3A-002 work. Local scan of the full diff: 0 token/key patterns, 0 private-key headers, 0 credential-bearing DSNs. No unsafe HTML rendering (`dangerouslySetInnerHTML`/`innerHTML`: 0 matches). No unnecessary dependency added; `package.json` change only adds a test file to the script. Protected worktrees, PR #3/#5, GitHub main and Neon untouched; no commit/push/PR/approval/merge/history rewrite.

## 16. Findings register

| ID | Severity | Status | New? | Blocking? |
|---|---|---|---|---|
| P3A-001 | HIGH | fixed and regression-verified (17/17) | no | No |
| P3A-002 | HIGH | fixed and runtime-verified (18/18 scenarios) | no | No |
| P3-002 | MEDIUM | unsupported model evidence references; documented | no | No (accepted) |
| FUP-QA-001 | LOW/MED | intermittent browser-cleanup failure; not reproduced | no | No |
| Harness/npm EPERM | LOW | environmental; resolved, no source change | yes (audit-only) | No |
| Live-provider validation | LOW | not performed; mocks only | no | No |

## 17. Acceptance criteria matrix

| # | Criterion | Result |
|---|---|---|
| 1 | P3A-001 remains fixed | PASS |
| 2 | P3A-002 independently verified fixed | PASS |
| 3 | Cache identities include scan identity consistently | PASS |
| 4 | Both caches isolated across scans | PASS |
| 5 | In-flight responses cannot contaminate other scan | PASS |
| 6 | In-flight follow-ups cannot contaminate other scan | PASS |
| 7 | User/org cache isolation intact | PASS |
| 8 | Fixture/unverified disclaimers accurate | PASS |
| 9 | Requests carry correct authorized scan ID | PASS |
| 10 | CP5 accounting/quota/idempotency intact | PASS |
| 11 | Tenant authorization and RLS intact | PASS |
| 12 | API contracts compatible | PASS |
| 13 | Prompt-injection protections intact | PASS |
| 14 | No new CRITICAL/HIGH defect | PASS |
| 15 | No unexplained blocking regression | PASS |
| 16 | P3-002 accurately documented | PASS |
| 17 | FUP-QA-001 accurately documented | PASS |
| 18 | All implementation changes accounted for | PASS |
| 19 | Baseline suitable for acceptance | PASS |
| 20 | Runtime React coverage evaluated | PASS (runtime harness executed) |

## 18. Remaining limitations

P3-002; FUP-QA-001; harness stubs context providers (real component/cache/fetch-boundary logic, not full app integration); two live-proxy frontend skips; no live-provider validation; audit harness and its Vite process were created only in the isolated audit workspace.

## 19. Recommended next owner-authorized action

**A — FINAL INDEPENDENT ACCEPTANCE PASSED; READY FOR PUBLICATION AUTHORIZATION.** Next owner-authorized task: local commit finalization and creation of a dedicated replacement PR for the targeted AI grounding improvements (not a merge of PR #3 as-is). No publication action was taken in this review.

---

**Confirmation:** implementation worktree, protected workspaces, PR #3, PR #5, GitHub main, all prior reports and Neon remained unchanged; no production edit, commit, push, PR, approval, merge, reset, stash, clean, rebase, history rewrite, or real-provider call occurred. Audit harness and all temporary artifacts are outside protected worktrees.
