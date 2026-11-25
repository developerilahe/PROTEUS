# PR #3 P3A-001 Provenance Security Remediation — Implementation Report

**Date:** 2026-11-25
**Role:** owner-authorized local remediation (senior application-security / FastAPI / frontend / regression engineering)
**Mode:** local implementation only — no push, PR, approval, merge, Neon change, or publication
**Final decision:** **A — P3A-001 REMEDIATED; READY FOR INDEPENDENT RE-ACCEPTANCE**

## 1. Executive summary

P3A-001 (HIGH) is remediated. Previously, `explain_domain` derived `data_origin`, `is_offline_fixture`, synthetic flags and timestamps from a **client-supplied `finding`** and the frontend presented those values as trusted backend provenance; adversarial requests could forge `data_origin=live_telemetry`.

The remediation makes provenance an exclusively server-side derivation:
- A new optional `scan_id` on `AiExplainRequest` is a **lookup selector only**.
- When present, the backend reuses the already-authorized tenant context established by `get_ai_ledger`, resolves the scan through the existing `get_scan_context` authorization path (membership check + RLS org/user GUCs), loads the **persisted** finding from storage, discards the client `finding`, and derives provenance from persisted scan state via `trusted_provenance()`.
- When absent, the request is explicitly `verified=false`, `data_origin=unverified` — never live — and the grounding prompt instructs the model not to describe such evidence as confirmed live.
- The frontend sends the authorized `scan_id`, renders an explicit "Unverified evidence" disclaimer for unresolved/unverified/partial provenance, and no longer has any path to declare provenance itself.

All accepted AI grounding improvements, CP5 lifecycle controls, and Domain Discovery changes are preserved. No real AI provider was called; all tests use mocks or disposables.

## 2. Verified new main SHA

- Remote: `https://github.com/developerilahe/PROTEUS.git`
- Authenticated account: `hikmat-m` (Hikmat Mammadli)
- `git fetch origin main` → `origin/main = 2d6ee4c6fd448d777cdaecfccec8927250203143` (unchanged from the expected baseline; no additional commits).
- `git log d651203..origin/main` = PR #5 merge (`b7fed66`, `2d6ee4c`), adding the secured Domain Discovery implementation.
- GitHub state: PR #3 open @ `c122323…` (author `mmaykhan`); PR #5 closed/merged @ `b7fed66…`, merge commit `2d6ee4c…`.
- Affected base files verified byte-identical between `d651203` and `2d6ee4c`: `core/ai_analyst.py`, `core/schemas.py`, `frontend/package.json`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/types/proteus-api.ts`, `app.py`, `persistence/ai_usage.py`.

## 3. Original implementation baseline

- Branch: `fix/pr3-ai-grounding-targeted`, worktree `C:\Users\hm\AppData\Local\Temp\opencode\pr3-ai-grounding-targeted`, HEAD `d651203…`, uncommitted.
- Its 5 tracked modifications + 3 untracked source/test/report files were preserved **untouched**.
- Protected workspaces preserved: `C:\Users\hm\PROTEUS` @ `bc245cd…` (96 dirty entries), `C:\Users\hm\PROTEUS-clean` @ `d651203…` (one untracked PR4 report).
- Reports read: implementation report, independent acceptance report (decision F, with P3A-001 blocking), original PR #3 compatibility/security review, CP5 architecture docs.

## 4. New isolated branch/worktree

- Branch: `fix/pr3-ai-grounding-provenance-security`
- Worktree: `C:\Users\hm\AppData\Local\Temp\opencode\pr3-ai-grounding-provenance-security`
- Base SHA: `2d6ee4c6fd448d777cdaecfccec8927250203143`
- Created with `git worktree add -b fix/pr3-ai-grounding-provenance-security … origin/main`. Neither branch nor directory existed beforehand.
- Accepted targeted changes transferred explicitly file-by-file with SHA-256 verification (`C:\Users\hm\AppData\Local\Temp\opencode\pr3_transfer.py`), not by merging PR #3 or copying whole directories.

## 5. Complete changed-file inventory

| File | Why |
|---|---|
| `core/ai_analyst.py` | Added `trusted_provenance()` / `unverified_provenance()`; thread server-derived provenance through `_safe_finding_snapshot` → `_evidence_context`; prompt now covers unverified provenance. |
| `core/schemas.py` | `AiExplainRequest.scan_id` (additive, optional); `AiEvidenceContext.verified` (additive, default `False`). |
| `app.py` | `ai_explain_domain` performs authorized persisted-scan lookup and replaces client finding with the persisted finding; derives trusted provenance; no new endpoint. |
| `persistence/ai_deps.py` | Carries the authorized `tenant` context on the ledger so no extra eager DB/auth dependency is introduced. |
| `persistence/deps.py` | Added `load_authorized_scan()` wrapper over the existing `_load_scan_context` (same membership/RLS authorization as scan routes). |
| `frontend/src/components/DomainAiPanel.tsx` | New `scanId` selector prop; sends `scan_id`; unverified provenance disclaimer; keeps org/CSRF headers and all loading/error/quota states. |
| `frontend/src/components/workbench/DossierPane.tsx` | Passes `currentScanId` to `DomainAiPanel`. |
| `frontend/src/types/proteus-api.ts` | Additive `verified: boolean` on `AiEvidenceContextDto`. |
| `frontend/package.json` | Includes `ai-analyst-contract.test.mjs` in the test script (transferred change). |
| `tests/test_p3a001_provenance_security.py` | **NEW** — 18 adversarial/regression tests against real endpoint + production helpers with controlled mocks. |
| `tests/test_pr3_targeted_grounding.py` | Transferred 12 targeted grounding tests. |
| `frontend/tests/ai-analyst-contract.test.mjs` | Transferred contract test, extended with provenance/scan-selector assertions. |

`node_modules/` is an untracked local dependency installed by `npm ci`; not part of the change set. No migrations, schema, tenancy, quota, auth, rate-limit, or GitHub workflow files were changed.

## 6. P3A-001 root cause

`AiExplainRequest.finding` was a client-supplied dict. `app.py:ai_explain_domain` passed it directly to `explain_domain`, whose `_evidence_context` inferred `data_origin` from `status`/`facts.source`/`dns_status`. The frontend used that value for a trusted "offline fixture" disclaimer. No server-side scan lookup or ownership revalidation existed, so a forged `status="LIVE"` / `facts.source="live"` / synthetic=false payload produced `data_origin=live_telemetry` with `is_offline_fixture=false`.

## 7. Provenance trust-boundary design

- `core/schemas.py:495–502`: `AiExplainRequest.finding` remains for backward compatibility but is no longer authoritative when `scan_id` is supplied; `scan_id: UUID | None = None` is additive.
- `core/ai_analyst.py:152–196`: `trusted_provenance()` derives origin from `online_enrich` (persisted scan), scan status, persisted finding status, inspection completeness, and persisted synthetic markers. Fixture or `online_enrich=False` ⇒ `offline_fixture` even if the finding claims live; non-completed scan, unresolved/drift status, or failed inspection ⇒ `unresolved`; only a completed, online-enrich scan with supporting status/inspection yields `live_telemetry`. `observed_at` is preserved only for live origin. `unverified_provenance()` marks no-reference requests `verified=false`, `data_origin=unverified`, `observed_at=None`.
- `core/ai_analyst.py:261–270`: only a server-derived `trusted` dict may override `data_origin`, `is_offline_fixture`, `observed_at`, `has_synthetic_display_data`; `verified` is taken only from that dict. Otherwise `verified=False`.
- `app.py:1069–1145`: when `scan_id` is provided the endpoint resolves the scan, requires `status=="completed"`, loads persisted results, matches the domain against persisted `candidate.domain`/`ascii_form`, **replaces the client finding with `persisted.model_dump()`**, computes `inspection_ok`, and derives provenance. A missing/incomplete scan yields 409, missing finding 404, unreadable results 500.
- `persistence/ai_deps.py:26–30`: `ledger.tenant = tenant` passes the already-authorized `TenantContext` (auth, db, organization, membership) to the endpoint without adding eager dependencies. This was required because adding `Depends(get_current_session)`/`Depends(get_db_session)` made FastAPI resolve a DB session for every AI unit test, producing 8 `503 "Database is unavailable"` failures (`test_ai_api.py`, `test_ai_limits.py`) in the first full run — a harness incompatibility, fixed by reusing the existing authorized context instead of weakening those tests.

## 8. Trusted scan lookup and authorization

`persistence/deps.py:110–139` `load_authorized_scan()` → `_load_scan_context()`:
1. `set_user_context(db, auth.user.id)`;
2. load `Scan` by ID (404 if absent);
3. `_load_active_tenant()` verifies an **active membership** for that user in the scan's organization (404 "Organization not found" otherwise — uniform for unknown orgs and non-members);
4. `set_organization_context(db, scan.organization_id)` so subsequent `load_results` queries are RLS-scoped.

A client scan ID is therefore only a selector; it cannot supply provenance or cross-tenant evidence. Role authorization, CSRF, trusted-origin, org header validation, idempotency and accounting remain in `get_ai_ledger` and are executed before the handler. The DB work happens before provider I/O, preserving the CP5 "close auth transaction before provider" property.

## 9. Fixture / live / unresolved handling

| Condition | `data_origin` | `verified` |
|---|---|---|
| Authorized persisted scan, `FIXTURE` or `online_enrich=False` | `offline_fixture` | true |
| Authorized scan not completed, unresolved/drift status, or failed inspection | `unresolved` | true |
| Authorized completed online scan with supporting live status/inspection | `live_telemetry` | true |
| Other authorized status | `partial_or_unspecified` | true |
| No `scan_id` (standalone legacy request) | `unverified` | false |

Conflicting signals fail conservatively; `observed_at` is only present for live evidence.

## 10. API compatibility decisions

All response/request changes are additive: `scan_id` is optional; `verified` defaults to `False`; no existing field was removed or renamed. Standalone AI requests without `scan_id` keep working but are explicitly unverified — no silent promotion to live and no fabricated persisted scan. Two AI POST endpoints only (`/api/ai/explain-domain`, `/api/ai/assistant`); no new unmetered path.

## 11. Frontend changes

`DomainAiPanel` accepts `scanId`, includes it in the AI request body, and `DossierPane:645` passes `currentScanId`. Disclaimer logic: trusted fixture → existing fixture warning; unverified/unresolved/partial → **"Unverified evidence — provenance could not be confirmed from an authorized scan…"**; otherwise the generic dossier-verification note. Neutral `AI model` fallback, evidence-focused quick questions, `role="status" aria-live="polite"`, org/CSRF/credentials headers, cache/tenant guards and error/quota rendering are preserved. No `dangerouslySetInnerHTML` or client-declared `data_origin`.

## 12. Adversarial tests

`tests/test_p3a001_provenance_security.py` (18 tests) against real `ai_explain_domain` + production `trusted_provenance` with mocked provider/scan: forged live `data_origin`, forged fixture=false, forged synthetic flag, forged timestamp, unauthorized scan ID, cross-organization scan, missing scan reference, nonexistent scan, failed inspection, partial inspection, conflicting provenance, verified fixture with realistic live-looking data, verified live scan requiring trusted metadata, website prompt injection, quota behavior, correct frontend-facing disclaimer markers, and no cross-tenant evidence in prompts. All pass (16 in the provenance file; 48 total with grounding/AI suites).

## 13. CP5 regression results

- `ledger.admit()` still precedes provider; quota/idempotency/accounting errors still map to 409/429/503; provider attempts, failure finalization and model fallback untouched.
- `tests/test_ai_api.py`, `tests/test_ai_limits.py`, CP5 usage/quota/idempotency and tenancy/authorization suites all pass in the full run.
- No changes to migrations, `persistence/ai_usage.py`, quotas, rate limits, or `app.py` CP5 error mapping (other than the provenance lookup).

## 14. Domain Discovery regression results

PR #5 domain-discovery tests are included in the full backend suite; the full run passed with no Domain Discovery failures. No discovery code was modified.

## 15. Full backend results

Commands (from the remediation worktree, Neon env vars cleared, disposable PG16 on `127.0.0.1:55433`, `PYTHONDONTWRITEBYTECODE=1`, `-p no:cacheprovider`):

```
python cp54_backend_target.py
  -> BACKEND_TARGET={'version':'16.16 (Debian 16.16-1.pgdg13+1)','db':'proteus','user':'proteus_owner','alembic':'0009_cp54_idempotency'}
  -> BACKEND_TARGET_GATE=PASS
python -m py_compile app.py core/ai_analyst.py core/schemas.py persistence/deps.py persistence/ai_deps.py  -> exit 0
python -m pytest -p no:cacheprovider tests/test_p3a001_provenance_security.py tests/test_pr3_targeted_grounding.py tests/test_ai_api.py tests/test_ai_limits.py -q  -> 48 passed, exit 0
python -m pytest -p no:cacheprovider -q --tb=line  -> 898 passed, 2 skipped, 0 failed, 8 subtests, 2 warnings, exit 0
```

The first full-suite attempt (before the DB-dependency fix) produced 8 failures `503 "Database is unavailable"` in `test_ai_api.py`/`test_ai_limits.py`; root cause was the eagerly resolved `get_db_session`/`get_current_session` I had added. Fixed by carrying tenant context on the ledger; **no existing test was edited or weakened** to achieve the green run. FUP-QA-001 did not recur in the final run (intermittent baseline failure, documented, not suppressed). All AI tests used mocked providers; no live provider calls.

## 16. Frontend results

Run from `frontend/`:

```
npm ci     -> exit 0
npm test   -> exit 0; 54 tests, 52 pass, 0 fail, 2 skipped
npm run lint  -> exit 0
npm run build -> exit 0
```

The contract test (`ai-analyst-contract.test.mjs`) verifies scan-selector submission, absence of client-declared live provenance, unverified disclaimer, additive `verified` field, neutral model fallback and evidence-focused quick questions. It is a source-level contract test (pre-existing coverage limitation), not a runtime React render test.

## 17. P3-002 residual risk

Unchanged and out of scope. No deterministic evidence-reference validator was implemented; stronger grounding prompts do not eliminate unsupported model-generated references. Documented as MEDIUM/accepted; not claimed resolved.

## 18. FUP-QA-001 status

Known intermittent `test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes` failure; not observed in the final full run. Not suppressed, skipped, or modified.

## 19. Other limitations

- Standalone AI requests without `scan_id` remain unverified; trusted provenance requires the frontend to supply an authorized `scan_id` (now wired from `currentScanId`).
- Frontend contract test is source-based; no runtime React rendering test.
- No live-provider validation; all AI calls mocked.
- `node_modules/` is untracked local-only install output.
- No commit was created; the implementation worktree remains uncommitted and preserved.

## 20. Recommended independent acceptance criteria

1. Confirm `origin/main` is still `2d6ee4c…` and the new worktree base is exact.
2. Verify no client-controlled field can produce `data_origin=live_telemetry` with `verified=true`.
3. Verify unauthorized/cross-tenant/nonexistent `scan_id` returns 404/409/500 without provider or quota side effects.
4. Verify `verified=false` / `unverified` for no-`scan_id` requests and the corresponding frontend disclaimer.
5. Re-run targeted, adversarial, CP5, tenancy, Domain Discovery, full backend and frontend suites with Neon DSNs cleared.
6. Confirm CP5 lifecycle order (`admit()` before provider), two AI endpoints only, and no secret/out-of-scope changes.
7. Treat P3-002 and FUP-QA-001 as pre-existing documented limitations.

---

**Confirmation:** no push, PR, approval, merge, main modification, protected-workspace modification, Neon write, history rewrite, branch/worktree deletion, real-provider call, or P3-002 implementation occurred. Old targeted worktree and all prior audit/implementation reports remain untouched. Next step is independent re-acceptance; publication is not authorized.
