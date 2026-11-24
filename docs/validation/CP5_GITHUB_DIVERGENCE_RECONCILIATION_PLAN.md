# PROTEUS — CP5 GitHub Divergence and Frontend Reconciliation Plan

**Date:** 2026-11-24
**Mode:** READ-ONLY GIT ANALYSIS — no merge, rebase, cherry-pick, commit, push, reset, stash, or working-tree modification (this report excepted)
**Final decision:** **B — RECONCILIATION REQUIRES OWNER PRODUCT DECISIONS**

## 1. Local and remote Git state

| Item | Verified value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Remote `origin` | `https://github.com/developerilahe/PROTEUS.git` (fetch + push) |
| Local `main` HEAD | `bc245cd06d1a372671845616279dc95bcb2e400f` |
| `origin/main` | `c51b08053b19d630321ad1238d2f2359d26c79f4` |
| Common ancestor (`git merge-base main origin/main`) | `bc245cd…` — local HEAD is the ancestor; local has **0** commits beyond it |
| Divergence | `git log --left-right main...origin/main` shows only 6 `>` (remote-only) commits |
| Fast-forwardable | Yes — but would overwrite/conflict with local uncommitted work |
| Working tree | 95 porcelain entries: 20 modified tracked files + untracked CP5 implementation/docs/migrations/tests |
| Staged | None |
| Other branches | `feature/integration-dashboard` (ahead 1), `feature/website-inspection` — out of scope, untouched |

## 2. Common ancestor

The common ancestor is the current local HEAD `bc245cd`. Therefore local HEAD versions of all files equal the ancestor; only three versions need comparison for overlapping files: ancestor/HEAD, local working tree, and `origin/main`.

## 3. Six remote-only commits

| SHA | Author / date | Message | Net functional change |
|---|---|---|---|
| `d6201aa` | RinAliyeva / 2026-11-23 | `feat: improve Azerbaijani domain detection and regional phishing lures` | `core/lures.py`, `core/normalize.py`, `core/permutations.py`, new `tests/test_regional_discovery.py` (+216/-7) |
| `7a39acf` | Nazrin Aliyeva / 2026-11-23 | `Merge pull request #2 from developerilahe/fix/az-domain-detection` | Merge of the same change; no additional net file delta |
| `d668cf2` | developerilahe / 2026-11-24 | `chore: clean up lexicon and configure environment` | Large UI/documentation/font/favicon/environment-template change; also **reverts** the Azerbaijani lexicon changes (`core/*` shown as modified) |
| `6086262` | developerilahe / 2026-11-24 | `refactor: streamline UI text and improve interaction logic` | Cosmetic AI-panel colors, shortened welcome text, UI text/CSS refactor; renames `requirements.txt` → `deploy/requirements.txt` (R100, identical content) |
| `a23e55c` | developerilahe / 2026-11-24 | `refactor(frontend): improve dashboard domain synchronization` | 3D/world-map workbench, `globeScene.ts`, favicon replacement, CSS |
| `c51b080` | developerilahe / 2026-11-24 | `feat: enhance homepage UI and landing sections` | Homepage/scroll-driven UI, new components (`DomainPulseStream`, `ScrollDepthStage`, `RiskTrendChart`), `recharts` dependency, expanded frontend test script, `static/*` changes |

**Net backend effect:** `git diff --stat HEAD..origin/main -- core/` is empty — the `d6201aa`/`7a39acf` lexicon changes were cancelled by `d668cf2`. The only net backend/test addition is `tests/test_regional_discovery.py` (103 lines). No remote change touches `app.py`, `db/`, `migrations/`, or AI endpoint handlers.

## 4. All affected remote files

59 net files: `.env.example` (added), `README.md`, `bun.lock`, `requirements.txt` → `deploy/requirements.txt`, favicons (`favicon.ico`, `dist/favicon.ico`, `public/favicon.ico`), `docs/DEMO_AND_TESTING_RUNBOOK.md`, `metadata.json`, root `package.json`/`package-lock.json`, `frontend/package.json`/`frontend/package-lock.json`, `frontend/index.html`/`README.md`, multiple `frontend/src/app`, `frontend/src/components` (including the two overlapping AI components), `frontend/src/proteus/*` CSS/JS/TS, `frontend/src/styles/*`, `frontend/tests/*` (incl. new `api-reliability.test.mjs`, `briefing-3d.test.mjs`), `static/app.js`, `static/index.html`, `static/styles.css`, and `tests/test_regional_discovery.py`.

## 5. Exact overlapping changes

### `frontend/src/components/DomainAiPanel.tsx`
- **Remote vs ancestor/HEAD:** only three `<stop stopColor=...>` values in `GeminiBrandMark` (紫色 `#8b90ff/#4246ce/#3fd1cb` → blue `#7dd3fc/#38bdf8/#0284c7`). No logic, API, or type changes.
- **Local working tree vs HEAD:** adds `readCsrfToken`, `useAuth`, `useOrganizations` imports; derives `cacheKey` from `user.id + organizationId + finding.domain`; scopes analysis/turn caches per user+org+domain; sends `X-Organization-Id` and `X-CSRF-Token` headers with `credentials: 'include'`; blocks requests without user/org; discards stale responses when the scope key changes; updates `useCallback` deps.
- **Working tree vs remote:** local logic added on top of remote's ancestor colors; no textual collision except the three gradient lines. **Semantic conflict: none.**

### `frontend/src/components/FloatingAiAssistant.tsx`
- **Remote vs ancestor/HEAD:** three gradient `<stop>` colors (`#a5a9ff/#5559e0/#3fd1cb` → `#e0f2fe/#38bdf8/#0284c7`) and one shortened welcome sentence.
- **Local working tree vs HEAD:** same auth/org/CSRF pattern as above with `scopeKey` and `scopeRef`; clears messages/input/error/loading/model label on scope change; guards requests; discards stale responses; updates deps.
- **Working tree vs remote:** no textual collision — local did not touch the gradient or welcome text. **Semantic conflict: none.**

### Non-component collisions
1. **`requirements.txt`**: remote renames it to `deploy/requirements.txt` unchanged; local working tree adds `python-dotenv>=1.0` to the root file. Textual/rename conflict — must carry the dependency into `deploy/requirements.txt` and decide whether the root file remains. Remote `README.md` and `docs/DEMO_AND_TESTING_RUNBOOK.md` still reference `requirements.txt`, so the rename is internally inconsistent upstream.
2. **`.env.example`**: remote adds a root file with 13 empty keys (`PROTEUS_AI_MODEL`, `PROTEUS_AI_FALLBACK_MODEL`, `PROTEUS_DB_*`, etc.); local untracked `.env.example` is a richer template with comments plus a placeholder DSN (`USERNAME:PASSWORD@HOSTNAME`) and `PROTEUS_DB_SSLMODE=verify-full`. A merge would fail with "untracked working tree file would be overwritten". **Data-loss risk if overwritten**; requires explicit template decision.
3. **`frontend/package.json`**: remote adds `recharts ^3.11.1`, `@types/geojson`, `@types/topojson-specification`, and extends the test script with `api-reliability.test.mjs` + `briefing-3d.test.mjs`. Local has no change here; safe to retain.

## 6. Functional compatibility assessment

- **Local CP5 implementation vs remote AI components:** compatible. Local imports (`readCsrfToken` from `../api/auth.ts`, `useAuth`, `useOrganizations`) all exist at HEAD and are untouched remotely. Both providers expose the required values. Local adds only tenant/CSRF/header/scope logic; remote adds only cosmetic branding/text.
- **Backend/API contracts:** unchanged by remote. Local frontend already sends `X-Organization-Id`, `X-CSRF-Token`, `credentials:'include'` — matching backend CP4/CP5.3 requirements. No new API call shapes introduced remotely in these components.
- **CP5.1–CP5.4:** remote changes do not touch migrations, `db/`, `persistence/`, or AI handlers. Local DB/migration work is orthogonal.
- **Frontend product:** remote adds a substantial homepage/3D workbench redesign and a new charting dependency. This is a product-level change unrelated to CP5; including it is a owner decision, not a technical necessity for CP5 reconciliation.
- **Authentication/authorization:** remote's new `api-reliability.test.mjs` asserts CSRF cookie handling and org headers for existing client functions; no remote change weakens auth. `DossierPane.tsx` continues to embed `DomainAiPanel`, so local tenant-scoped AI behavior is preserved.
- **Security scan of net remote diff:** no tokens, passwords, API keys, or private keys. Regex hits in `RiskTrendChart.tsx`/`workbench.css` were false positives from the substring `sk-` in class/CSS names (e.g. `risk-...`), not credentials.

## 7. Security findings

- No exposed credentials on either side; earlier candidate scan of local changes was clean.
- Local changes **improve** frontend security posture (explicit org header, CSRF header, cookie credentials, tenant-scoped caches, stale-response discard). Retain them.
- Remote changes do not introduce unsafe fetch patterns, org-context bypass, or idempotency regressions; they are cosmetic/visual plus new tests.
- Risk is procedural: untracked `.env.example` collision and requirements rename could silently drop local work if a merge is forced without review. No destructive action should be taken.

## 8. Recommended integration strategy — **Option C**

Use a **separate worktree or temporary clone** to construct and validate the integration commit without disturbing the original dirty working tree:

1. Create an isolated worktree at the common ancestor `bc245cd` (new directory; do not move the session into it without owner direction).
2. Copy/apply the reviewed local changes (20 modified tracked files + reviewed untracked CP5 source/docs/migrations/tests) into that worktree, or create a patch from the original tree (`git diff` + explicit untracked file copy) and apply it there.
3. In the isolated worktree, resolve the exact collisions in §9, then merge `origin/main` (no force, no rebase, no history rewrite).
4. Run full backend + frontend validation there (§11). Review the staged diff and secret scan.
5. Only after owner approval, commit in the isolated worktree and push from `main` via a controlled, separately authorized operation; the original working tree remains a rollback copy.

Why C: preserves every local change and all six remote commits, makes conflicts reviewable, allows rollback without data loss, and supports full validation. Option A risks staging the dirty tree before resolving the untracked-file collision; B mixes integration work into the original tree; D would drop unrelated remote product commits and is not lossless.

## 9. Proposed conflict resolutions (exact)

| File | Remote to retain | Local to retain | Manual integration needed |
|---|---|---|---|
| `DomainAiPanel.tsx` | Blue gradient stops (`#7dd3fc`, `#38bdf8`, `#0284c7`) | All auth/org/CSRF/cache/scope logic and imports | Apply local hunks onto the remote file; do not revert gradient lines |
| `FloatingAiAssistant.tsx` | Blue gradient stops (`#e0f2fe`, `#38bdf8`, `#0284c7`) and shortened welcome text | All auth/org/CSRF/scope logic and imports | Apply local hunks onto the remote file; keep remote text/branding |
| `requirements.txt` → `deploy/requirements.txt` | Rename/layout | `python-dotenv>=1.0` dependency | Add the dependency to `deploy/requirements.txt`; decide root-file removal; update README/runbook install paths if the root file is removed |
| `.env.example` | 13 remote keys | Rich local template/comments and placeholder DSN | Merge into one canonical template containing the union of keys; no real values; owner chooses which structure is authoritative |
| `frontend/package.json` / lockfiles | `recharts`, type packages, extended test script | none | Accept remote versions; run `npm ci` in isolated worktree to verify lockfile consistency |
| `frontend/src/components/workbench/DossierPane.tsx` | `RiskTrendChart` import, pointer-rect refactor, text change | none | Accept remote; verify `DomainAiPanel` still mounts with local tenant behavior |
| `core/*` | Net no change | Local `core/ai_analyst.py`, `ai_config.py`, `ai_provider.py`, `ai_quota_config.py` | No action; keep local and remote test `test_regional_discovery.py` |

**Unresolved design decisions (owner):** canonical `.env.example`; whether to adopt the full remote homepage/3D redesign now; whether to keep a root `requirements.txt` shim for the remote docs' `pip install -r requirements.txt`.

## 10. Validation plan (run only after integration in isolated worktree)

- Frontend: `npm ci`, `npm run lint` (`tsc --noEmit`), `npm run build`, `npm test` (must include the two new remote test files).
- Backend syntax/import: `python -m compileall` on changed Python modules; import smoke for `app`, `core.ai_analyst`, `persistence.ai_usage`, `persistence.ai_deps`.
- Disposable PG16 tests (env pointing to `127.0.0.1:55433` only): `pytest tests/test_cp51_database_foundation.py tests/test_cp52_ai_usage.py tests/test_cp52_remediation.py tests/test_cp53_quotas.py tests/test_cp54_idempotency.py tests/test_ai_api.py tests/test_ai_limits.py tests/test_regional_discovery.py -q`.
- Migration chain inspection (read-only): verify revisions `0006`–`0009`, `down_revision` links, and file hashes; **no Alembic upgrade/downgrade** in this analysis or against persistent DBs.
- Secret scan of the integrated tree and staged diff; confirm no `.env`, dumps, keys, or credential values.
- `git diff --check`, `git status`, and review of final commit scope before any push. No Neon writes at any point.

## 11. Risks

- Large remote UI delta (~16.5k insertions) may be unwanted product scope; owner decision required.
- New `recharts` dependency requires lockfile-consistent install; CI must run frontend tests.
- Untracked-file collision on `.env.example` can destroy local template content if merged blindly.
- Requirements rename can break documented install commands; needs explicit resolution.
- No security defect identified that blocks reconciliation technically; risk is procedural/product.

## 12. Required owner authorization

1. Approve Option C (isolated worktree/clone integration) and the exact conflict resolutions in §9.
2. Decide canonical `.env.example` content and dependency-file layout.
3. Decide whether the remote homepage/3D redesign and `recharts` are in scope for this commit.
4. Separately authorize the resulting integration commit and push after validation evidence is reviewed.

---

**Confirmation:** No merge/rebase/cherry-pick/commit/push/reset/stash, no application or database modification, and no Neon writes were performed. This report is the only working-tree change.
