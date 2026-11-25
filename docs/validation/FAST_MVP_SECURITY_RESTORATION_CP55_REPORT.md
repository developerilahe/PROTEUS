# FAST MVP Security Restoration and CP5.5 Integration Report

**Date:** 2026-11-25

## 1. Initial main SHA

`5db2a1e7f661ad4f591759bf40158606db7825b0` — remote and clean local clone. Original protected worktree left untouched.

## 2. Refactor changes inspected

The refactor `refactor: remove provenance tracking and unused code` removed the accepted AI provenance/grounding implementation, browser cleanup helpers, CP5.5 test dependencies, shared rate-limit wiring, and frontend provenance fields. It also added legitimate frontend redesign assets/scripts. No blind revert was performed.

## 3. Security-critical behavior restored

- AI server-authoritative provenance: `scan_id` lookup via `load_authorized_scan`, organization membership/RLS, persisted finding replacement, unverified fallback, no client-forged live evidence (`app.py`, `core/ai_analyst.py`, `core/schemas.py`, `persistence/ai_deps.py`, `persistence/deps.py`).
- Grounding rules, fixture/unverified evidence disclaimers, scan-aware AI cache, and neutral model fallback in frontend (`DomainAiPanel.tsx`, `DossierPane.tsx`, `proteus-api.ts`, `ai-cache.ts`).
- Browser lifecycle cleanup: bounded, PID-scoped Chromium reaping on Linux; no `--no-sandbox`; sandbox still enabled (`core/inspection/browser.py`).
- Security tests restored: `tests/test_p3a001_provenance_security.py`, `tests/test_pr3_targeted_grounding.py`, `tests/test_meta_refresh_evidence_fallback.py`, `tests/test_inspection_remediation_lifecycle.py`.

## 4. Legitimate simplifications preserved

Frontend 3D/landing redesign, new scripts and styles from the refactor were kept. Only the AI provenance fields and the missing `sharp` dev dependency were added to the frontend config.

## 5. CP5.5 components integrated

- PostgreSQL fixed-window shared counters via `consume_rate_limit`; HMAC-hashed keys; fail-closed missing secret/invalid window (`core/ratelimit.py`).
- Auth, tenancy, scan and URL-risk endpoint limiting (`auth/rate_limit.py`, `auth/routes.py`, `tenancy/rate_limit.py`, `tenancy/routes.py`, `app.py`).
- AI explain/assistant shared limiting with `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Window`, `Retry-After`; denied requests never reach the provider (`app.py`, `tests/test_ai_rate_limit.py`).
- Bounded cleanup entry point `python -m persistence.rate_limit_maintenance --batch 100` using existing `proteus_maint` definer (`persistence/rate_limit_maintenance.py`).
- Dependencies restored: `httpx2`, `pytest-asyncio`; `PROTEUS_RATE_LIMIT_SECRET` documented.

## 6. Remaining CP5.5 requirements

None identified for the approved current scope. Optional operational scheduling of the cleanup command remains a deployment concern.

## 7. Files changed

Backend: `.env.example`, `app.py`, `auth/rate_limit.py`, `auth/routes.py`, `core/ai_analyst.py`, `core/inspection/browser.py`, `core/ratelimit.py`, `core/schemas.py`, `deploy/requirements.txt`, `persistence/ai_deps.py`, `persistence/deps.py`, `persistence/rate_limit_maintenance.py`.
Frontend: `frontend/package.json`, `frontend/package-lock.json`, `DomainAiPanel.tsx`, `DossierPane.tsx`, `proteus-api.ts`, `ai-cache.ts`, two AI contract tests.
Tests: restored/adapted authentication, tenancy, URL-risk, provenance, grounding, browser cleanup, shared rate limit and AI rate limit suites.

## 8. Tests executed and results

- Focused provenance/rate/AI: **40 passed**.
- Full backend (Python 3.14 + disposable PG16): **910 passed, 2 skipped, 1 failed** — only the known Windows-local FUP-QA-001 browser-cleanup flake; Linux CI-equivalent repetition of that test **10 passed / 0 failed**.
- Alembic: head `0009_cp54_idempotency`, exit 0.
- Frontend: `npm ci` 0, `npm test` **67 passed / 2 skipped**, `npm run lint` 0, `npm run build` 0.

## 9. Commits created

`998c55bb0e80282117454579019aeaf5dcd76b17` — `feat: restore AI security and integrate CP5.5 shared rate limiting` (30 files).

## 10. Final local main SHA

Implementation commit `998c55bb0e80282117454579019aeaf5dcd76b17`; the documentation update committing these SHAs is the current tip of local `main`.

## 11. Remote main status

Verified unchanged at `5db2a1e…` at commit time; no push performed.

## 12. Remaining blockers

Windows-local FUP-QA-001 flake (documented; Linux CI path passes); branch protection/rulesets still unverified; PR #3 disposition pending.

## 13. Next task

PR #3 reconciliation and closure preparation.

---

**Confirmation:** no PR, push, deployment, Neon access, protected-workspace modification, or settings change occurred. Original CP5.5 commit remains preserved on `fast/mvp-execution`.
