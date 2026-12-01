# CP6.1 Frontend Integration Report

**Initial SHA:** `39705b07a338f5c60630016d95b829c2bd650c62`
**Scope:** authentication-aware routing, centralized 401 handling, F-2 URL-synchronized scan view/filter, F-3 scan-context wiring, organization isolation. No CP6.2/CP6.3 work.

## Files changed

`src/App.tsx`, `src/app/auth/AuthProvider.tsx`, `src/app/auth/ProtectedRoute.tsx` (new), `src/app/auth/sessionEvents.ts` (new), `src/api/client.ts` (new), `src/api/auth.ts`, `src/api/organizations.ts`, `src/app/pages/LoginPage.tsx`, `src/app/pages/ScanPage.tsx`, `src/app/pages/DashboardRedirect.tsx` (new), `src/app/router.tsx`, `src/app/scanContext.ts`, `src/app/scanViewState.ts` (new), `src/components/ProteusWorkbench.tsx`, seven component API call sites, `src/styles/auth.css`, `frontend/package.json`, `frontend/tests/cp61-frontend-integration.test.mjs` (new), `frontend/tests/vite-config.test.mjs`, this report.

## Implemented

- `ProtectedRoute` renders a neutral loading state while the session resolves, then redirects unauthenticated visitors to `/login?next=<intended path+query>`. `scan`, `organizations` and legacy `dashboard` routes are gated. `LoginPage` validates and restores the return path (no open redirects).
- `AuthProvider` distinguishes loading / ready / expired, subscribes to a coalesced 401 event bus, clears user state and all organization-scoped convenience storage on expiry or sign-out.
- `apiFetch` centralizes 401 reporting for protected endpoints. Public auth endpoints (login, me, reset, invitations) never trigger logout. 403/404/429 remain caller-handled; no logout on those statuses. Concurrent 401s are coalesced.
- F-2: ScanPage mirrors `view` and `filter` into query parameters using `useQueryParam(..., {history:'push'})`, validated against the actual UI values (`view-triage`, `view-constellation`, `view-osint`, `view-history`, `view-url-risk`; filter IDs from `FINDING_FILTERS`). Invalid values fall back safely; unrelated params are preserved; Back/Forward restores state.
- F-3: scan IDs, launch preferences and lightweight scan context are stored per organization in sessionStorage, restored only for the active organization and only as UI convenience. Workbench re-fetches results from the server after refresh; stored domains are validated against current findings. Organization switches clear the previous organization's cached state. No credentials, prompts or evidence are stored.
- API calls across components use `apiFetch`; static asset loaders remain plain `fetch`.

## Existing functionality reused

Hand-rolled router and `useQueryParam`, `AuthProvider`, `OrganizationProvider`, `scanContext.ts`, `FINDING_FILTERS`, Workbench load/restore path, cookie+CSRF auth, existing pages and redesign.

## Tests

New `cp61-frontend-integration.test.mjs` covers value validation, open-redirect rejection, 401 public-path/coalescing behavior, and source wiring of routes, URL state, scan context and central client. `vite-config.test.mjs` updated for `apiFetch`.

- `npm test`: **75 passed, 2 skipped** (live proxy tests skipped because servers were not running during that invocation; they were exercised separately in browser checks).
- `npm run lint`: 0.
- `npm run build`: 0.

No backend code changed; backend validation is covered by GitHub Actions.

## Browser verification (Firefox, Vite :3000 + FastAPI :8000)

- Unauthenticated deep link `/scan/123?view=view-constellation&filter=ELEVATED` redirected to `/login?next=%2Fscan%2F123%3Fview%3Dview-constellation%26filter%3DELEVATED`; login page rendered with no private content.
- Invalid credentials (mocked 401 response) kept the user on `/login` and showed the error; no redirect.
- Public home at 1440px and 768px: `document.documentElement.scrollWidth === innerWidth` (no horizontal overflow).

Not browser-verified: authenticated deep-link refresh, Back/Forward query restoration, successful-login return, and organization switching — no authorized test account was available and no test user was created in shared Neon. These paths are covered by deterministic unit/source tests and must be re-verified in CP6.3 with an isolated test account.

## Security checks

No secrets or connection URLs in the diff; no backend security control changed; tenant context remains transaction-scoped; no session tokens in localStorage; no destructive tests or writes against shared Neon; no new dependencies.

## GitHub CI / final SHA

Implementation commit `e2aeedb23cdb420a4e35ab2a09d733da0486f385`. GitHub backend CI run `45681008598` (check `139441208198`) and frontend CI run `45681008451` (check `139441208231`) both completed with **success**. The documentation commit recording these identifiers is the current tip of local and remote `main`.

## Remaining CP6 gaps

CP6.2 — authenticated history/settings/preferences; CP6.3 — full end-to-end browser acceptance with isolated test identities (including the unverified flows listed above).
