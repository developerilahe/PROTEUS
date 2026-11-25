# CP6.2 History, Settings, and Preferences Report

**Initial SHA:** `fa81f1859261fe6d1b8bb83871e8a9ad7eb426b8`
**Scope:** authenticated scan history, typed persistent preferences, settings page, CP6.1 integration. No CP6.3 work.

## Files changed

Backend: `app.py`, `core/schemas.py`, `db/models.py`, `migrations/versions/0010_user_preferences.py` (new), `persistence/preferences.py` (new), `persistence/preferences_routes.py` (new), `tests/test_preferences_api.py` (new).
Frontend: new `HistoryPage.tsx`, `SettingsPage.tsx`, `api/preferences.ts`, `cp62-history-settings.test.mjs`; updated `App.tsx`, `router.tsx`, `SiteHeader.tsx`, `ScanPage.tsx`, `ProteusWorkbench.tsx`, `proteus-api.ts`, `auth.css`, `package.json`. This report.

## History

Existing `GET /api/scans` (limit/offset, organization header, membership check) was reused. New authenticated `/history` route renders organization-scoped items with brand, status, timestamps and finding count, open-scan links, loading/empty/error states, Load more pagination, abortable/stale-request-safe fetching, and immediate clearing on organization switch.

## Preferences

`UserPreferences` schema is typed and bounded (allowed views/filters, brand max 120, pass 1|2, two booleans, extra fields forbidden). `GET /api/preferences` is authenticated; `PUT` requires trusted origin + CSRF and validates server-side. Storage is keyed by `user_id` with RLS + FORCE RLS using `app.current_user_id`, restricted grants, and a version counter.

If migration 0010 is not deployed, GET returns validated defaults with `storage_available=false` and PUT returns 503; no localStorage substitution is used to claim persistence.

## Settings

New authenticated `/settings` page shows account information from `/api/auth/me`, loads preferences, validates edits, saves with CSRF, and shows loading/save/error/unavailable states. No password change, deletion, billing or other excluded features.

## CP6.1 integration

Preferences supply defaults only when URL parameters are absent; explicit deep-link state still wins. Launch preferences feed the Workbench only when no session-stored preferences exist. CP6.1 protected routes, 401 handling, login return paths, F-2/F-3 state and organization invalidation remain intact.

## Security

No credentials or connection URLs in the diff; no backend security control weakened; CSRF and RLS enforced; user-scoped cross-user isolation tested; shared Neon not modified. Migration 0010 contains no truncate/drop-data operations and adds no privileged runtime role.

## Tests

- New backend preference tests: 4 passed (round trip, validation/CSRF, cross-user isolation, missing-table fail-closed).
- Full backend suite on isolated local PG16: **933 passed, 2 skipped, 1 failed** — only the documented Windows-local FUP-QA-001 flake. Alembic upgrade to `0010_user_preferences` exit 0.
- Frontend: `npm test` **84 passed**, `npm run lint` 0, `npm run build` 0.

## Browser verification

Firefox confirmed unauthenticated `/history` → `/login?next=%2Fhistory` and `/settings` → `/login?next=%2Fsettings`, with no private text rendered. Login page at 1440px and 768px had no horizontal overflow. Authenticated history/settings/preference-save flows were not browser-verified because no authorized isolated identity exists; carried to CP6.3.

## Migration status / shared Neon

Migration 0010 is implemented and validated on an isolated database only. Shared Neon remains at `0009_cp54_idempotency` and was not migrated. Owner approval is required before applying it there; dependent writes fail closed until then.

## GitHub CI / final SHA

Implementation commit `86301c0ab0409d8bf4f5a1741ca03327caabf392`. GitHub backend CI run `45687627515` (check `139464310674`) and frontend CI run `45687627517` (check `139464309850`) both completed with **success**. The documentation commit recording these identifiers is the current tip of local and remote `main`.

## Remaining CP6.3 limitations

Authenticated browser journeys need an isolated test identity; migration 0010 needs owner approval on shared Neon before preference writes work there.
