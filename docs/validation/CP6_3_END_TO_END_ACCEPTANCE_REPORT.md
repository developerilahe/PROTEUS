# CP6.3 End-to-End Acceptance Report

**Initial SHA:** `b3dca610d73805048b90d0f11cde51669fcd3cef`
**Final SHA:** `429e255387e557e59785626e55979a4e408f028a` (the documentation commit recording these identifiers is the current tip).

## Test environment and identity isolation

Real FastAPI (`127.0.0.1:8000`), React/Vite (`:3000`), and disposable local PostgreSQL 16 (`127.0.0.1:55435`, head `0010_user_preferences`) ran together. Browser automation used Firefox WebDriver BiDi via MCP. Two dedicated identities (`cp63-a@example.invalid`, `cp63-b@example.invalid`) were created only in the isolated local database; no teammate or shared-Neon record was created or changed. Shared Neon was used read-only for verification. No Docker PostgreSQL is required for normal development; the local container is used only as the isolated automated-test target.

## Real browser and database evidence

- Valid login, invalid login (error retained on `/login`), protected-route redirect with `next`, and return to the original destination all passed.
- Session survived browser refresh and a new browser page/tab. Forced expiry via the isolated database redirected `/settings` to `/login?next=%2Fsettings`; re-login returned to `/settings`.
- A fixture-mode scan completed (`complete`, 272 findings). The ID stayed stable across refresh, navigation away/back, and a full FastAPI restart; data was re-read from persistence with no duplicate scan.
- History showed the persisted scan, linked to the correct scan, survived refresh and browser Back, and was empty for the second user.
- Settings loaded preferences through authenticated GET, saved through authenticated PUT, showed success, retained the value after refresh, and retained it after logout/re-login.
- Organization switching to a second owned workspace emptied history and prevented the first workspace's scan from rendering; switching back restored the history item.
- User B had default preferences, empty history, and an unauthorized deep link to user A's scan showed no findings and an unavailable state. API cross-organization access returned 404.
- F-2: `?view=view-constellation&filter=ELEVATED` restored the Threat Map tab and High & Critical filter. Changing tabs pushed history; Back/Forward restored the previous query. Invalid values fall back to supported values (unit-tested).
- F-3: scan context and launch preferences were restored for the active organization only and cleared on organization switch/sign-out.
- Responsive checks at 1440px, 768px and 390px on home, history, settings and scan pages showed `scrollWidth === innerWidth`, working navigation and no private-content flash. No client-side errors were captured during SPA navigation.

Original roadmap examples use `view=map&filter=high`; the implemented UI's real values are `view-constellation` and `ELEVATED`. Tests used the actual UI contract rather than inventing unsupported values.

## P1 defect: organization mismatch

**Root cause:** backend scan authorization is correctly based on membership in the scan's owning organization, not the currently selected header organization (CP4 deep-link design). The frontend previously rendered restored findings after any org switch without confirming the active workspace matched the scan owner.

**Fix:** `GET /api/scan/{id}/status` now returns the authoritative `organization_id`. ScanPage waits for organization context, compares it with the status payload, calls `switchOrganization` when they differ, and renders no scan findings until `authorizedOrg === organizationId`. Backend membership checks, RLS and cross-organization denial are unchanged. Regression tests cover both sides. Browser reproduction now switches the active workspace to the scan owner before displaying 272 findings.

## Validation results

- Backend full suite on isolated PostgreSQL: **934 passed, 2 skipped, 1 failed**. The only failure is the documented Windows-local FUP-QA-001 browser-cleanup flake (`test_shutdown_leaves_no_orphan_browser_processes`); Linux GitHub CI passes. Alembic head `0010_user_preferences`, exit 0.
- Focused backend regression tests: 5 passed. Frontend: 86 passed; lint 0; build 0.
- Security: unauthenticated GET/PUT/scan endpoints returned 401; fresh-session PUT without CSRF returned 403; untrusted origin returned 403; invalid preference values and unknown fields returned 422; cross-organization scan access returned 404; RLS/FORCE RLS and restricted `proteus_app` role remain intact on shared Neon. No AI/external provider calls or arbitrary third-party scans were triggered.

## Shared Neon preservation

Read-only checks confirmed revision `0010_user_preferences`, `user_preferences` present, and unchanged row counts (users 2, sessions 2, organizations 2, scans 1, findings 251, AI usage 2, quotas 2). Recovery branch `cp62-migration-0010-recovery` remains present and untouched.

## GitHub CI

Backend run `45765563427` (check `139725516825`) and frontend run `45765563429` (check `139725516941`) both completed with **success** on `429e2553`.

## Limitations

Invite/registration flow, paid AI/live enrichment and arbitrary third-party scanning were intentionally not exercised. Full authenticated preference writes were verified on the isolated database, not on shared Neon. The Windows-local FUP-QA-001 flake remains documented; Linux CI is authoritative.

## CP6 acceptance decision

**PASS WITH LIMITATIONS.** All core CP6 authenticated workflows were verified with real browser/database integration in an isolated environment. No P0/P1 defect remains; the one P1 defect found was fixed and re-verified. Remaining limitations are noncritical and explicitly documented. Next milestone: owner-authorized MVP deployment readiness.
