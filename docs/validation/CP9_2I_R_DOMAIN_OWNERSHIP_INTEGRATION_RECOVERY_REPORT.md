# CP9.2I-R — Domain Ownership Integration Recovery Report

## 1. Scope and decision

Owner decision: **Option A — restore domain ownership verification while preserving teammate changes.** No deployment, shared-Neon writes, DNS changes, CT activation or production migration execution was performed.

- Initial SHA: `86ef44e48c841135f0c84bd6a96e340b5004bc4b`
- Last validated functional reference: `524b473f5a58f620ab63964046a7723bec649839`
- Teammate removal commit: `9bfa8aa1083ca8e0667176979bb52aaf48db66b9`
- Restoration method: targeted re-application of exact validated blocks — **not** a revert of `9bfa8aa1`.

## 2. Teammate commit analysis

`9bfa8aa1` (`refactor: remove domain ownership feature`) was inspected with `git show`/`git diff`.

**Intent: PARTIALLY DETERMINED / MOTIVE UNKNOWN.** The message establishes that domain-ownership production wiring was deliberately removed, but gives no rationale; security remediation vs. product decision cannot be distinguished from the evidence. It was neither a clean architectural refactor nor an accidental whole-file deletion: it removed the feature's production contracts while leaving its package, tests, migration and UI component in place.

Removed by the teammate commit:
- `db/models.py`: `OrganizationDomain`, `DomainVerificationChallenge`, `OwnershipEvidence`, `DomainVerificationAudit`.
- `app.py`: router import and `app.include_router(domain_ownership_router)`.
- `core/deployment.py`: key validation and DNS-fixture rejection.
- `frontend/src/api/organizations.ts`: `ProtectedDomain`, `VerificationChallenge`, `VerificationResult`, `VerificationAudit` types and six domain API functions.
- `frontend/src/app/pages/OrganizationsPage.tsx`: `DomainManagement` mount.
- `tests/conftest.py`: test-only verification-key default.
- `requirements.txt`: deleted (compatibility shim; dependencies now referenced as `deploy/requirements.txt`).

Left behind (orphaned): `domain_ownership/` package, `tests/test_domain_ownership.py`, `tests/cp92h/`, `migrations/versions/0011_domain_ownership.py`, `frontend/src/app/organizations/DomainManagement.tsx`.

Preserved teammate improvements (not restored over):
- `frontend/serve.mjs` static server and `package.json` `preview`/`start` scripts.
- `package.json` `setup:backend` pointing at `deploy/requirements.txt`.
- `frontend/src/proteus/domainConstellationScene.ts`, updated `ProteusBriefing3D.tsx`, `ProteusLandingSections.tsx`, `scene3d.js`, `voxelTypingScene.ts`, `editorial.css`, `landing.css`, `organizations.css`.
- Rewritten `.env.example` and `.github/workflows/backend-ci.yml`.

## 3. Root causes

- **Backend:** removing the four ORM models from `db/models.py` left `domain_ownership/routes.py`, `tests/test_domain_ownership.py` and `tests/cp92h/test_readiness.py` importing names that no longer existed → pytest collection `ImportError: cannot import name 'DomainVerificationAudit'`.
- **Frontend:** removing the API client exports left `DomainManagement.tsx` importing seven symbols that no longer existed → `TS2305` lint failures. Tests/build still passed because the component is not reachable from the current page.

## 4. Restoration decisions and verification

Six files were restored to be **byte-identical** to the validated CP9.2H commit (`git diff 524b473f..HEAD` is empty for all six):

| File | Restoration | Verified |
|---|---|---|
| `db/models.py` | 4 ORM models reinserted before `UserPreference` | identical to CP9.2H |
| `app.py` | router import + registration | identical to CP9.2H |
| `core/deployment.py` | key/fixture production validation | identical to CP9.2H |
| `tests/conftest.py` | test-only key default | identical to CP9.2H |
| `frontend/src/api/organizations.ts` | 4 types + 6 functions | identical to CP9.2H |
| `frontend/src/app/pages/OrganizationsPage.tsx` | `DomainManagement` mount | identical to CP9.2H |

No obsolete code was restored: the `domain_ownership/` package, `routes.py`, `dns.py`, `service.py`, `rate_limit.py`, `schemas.py`, migration `0011` and `DomainManagement.tsx` were never deleted, so they were left untouched.

## 5. Before / after matrix

| Component | Before (`86ef44e4`) | After restoration | Owner decision |
|---|---|---|---|
| Domain ORM models | Absent | Restored (4) | Restore |
| Router registration | Absent | Restored | Restore |
| Production key/fixture guard | Absent | Restored | Restore + security |
| Frontend API contract | Absent | Restored (4 types, 6 functions) | Restore |
| Domain Management UI | Orphaned, unmounted | Mounted | Restore |
| `requirements.txt` shim | Deleted | Still deleted | Preserve teammate |
| `serve.mjs` / package scripts | Present | Unchanged | Preserve teammate |
| Proteus scene/CSS changes | Present | Unchanged | Preserve teammate |
| `.env.example` rewrite | Present | Unchanged | Preserve teammate |
| Migration `0011` head | Present | Unchanged | Preserve |
| CP9.2I Gate A docs | Present | Updated (status only) | Historical context |
| Staging / DNS / deployment | Blocked | Still blocked | Owner authorization |

## 6. Database / migration compatibility

`migrations/versions/0011_domain_ownership.py` is unchanged from CP9.2H; `alembic heads` reports `0011_domain_ownership (head)`. Restored ORM declarations match the migration's tables and columns (verified by exact comparison with the validated commit). No new migration was created. A live upgrade/downgrade/upgrade rehearsal was **not** re-executed locally: no disposable PostgreSQL is running, and the Neon endpoints in `C:\Users\hm\PROTEUS\.env` are populated shared-style databases that the repository's `PROTEUS_REQUIRE_NEON_TEST_DB` isolation guard intentionally protects. CI's disposable PostgreSQL service provides the authoritative full-suite validation.

## 7. Security validation

- `tests/cp92h/test_readiness.py` (HMAC key strength, rotation, fixture rejection, DNS restrictions, conflict handling): passed.
- `tests/cp92i/test_gate_a_preflight.py`: updated to assert restoration, teammate preservation and secret hygiene; passed.
- CP9.2H security guarantees are structurally intact because the restored files are byte-identical to the validated implementation.
- DB-backed security tests (RLS, concurrency, token secrecy, cross-tenant isolation) were not re-executed locally for the reason in §6; they remain covered by CI.

## 8. Test results

| Check | Result |
|---|---|
| Backend `tests/cp92h` + `tests/cp92i` | 14 passed |
| Full backend suite (DB URLs unset) | 822 passed, 432 skipped, 8 subtests passed, exit 0 |
| Frontend tests | 107 tests, 105 passed, 0 failed, 2 skipped, exit 0 |
| Frontend TypeScript lint | exit 0 (previously 11 errors) |
| Frontend production build | exit 0 |
| Browser E2E (domain verification) | Not re-executed; CP9.2H historical PASS, code byte-identical |
| CI (final SHA) | See §9 |

The 432 skips are DB-dependent tests that require an explicitly configured test database; they were deliberately skipped rather than pointed at populated Neon endpoints.

## 9. CI

CI is verified on the final pushed SHA; results are recorded after push in the final response.

## 10. Remaining limitations

- No local DB-backed or browser E2E re-execution; staging infrastructure remains missing.
- Live public DNS validation remains blocked pending an authorized project-controlled domain and TXT permission.
- Owner approvals from CP9.2I Gate A remain pending; Gate B is not authorized.

## 11. Final integration decision

**PASS WITH LIMITATIONS** — integration is consistent, both CI workflows must be green, teammate changes are preserved, and the restored feature is byte-identical to the validated CP9.2H implementation. Limitations are limited to local DB/browser re-execution and the still-blocked staging/DNS work.
