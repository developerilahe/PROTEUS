# PROTEUS — CP3 Multi-Tenancy Implementation Report

**Date:** 2026-11-22
**Checkpoint:** CP3 — organizations, personal workspaces, memberships, roles, invitations, tenant context, RLS
**Baseline:** `main` @ `abc75a4` plus the CP1/CP2 working tree. No commits, pushes, resets, stashes, or discarded changes.
**Decision:** **CP3 — PASS WITH LIMITATIONS** (no core tenant-isolation failure; limitations in §17).

---

## 1. Initial architecture findings

Verified before implementation:

| Item | Finding |
|---|---|
| Git | `main` @ `abc75a4`; large pre-existing uncommitted tree; no stash |
| PostgreSQL | 16.16 in `proteus-cp1-postgres` on `127.0.0.1:55432`; DB `proteus_cp1_test` |
| Migration head before | `0003_identity` (CP2) |
| Roles | `proteus_cp1_owner` (migrations, non-superuser, no BYPASSRLS), `proteus_cp1_app` (runtime, non-owner, no CREATE) |
| RLS foundation | `public.current_organization_id()` reads transaction-local `app.current_organization_id`; no tenant tables existed |
| Identity | CP2 users/sessions/invitations/reset tokens; sessions validated by `get_current_session`; `get_db_session` yields one shared `AsyncSession` per request |
| Transactions | Routes explicitly commit; session close rolls back. No transaction wrapper existed, so `set_config(..., true)` could safely be added per request |
| Authentication | Argon2id, opaque sessions, HttpOnly cookie, CSRF + trusted Origin |
| Frontend | AuthProvider + header; no organization UI; all API calls raw `fetch` |
| Tests | Real-PostgreSQL fixture pattern using `TestClient` portal + app-role DB; SQLite not used for DB/RLS tests |
| Constraint | Application role had DML via CP1 default privileges; no schema ownership |

Conclusion: CP3 could extend the session dependency with user/tenant context without changing CP2 session semantics.

---

## 2. Approved design

The design is recorded in `docs/architecture/CP3_MULTI_TENANCY_DESIGN.md`. Key decisions:

- One organization model for personal and shared workspaces (`kind` discriminator) instead of a second ownership system.
- Personal workspace is created transactionally with the user and has exactly one owner membership.
- Membership is the only authorization source; four fixed roles (`owner`, `admin`, `member`, `viewer`); exactly one active owner per organization.
- Organization invitations are a separate table from CP2 account invitations; email-bound, hashed, single-use, 7-day expiry.
- Tenant context dependency sets user context first, validates membership, then sets organization context transaction-locally.
- RLS on all three tenancy tables; organizations and invitations are ENABLE+FORCE; memberships are ENABLE only because the narrow SECURITY DEFINER membership predicate must read them as owner.
- Minimal frontend organization selector/page; scanner untouched.

No unapproved external service, billing, or resource-ownership work was introduced.

---

## 3. Database schema and migrations

Migration `0004_tenancy` (down_revision `0003_identity`):

### `organizations`

- `id` uuid PK default `gen_random_uuid()`.
- `name` varchar(120), `slug` varchar(40) unique (DB-enforced).
- `kind` in (`personal`, `shared`); `status` in (`active`, `inactive`).
- `owner_user_id` FK users ON DELETE RESTRICT; required for personal, null for shared.
- `created_by_user_id` FK users ON DELETE RESTRICT.
- `created_at`, `updated_at` timestamptz.
- Checks: kind/status values; personal↔owner consistency.
- Partial unique `(owner_user_id) WHERE kind='personal'` — one personal workspace per user.

### `organization_memberships`

- `id`, `organization_id` FK ON DELETE RESTRICT, `user_id` FK ON DELETE CASCADE.
- `role` in (`owner`, `admin`, `member`, `viewer`); `status` in (`active`, `revoked`).
- Unique `(organization_id, user_id)`.
- Partial unique `(organization_id) WHERE role='owner' AND status='active'` — one active owner.
- Indexes on `user_id` and `(organization_id, status)`.

### `organization_invitations`

- `id`, `organization_id` FK RESTRICT, `email`, `email_normalized`, `role` in (`admin`, `member`, `viewer`).
- `token_hash` char(64) unique; `invited_by_user_id` FK RESTRICT.
- `created_at`, `expires_at`, `accepted_at`, `accepted_by_user_id` FK SET NULL, `revoked_at`.
- Partial unique `(organization_id, email_normalized) WHERE accepted_at IS NULL AND revoked_at IS NULL`.

### Functions

- `public.current_user_id()` — `NULLIF(current_setting('app.current_user_id', true), '')::uuid`, STABLE.
- `public.is_active_organization_member(org uuid, user uuid)` — STABLE, SECURITY DEFINER, owner = migration role, `search_path = pg_catalog, public`, returns a single boolean. It is the only privileged SQL surface; it creates/reads no data for the caller and cannot be used to enumerate rows.

### Backfill and rollback

- Existing users are backfilled with a personal organization and owner membership **before** RLS is enabled.
- Downgrade drops all policies, the two functions, invitations, memberships, and organizations in dependency order. The full suite exercises `alembic downgrade base` + `upgrade head`.
- Because organizations/invitations are FORCEd, future owner-run data migrations must backfill before enabling FORCE or temporarily suspend it per table.

**Verified:**

```
alembic current  -> 0004_tenancy (head)
alembic check    -> No new upgrade operations detected.
```

---

## 4. Personal workspace model

- `auth.service.create_user` now calls `tenancy.service.create_personal_workspace` in the same transaction.
- The organization gets a stable slug `personal-<16 hex of user id>`, `kind='personal'`, `owner_user_id=user.id`, `created_by_user_id=user.id`, and one `owner` membership.
- It is private: no other membership is created; RLS requires membership/context; the API rejects invitations, member management, transfer, and deactivation for personal workspaces.
- Personal workspaces may be renamed by their owner.
- Creation pre-generates the organization UUID and sets transaction-local organization context before the INSERT because PostgreSQL applies the SELECT policy to `INSERT … RETURNING` rows; this avoids a policy hole and does not rely on session-level settings.
- The migration backfills existing users; new users get it automatically.

**Verified:** every created user in tests has exactly one personal workspace; duplicated personal ownership is blocked by the partial unique index; another user receives `404` for a guessed personal workspace id.

---

## 5. Role and permission matrix

Enforced in `tenancy/authz.py` and re-checked transactionally with row locks.

| Operation | Owner | Admin | Member | Viewer |
|---|---|---|---|---|
| View org / member directory | ✅ | ✅ | ✅ | ✅ |
| Edit name/slug | ✅ | ✅ | ❌ | ❌ |
| Invite admin | ✅ | ❌ | ❌ | ❌ |
| Invite member/viewer | ✅ | ✅ | ❌ | ❌ |
| Revoke admin invitation | ✅ | ❌ | ❌ | ❌ |
| Revoke member/viewer invitation | ✅ | ✅ | ❌ | ❌ |
| Change member/viewer role | ✅ | ✅ | ❌ | ❌ |
| Change admin role | ✅ | ❌ | ❌ | ❌ |
| Change own role | ❌ | ❌ | ❌ | ❌ |
| Remove member/viewer | ✅ | ✅ | ❌ | ❌ |
| Remove admin | ✅ | ❌ | ❌ | ❌ |
| Remove self / owner | ❌ | ❌ | ❌ | ❌ |
| Transfer ownership | ✅ | ❌ | ❌ | ❌ |
| Deactivate shared org | ✅ | ❌ | ❌ | ❌ |
| Create shared org | any authenticated user becomes owner | | | |

- `owner` is never assignable through the member-role endpoint (schema rejects it with `422`).
- Exactly one owner is enforced by a partial unique index; transfer sets old owner→admin then target→owner inside one transaction with row locks.
- Admins cannot promote themselves or anyone to owner and cannot modify owners/admins.
- Members/viewers cannot manage memberships.
- Request bodies cannot grant privileges: roles are schema enums, actor role comes from the database membership.

**Verified:** API tests cover every column above, including self-modification, admin→owner rejection, owner demotion rejection, and last-owner invariants.

---

## 6. Organization lifecycle

1. **User creation** → personal org + owner membership (same transaction).
2. **Create shared org** → insert org (`created_by`), set org context, insert owner membership, commit; 5/hour/user.
3. **Update org** → owner/admin, row lock, slug uniqueness `409`.
4. **Invite** → owner/admin per matrix, email-bound single-use token, hash stored, mailer attempted.
5. **Accept invitation** → authenticated user, matching email, expiry/revocation/used checks, atomic accepted update, membership insert.
6. **Role change** → matrix + owner invariant.
7. **Removal** → matrix; owner cannot be removed; membership row deleted (re-invitation tested).
8. **Ownership transfer** → owner only; target must be active; locks org, actor, target; old→admin, new→owner.
9. **Deactivation** → owner only, shared only; `status='inactive'`; pending invitations revoked; rows retained; all tenancy routes return `404` afterwards.

Concurrency:
- Invitation acceptance serializes on the invitation row via a conditional `UPDATE … WHERE accepted_at IS NULL`; duplicate membership is additionally blocked by the unique pair. Test: exactly one success.
- Ownership transfer serializes on the organization row and refreshes locked memberships (`populate_existing`), preventing stale-role escalation. Test: exactly one owner after concurrent transfers.
- Role changes/removal lock the organization row, so actor authorization cannot race a demotion.

---

## 7. Invitation lifecycle

- Created by an owner/admin through the API for an existing authenticated account's email.
- 256-bit token (`secrets.token_urlsafe(32)`), SHA-256 hex stored; raw token never persisted.
- 7-day expiry; only `admin`/`member`/`viewer` roles.
- Bound to `email_normalized`; acceptance requires the authenticated user's email to match (RLS also restricts the lookup to that email).
- Single-use: acceptance atomically sets `accepted_at`/`accepted_by_user_id`; replay returns `400`.
- Revocation sets `revoked_at`; revoked invitations cannot be accepted and cannot be re-revoked into an error (idempotent 204).
- A partial unique index prevents a second active invitation for the same org/email.
- Concurrency-safe: one acceptance succeeds; the other receives `400`/`409`.
- Email delivery uses the CP2 mailer abstraction. Default is unconfigured; development may use the file outbox. In `PROTEUS_ENV=development` only, the creation response returns a one-time `dev_invitation_token`/`dev_accept_url`; production responses omit both.
- Invitation acceptance never creates an account; the user must already be authenticated.

**Verified:** valid, mismatched email, expired, revoked, replayed, duplicate membership, duplicate active invitation, and concurrent acceptance.

---

## 8. Authorization architecture

```
get_current_session (CP2)
  → get_user_context      set_config('app.current_user_id', user.id, true)
  → get_tenant_context    SELECT own membership (RLS)
                          reject unknown/inactive org or non-active membership → 404
                          set_config('app.current_organization_id', org.id, true)
  → route                 role checks via authz helpers + row locks
```

- Organization ids from clients are untrusted path parameters. The dependency resolves membership and organization status from the database before any tenant-scoped query.
- Unknown organization and non-membership return the same `404 Organization not found`; insufficient role returns `403`; conflicts return `409`; invalid enums `422`.
- Every mutation re-checks authorization after locking (`organization` row and/or target membership) and refreshes locked ORM attributes with `populate_existing`.
- Personal-workspace restrictions are enforced before lifecycle operations.
- CSRF + trusted Origin are required on every unsafe organization route.

No authorization data is stored in the browser; the frontend hides controls for usability only.

---

## 9. Transaction-local context implementation

- `tenancy/db_context.py` executes `SELECT set_config(name, :value, true)` with bound parameters; ids are never interpolated into SQL.
- User context is set on every authenticated tenancy request; organization context only after membership validation (except the single-use invitation acceptance path, where the organization id comes from the validated database invitation, not the client).
- No session-level `SET` is used anywhere.
- Because `set_config(..., true)` is transaction-local, commit, rollback, and session close clear it before the connection returns to the pool.
- `get_db_session` remains unchanged for CP1/CP2; tenancy adds context on top of the same request-scoped session.
- The tenant dependency does not open a second connection or a nested transaction, so there is no context/transaction mismatch.

---

## 10. RLS policies and verification

| Table | ENABLE | FORCE | Policies |
|---|---|---|---|
| `organizations` | ✅ | ✅ | INSERT (creator; kind/owner consistency), SELECT (own membership, context for creator/member, live invitation), UPDATE (context + active member), no DELETE |
| `organization_memberships` | ✅ | ❌ (documented) | SELECT (self or context+member), INSERT (context + self + creator/accepted invitation), UPDATE/DELETE (context + actor member) |
| `organization_invitations` | ✅ | ✅ | SELECT (context+member or own email), INSERT (context+member), UPDATE (member or own pending acceptance), DELETE (context+member) |

Membership FORCE exception: the narrow `SECURITY DEFINER` predicate must read memberships as the migration owner. Without it, organization/invitation policies would recursively query the same table and PostgreSQL would reject the policy at runtime. The helper returns only a boolean, pins `search_path`, and is owned by the migration role; the application role remains subject to membership RLS and cannot bypass or disable it. Its EXECUTE privilege remains PostgreSQL's default `PUBLIC` (the deployment has only owner and app logins); it reveals nothing beyond whether a supplied user UUID is an active member of a supplied organization UUID, and it cannot return rows. A deployment may revoke `PUBLIC` and grant the runtime role explicitly without changing behavior.

**RLS tests (actual):**

| Test | Result |
|---|---|
| No user/org context → 0 organizations, memberships, invitations | PASS |
| A's user context lists A's organizations only | PASS |
| A + org A sees A's memberships/invitations; cannot see B's org | PASS |
| A forces B's org as context → 0 org/membership/invitation rows; update rejected; membership insert rejected | PASS |
| A with no org context cannot read B's tenant rows | PASS |
| `relrowsecurity` true on all three; `relforcerowsecurity` true for organizations/invitations | PASS |
| App role non-superuser, no BYPASSRLS, no CREATE; cannot `ALTER TABLE … DISABLE ROW LEVEL SECURITY` | PASS |
| Owner SELECT on FORCEd organizations without context → 0 rows | PASS |
| Cross-tenant membership/invitation DELETE → 0 rows | PASS |

---

## 11. Application-role privilege verification

Live catalog query:

```
organizations                 owner=proteus_cp1_owner dml=true rls=true force=true
organization_memberships      owner=proteus_cp1_owner dml=true rls=true force=false
organization_invitations      owner=proteus_cp1_owner dml=true rls=true force=true
app_create=false app_super=false app_bypass=false
is_active_organization_member owner=proteus_cp1_owner secdef=true config=search_path=pg_catalog, public
```

- DML comes from CP1 default privileges; the app role owns nothing and cannot create schema objects.
- The app role cannot disable/bypass RLS; tests attempt the ALTER and receive a database error.
- The helper's execution is narrow and documented. It accepts organization/user UUIDs and returns one boolean.

---

## 12. Connection-pooling isolation results

Test `test_pool_reuse_and_rollback_context_isolation` uses the real app-role engine:

1. Connection 1: set user A + org A, read invitations (=1), record `pg_backend_pid`, rollback.
2. Connection 2: same backend PID, no context → organizations = 0, memberships = 0.
3. Connection 3: set user B + org B → B's invitations = 1; A's organization = 0.
4. Commit.
5. Connection 4: no context → organizations = 0.

Result: **PASS**. The same pooled backend proves context does not survive rollback or commit; organization B cannot inherit A's context; missing context yields zero rows.

---

## 13. API contracts

31 endpoints across 27 registered paths. CP3 added:

| Method | Path | Authorization |
|---|---|---|
| GET | `/api/organizations` | session; lists active memberships |
| POST | `/api/organizations` | session + CSRF; 5/hour/user |
| GET | `/api/organizations/{organization_id}` | active member |
| PATCH | `/api/organizations/{organization_id}` | owner/admin |
| GET | `/api/organizations/{organization_id}/members` | active member |
| PATCH | `/api/organizations/{organization_id}/members/{user_id}` | owner/admin per matrix |
| DELETE | `/api/organizations/{organization_id}/members/{user_id}` | owner/admin per matrix |
| GET | `/api/organizations/{organization_id}/invitations` | owner/admin |
| POST | `/api/organizations/{organization_id}/invitations` | owner/admin per matrix; 20/hour/user |
| DELETE | `/api/organizations/{organization_id}/invitations/{invitation_id}` | owner/admin per matrix |
| POST | `/api/organizations/{organization_id}/transfer-ownership` | owner |
| POST | `/api/organizations/{organization_id}/deactivate` | owner, shared only |
| POST | `/api/organization-invitations/accept` | session + matching email; 20/hour/user |

Typed Pydantic requests/responses: organization create/update, membership, role update, invitation create/accept, ownership transfer, and public DTOs. Explicit limits: name 2–120, slug 2–40 with lowercase pattern, email ≤254, role enums, token 20–512, UUID path parameters.

---

## 14. Frontend changes

- `OrganizationProvider` loads `/api/organizations` after sign-in, derives the active organization (stored id only if still present, else personal, else first), and clears everything on sign-out.
- Header organization selector + **Organizations** link; visible only when signed in.
- `/organizations` page: create shared org, organization list/switch, rename, member directory with role-sensitive controls, invitations (create/list/revoke, dev link when returned), ownership transfer for owners, deactivation for owners, invitation acceptance form.
- Switching organizations resets members/invitations state before loading; live verification confirmed the previous tenant's member rows disappear immediately.
- Authorization never comes from the client: role-dependent controls are presentation only, and every action re-checks server responses.
- Scanner, workbench, URL evaluator, AI, and export surfaces were not modified.

**Live Firefox verification:** owner's selector showed personal + shared workspaces; shared organization displayed owner/admin rows and the Invitations section; switching to personal cleared shared member rows and removed the invitations section; no stale email text remained.

---

## 15. Security tests and actual results

| Test file | Tests | Result |
|---|---|---|
| `tests/test_tenancy_api.py` | 16 | **16 passed** |
| `tests/test_tenancy_rls.py` | 7 | **7 passed** |

Coverage highlights:

- Personal workspace creation/isolation; guessed personal UUID → 404.
- Organization creation, slug uniqueness (`409`), invalid name/slug (`422`).
- Full role matrix: member/viewer read-only; admin limits; owner transfer; self-modification blocked; owner-only transfer/deactivate.
- Invitation: valid acceptance, replay `400`, mismatch `400`, expired `400`, revoked `400`, duplicate active `409`, already-member `409`, remove + re-invite.
- CSRF missing/wrong, untrusted origin, unauthenticated requests (`401`), invalid roles (`422`).
- Cross-tenant API: guessed org on GET/PATCH/members/invitations/transfer/deactivate → uniform `404`.
- Concurrency: invitation acceptance exactly one success; ownership transfer exactly one owner.
- Deactivation hides org, revokes pending invitation, retains rows.
- Dev-only invitation token present in development and absent in production.
- RLS: no context, wrong context, missing org context, FORCE flags, app-role privileges, pool reuse/rollback/commit isolation, cross-tenant writes.

Unresolved issues are listed in §17; none failed a core tenant-isolation requirement.

---

## 16. Regression test results

```
python -m pytest -q
# 462 passed, 1 skipped, 8 subtests passed

npm run lint     # tsc --noEmit clean
npm test         # 27 passed (18 existing + 9 organization)
npm run build    # built successfully (pre-existing chunk-size warning)

alembic current  # 0004_tenancy (head)
alembic check    # No new upgrade operations detected.
```

Live regression:

| Check | Result |
|---|---|
| Offline scan after CP3 | complete, 282 findings (CRITICAL=1, HIGH=64, LOW=22, WATCH=195) |
| AI assistant without key | `503` (unchanged) |
| CP2 auth flows | 16/16 tests pass |
| Live API tenancy | create org 201, invite 201 (dev token), accept 200, members 2, demote 200, viewer invite 403, transfer 200 (roles admin/owner), outsider 404 |

The pre-existing frontend build warning about a >500 kB chunk is unchanged and unrelated to CP3.

---

## 17. Known limitations

1. **Memberships are ENABLEd, not FORCEd.** Required for the SECURITY DEFINER membership predicate. The app role is still fully subject to RLS; the migration owner can read memberships outside policies (and does, only inside the boolean helper).
2. **Email delivery is not configured.** Organization invitations are usable through the development token/outbox; production delivery requires a mailer integration.
3. **Rate limits are process-local** (organization creation 5/hour/user, invitations/acceptance 20/hour/user) and do not coordinate across workers.
4. **No member self-leave, organization deletion/reactivation, or invitation resend.** Removal is admin-driven; deactivation is irreversible in CP3.
5. **One owner per organization.** Multi-owner organizations are intentionally unsupported; ownership transfer is the only path.
6. **All members (including viewers) can see the member directory (emails/names).** Intentional tenant directory behavior; no per-field redaction.
7. **No audit-log platform.** Administrative actions are not persisted as audit records (only application logs).
8. **Scanner/URL/AI resources remain unowned and public.** CP3 protects organizations only; scan IDs still act as bearer tokens. This is explicit scope, addressed in CP4.
9. **Slug conflicts reveal that a slug exists** (`409`). Slugs are public identifiers; no tenant data is exposed.
10. **No client-side session-expiry timer**; the UI reacts on the next auth/tenancy request.
11. **Frontend testing is contract/unit + typecheck/build + live Firefox**, not an automated React DOM test suite (the repository has no DOM test harness).
12. **Membership removal deletes the row.** There is no revoked-membership state exposed by the API; removal followed by re-invitation is tested and works. A manually created revoked row would block re-acceptance with `409`.

These are documented limitations, not hidden behavior. No core cross-tenant read/write escaped RLS in testing.

---

## 18. CP4 integration requirements

CP4 must preserve the CP3 boundary:

1. Every business table (scans, findings, screenshots, URL inspections, AI usage/conversations) must carry `organization_id NOT NULL`, own an FK to `organizations`, and enable+force RLS with `organization_id = current_organization_id()` plus a membership check.
2. Resource creation must derive `organization_id` from the validated tenant context, never from a request body.
3. Scanner/URL/AI routes must require a session and tenant context, and must check resource ownership; today they are public.
4. Background jobs must set user/org context per transaction; context must never be captured from the request session and reused later.
5. Keep the app role non-owner with DML through default privileges; do not introduce BYPASSRLS or broad security-definer functions.
6. Add retention/deletion semantics and quotas, plus shared rate limiting before multi-worker deployment.
7. Extend the frontend with resource-scoped views that clear tenant data on organization switch, following the CP3 selection-context pattern.
8. Do not weaken CP1 privileges or CP2 authentication/session/CSRF behavior.

---

## Modified files

### Backend

| File | Change |
|---|---|
| `db/models.py` | Organization, OrganizationMembership, OrganizationInvitation models |
| `migrations/versions/0004_tenancy.py` | Tenancy schema, backfill, RLS, helper functions |
| `tenancy/__init__.py` | Package marker |
| `tenancy/db_context.py` | Transaction-local user/org context setters |
| `tenancy/context.py` | `get_user_context`, `get_tenant_context` |
| `tenancy/authz.py` | Explicit role matrix helpers |
| `tenancy/service.py` | Organization/membership/invitation lifecycle |
| `tenancy/routes.py` | 13 organization endpoints |
| `tenancy/rate_limit.py` | Process-local tenancy limits |
| `auth/service.py` | Creates personal workspace with the user |
| `core/schemas.py` | Organization/membership/invitation/transfer schemas |
| `app.py` | Registers the tenancy router |
| `tests/test_tenancy_api.py` | 16 API/lifecycle tests |
| `tests/test_tenancy_rls.py` | 7 RLS/privilege/pool tests |

### Frontend

| File | Change |
|---|---|
| `frontend/src/api/organizations.ts` | Organization API client |
| `frontend/src/lib/organization.ts` | Pure role/selection helpers |
| `frontend/src/app/organizations/OrganizationProvider.tsx` | Organization list + active selection |
| `frontend/src/app/pages/OrganizationsPage.tsx` | Organization/member/invitation UI |
| `frontend/src/styles/organizations.css` | Styling |
| `frontend/src/App.tsx` | Provider + `/organizations` route |
| `frontend/src/app/router.tsx` | Route + title |
| `frontend/src/components/SiteStickyHeader.tsx` | Selector + Organizations link |
| `frontend/src/index.css` | Imports organization styles |
| `frontend/package.json` | Adds organization tests |
| `frontend/tests/organizations.test.mjs` | 9 helper/contract tests |

### Documentation

- `docs/architecture/CP3_MULTI_TENANCY_DESIGN.md` (new)
- `docs/validation/CP3_MULTI_TENANCY_IMPLEMENTATION_REPORT.md` (this report)
- `docs/architecture/PROTEUS_CURRENT_ARCHITECTURE.md` (updated)
- `docs/architecture/STAGE_2_API_SPECIFICATION.md` (updated)

No commits or destructive Git operations were performed.

---

## Acceptance criteria — pass/fail

| # | Requirement | Result |
|---|---|---|
| 1 | Every authenticated user has an isolated personal workspace | **PASS** |
| 2 | Organizations and memberships persisted in PostgreSQL | **PASS** |
| 3 | Roles and permissions enforced server-side | **PASS** |
| 4 | Organization invitations secure and single-use | **PASS** |
| 5 | Ownership/membership invariants enforced (single owner, no last-owner loss) | **PASS** |
| 6 | Organization context established only after authorization | **PASS** |
| 7 | Context is transaction-local | **PASS** |
| 8 | Context cannot leak through pooled connections | **PASS** |
| 9 | RLS protects tenant-owned tables | **PASS** (memberships ENABLEd, documented helper exception) |
| 10 | Application role cannot bypass RLS | **PASS** |
| 11 | Cross-tenant reads and writes blocked at database level | **PASS** |
| 12 | Unauthenticated/unauthorized requests consistently rejected | **PASS** |
| 13 | Frontend switching does not leak stale tenant data | **PASS** |
| 14 | CP1 and CP2 behavior remains intact | **PASS** |
| 15 | Scanner functionality unchanged | **PASS** |
| 16 | Full backend/frontend regression suites pass | **PASS** |
| 17 | Documentation accurately describes implementation and limitations | **PASS** |

## Final decision

**CP3 — PASS WITH LIMITATIONS.**

Tenant isolation is enforced at both layers: the tenant dependency validates active membership before setting transaction-local organization context, and PostgreSQL RLS blocks cross-tenant reads/writes, wrong-context access, and missing-context access with the real application role. No core tenant-isolation requirement failed.

The accepted limitations are production email delivery, process-local rate limits, the documented membership FORCE exception required by the narrow membership predicate, no member self-leave, and scanner/URL/AI resources remaining unowned until CP4. CP4 was not started.
