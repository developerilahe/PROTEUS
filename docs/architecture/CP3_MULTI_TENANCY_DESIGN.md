# PROTEUS — CP3 Multi-Tenancy Design

**Date:** 2026-11-22
**Status:** Approved design for implementation (no unapproved architectural decision remains).
**Baseline:** `main` @ `abc75a4` + CP1/CP2 working tree. No commits or destructive operations.

---

## 1. Data model

### 1.1 `organizations`

A single organization model represents both personal workspaces and shared organizations.

| Column | Type | Rules |
|---|---|---|
| `id` | uuid PK | `gen_random_uuid()` |
| `name` | varchar(120) | trimmed, 2–120 chars |
| `slug` | varchar(40) | lowercase `[a-z0-9-]`, 2–40, DB unique |
| `kind` | varchar(16) | `personal` or `shared` |
| `status` | varchar(16) | `active` or `inactive` |
| `owner_user_id` | uuid NULL | required for `personal`, null for `shared` |
| `created_by_user_id` | uuid NOT NULL | FK → `users(id)` ON DELETE RESTRICT |
| `created_at`, `updated_at` | timestamptz | server defaults |

Constraints:

- `ck_organizations_kind_owner`: `(kind='personal' AND owner_user_id IS NOT NULL) OR (kind='shared' AND owner_user_id IS NULL)`.
- `uq_organizations_slug` (database-enforced).
- Partial unique `uq_organizations_personal_owner (owner_user_id) WHERE kind='personal'` — exactly one personal workspace per user.
- FK owner/creator `ON DELETE RESTRICT`: a user with an organization cannot be deleted, and organizations are never silently cascade-deleted. CP3 implements no deletion; deactivation only. No business data exists yet, so no cascade policy for CP4 data is introduced.

### 1.2 `organization_memberships`

| Column | Type | Rules |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid | FK → organizations ON DELETE RESTRICT |
| `user_id` | uuid | FK → users ON DELETE CASCADE |
| `role` | varchar(16) | `owner`, `admin`, `member`, `viewer` |
| `status` | varchar(16) | `active`, `revoked` |
| `created_at`, `updated_at` | timestamptz | |

Constraints/indexes:

- unique `(organization_id, user_id)`.
- **single active owner:** partial unique `(organization_id) WHERE role='owner' AND status='active'`.
- checks for role and status; indexes on `user_id`, `(organization_id, status)`.
- Membership is the sole source of authorization. Revoked/inactive memberships grant nothing.

### 1.3 `organization_invitations`

Separate from CP2 account invitations.

| Column | Type | Rules |
|---|---|---|
| `id` | uuid PK | |
| `organization_id` | uuid | FK → organizations ON DELETE RESTRICT |
| `email`, `email_normalized` | varchar(254) | normalized; bound to recipient |
| `role` | varchar(16) | `admin`, `member`, `viewer` (never `owner`) |
| `token_hash` | char(64) | unique, SHA-256 of a 256-bit token |
| `invited_by_user_id` | uuid | FK → users ON DELETE RESTRICT |
| `created_at`, `expires_at` | timestamptz | default expiry 7 days |
| `accepted_at`, `accepted_by_user_id` | timestamptz / uuid | set on acceptance |
| `revoked_at` | timestamptz | set on revocation |

- Partial unique `(organization_id, email_normalized) WHERE accepted_at IS NULL AND revoked_at IS NULL` prevents duplicate active invitations.
- Acceptance never creates an account; the caller must already be authenticated.
- Ownership is transferred, never invited.

---

## 2. Personal workspace model

- Every user receives exactly one organization with `kind='personal'` and `owner_user_id = user.id`.
- It is created in the same transaction as the user (`auth.service.create_user`) with a single `owner` membership.
- Personal workspaces are distinguishable by `kind` and `owner_user_id`; they are not assumed for shared organizations.
- Private by construction: the only membership is the owner, and RLS requires membership (or the active organization context).
- Personal workspaces cannot accept invitations, add/remove members, transfer ownership, or be deactivated. They may be renamed.
- Existing users are backfilled during the migration, before RLS is enabled.

---

## 3. Roles and authorization matrix

| Operation | Owner | Admin | Member | Viewer | Notes |
|---|---|---|---|---|---|
| View organization / list own orgs | ✅ | ✅ | ✅ | ✅ | Active membership only |
| List members | ✅ | ✅ | ✅ | ✅ | Tenant directory |
| Edit name/slug | ✅ | ✅ | ❌ | ❌ | Shared orgs only |
| Invite admin/member/viewer | ✅ | ✅ | ❌ | ❌ | Admin may not invite admin? **Admin may invite member/viewer only**; owner may invite admin/member/viewer |
| Revoke invitation | ✅ | ✅ (member/viewer invites) | ❌ | ❌ | Admin cannot revoke an admin invitation |
| Change member role | ✅ (not self) | ✅ (member/viewer targets only) | ❌ | ❌ | `owner` is never assignable here |
| Remove member | ✅ (not owner/self) | ✅ (member/viewer only) | ❌ | ❌ | Owner must transfer before leaving |
| Transfer ownership | ✅ | ❌ | ❌ | ❌ | Target must be an active member |
| Deactivate organization | ✅ | ❌ | ❌ | ❌ | Shared orgs only |
| Create organization | any authenticated user | | | | Becomes owner |

Invariants enforced in the service and database:

- Exactly one active owner per organization (partial unique index + transfer logic).
- An admin can never promote to owner or modify an owner/admin role.
- A user cannot change their own role or remove themselves.
- Last-owner removal/demotion is impossible: ownership movement only via transfer.
- Personal workspaces reject membership administration.

---

## 4. Organization lifecycle

1. **User creation** → personal workspace + owner membership, same transaction.
2. **Create shared organization** → insert org, set org context, insert owner membership, commit; creator is owner.
3. **Invitation issuance** → owner/admin authorization, email-bound single-use token, hash stored, mailed via the CP2 mailer abstraction.
4. **Invitation acceptance** → authenticated user, email match, single-use/expiry/revocation checks, row lock, membership insert, accepted marker; one transaction.
5. **Role change** → authorization matrix, owner invariant preserved.
6. **Ownership transfer** → lock organization + target membership; old owner→admin, target→owner; one transaction.
7. **Member removal** → authorization matrix; owner cannot be removed.
8. **Deactivation** → owner only; status `inactive`; pending invitations revoked; rows retained (no cascade deletion). Inactive organizations are invisible to tenant APIs and cannot receive tenant context.

Concurrency: invitation acceptance locks the invitation row and relies on the membership unique constraint; ownership transfer locks the organization row so concurrent transfers serialize; role changes and removals lock the organization row and re-check the actor. Failures roll back fully.

---

## 5. Transaction-local context and RLS

### 5.1 Settings and helpers

- New stable SQL function `public.current_user_id()` reads `app.current_user_id` (transaction-local).
- Existing `public.current_organization_id()` reads `app.current_organization_id`.
- Context is always set with `SELECT set_config(name, :value, true)` — **never** session-level `SET`; values are bound parameters, never interpolated.

### 5.2 Dependency flow

```
get_current_session (CP2, unchanged)
        ↓
get_user_context        → set_config('app.current_user_id', user.id, true)
        ↓
get_tenant_context      → SELECT membership for :org_id/:user_id (RLS: own row)
                        → reject unknown/inactive org or non-active membership (404)
                        → optional role check (403)
                        → set_config('app.current_organization_id', str(org_id), true)
                        → yield TenantContext(user, membership, organization, db)
```

- User context is set **before** membership validation; organization context only **after**.
- No tenant-scoped query runs before validation.
- `set_config(..., true)` ends with the transaction; session close/rollback clears it, so pooled connections cannot retain context.
- Missing organization context yields zero rows on tenant tables.

### 5.3 RLS policies (ENABLE on all three; FORCE on organizations and invitations)

The application role is a non-owner and never bypasses RLS. `organization_memberships`
is ENABLEd but **not** FORCEd: the narrow SECURITY DEFINER predicate
`public.is_active_organization_member(org, user)` must read it as the migration owner.
The predicate returns one boolean, pins `search_path = pg_catalog, public`, and is
the only privileged SQL surface introduced by CP3. It creates no data and grants no
row access by itself. All policies call it instead of re-querying memberships, which
avoids policy recursion.

`organizations`

- INSERT: `WITH CHECK (created_by_user_id = current_user_id() AND status='active' AND kind/owner consistency)`.
- SELECT: the caller's active membership (`id IN (SELECT … memberships WHERE user_id = current_user_id())`), or `id = current_organization_id()` when the caller created the row (creation `RETURNING`), is an active member, or holds a live invitation for that organization.
- UPDATE: `USING/WITH CHECK (id = current_organization_id() AND is_active_organization_member(id, current_user_id()))`. Deactivation remains allowed because membership rows are retained.
- DELETE: no policy (denied).

`organization_memberships`

- SELECT: `user_id = current_user_id()` (pre-context self checks, organization listing) or `organization_id = current_organization_id() AND is_active_organization_member(...)`.
- INSERT: `organization_id = current_organization_id() AND user_id = current_user_id()` and either the caller created the organization or an accepted invitation for the caller's email exists.
- UPDATE/DELETE: require the current organization context **and** an active membership, so a revoked member cannot mutate rows.

`organization_invitations`

- SELECT: organization context plus active membership, or the invitation's normalized email equals the caller's email (acceptance lookup; email-bound).
- INSERT: organization context plus active membership.
- UPDATE: member branch as above, or the caller's own non-revoked invitation (acceptance) with `WITH CHECK` requiring `accepted_by_user_id = current_user_id()`.
- DELETE: organization context plus active membership.

No security-definer function can be used to read arbitrary rows; the helper exposes
a boolean membership predicate only. EXECUTE remains PostgreSQL's default `PUBLIC`
(the deployment has only the owner and application logins); it returns no rows and
can be restricted to the runtime role by deployment policy. Incorrect organization
context therefore does not expose another tenant's rows even to a caller who
guesses a UUID.

### 5.4 Migration/backfill

`0004_tenancy` creates the three tables and `current_user_id()`, backfills personal workspaces for existing users while RLS is not yet enabled, then enables + forces policies. Downgrade drops policies (implicitly), functions, and tables in reverse dependency order. FORCE RLS means future owner-run data migrations must temporarily suspend FORCE per table or run backfills before enabling it; this is documented.

---

## 6. API design

All unsafe routes require CP2 session + trusted `Origin` + `X-CSRF-Token`.

| Method | Path | Authorization |
|---|---|---|
| POST | `/api/organizations` | any authenticated user; rate-limited |
| GET | `/api/organizations` | authenticated; lists active memberships (personal first) |
| GET | `/api/organizations/{organization_id}` | active member |
| PATCH | `/api/organizations/{organization_id}` | owner/admin; not personal for membership fields |
| GET | `/api/organizations/{organization_id}/members` | active member |
| PATCH | `/api/organizations/{organization_id}/members/{user_id}` | owner/admin per matrix |
| DELETE | `/api/organizations/{organization_id}/members/{user_id}` | owner/admin per matrix |
| POST | `/api/organizations/{organization_id}/invitations` | owner/admin per matrix; rate-limited |
| GET | `/api/organizations/{organization_id}/invitations` | owner/admin |
| DELETE | `/api/organizations/{organization_id}/invitations/{invitation_id}` | owner/admin per matrix |
| POST | `/api/organizations/{organization_id}/transfer-ownership` | owner |
| POST | `/api/organizations/{organization_id}/deactivate` | owner, shared only |
| POST | `/api/organization-invitations/accept` | authenticated + matching email |

- Unknown organization or non-membership → uniform `404` (no tenant disclosure). Valid membership with insufficient role → `403`.
- Invitation tokens are never returned in production. In `PROTEUS_ENV=development` only, the creation response may include a one-time `dev_invitation_token`/`dev_accept_url`; tests assert production responses omit them.
- Rate limits (process-local, documented): organization creation 5/hour/user; invitations 20/hour/user.

Schemas: `OrganizationPublic` (id, name, slug, kind, status, owner_user_id, role, created_at), `MembershipPublic`, `OrganizationInvitationPublic`, typed create/update/invite/role/transfer/accept requests with explicit length and enum limits.

---

## 7. Frontend design

- `OrganizationProvider` (inside `AuthProvider`): loads `/api/organizations` after sign-in, exposes `organizations`, `activeOrganization`, `switchOrganization`, `refresh`.
- Active organization id is **selection context only**; permission still comes from each server response. Selection may persist in `localStorage`, but authorization never does.
- Header: organization selector plus an **Organizations** link; hidden when signed out.
- `/organizations` page:
  - create shared organization,
  - list organizations with kind/role,
  - members table with role-sensitive controls,
  - invitations list/create/revoke for owner/admin (dev token shown only when server returns it),
  - invite acceptance form (token),
  - explicit 401/403/404 handling.
- Switching organizations resets members/invitations state and shows a loading state; no previous tenant's rows remain visible.
- Scanner, URL evaluator, AI surfaces, and scan routes are untouched.

---

## 8. Security test strategy

Real PostgreSQL 16 with owner/app roles; no SQLite.

1. **Model/lifecycle:** personal uniqueness, membership uniqueness, role/status checks, FK behavior, single-owner index.
2. **Authorization matrix:** every role against every administrative operation, self-modification, owner promotion, last-owner, transfer.
3. **Invitations:** valid, invalid, expired, revoked, email mismatch, replay, duplicate membership, concurrent acceptance.
4. **RLS:** direct queries as the application role — A sees only A; B only B; no context sees zero; incorrect context; insert/update rejection; FORCE RLS; app role cannot disable/bypass; pooled connection reuse; rollback cleanup.
5. **API:** unauthenticated, authorized, unauthorized, guessed UUIDs, invalid roles, CSRF, uniform errors.
6. **Frontend:** unit tests for role-sensitive helpers and API URL construction; typecheck/build; live Firefox flow for switching and stale-state reset.
7. **Regression:** full backend/frontend suites; live offline scan to confirm scanner unchanged.

---

## 9. Rollback plan

- Application rollback: revert CP3 files; CP1/CP2 auth and scanner remain functional.
- Database: `alembic downgrade 0003_identity` drops the three tables and functions. Personal workspaces and memberships are CP3-only data; CP4 business data does not exist yet. No CP2 table is altered.
- RLS policies are dropped with their tables; identity tables were never under RLS.

## 10. Scope

No scan/URL/AI persistence, scan ownership, screenshots, billing, SIEM, deployment changes, or audit-log platform. Scanner, scoring, provenance, exports, URL evaluator, and AI behavior are not modified. CP4 is not started.
