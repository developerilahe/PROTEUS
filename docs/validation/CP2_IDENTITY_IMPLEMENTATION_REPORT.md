# PROTEUS — CP2 Identity and Authentication Implementation Report

**Date:** 2026-11-22
**Checkpoint:** CP2 — identity and authentication on the CP1 PostgreSQL foundation
**Baseline:** branch `main`, HEAD `abc75a4`, large pre-existing uncommitted tree preserved. No commits, pushes, resets, stashes, or discarded changes were made.
**Scope:** invite-only registration, login/logout, opaque server-side sessions, password reset, CSRF, and the minimal account UI. CP3 (organizations, workspaces, roles, tenant authorization) was **not** started.

---

## 1. Scope and starting state

Before CP2, PROTEUS had a PostgreSQL foundation (async SQLAlchemy, Alembic, separated owner/application roles, RLS helper) but **no accounts, sessions, CSRF, or auth UI**. All `/api` routes were public.

CP2 adds only:

- first-party email/password authentication implemented in FastAPI,
- four identity tables (`users`, `user_sessions`, `invitations`, `password_reset_tokens`),
- six `/api/auth/*` endpoints,
- an operator-only invitation CLI,
- a development-only reset-link outbox,
- minimal login/register/reset pages and header account controls.

It does **not** add organizations, workspaces, roles, tenant authorization, scan/URL/AI persistence, billing, email delivery, or any change to scanner behavior.

**Verified starting facts**

| Item | Value |
|---|---|
| Git | `main` @ `abc75a4`; no stash; working tree retained |
| Database | PostgreSQL 16 in `proteus-cp1-postgres` on `127.0.0.1:55432` |
| Migration before | `0002_rls_foundation` |
| Migration after | `0003_identity` |
| Roles | `proteus_cp1_owner` (migrations), `proteus_cp1_app` (runtime) |
| Argon2 | not installed before CP2; `argon2-cffi` 25.1.0 installed |

---

## 2. Files and dependency changes

### Backend (new)

| File | Purpose |
|---|---|
| `auth/__init__.py` | Package marker |
| `auth/config.py` | Environment-driven auth settings (cookie names/flags, lifetimes, origins, mailer) |
| `auth/passwords.py` | Argon2id hashing/verification, password policy, rehash detection, timing dummy verify |
| `auth/tokens.py` | 256-bit opaque tokens, SHA-256 hashing, constant-time comparison, email normalization |
| `auth/cookies.py` | Session + CSRF cookie set/clear with explicit flags |
| `auth/service.py` | Persistence services for users, sessions, invitations, reset tokens |
| `auth/deps.py` | Current-session dependency, CSRF and trusted-origin checks |
| `auth/rate_limit.py` | Process-local limiters for login/invite/reset |
| `auth/mailer.py` | `UnconfiguredMailer` (default) and development file outbox |
| `auth/routes.py` | Six `/api/auth/*` endpoints |
| `db/models.py` | SQLAlchemy identity models |
| `migrations/versions/0003_identity.py` | Identity schema migration |
| `scripts/invite_user.py` | Administrative single-use invitation CLI |
| `tests/test_auth.py` | 16 PostgreSQL-backed auth tests |

### Backend (modified)

| File | Change |
|---|---|
| `app.py` | Registers the auth router; no scanner/export/AI route changed |
| `core/schemas.py` | Additive auth request/response models only |
| `migrations/env.py` | Imports `db.models` so Alembic sees the identity metadata |
| `requirements.txt` | Adds `argon2-cffi>=23.1` |
| `.gitignore` | Ignores `data/dev-mail/` |

### Frontend (new)

| File | Purpose |
|---|---|
| `src/api/auth.ts` | Cookie-based auth client; never stores tokens |
| `src/app/auth/AuthProvider.tsx` | `me` bootstrap, sign-in/out, session-expiry reset |
| `src/app/pages/LoginPage.tsx` | Sign-in form |
| `src/app/pages/RegisterPage.tsx` | Invitation acceptance (`#invite=` only) |
| `src/app/pages/ResetPasswordPage.tsx` | Reset request and confirmation (`#token=`) |
| `src/styles/auth.css` | Auth card/form styling |

### Frontend (modified)

| File | Change |
|---|---|
| `src/App.tsx` | Adds `AuthProvider` and `/login`, `/register`, `/reset-password` routes |
| `src/app/router.tsx` | Three route matches and document titles |
| `src/components/SiteStickyHeader.tsx` | Account slot: sign-in link or email + sign-out |
| `src/index.css` | Imports `auth.css` |

No existing scanner, workbench, export, URL-evaluator, AI, or screenshot component was altered.

---

## 3. Identity data model and migration

Migration `0003_identity` (down_revision `0002_rls_foundation`) creates:

| Table | Key columns | Constraints/indexes |
|---|---|---|
| `users` | `id` UUID PK, `email`, `email_normalized`, `password_hash`, `display_name`, `status`, `email_verified_at`, timestamps, `last_login_at` | unique `email_normalized`; `ck_users_status IN ('active','deactivated')`; `ix_users_status` |
| `user_sessions` | `id`, `user_id` FK→users, `token_hash`, `csrf_token_hash`, `last_seen_at`, `idle_expires_at`, `expires_at`, `revoked_at`, `revoked_reason`, `ip`, `user_agent` | unique `token_hash`; indexes on user, expiry, (user, revoked) |
| `invitations` | `id`, `email`, `email_normalized`, `token_hash`, `created_by_user_id`, `created_at`, `expires_at`, `used_at`, `used_by_user_id`, `revoked_at` | unique `token_hash`; partial unique `(email_normalized) WHERE used_at IS NULL AND revoked_at IS NULL`; email index |
| `password_reset_tokens` | `id`, `user_id` FK→users ON DELETE CASCADE, `token_hash`, `created_at`, `expires_at`, `used_at`, `requested_ip` | unique `token_hash`; user and expiry indexes |

- All token columns store **SHA-256 hex digests only**.
- Password reset tokens cascade with the user; session and invitation audit columns use `SET NULL`.
- Identity tables are global; **RLS is intentionally not applied** because nothing is tenant-owned yet. Tenant-owned tables and policies remain deferred to CP3/CP4.
- `gen_random_uuid()` is used for primary keys (PostgreSQL 16 built-in).

**Verified parity**

```
python -m alembic check
# No new upgrade operations detected.

python -m alembic current
# 0003_identity (head)
```

Applying the migration with the owner role succeeded; the application role immediately had `SELECT/INSERT/UPDATE/DELETE` on the new tables through the CP1 default privileges, and still cannot create tables.

```
app can create tables: false
app dml: true
```

---

## 4. Password hashing

- Implementation: `argon2-cffi` `PasswordHasher` with `type=Type.ID` (Argon2id).
- Parameters: **time_cost=2, memory_cost=19,456 KiB (19 MiB), parallelism=1, hash_len=32, salt_len=16** — the OWASP minimum baseline.
- Stored format is the PHC string (`$argon2id$…`), so parameters are self-describing.
- Policy: minimum 12 characters, maximum 256, NUL rejected. There is no composition or breach-list requirement in CP2; length is enforced server-side and by the UI.
- Verification failures (wrong password, malformed hash) return `False`, never an exception.
- `DUMMY_HASH` is verified for unknown emails/invalid identifiers so the login path performs a real Argon2 check even when no user exists.
- `needs_rehash()` is applied after a successful login; the hash is upgraded when the policy changes.
- A successful password reset rehashes the new password immediately.

**Verified:** stored values begin `$argon2id$`; plaintext never appears in the row; `verify_password` returns `True` for the correct secret and `False` for a wrong one.

**Residual:** hashing is CPU-bound (~40–50 ms at these parameters) and runs in the event-loop thread inside the async handlers. CP2 bounds this with rate limits but does not offload it to a worker thread.

---

## 5. Session lifecycle

- Tokens are 256-bit values from `secrets.token_urlsafe(32)`; only `sha256(token)` is stored.
- Every session also has an independent 256-bit CSRF token, stored as a SHA-256 hash.
- Defaults: **idle expiry 8 hours**, **absolute expiry 30 days** (`PROTEUS_SESSION_IDLE_MINUTES`, `PROTEUS_SESSION_ABSOLUTE_DAYS`).
- `last_seen_at` and the idle deadline are advanced at most once per 60 seconds to limit write amplification.
- Login always issues a **new** session. A session cookie presented at login is revoked with reason `login_rotation` (fixation prevention).
- Logout revokes the current session (`logout`) and clears both cookies.
- Password reset revokes **all** of the user's active sessions (`password_reset`).
- A deactivated user cannot log in, and existing sessions fail the `status == 'active'` check.
- The session dependency rejects revoked, idle-expired, or absolutely expired sessions with `401`.

**Verified by tests:** rotation reason, expired-session rejection, logout revocation, reset-driven global revocation, and post-reset login behavior.

---

## 6. Cookie and CSRF policy

| Cookie | Flags | Contents |
|---|---|---|
| `proteus_session` (dev) / `__Host-proteus_session` (secure) | `HttpOnly`, `Secure` in production, `SameSite=Lax`, `Path=/` | Opaque session token |
| `proteus_csrf` / `__Host-proteus_csrf` | **not** `HttpOnly`, `Secure` in production, `SameSite=Lax`, `Path=/` | CSRF token, readable by first-party JS |

- `PROTEUS_ENV=production` defaults `Secure` to true; `SameSite=None` is rejected unless `Secure` is set; `__Host-` names are rejected without `Secure`.
- Unsafe auth requests require **all three**: a trusted `Origin` from `PROTEUS_ALLOWED_ORIGINS`, a CSRF cookie, and an `X-CSRF-Token` header equal to it and to the session's stored hash (constant-time comparison).
- `GET /api/auth/me` rotates the CSRF token if the cookie is missing or does not match the session hash.
- Protection is **not** SameSite-only: origin validation and the session-bound token are both enforced.

**Verified live and in tests:** logout without a token → `403`; wrong token → `403`; untrusted origin → `403`; missing origin → `403`; correct token → `204`.

---

## 7. Invite-only registration and bootstrap

- There is **no** registration HTTP endpoint and **no** invitation-creation HTTP endpoint.
- Invitations are created only by `scripts/invite_user.py` using `PROTEUS_DATABASE_URL` (application role). The raw token is printed once to stdout for out-of-band delivery; only its hash is stored.
- Default expiry is 168 hours; the CLI caps it at 1–720 hours.
- The CLI refuses to create a second active invitation for the same email (partial unique index) and never prints password material.
- Acceptance requires: existing token hash, not used, not revoked, not expired, and normalized email equal to the invitation's email. The invitation row is locked `FOR UPDATE`; the partial unique indexes plus conflict handling make concurrent double acceptance impossible.
- Password policy is enforced at acceptance; the account is created as `active` with `email_verified_at` set (invitation possession is the verification).
- There is **no default account and no default administrator**.
- The first operator therefore bootstraps by creating an invitation, not by seeding credentials.

**Verified:** email mismatch `400`, single-use `400` on reuse, expiry `400`, concurrent attempts produce exactly one account, and no raw token/hash appears in responses.

---

## 8. Password reset

- `POST /api/auth/password-reset/request` always returns `202` with the same message, whether or not the account exists.
- For an existing active account: any outstanding unused token is invalidated, then a new 256-bit token is stored as a hash with a **45-minute** expiry.
- The reset link is `${PROTEUS_PUBLIC_BASE_URL}/reset-password#token=…`. The token is in the **fragment**, so it is not sent to the server in a request line or Referer.
- The token is never returned in the HTTP response and is never logged.
- `POST /api/auth/password-reset/confirm` locks the token row, rejects used/expired/unknown tokens with a generic `400`, rehashes the password, burns the token, and revokes **all** sessions.
- Reuse of a consumed token returns `400`.
- The page at `/reset-password` handles both request and confirmation; it clears the fragment by navigating to `/login` after success.

**Email delivery:** CP2 does **not** claim production delivery. The default mailer raises `MailerUnavailable` (logged without secrets). Development can set `PROTEUS_MAILER=file`, which writes messages to the git-ignored `data/dev-mail/` directory; the API does not serve that directory. Live verification read the outbox and confirmed the fragment link.

**Residual:** the reset request path performs different work for existing and missing accounts (database lookup plus token creation and mailer attempt), so a timing observer may infer account existence despite the uniform body. CP2 does not attempt constant-time response shaping.

---

## 9. Rate limiting and abuse controls

| Action | Limit | Key | Store |
|---|---|---|---|
| Login (account) | 10 / 15 min | `client.host` + SHA-256-derived email key | In-process |
| Login (IP) | 30 / 15 min | `client.host` | In-process |
| Invitation acceptance | 10 / min | `client.host` | In-process |
| Reset request | 5 / hour | `client.host` + email key | In-process |
| Reset confirmation | 10 / hour | `client.host` | In-process |

- Keys never contain a raw email address.
- Exceeding a limit returns a generic `429` message.
- These are **process-local** controls built on `core.ratelimit.SlidingWindowLimiter`; they reset on restart, are per worker, and are not shared across replicas.
- Behind a reverse proxy, `request.client.host` is the proxy unless the deployment supplies a trusted client-IP mechanism; CP2 deliberately does not trust `X-Forwarded-For`.
- The limits are availability controls, not an authorization boundary or a substitute for account lockout.

---

## 10. Logging, leakage, and secret handling

- No request body, password, session token, invitation token, or reset token is logged.
- Only generic warnings are emitted (`Password reset requested but email delivery is not configured`, `Password reset email failed (Type)`).
- API responses expose the user's public fields, a CSRF token (by design), and session expiry timestamps; they never expose `password_hash` or any token hash.
- `tests/test_auth.py::test_sensitive_values_not_in_logs` asserts submitted passwords and `token=` values do not appear in captured logs.
- The frontend stores no credentials: session state is React memory; persistence is the `HttpOnly` cookie plus the JS-readable CSRF cookie. There is no `localStorage`/`sessionStorage` use for auth.
- The registration token is read from the URL fragment, not a query string; the reset token is likewise delivered and read from a fragment.
- The login and registration **request bodies** necessarily carry the password once, over the API connection; production must terminate TLS in front of the app (documented deployment requirement).

---

## 11. Frontend integration

- New routes: `/login`, `/register`, `/reset-password`; titles added.
- `AuthProvider` calls `GET /api/auth/me` once on load:
  - `200` → user is rendered,
  - `401` → signed-out state,
  - network/backend failure → treated as signed out.
- `AuthApiError` with `401` from logout is treated as an already-expired session and still clears local state.
- Header shows **Sign in** when signed out, or the email plus **Sign out** when signed in.
- Registration reads `#invite=` (with `?invite=` fallback); reset reads `#token=` (with query fallback for manually created links).
- The frontend performs client-side confirmation/length checks, but the server remains authoritative.
- No scanner route, workbench component, URL evaluator, AI panel, or export behavior was redesigned.

**Live browser verification (Firefox, real backend + real PostgreSQL through the Vite proxy):**

1. `/login` rendered inside the public shell.
2. Sign-in navigated to `/`, header changed to the email + Sign out, CSRF cookie present and the session cookie absent from `document.cookie` (HttpOnly).
3. Sign-out returned the header to **Sign in** and cleared all cookies.
4. After server-side session revocation, reloading the SPA showed **Sign in** (the `me` probe returned `401`).

**Residual:** there is no client-side expiry timer. A tab that stays open past the idle deadline keeps rendering the last known user until the next auth request or reload.

---

## 12. Preservation of existing behavior

No changes were made to scanner, scoring, candidate generation, URL-risk evaluation, AI analyst behavior, screenshot lifecycle, exports, or their schemas. The only additive backend surface is the auth package plus auth schemas in `core/schemas.py`.

Evidence:

- The pre-existing **423** backend tests still pass (now 439 with CP2).
- A live offline scan after CP2 (`brand=microsoft`, pass 1, no enrichment/inspection) completed at 100% with **282 findings** and a normal tier distribution (`CRITICAL=1, HIGH=64, LOW=22, WATCH=195`).
- AI behavior is unchanged: with no configured Gemini key the assistant returns `503`, not a fabricated answer.
- The 18 frontend contract/proxy tests pass, including the assertion that no obsolete scanner assumptions were reintroduced.

---

## 13. Database roles and deployment configuration

- Migrations run as `proteus_cp1_owner`; the app runs as `proteus_cp1_app`.
- Verified on the live database: `has_schema_privilege(app, 'public', 'CREATE') = false`; `SELECT/INSERT/UPDATE/DELETE` are granted on the identity tables.
- All application queries go through the async `DatabaseManager`; auth routes return `503` when the database is unavailable, while the scanner and public routes remain available.
- Migration command: `python -m alembic upgrade head` with `PROTEUS_MIGRATION_DATABASE_URL`.
- Runtime configuration (all optional, safe defaults):

| Variable | Default | Notes |
|---|---|---|
| `PROTEUS_DATABASE_URL` | unset | Required for auth; app role URL |
| `PROTEUS_ENV` | `development` | `production` enables Secure cookies by default |
| `PROTEUS_COOKIE_SECURE` | `false` in dev / `true` in production | Must be true in production |
| `PROTEUS_COOKIE_SAMESITE` | `lax` | `none` requires Secure |
| `PROTEUS_SESSION_COOKIE_NAME` / `PROTEUS_CSRF_COOKIE_NAME` | `proteus_*` / `__Host-proteus_*` when Secure | `__Host-` requires Secure |
| `PROTEUS_SESSION_IDLE_MINUTES` | `480` | Sliding idle window |
| `PROTEUS_SESSION_ABSOLUTE_DAYS` | `30` | Hard session lifetime |
| `PROTEUS_ALLOWED_ORIGINS` | `http://127.0.0.1:3000`, `http://localhost:3000`, `http://127.0.0.1:8000`, `http://localhost:8000` | Must be set to the real origin(s) |
| `PROTEUS_PUBLIC_BASE_URL` | `http://127.0.0.1:3000` | Used only in reset links |
| `PROTEUS_MAILER` | `unconfigured` | `file` enables the dev outbox |
| `PROTEUS_DEV_MAIL_DIR` | `data/dev-mail` | Git-ignored |

- **Same-origin deployment:** auth uses cookies and no CORS middleware is registered. The Vite proxy makes development same-origin; production must serve the SPA and API from the same origin (or a same-site reverse proxy). This is a deployment requirement, not an implemented feature.

---

## 14. Test evidence

All commands used the dedicated CP2 validation database (`proteus_cp1_test`); credentials came from the shell, not from committed files.

**CP2 auth suite**

```
python -m pytest tests/test_auth.py -q
# 16 passed
```

Coverage: Argon2id hashing, invite→login→me→logout, uniform login failures, hash-only storage, login rotation, expired sessions, invitation email binding/single-use/expiry, concurrent acceptance (exactly one account), reset request/confirm/reuse/expiry/global revocation, generic unknown-email behavior, CSRF + origin enforcement, cookie flags, login rate limiting, validation, and log leakage.

**Full backend**

```
python -m pytest -q
# 439 passed, 1 skipped, 8 subtests passed
```

**Frontend**

```
npm run lint    # tsc --noEmit: clean
npm test        # 18 passed
npm run build   # built successfully (pre-existing chunk-size warning)
```

**Schema and role checks**

```
python -m alembic check        # No new upgrade operations detected.
python -m alembic current      # 0003_identity (head)
```

**Live end-to-end (real Firefox → Vite proxy → FastAPI → PostgreSQL)**

| Step | Result |
|---|---|
| Invitation acceptance | `201` |
| `me` after acceptance | `200` |
| Logout without CSRF | `403` |
| Logout with CSRF | `204` |
| `me` after logout | `401` |
| Login from untrusted origin | `403` |
| Login | `200` |
| Reset request | `202`, no token in body |
| Outbox link | `/reset-password#token=…` |
| Reset confirmation | `204` |
| Login with old password | `401` |
| Login with new password | `200` |
| Reused reset token | `400` |
| Revoked-session reload | header shows **Sign in** |
| Offline scan after CP2 | `complete`, 282 findings |
| AI assistant without key | `503` |

**Not verified / could not verify**

- Real SMTP delivery (intentionally not configured).
- Multi-worker or multi-replica rate limiting.
- Production TLS/`Secure` cookie behavior behind a real HTTPS termination.
- Non-Chromium browser matrix (only Firefox was exercised).

---

## 15. Known limitations and residual risks

1. **Rate limiting is process-local** and resets on restart; it does not coordinate across workers or replicas. Not a security boundary.
2. **No production email delivery.** Password reset is only usable with the development file outbox or with an operator reading the token out of band. No email provider is claimed.
3. **Reset-request timing** can still differ between existing and missing accounts even though the response body is uniform.
4. **Argon2 runs on the event loop.** At 19 MiB / t=2 this is brief and rate-limited, but concurrent login attempts consume loop time.
5. **No CORS middleware.** Deployments must be same-origin. A separate-origin SPA would fail cookie and origin checks.
6. **Proxy IP attribution.** `request.client.host` is the proxy address unless the deployment handles client IPs; CP2 does not trust forwarded headers.
7. **No authorization or tenancy.** All scanner/export/URL/AI routes remain public; scan IDs act as bearer tokens. CP2 only authenticates the account surface.
8. **No password change, session listing/revocation UI, account deletion, or email verification change flow.**
9. **No client-side session-expiry timer.** The header reflects the last successful `me` or auth action.
10. **No brute-force lockout** beyond the sliding-window limits; no CAPTCHA, MFA, or breached-password check.
11. **Invitation acceptance reveals an existing account** to someone who already holds a valid invitation for that email (`409`). This is intentional for operator usability and is not reachable without the invitation.
12. **Email normalization lowercases the whole address**, which can merge technically case-sensitive local parts. This is a standard trade-off and is documented, not hidden.
13. **Global identity tables have no RLS.** This is correct for global identity but must be revisited when tenant-owned tables arrive.
14. **Session storage is database-backed**, so multiple workers would share sessions, but scan jobs and rate limits remain single-process; CP2 does not claim horizontal scalability.

---

## 16. Explicitly deferred

- CP3+: organizations, workspaces, memberships, roles, tenant authorization, RLS policies.
- Persistence of scans, URL inspections, AI conversations, screenshots, and exports.
- Password change, session management endpoints/UI, account deletion, email-change flow.
- Production email delivery and transactional-email templates.
- MFA, breached-password checks, CAPTCHA, and distributed rate limiting.
- Administrative UI for invitations (CLI only in CP2).
- Billing, monitoring, alerts, and API keys.

---

## Acceptance criteria — pass/fail

| # | Requirement | Result |
|---|---|---|
| 1 | First-party FastAPI auth only; no Firebase/Supabase/JWT browser sessions/external IdP | **PASS** — server-side sessions in PostgreSQL; no third-party identity |
| 2 | PostgreSQL + async SQLAlchemy + Alembic | **PASS** — migration `0003_identity`; `alembic check` clean |
| 3 | Argon2id password hashing | **PASS** — Argon2id, OWASP baseline parameters, rehash-on-login |
| 4 | Opaque server-side sessions | **PASS** — 256-bit tokens, SHA-256 stored, DB-backed |
| 5 | `HttpOnly`/`Secure`/`SameSite` cookies | **PASS** — HttpOnly session, Secure by default in production, SameSite=Lax; flags verified |
| 6 | CSRF protection beyond SameSite | **PASS** — session-bound double-submit token + trusted-origin validation |
| 7 | Invite-only; no open registration or invitation HTTP creation | **PASS** — invitation acceptance only; CLI bootstrap |
| 8 | Only identity tables; no org/workspace/role/scan/URL/AI/billing tables | **PASS** — four identity tables only |
| 9 | No plaintext passwords or raw session/reset/invitation tokens stored | **PASS** — hashes only; verified in DB and responses |
| 10 | No credentials in JSON responses, logs, or browser storage | **PASS** — password/token values absent from responses/logs; no browser storage used |
| 11 | No default account or default administrator | **PASS** — none seeded anywhere |
| 12 | Controlled admin/CLI bootstrap | **PASS** — `scripts/invite_user.py` with app-role DB URL |
| 13 | Password reset: single-use, expiring, revokes all sessions, no enumeration | **PASS** — 45-minute single-use token, all sessions revoked, uniform `202`/generic errors |
| 14 | Email provider not required if dev-only safe inspection exists | **PASS** — default unconfigured mailer; git-ignored, non-served dev outbox |
| 15 | Rate-limit login/invite/reset; document process-local limitation | **PASS** — limits implemented and documented as process-local |
| 16 | Preserve scanner, scan API/schemas, scoring, URL evaluator, AI behavior, screenshots, exports | **PASS** — 423 pre-existing tests pass; live scan works; AI behavior unchanged |
| 17 | Application DB role remains restricted | **PASS** — cannot create tables; DML only on granted tables |
| 18 | Add real-PostgreSQL tests for identity, CSRF, leakage, regressions | **PASS** — 16 auth tests plus full suite against PostgreSQL |
| 19 | Minimal frontend login/me/logout/session-expiry without route/UI redesign | **PASS** — three auth routes, header account slot; verified in Firefox |
| 20 | No commits, pushes, resets, stashes, or discarded changes | **PASS** — working tree preserved |
| 21 | Stop after CP2; no CP3 work | **PASS** — no organization/workspace/tenant code added |

---

## Final decision

**CP2 — PASS**, with the limitations in §15 accepted for this checkpoint.

Identity is first-party, invite-only, PostgreSQL-backed, and implemented without weakening the existing scanner or public API. The two limitations that must be addressed before any public/multi-worker deployment are **production email delivery** and **distributed rate limiting**; neither is claimed to work today. CP3 was not started.
