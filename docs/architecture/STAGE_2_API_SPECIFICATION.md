# PROTEUS — Stage 2 API Specification

**Date:** 2026-11-22
**Status:** Mixed. This specification documents the **34 implemented endpoints across 30 paths** (verified against the working tree) and separates them from the **planned, unimplemented** Stage 2 routes. Authentication is implemented for auth and organization routes (CP2/CP3) and, since CP4, for all customer-owned scan/export/screenshot/URL-inspection routes. Scanner execution and URL evaluation remain the same engines, now persisted.
**CP3 note:** tenant authorization and PostgreSQL RLS protect organization data only. There is still no ownership or authorization for scans, URL inspections, or AI records.
**Baseline:** `main` / `abc75a4` plus uncommitted working-tree changes.
**CP1 note:** a PostgreSQL foundation exists (async SQLAlchemy, Alembic, separated roles, RLS helper).
**CP2 note:** first-party identity is implemented against that foundation (users, sessions, invitations, password reset). Organizations, workspaces, roles, scan persistence, and preferences are still **not implemented**.
**Companion documents:** `PROTEUS_CURRENT_ARCHITECTURE.md`, `STAGE_2_IDENTITY_PERSISTENCE_DESIGN.md`, `../validation/CP2_IDENTITY_IMPLEMENTATION_REPORT.md`.

---

## 1. Conventions (current)

| Item | Current behaviour | Target behaviour |
|---|---|---|
| Base path | `/api` (plus legacy `/` static) | unchanged |
| Content type | `application/json` for JSON routes | unchanged |
| Authentication | Session cookie on `/api/auth/*` and `/api/organizations*`; scanner routes remain public in CP3 | Session required for account/tenant routes |
| Authorization | Active organization membership + role on organization routes; **none** on scanner routes | Org membership + role + resource ownership (CP4) |
| CSRF | `X-CSRF-Token` + `Origin` on unsafe auth and organization requests | Required header on all unsafe cookie-authenticated routes |
| Error body | FastAPI `{"detail": "..."}` | keep `detail`, add machine `code` |
| Rate limiting | Per-process, per-IP on 3 routes + 5 auth actions | Shared, per user/org + IP |
| Pagination | None | cursor pagination for lists |
| Idempotency | None | optional keys for scan/AI creation |
| Versioning | none (path-stable) | additive only; no breaking changes |

**Current rate limits**

| Route | Limit | Key |
|---|---|---|
| `POST /api/inspect-url` | 10/min (`PROTEUS_URL_RISK_RATE_LIMIT`) | `request.client.host` |
| `POST /api/ai/explain-domain` | 12/min (`PROTEUS_AI_RATE_LIMIT`) | `request.client.host` |
| `POST /api/ai/assistant` | 12/min (shared) | `request.client.host` |
| `POST /api/auth/login` | 30/15 min IP + 10/15 min IP+email | `client.host` |
| `POST /api/auth/invitations/accept` | 10/min | `client.host` |
| `POST /api/auth/password-reset/request` | 5/hour IP+email | `client.host` |
| `POST /api/auth/password-reset/confirm` | 10/hour | `client.host` |
| `POST /api/organizations` | 5/hour | authenticated user id |
| `POST /api/organizations/{id}/invitations` | 20/hour | authenticated user id |
| `POST /api/organization-invitations/accept` | 20/hour | authenticated user id |
| all others | none | — |

These are availability controls, not security boundaries. Auth and tenancy limits are **process-local** (see the CP2/CP3 reports).

---

## 2. Route inventory

| # | Method | Path | Implemented | Current auth | Target minimum role |
|---|---|---|---|---|---|
| 1 | POST | `/api/scan` | ✅ | session + CSRF + `X-Organization-Id`; member+ | Analyst |
| 2 | GET | `/api/scan/{scan_id}/status` | ✅ | session + scan membership | Viewer |
| 3 | GET | `/api/scan/{scan_id}/results` | ✅ | session + scan membership | Viewer |
| 4 | GET | `/api/export/csv` | ✅ | session + scan membership | Viewer |
| 5 | GET | `/api/export/json` | ✅ | session + scan membership | Viewer |
| 6 | GET | `/api/export/misp/{domain}` | ✅ | session + scan membership | Viewer |
| 7 | GET | `/api/takedown/{domain}` | ✅ | session + scan membership | Viewer |
| 8 | GET | `/api/screenshot/{scan_id}/{reference_id}` | ✅ | session + scan membership | Viewer |
| 9 | GET | `/` | ✅ | public | public static |
| 10 | POST | `/api/inspect-url` | ✅ | session + CSRF + `X-Organization-Id`; member+ | Analyst |
| 11 | POST | `/api/ai/explain-domain` | ✅ | none | Analyst |
| 12 | POST | `/api/ai/assistant` | ✅ | none | Viewer (quota) |
| 13 | POST | `/api/auth/login` | ✅ | public | — |
| 14 | POST | `/api/auth/logout` | ✅ | session + CSRF | any |
| 15 | GET | `/api/auth/me` | ✅ | session | any |
| 16 | POST | `/api/auth/invitations/accept` | ✅ | invitation token | — |
| 17 | POST | `/api/auth/password-reset/request` | ✅ | public (origin-checked) | — |
| 18 | POST | `/api/auth/password-reset/confirm` | ✅ | reset token | — |
| 19 | GET | `/api/organizations` | ✅ | session | any member |
| 20 | POST | `/api/organizations` | ✅ | session + CSRF | any authenticated user |
| 21 | GET | `/api/organizations/{organization_id}` | ✅ | active membership | viewer+ |
| 22 | PATCH | `/api/organizations/{organization_id}` | ✅ | owner/admin | admin |
| 23 | GET | `/api/organizations/{organization_id}/members` | ✅ | active membership | viewer+ |
| 24 | PATCH | `/api/organizations/{organization_id}/members/{user_id}` | ✅ | owner/admin | admin |
| 25 | DELETE | `/api/organizations/{organization_id}/members/{user_id}` | ✅ | owner/admin | admin |
| 26 | GET | `/api/organizations/{organization_id}/invitations` | ✅ | owner/admin | admin |
| 27 | POST | `/api/organizations/{organization_id}/invitations` | ✅ | owner/admin | admin |
| 28 | DELETE | `/api/organizations/{organization_id}/invitations/{invitation_id}` | ✅ | owner/admin | admin |
| 29 | POST | `/api/organizations/{organization_id}/transfer-ownership` | ✅ | owner | owner |
| 30 | POST | `/api/organizations/{organization_id}/deactivate` | ✅ | owner | owner |
| 31 | POST | `/api/organization-invitations/accept` | ✅ | session + matching email | — |
| 32 | GET | `/api/scans` | ✅ | session + `X-Organization-Id` | viewer+ |
| 33 | GET | `/api/url-inspections` | ✅ | session + `X-Organization-Id` | viewer+ |
| 34 | GET | `/api/url-inspections/{inspection_id}` | ✅ | session + `X-Organization-Id` | viewer+ |

> Earlier documents called routes 1–9 “nine pre-existing endpoints”. Route 9 is the legacy static page; there are **8 `/api` routes** in the original surface. Routes 13–18 are CP2; 19–31 are CP3; 32–34 are CP4 (scan/URL routes changed authentication in CP4).

---

## 3. Implemented contracts — original scan surface

### 3.1 `POST /api/scan`

**Purpose:** create an asynchronous scan job.
**Request (`ScanRequest`):**

```json
{
  "brand": "acmecorp.com",
  "scan_pass": 1,
  "online_enrich": false,
  "inspect_websites": false,
  "allowlist": ["acmecorp.net"]
}
```

| Field | Type | Notes |
|---|---|---|
| `brand` | string | required |
| `scan_pass` | `1` or `2` | 1 baseline, 2 drift check |
| `online_enrich` | bool | live DNS/RDAP/TLS/Geo/reputation |
| `inspect_websites` | bool | local browser inspection |
| `allowlist` | string[] | excluded registrable domains |

**200 (`ScanResponse`):** `{ "scan_id": "uuid", "status": "pending", "message": "..." }`
**Errors:** `422` validation.
**Future:** requires auth; `organization_id` derived from session, never the body; per-org scan quota.

### 3.2 `GET /api/scan/{scan_id}/status`

**200 (`ScanProgress`):** `scan_id`, `status` (`pending|running|complete|failed`), `progress_pct`, `current_step`, `domains_total`, `domains_processed`, `findings_so_far`, `started_at`, `updated_at`, `error`.
**Errors:** `404` unknown scan.
**Future:** `404` for other tenants (uniform), `401` unauthenticated; org-scoped lookup.

### 3.3 `GET /api/scan/{scan_id}/results`

**200 (`ScanResults`):** `scan_id`, `brand`, `scan_pass`, `online_enrich`, `inspect_websites`, `generated`, `tiers`, `impact`, `findings[]`, `geo[]`, `clusters[]`, `completed_at`.
**Errors:** `404` unknown; `409` not complete; `500` complete without results.
**Future:** same semantics under ownership; no shape change.

### 3.4 `GET /api/export/csv?scan_id={uuid}`

**200:** `text/csv` attachment (`proteus_triage_{scan_id}.csv`).
**404:** text `No scan data available`.
**Future:** org-scoped; viewer+.

### 3.5 `GET /api/export/json?scan_id={uuid}`

**200:** `application/json` attachment.
**404:** text `No scan data available`.

### 3.6 `GET /api/export/misp/{domain}?scan_id={uuid}`

**200:** MISP event JSON attachment.
**404:** `{"detail":"Scan not found"}` / domain not in scan.
**Future:** viewer+.

### 3.7 `GET /api/takedown/{domain}?scan_id={uuid}&channel={channel}`

**200:** `{ "report": "...", "misp": {...} }`, or `{ "error": "No active hosting observed..." }`.
**404:** scan/domain missing.
**Future:** analyst+; org-scoped.

### 3.8 `GET /api/screenshot/{scan_id}/{reference_id}`

**200:** `image/png`.
**403:** reference belongs to another scan (same process).
**404:** unknown scan/reference/file.
**503:** browser service unavailable.
**Notes:** reference must be allowlisted in that scan's findings; path re-validated under the screenshot directory. References are in-memory and lost on restart. URL-inspection screenshots are not attached to a scan and cannot be served here.

### 3.9 `GET /`

**200:** legacy static dashboard HTML (`static/index.html`).
**Future:** React production serving is **not implemented**; `/legacy` switch is not authorized.

---

## 4. Implemented contracts — URL risk

### `POST /api/inspect-url`

**Auth:** none today. **Limit:** 10/min/IP.
**Request:**

```json
{ "url": "https://portal.example/login", "brand": "example.com" }
```

| Field | Type | Constraints |
|---|---|---|
| `url` | string | 1–2048; `http`/`https`; public destination |
| `brand` | string? | ≤253; enables similarity/homoglyph/embedded-brand signals |

**200 (`UrlRiskEvaluation`):**

```json
{
  "url": "http://examp1e-login.example.net/verify?next=https://example.com",
  "final_url": "http://examp1e-login.example.net/verify?next=https://example.com",
  "hostname": "examp1e-login.example.net",
  "registrable": "example.net",
  "reference_brand": "example.com",
  "risk_score": 56,
  "severity": "HIGH",
  "confidence_score": 15,
  "confidence_level": "LOW",
  "confidence_factors": [],
  "confidence_missing": ["No live DNS/RDAP observations"],
  "similarity_pct": 82,
  "signals": [
    { "key": "insecure_http", "label": "Unencrypted HTTP scheme", "points": 12, "evidence": "Submitted scheme is http", "provenance": "lexical" },
    { "key": "url_lure_tokens", "label": "Credential or account lure keywords in URL", "points": 18, "evidence": "verify, login", "provenance": "lexical" },
    { "key": "redirect_query_param", "label": "Open-redirect style query parameter present", "points": 8, "evidence": "?next=https://example.com", "provenance": "lexical" },
    { "key": "lookalike_similarity", "label": "High lexical similarity (82%) to example.com", "points": 18, "evidence": "example.net ~ example.com", "provenance": "lexical" }
  ],
  "registration": {
    "registrar": null, "registration_date": null, "expiration_date": null,
    "created_days_ago": null, "abuse_contact": null,
    "statuses": [], "nameservers": []
  },
  "infrastructure": {
    "ips": [], "mx_records": [], "ns_records": [], "spf": null, "dmarc": null,
    "asn": null, "asn_org": null, "country_code": null, "country_name": null,
    "region": null, "netblock": null, "infra_role": null, "rdns": null,
    "tls_issuer": null, "tls_subject": null, "tls_not_before": null,
    "tls_not_after": null, "tls_fingerprint": null
  },
  "inspection": { "schema": "InspectionResultSchema" },
  "business_impact": { "schema": "ImpactSchema" },
  "evaluated_at": "2026-11-22T09:38:12Z"
}
```

**Errors:**

| Status | Condition |
|---|---|
| 422 | empty/malformed URL, non-http(s), localhost/internal name, private/loopback/link-local/CGNAT literal |
| 429 | client rate limit |
| 500 | unexpected evaluation failure |

**Security/behaviour notes:**
- No direct connection to the submitted host is made by the DNS/RDAP/certificate-transparency collectors (they query public services); navigation is the browser's responsibility and is SSRF-validated.
- **TLS fields are certificate-transparency metadata (crt.sh), not a direct handshake. Location fields are RDAP IP-network registration, not a GeoIP database.**
- Resolved non-public addresses are filtered out of `infrastructure.ips`; the shared policy includes CGNAT `100.64.0.0/10` and IPv4-mapped IPv6.
- Inspection failures appear in `inspection.errors`, never as a clean result.
- DNS rebinding remains a TOCTOU; deployment egress controls are still required.
- No persistence, ownership, or retention; screenshots from this path are not retrievable via the screenshot route.

---

## 5. Implemented contracts — AI

### 5.1 `POST /api/ai/explain-domain`

**Auth:** none today. **Limit:** 12/min/IP.
**Request:**

```json
{
  "domain": "acmecorp-login.com",
  "question": "Why is this scored 80/100?",
  "finding": {
    "brand": "acmecorp.com",
    "score": 80,
    "tier": "HIGH",
    "status": "FIXTURE",
    "candidate": { "technique": "homoglyph" },
    "signals": []
  },
  "history": [{ "role": "user", "text": "..." }]
}
```

| Field | Constraints |
|---|---|
| `domain` | 1–253 |
| `question` | ≤600 |
| `finding` | object; **≤768 KiB serialized**, strings ≤300,000 chars, keys ≤2,000, arrays ≤500, depth ≤10, `signals`/`initial_signals` ≤50 entries |
| `history` | ≤8 items; each `text` ≤2,000 chars; `role` is `user` or `assistant` |

**Body limit:** both AI endpoints enforce a hard **1 MiB** HTTP body cap before parsing. `Content-Length` is checked when present, and streamed bytes are counted so missing/misleading headers cannot bypass it.

**200 (`DomainAiExplanation`):** `provider`, `model`, `model_label`, `domain`, `in_scope`, `answer`, `executive_summary`, `key_risk_drivers[]`, `infrastructure_and_registration_notes[]`, `recommended_next_steps[]`.
**Refusal:** `in_scope: false` + fixed refusal; provider not called for obvious injection patterns. Rejected/oversized requests never invoke the provider.
**Errors:** `413` body too large; `422` validation (sanitized: `loc`/`msg`/`type` only, submitted values not echoed); `429` local/provider quota; `503` missing/invalid key; `404` model unavailable; `502`/`504` provider error/timeout. Upstream bodies are not echoed.

### 5.2 `POST /api/ai/assistant`

**Request:** `{ "message": "...", "history": [...], "context": { "route": "/scan/..." } }`; `message` ≤1,000; history ≤8 items with text ≤2,000 chars; `context` accepts only `route` (≤80) and rejects extra fields.
**Body limit:** 1 MiB (same middleware).
**200 (`ProteusAssistantResponse`):** `provider`, `model`, `model_label`, `reply`, `in_scope`.
**Errors:** same mapping (`413`/sanitized `422`/`429`/`503`/`404`/`502`/`504`).
**Grounding:** the system prompt lists only shipped capabilities (four permutation families, fixture/live lookup, optional inspection, scoring/confidence/impact, exports/takedown, URL evaluator) and explicitly denies accounts, saved history, monitoring, alerts, billing.

**Configuration:** `GEMINI_API_KEY` (required), `PROTEUS_AI_MODEL` (default `gemini-4-hydrogen`), `PROTEUS_AI_FALLBACK_MODEL` (default `gemini-3.1-flash-lite`), `PROTEUS_AI_TIMEOUT_SECONDS` (30), `PROTEUS_AI_RATE_LIMIT` (12).

> `gemini-4-hydrogen` is publicly documented (Nov 2026) but **not verified against this account's key**. No live AI request has succeeded in this environment.

---

## 6. Implemented contracts — authentication (CP2)

All auth routes are registered at `/api/auth`. Unsafe methods require a trusted
`Origin` (from `PROTEUS_ALLOWED_ORIGINS`); authenticated unsafe methods also
require `X-CSRF-Token` matching the CSRF cookie and the session's stored hash.

**Cookies**

| Cookie | Flags | Purpose |
|---|---|---|
| `proteus_session` / `__Host-proteus_session` | `HttpOnly`, `Secure` in production, `SameSite=Lax`, `Path=/` | Opaque 256-bit session token |
| `proteus_csrf` / `__Host-proteus_csrf` | JS-readable, `Secure` in production, `SameSite=Lax`, `Path=/` | Double-submit CSRF token |

Only SHA-256 hashes of session, invitation, and reset tokens are stored.

### 6.1 `POST /api/auth/login`

Request `{"email": "...", "password": "..."}`. Success `200` with
`{user, csrf_token, session}` and both cookies. Failures are a uniform `401
{"detail": "Invalid email or password"}` (unknown email, wrong password, or
deactivated account). A session cookie presented at login is revoked
(`login_rotation`). Passwords are verified with Argon2id; hashes are rehashed
when the policy changes.

### 6.2 `POST /api/auth/logout`

Requires a session, trusted `Origin`, and `X-CSRF-Token`. Revokes the current
session and clears both cookies. Returns `204`.

### 6.3 `GET /api/auth/me`

Requires a valid, unexpired session. Returns `{user, csrf_token, session}`.
Rotates the CSRF token if the cookie is missing or does not match the session.
Returns `401` otherwise.

### 6.4 `POST /api/auth/invitations/accept`

Request `{"token", "email", "password", "display_name"?}`. The invitation must
exist, be unused/unrevoked/unexpired, and match the normalized email. Creates
the user, burns the invitation, issues a session, and returns `201` with the
same shape as login. Errors: `400` invalid/expired invitation, `409` account
already exists. Row locking plus partial unique indexes prevent concurrent
double acceptance.

### 6.5 `POST /api/auth/password-reset/request`

Request `{"email"}`. Always returns `202` with a generic message, whether or not
the account exists. When it exists, a single-use token (45 minutes) is created,
any prior outstanding token is invalidated, and the link is handed to the mailer.
CP2 ships **no production email provider**; development can opt into a
file outbox (`PROTEUS_MAILER=file`). The token is never returned in the HTTP
response or written to logs.

### 6.6 `POST /api/auth/password-reset/confirm`

Request `{"token", "new_password"}`. Single-use, expiring, and revokes **all**
sessions for the user on success. Returns `204`; invalid/expired/reused tokens
return `400` with a generic message.

### 6.7 Bootstrap and invitation creation

There is no registration or invitation-creation HTTP endpoint for accounts. An operator runs
`python scripts/invite_user.py --email person@example.com [--expires-hours N]`
with `PROTEUS_DATABASE_URL`; the raw token is printed once for out-of-band
delivery and only its hash is stored. There is no default account and no
default administrator. Organization invitations are different: an owner/admin
creates them through the API, bound to an existing authenticated account's email.

---

## 7. Implemented contracts — organizations and tenancy (CP3)

All organization routes require a valid CP2 session. Unsafe methods also require
a trusted `Origin` and `X-CSRF-Token`. The server validates active membership
before setting the transaction-local organization context; PostgreSQL RLS then
enforces isolation.

**Roles**

| Role | Read org/members | Edit settings | Invite | Change roles / remove | Transfer | Deactivate |
|---|---|---|---|---|---|---|
| owner | ✅ | ✅ | ✅ (admin/member/viewer) | ✅ (not self, not owner) | ✅ | ✅ |
| admin | ✅ | ✅ | ✅ (member/viewer) | ✅ (member/viewer only) | ❌ | ❌ |
| member | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| viewer | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |

- Every user has exactly one personal workspace (`kind: "personal"`); it is private, cannot be deactivated, and cannot use membership/invitation/transfer endpoints.
- Shared organizations have exactly one active owner. Ownership moves only through the transfer endpoint (old owner becomes `admin`).
- Unknown organization ids and non-membership both return the same `404 Organization not found`. Valid membership with insufficient role returns `403`.
- Deactivation sets `status: "inactive"`, revokes pending invitations, and immediately hides the organization from all tenancy routes.
- Invitation tokens are 256-bit, stored as SHA-256 hashes, expire after 7 days, are single-use, and are bound to the invited email. Only `admin`, `member`, and `viewer` can be invited.
- Raw invitation tokens are **never** returned in production. In `PROTEUS_ENV=development` only, the creation response includes one-time `dev_invitation_token`/`dev_accept_url`; delivery otherwise depends on the configured mailer (unconfigured by default).

**Response shapes**

```json
// OrganizationPublic
{"id": "…", "name": "Acme", "slug": "acme", "kind": "shared",
 "status": "active", "owner_user_id": null, "role": "owner",
 "created_at": "2026-11-22T12:00:00Z"}

// MembershipPublic
{"user_id": "…", "email": "a@example.com", "display_name": "A",
 "role": "member", "status": "active", "created_at": "…"}

// OrganizationInvitationPublic
{"id": "…", "organization_id": "…", "email": "b@example.com",
 "role": "member", "status": "pending", "invited_by_user_id": "…",
 "created_at": "…", "expires_at": "…", "accepted_at": null,
 "revoked_at": null, "dev_invitation_token": null, "dev_accept_url": null}
```

`POST /api/organization-invitations/accept` returns the joined `OrganizationPublic`
with the caller's new role. The caller's authenticated email must match the
invitation; acceptance never creates an account.

---

## 8. Implemented contracts — persistent intelligence (CP4)

All customer-owned scan and URL data now requires a CP2 session. Creation
(`POST /api/scan`, `POST /api/inspect-url`) additionally requires trusted
`Origin`, `X-CSRF-Token`, and `X-Organization-Id`; the role must be owner,
admin, or member (viewer is read-only). Reads addressed by scan UUID derive the
organization from the persisted scan, revalidate active membership, and return a
uniform `404` for missing/non-member/inactive cases.

**Persistence**

- `POST /api/scan` inserts `scans(status=queued)` and returns the unchanged
  `ScanResponse` (`status: pending`). BackgroundTasks claims the row atomically,
  persists throttled progress, then atomically commits findings, clusters,
  `scan_summaries`, and `status=completed`.
- `GET /api/scan/{id}/status` reads the persisted row (`queued→pending`,
  `running→running`, `completed→complete`, `failed/cancelled→failed`). Sanitized
  failure text is exposed only for terminal failures.
- `GET /api/scan/{id}/results` rebuilds the exact `ScanResults` from JSONB
  payloads (`payload_version=1`) and persisted summary; incomplete scans return
  `409`.
- Exports/takedown/screenshot keep their response formats but now require scan
  membership. Exports never bypass tenant checks.
- Restart recovery: queued scans are re-scheduled at startup; interrupted
  `running` scans become `failed` with `failure_code=interrupted`. Exact resume
  is not supported.
- Screenshot retrieval remains live-process-only; durability is not claimed.

**URL inspections**

- `POST /api/inspect-url` returns the unchanged evaluation fields plus additive
  `inspection_id`. SSRF policy, provenance, unavailable-source states, and
  scoring are unchanged.
- `GET /api/url-inspections?limit=&offset=` and
  `GET /api/url-inspections/{id}` require `X-Organization-Id` and active
  membership; tenant ids are never inferred from the client.
- Failed evaluations persist a `failed` row with a sanitized code/message; the
  original `422` is still returned.
- Default retention is 180 days (`PROTEUS_URL_INSPECTION_RETENTION_DAYS`),
  enforced by a bounded maintenance function in batches of 500.

---

## 9. Planned endpoints (NOT implemented)

These are design commitments from `STAGE_2_IDENTITY_PERSISTENCE_DESIGN.md` §13. They must not be called or documented as available.

| Area | Method + path | Target role | Notes |
|---|---|---|---|
| Auth | `POST /api/auth/password/change` | any | rotate; not in CP3 |
| Auth | `GET/DELETE /api/auth/sessions…` | any | session management; not in CP3 |
| Workspaces | `POST /api/organizations/{id}/switch` | member | client selection only today; no server default |
| Workspaces | `GET /api/workspaces…` | member | organizations are the workspace model; no separate API |
| Scans | `GET /api/scans/{id}` | viewer | metadata endpoint; status/results exist, list exists |
| Scans | `DELETE /api/scans/{id}` | analyst own/admin any | soft delete; no scan retention in CP4 |
| Scans | `POST /api/scan/{id}/cancel` | analyst own/admin any | `cancelled` state reserved; no endpoint |
| Preferences | `GET/PUT /api/preferences` | any | requires identity |
| History | `GET /api/history/scans` | member | superseded by `GET /api/scans` |
| History | `GET/DELETE /api/history/scans/{id}` | member | rehydrate/delete results |

### Future authorization semantics

| Situation | Status |
|---|---|
| No/invalid session | `401` |
| Authenticated, not a member of the active workspace | `403` |
| Member, insufficient role | `403` |
| Resource in another tenant | `404` (uniform; do not leak existence) |
| Resource missing/soft-deleted | `404` |
| Scan not complete | `409` (unchanged) |

### Future CSRF

Unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) will require `X-CSRF-Token` matching the session; `Origin`/`Sec-Fetch-Site` validated. Login is protected by strict origin checks and fresh session issuance.

---

## 10. OpenAPI and compatibility

- The FastAPI OpenAPI document is the authoritative machine-readable schema. All 34 endpoints across 30 paths are registered and visible.
- CP4 adds authentication and organization headers to scan/URL routes (breaking for unauthenticated callers) but preserves success response shapes; `UrlRiskEvaluation` gains additive `inspection_id`.
- Existing response models are unchanged. Scanner, export, URL-risk, and AI routes stay public in CP3; adding required auth to them is a later, documented breaking change.
- New routes are additive; no existing path or field was renamed.
- No pagination exists today; list endpoints are planned.
- No `/api/health` endpoint exists.

---

## 11. Change log

| Date | Change |
|---|---|
| 2026-11-22 | Added `POST /api/inspect-url`, `POST /api/ai/explain-domain`, `POST /api/ai/assistant`; documented current public auth, limits, and configuration. |
| 2026-11-22 | Clarified that the “nine pre-existing endpoints” count includes `/`; there are 8 `/api` routes from the original surface. |
| 2026-11-22 | Marked all auth/workspace/org/scan-list/preferences/history routes as **planned, not implemented**. |
| 2026-11-22 | CP2: added the six implemented `/api/auth/*` routes, cookie/CSRF contract, auth rate limits, and invitation/bootstrap flow; removed them from the planned list. |
| 2026-11-22 | CP3: added organizations, personal workspaces, memberships, organization invitations, roles, tenant context, and RLS; 31 endpoints across 27 paths. |
| 2026-11-22 | CP4: persisted scans/findings/clusters/summaries and URL inspections; authenticated scan/URL routes; added scan/URL history; 34 endpoints across 30 paths. |
