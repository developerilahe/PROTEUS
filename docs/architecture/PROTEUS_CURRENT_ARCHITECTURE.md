# PROTEUS — Current Architecture (authoritative overview)

**Date:** 2026-11-22
**Status:** Current-state description, verified against the working tree. This document separates **implemented**, **partial**, **planned**, and **deferred** functionality. It does not describe planned identity or persistence as if they exist.
**Repository:** `C:\Users\hm\PROTEUS`
**Baseline:** branch `main`, HEAD `abc75a4`, `0 0` vs `origin/main`; no stash. The working tree contains uncommitted changes (see §12). No commit or push was made.
**Companion documents:**
- Target architecture and rationale: `STAGE_2_IDENTITY_PERSISTENCE_DESIGN.md`
- Endpoint contracts: `STAGE_2_API_SPECIFICATION.md`
- Reconciliation findings and readiness: `../validation/ARCHITECTURE_RECONCILIATION_REPORT.md`

**Legend:** ✅ implemented · ◐ partial · ⬜ planned · ⏸ deferred (decision made, not scheduled).

---

## 1. What PROTEUS is today

PROTEUS is a **single-process FastAPI application with a React SPA**. It generates lookalike-domain candidates for a brand, scores them deterministically, optionally performs bounded live DNS/RDAP lookups plus certificate-transparency and IP-registration metadata, optionally inspects candidate websites with a local Playwright browser, and presents findings in an analyst workspace with dossiers, maps, clusters, exports, and a takedown draft.

It now also provides:
- a **single-URL risk evaluator** (distinct from brand-candidate scoring),
- **Gemini-backed AI explanation** for a finding,
- a **Gemini-backed product assistant**,
- a merged public landing/marketing experience,
- **invite-only first-party accounts** with opaque server-side sessions and password reset (CP2).

It has **no resource-level authorization for scanner data**: organizations, memberships, roles, and first-party sessions exist (CP2/CP3), but scanner, export, URL-risk, and AI routes remain public and scan IDs still behave as bearer tokens. Persisted tenant-owned data is limited to organizations, memberships, and organization invitations; scan jobs still live in a process-local dictionary and disappear on restart.

---

## 2. System context

```mermaid
flowchart LR
    subgraph Client
        SPA["React SPA<br/>Vite dev :3000"]
    end

    subgraph Server["FastAPI :8000 (Granian, 1 worker)"]
        API["HTTP routes<br/>30 registered paths"]
        ENGINE["Core engine<br/>permutations · scoring · analysis · intel · exporters"]
        BROWSER["Playwright BrowserService<br/>SSRF policy + inspection"]
        MEM[("In-flight scan execution")]
        DISK[("data/screenshots")]
        PG[("PostgreSQL<br/>identity · tenancy · scans")]
    end

    subgraph External
        DNS["System DNS resolver"]
        RDAP["RDAP bootstrap / registries"]
        CRTSH["crt.sh"]
        REP["VirusTotal / URLHaus<br/>(when keys configured)"]
        GEM["Google Gemini API"]
        WEB["Candidate websites"]
        STATIC["Legacy static UI / static assets"]
    end

    SPA -->|"/api/* via Vite proxy"| API
    API --> ENGINE
    API --> BROWSER
    API --> MEM
    API --> DISK
    API -->|"/api/auth · org · scans · url"| PG
    API --> DNS
    API --> RDAP
    API --> CRTSH
    API --> REP
    API -->|AI routes| GEM
    BROWSER --> WEB
    API -->|"/"| STATIC
```

**Trust boundaries**
- The browser is untrusted input; inspection is isolated per context and guarded by an application SSRF policy plus deployment egress controls (still required).
- External providers are untrusted data sources; provenance is preserved.
- The SPA is untrusted; it is never the authorization boundary. CP2 authenticates browser sessions with `HttpOnly` cookies plus a CSRF double-submit token, but no route yet performs role or tenant authorization.

---

## 3. Runtime topology

| Component | Current implementation | Notes |
|---|---|---|
| ASGI server | Granian, `--workers 1` | Single process; BackgroundTasks execution requires this (DB claiming prevents duplicate execution, but distributed workers are not claimed). |
| Backend | FastAPI + Pydantic v2 | `app.py` is the routing/orchestration layer. |
| Engine | `core/*` pure/deterministic modules | Unchanged by the recent increment except additive URL/AI modules. |
| Browser | Playwright Chromium, `chromium_sandbox=True`, no `--single-process` | `ignore_https_errors=True`; effective sandbox requires runtime verification. |
| Frontend | React 19 + Vite 8 + TypeScript | No router library, no state library, no data-fetch library. |
| Persistence | **PostgreSQL (CP1–CP4)** | Async SQLAlchemy, Alembic, owner/app roles, RLS. Identity, tenancy, scans/findings/clusters/summaries, and URL inspections are durable. Screenshot refs remain process-local; PNGs on disk. |
| AI | Gemini REST over `urllib` in a worker thread | Requires `GEMINI_API_KEY`; returns 503 when absent. |

---

## 4. Frontend architecture

### 4.1 Routes (implemented)

| Path | Rendering | Status |
|---|---|---|
| `/` | Sticky public header → 3D hero → example dashboard → scanner → capabilities/packaging → footer | ✅ |
| `/how-it-works` | Full-screen 3D walkthrough + About Us section | ✅ |
| `/scan/{id}` | App bar + workspace (`ProteusWorkbench`) | ✅ restore implemented |
| `/dashboard` | Redirect: last scan id → `/scan/{id}`, otherwise `/` | ✅ |
| `/demo` | Redirect → `/how-it-works` | ✅ |
| `/login` | Sign-in form inside the public shell | ✅ |
| `/register` | Invitation acceptance (`#invite=` fragment) | ✅ |
| `/reset-password` | Request or confirm a password reset (`#token=` fragment) | ✅ |
| `/organizations` | Organization list, switching, members, invitations | ✅ |
| any other path | Real 404 with recovery actions | ✅ |

### 4.2 Application structure

```
frontend/src/
├── main.tsx                 StrictMode + createRoot
├── App.tsx                  route table + ErrorBoundary + global AI widget
├── app/
│   ├── router.tsx           matchRoute, navigate, useLocation, useQueryParam (unused), Link, scroll/title
│   ├── ErrorBoundary.tsx    global fallback + dev-only diagnostics
│   ├── auth/AuthProvider.tsx `me` bootstrap, sign-in/out, session-expiry reset
│   ├── organizations/OrganizationProvider.tsx list + active organization selection
│   ├── scanContext.ts       sessionStorage helpers (last scan id used; others unused)
│   ├── layouts/             PublicLayout (sticky header) · AppLayout (workspace bar)
│   ├── pages/               Home · Briefing · Scan · Login · Register · ResetPassword · Organizations · NotFound
│   └── ui/states.tsx        Skeleton / EmptyState / ErrorState
├── components/
│   ├── ProteusWorkbench.tsx 1.3k lines; launch + 5 dashboard views
│   ├── workbench/           DossierPane (5 tabs incl. AI) · WorldThreatMap · TakedownModal · shared
│   ├── UrlRiskEvaluator.tsx single-URL calculator
│   ├── DomainAiPanel.tsx    finding explanation (AI)
│   ├── FloatingAiAssistant.tsx global assistant
│   ├── landing/…            SiteStickyHeader · DemoDashboardPreview · ProteusLandingSections · ProteusAboutUs
│   └── ProteusVoxelHero / ProteusBriefing3D
├── data/demoExampleScan.ts  static example (labelled FIXTURE / illustrative)
├── lib/                     presentation · filter
├── api/normalize.ts         DTO → view-model seam
├── api/auth.ts              cookie-based auth client (no token storage)
├── api/organizations.ts     tenant API client (selection only, server-authorized)
├── lib/organization.ts      pure role/selection helpers
└── styles/                  reset · tokens · shell · landing · ai · auth · organizations · inline-tokens
```

### 4.3 State and data flow

| State | Where | Survival |
|---|---|---|
| Scan lifecycle, view, filter, search, selected domain | `ProteusWorkbench` local state | Page lifetime; scan restored from `/scan/{id}` |
| View/filter in URL | **Not wired** (`useQueryParam` exists, no consumers) | No |
| Launch prefs / per-scan context | Helpers exist in `scanContext.ts`; **not wired** | No |
| Last scan id | `sessionStorage` via `getLastScanId` | Tab lifetime; used by `/dashboard` redirect |
| Identity session | `HttpOnly` session cookie + JS-readable CSRF cookie | Server session lifetime (8 h idle / 30 d absolute by default) |
| AI analysis/chat | In-memory module caches inside components | Tab lifetime |
| Example dashboard | Static `data/demoExampleScan.ts` | Permanent (illustrative) |

Data fetching remains raw `fetch`: `POST /api/scan` → poll status → fetch results. URL checks and AI calls are single requests. There is no cache/query layer.

### 4.4 Styling and accessibility

- Hand-written CSS + design tokens (`styles/reset.css`, `tokens.css`, `shell.css`, `landing.css`, `ai.css`, plus `proteus/*.css`).
- `index.css` **no longer imports Tailwind**, but `tailwindcss` and `@tailwindcss/vite` remain installed and the Vite plugin is still registered. This is a cleanup gap, not a visual dependency.
- 19 inline `style={{}}` objects remain (18 in `ProteusWorkbench`, 1 in `ProteusBriefing3D`); new URL/AI components use classes.
- Implemented a11y: skip links, one `h1` per public page, ErrorBoundary, focus-visible rings, tab/tabpanel roles, per-route `document.title`, scroll restoration, reduced-motion handling in 3D scenes.
- Missing: URL-addressable view/filter state; full responsive navigation on every workspace surface; complete inline-style removal.

---

## 5. Backend architecture

### 5.1 Modules

| Module | Responsibility | Status |
|---|---|---|
| `app.py` | 30 paths, lifespan (browser/orchestrator/database/recovery), scan execution, AI/URL wiring | ✅ |
| `persistence/*` | Durable scans, findings, clusters, summaries, URL history, recovery, retention | ✅ CP4 |
| `auth/*` | Password hashing, opaque sessions, CSRF, invitations, reset, rate limits | ✅ CP2 |
| `tenancy/*` | Organizations, memberships, invitations, authorization, tenant context | ✅ CP3 |
| `db/models.py` | Identity, organization, membership, and invitation tables | ✅ CP2/CP3 |
| `core/permutations.py`, `normalize.py`, `confusables.py`, `lures.py`, `similarity.py` | Candidate generation / normalization | ✅ unchanged |
| `core/scoring.py`, `core/analysis/*` | Risk, confidence, impact, clustering, correlation | ✅ unchanged |
| `core/intel.py` | DNA/drift/timeline/OSINT/geo/clusters | ✅ unchanged |
| `core/resolver.py`, `core/enrichment/*` | Bounded live collection + fixtures + cache | ✅ unchanged |
| `core/inspection/*` | Browser inspection, SSRF network policy, orchestrator | ✅ (sandbox enabled; docs stale) |
| `core/exporters.py` | CSV/JSON/MISP/takedown generation | ✅ unchanged |
| `core/url_risk.py` | URL-specific signals, scoring, confidence, impact | ✅ new |
| `core/ai_analyst.py` | Gemini prompts, sanitization, refusals, errors | ✅ new |
| `core/ratelimit.py` | Process-local sliding window | ✅ new |
| `core/schemas.py` | API contracts + URL/AI/auth models | ✅ additive |

### 5.2 Endpoint inventory (30 registered paths)

| # | Method(s) + path | Purpose | Auth today | Limit today | Durable state |
|---|---|---|---|---|---|
| 1 | `POST /api/scan` | Start scan | Session + CSRF + `X-Organization-Id`, member+ | 10/hour/user | `scans` (queued) |
| 2 | `GET /api/scan/{id}/status` | Progress | Session + scan membership | None | `scans` |
| 3 | `GET /api/scan/{id}/results` | Results | Session + scan membership | None | findings/clusters/summary |
| 4 | `GET /api/export/csv` | CSV export | Session + scan membership | None | Findings |
| 5 | `GET /api/export/json` | JSON export | Session + scan membership | None | Findings/clusters |
| 6 | `GET /api/export/misp/{domain}` | MISP bundle | Session + scan membership | None | Findings |
| 7 | `GET /api/takedown/{domain}` | Takedown draft | Session + scan membership | None | Findings |
| 8 | `GET /api/screenshot/{scan_id}/{ref}` | Screenshot PNG | Session + scan membership | None | Live refs + disk (not durable) |
| 9 | `GET /` | Legacy static dashboard | Public | None | Static files |
| 10 | `POST /api/inspect-url` | URL risk evaluation | Session + CSRF + `X-Organization-Id`, member+ | 10/min/IP + 10/min/user | `url_inspections` |
| 11 | `POST /api/ai/explain-domain` | Finding explanation | **None** | 12/min/IP | Ephemeral |
| 12 | `POST /api/ai/assistant` | Product assistant | **None** | 12/min/IP | Ephemeral |
| 13 | `POST /api/auth/login` | Session issuance | Public + origin | 30/15 min/IP + 10/15 min IP+email | Session row |
| 14 | `POST /api/auth/logout` | Revoke current session | Session + CSRF | None | Session row |
| 15 | `GET /api/auth/me` | Current user/CSRF | Session | None | Session row |
| 16 | `POST /api/auth/invitations/accept` | Invite-only registration | Invitation token | 10/min/IP | User + session |
| 17 | `POST /api/auth/password-reset/request` | Send reset link | Public + origin | 5/hour IP+email | Reset token |
| 18 | `POST /api/auth/password-reset/confirm` | Consume reset token | Reset token | 10/hour/IP | User + reset token |
| 19 | `GET/POST /api/organizations` | List / create organizations | Session | 5/hour/user on create | Organizations |
| 20 | `GET/PATCH /api/organizations/{id}` | Read / update organization | Member; owner/admin to edit | None | Organizations |
| 21 | `GET /api/organizations/{id}/members` | Member directory | Active member | None | Memberships |
| 22 | `PATCH/DELETE /api/organizations/{id}/members/{user_id}` | Role change / removal | Owner/admin per matrix | None | Memberships |
| 23 | `GET/POST /api/organizations/{id}/invitations` | List / issue invitations | Owner/admin + tenant context | 20/hour/user | Org invitations |
| 24 | `DELETE /api/organizations/{id}/invitations/{invitation_id}` | Revoke invitation | Owner/admin per matrix | None | Org invitations |
| 25 | `POST /api/organizations/{id}/transfer-ownership` | Atomic owner transfer | Owner | None | Memberships |
| 26 | `POST /api/organizations/{id}/deactivate` | Deactivate shared org | Owner | None | Organizations |
| 27 | `POST /api/organization-invitations/accept` | Accept org invitation | Session + matching email | 20/hour/user | Memberships |
| 28 | `GET /api/scans` | Paginated scan history | Session + `X-Organization-Id` | None | `scans` |
| 29 | `GET /api/url-inspections` | Paginated URL history | Session + `X-Organization-Id` | None | `url_inspections` |
| 30 | `GET /api/url-inspections/{id}` | Stored URL evaluation | Session + `X-Organization-Id` | None | `url_inspections` |

> “Nine pre-existing endpoints” in earlier reports counts route 9 (`/`). There are **8 routes under `/api`** from the original surface. Routes 13–18 are CP2; 19–27 are CP3; 28–30 are CP4 (and scan/URL routes changed authentication in CP4).

### 5.3 Scan lifecycle (implemented, PostgreSQL-backed)

```mermaid
sequenceDiagram
    participant UI as React workspace
    participant API as FastAPI
    participant BG as BackgroundTasks
    participant DB as PostgreSQL
    participant Engine as core engine

    UI->>API: POST /api/scan + X-Organization-Id
    API->>DB: insert scans(status=queued)
    API-->>UI: {scan_id, status: pending}
    API->>BG: run_scan_job(scan_id, org, worker)
    BG->>DB: atomic claim queued→running (lease)
    loop per candidate
        BG->>Engine: resolve + analyze
        BG->>DB: throttled progress (status=running)
    end
    BG->>Engine: sort, clusters, geo, impact, confidence
    BG->>DB: findings+clusters+summary+completed (one tx)
    UI->>API: GET status/results (membership-checked)
    Note over DB: restart: queued rescheduled;<br/>running marked failed(interrupted)
```

**Durability:** completed scans and their results survive restarts and are reloaded from PostgreSQL. In-flight execution is not resumable: an interrupted `running` scan becomes `failed` with a sanitized reason. Queued scans are re-scheduled at startup. The Stage 5 budgets and thread offload remain in force. Screenshot references remain process-local (§10).

### 5.4 URL risk pipeline (implemented)

```mermaid
sequenceDiagram
    participant UI as URL Check view
    participant API as FastAPI
    participant UR as core.url_risk
    participant R as DynamicResolver
    participant B as BrowserService
    participant P as DNS/RDAP/crt.sh

    UI->>API: POST /api/inspect-url {url, brand?}
    API->>API: per-IP limit (10/min)
    API->>UR: evaluate_url_risk
    UR->>UR: parse, reject schemes/local/private literals
    UR->>R: resolve(host, registrable)
    R->>P: bounded lookups
    UR->>B: inspect(final URL)  [optional]
    B->>B: SSRF pre-flight, request/redirect checks
    UR->>UR: lexical/observed signals, score, confidence, impact
    UR-->>API: UrlRiskEvaluation
    API-->>UI: result (provenance per signal)
```

**Evidence model:** signals carry `lexical | static | observed`; inspection failures are surfaced in `inspection.errors`; private resolved addresses are filtered from the response. **It is not merged with brand-candidate scoring.** SSRF specifics and residuals are in the reconciliation report.

**Source accuracy:** the evaluator does **not** perform a direct TLS handshake and does **not** use a GeoIP database. TLS fields come from the certificate-transparency lookup (crt.sh) when available; location fields come from RDAP IP-network registration. UI copy was corrected in CP0.5 to say "IP registration location" and "certificate-transparency data".

### 5.5 AI pipeline (implemented, configuration-gated)

```mermaid
sequenceDiagram
    participant UI as AI panel / assistant
    participant API as FastAPI
    participant AI as core.ai_analyst
    participant G as Gemini API

    UI->>API: POST /api/ai/… (finding or message + history)
    API->>AI: per-IP limit (12/min)
    AI->>AI: validate, sanitize, injection refusal
    alt in-scope
        AI->>G: generateContent (system + bounded prompt)
        G-->>AI: JSON or text
        AI->>AI: parse/truncate
        AI-->>API: labelled response
    else refused
        AI-->>API: in_scope=false + refusal
    end
    API-->>UI: response or 503/429/502
```

**Guarantees:** missing key → 503 (never a fabricated answer); output labelled AI-generated; system prompt describes only shipped capabilities. **Not implemented:** token/cost accounting, usage attribution, persistence, conversation storage.

### 5.6 Identity pipeline (implemented, CP2)

```mermaid
sequenceDiagram
    participant B as Browser
    participant API as FastAPI /api/auth
    participant DB as PostgreSQL
    participant M as Mailer (dev file / unconfigured)

    B->>API: POST /login (Origin checked)
    API->>DB: user lookup + Argon2id verify
    API->>DB: insert session (hash of opaque token + CSRF hash)
    API-->>B: Set-Cookie session (HttpOnly) + CSRF
    B->>API: POST /logout (CSRF header + Origin)
    API->>DB: revoke session, clear cookies
    B->>API: POST /password-reset/request
    API->>DB: invalidate old tokens, insert single-use token
    API->>M: reset link (#token fragment, never logged by HTTP)
```

**Model:** `users`, `user_sessions`, `invitations`, `password_reset_tokens`. Only token hashes are stored; no organizations, roles, or tenant ownership exist. Invitations are created only by `scripts/invite_user.py`; there is no registration or invitation HTTP endpoint and no default account.

**Boundaries:** sessions expire after 8 h idle / 30 d absolute by default. Password reset revokes every session. All unsafe auth routes require a trusted `Origin` and, when authenticated, `X-CSRF-Token`. Rate limits and the file mailer are development-grade (process-local / no delivery), not production controls.

### 5.7 Tenancy pipeline (implemented, CP3)

```mermaid
sequenceDiagram
    participant B as Browser
    participant API as FastAPI /api/organizations
    participant AUTH as auth deps
    participant TC as tenancy deps
    participant DB as PostgreSQL (RLS)

    B->>API: request with session + org id
    API->>AUTH: validate session (CP2)
    AUTH->>DB: set_config('app.current_user_id', user, true)
    API->>TC: load membership for org/user
    TC->>DB: SELECT own membership (RLS visible pre-context)
    alt no active membership / unknown org
        TC-->>B: 404 (uniform)
    else authorized
        TC->>DB: set_config('app.current_organization_id', org, true)
        TC-->>API: TenantContext (role)
        API->>DB: tenant-scoped query under RLS
        Note over DB: policies require active membership
    end
```

**Model:** every user has one personal organization (kind `personal`, owner FK) created in the same transaction as the account. Shared organizations have one active owner, plus admins/members/viewers. Membership is the sole authorization source; `owner` is unique per organization and changes only through the transfer endpoint.

**Context:** user context is set first; organization context only after membership validation. Both use `set_config(..., true)` with bound values. Session close/commit/rollback clears them; pool reuse is tested.

**RLS:** organizations and organization invitations are ENABLE+FORCE; memberships are ENABLE only so the narrow SECURITY DEFINER boolean predicate `is_active_organization_member()` can read them. The app role is a non-owner with no `BYPASSRLS` and no `CREATE`. Missing or incorrect context yields zero tenant rows.

**Not implemented:** resource authorization for scans/URL/AI (still public), persistent business data (CP4), invitation email delivery, distributed rate limiting.

---

## 6. State and storage inventory

| Store | Contents | Durability | Owner |
|---|---|---|---|
| `scan_jobs` dict | Scan request, progress, results | Process lifetime only | None |
| `BrowserService._screenshot_refs` | reference → path map | Process lifetime | None |
| `data/screenshots/` | PNG evidence | Disk; no retention policy | None |
| `EnrichmentCache` | Provider responses | Process lifetime | None |
| `sessionStorage` | last scan id (used), launch prefs/per-scan context (helpers unused) | Tab lifetime | Browser |
| Browser component caches | AI answers/chat | Tab lifetime | Browser |
| Static `data/demoExampleScan.ts` | Illustrative example | Source-controlled | — |
| Database | PostgreSQL: Alembic version, RLS helpers, CP2 identity, CP3 tenancy, and CP4 scans/findings/clusters/summaries/URL inspections. No AI conversation or billing data. | Persistent | Migration owner/app roles |
| Redis/Celery/broker | **None** — scan execution uses in-process BackgroundTasks + DB claiming | N/A | N/A |

---

## 7. Implemented / partial / planned matrix

| Capability | State |
|---|---|
| Deterministic candidate generation, scoring, tiers | ✅ |
| Fixture and bounded live lookup | ✅ |
| Optional website inspection + evidence | ✅ (screenshot lifecycle partial) |
| Dossier, map, clusters, OSINT/change views | ✅ |
| CSV/JSON/MISP exports, takedown draft | ✅ |
| `/scan/{id}` deep link + refresh restore | ✅ |
| Real 404, ErrorBoundary, titles, skip links | ✅ |
| Public landing/demo/About/sticky header | ✅ (uncommitted) |
| URL risk evaluator | ✅ |
| Gemini explanation + assistant | ✅ (needs key/model verification) |
| URL-synced view/filter state | ⬜ |
| Session/launch context wiring | ⬜ |
| Inline-style removal / Tailwind dependency cleanup | ◐ |
| Authentication / sessions / CSRF | ✅ CP2: invite-only accounts, opaque sessions, Argon2id, CSRF + origin checks |
| Organizations / roles / tenancy / RLS | ✅ CP3: organizations, personal workspaces, memberships, invitations, server-side matrix, tenant context, RLS |
| PostgreSQL / migrations / scan persistence | ✅ CP4: scans, findings, clusters, summaries, URL inspections persisted with RLS; AI persistence deferred |
| Saved history / preferences / billing | Scan + URL history ✅; preferences/billing deferred |
| Monitoring / alerts / API keys | ⏸ |
| AI usage metering / cost attribution | ⬜ |
| Durable URL inspection history | ✅ CP4 (180-day default retention) |
| Durable screenshot evidence | ⏸ deferred (process-local refs) |

---

## 8. Security posture (summary)

- **Authentication (CP2)** is first-party and invite-only. Passwords use Argon2id; sessions are opaque server-side records delivered in `HttpOnly`/`SameSite=Lax` cookies (`Secure` in production); unsafe auth routes require a CSRF token and trusted `Origin`. **Scanner/export/URL/AI routes remain public:** tenancy authorizes the organization surface only; scan IDs behave as bearer tokens until CP4.
- **Tenancy (CP3):** membership is the authorization source. Organization ids from clients are untrusted; the tenant dependency validates an active membership before setting transaction-local context. RLS blocks cross-tenant reads/writes and wrong-context access; the app role cannot bypass or disable it. The only privileged SQL is a boolean membership predicate (SECURITY DEFINER, pinned search_path).
- **Identity operations are development-grade where stated:** rate limiting is process-local; email delivery is unconfigured unless the file outbox is enabled; there is no password-change or session-management endpoint.
- **URL evaluator** has meaningful application-layer SSRF controls, including CGNAT and IPv4-mapped IPv6 blocking (CP0.5), but a DNS-rebinding TOCTOU residual and no egress isolation remain. Not safe for untrusted public exposure without fixes and network controls.
- **AI endpoints** are public and cost-bearing; data is sent to Google; there is no quota, usage attribution, or cost monitoring. **CP0.5 added a 1 MiB body cap, schema field/history limits, and sanitized validation errors.**
- **Screenshot evidence** references are in-memory, not durable; scan screenshots and URL-inspection screenshots use different browser instances; retrieval requires scan membership but still depends on the live process. CP4 explicitly does not claim screenshot durability.
- **Rate limiting** is per-process and per-IP/user; it is not a security boundary and does not survive multi-worker deployment.
- **Database (CP1–CP4):** separate migration-owner and application roles; the app role cannot create tables and does not own the schema. Identity tables are global (no RLS); tenant tables use RLS. `scans`/`url_inspections` are ENABLEd (maintenance functions run as owner), result tables are ENABLE+FORCE; organizations/invitations remain FORCE. Tenant context is transaction-local (`set_config(..., true)`) and cannot survive a transaction. PostgreSQL is required for scan/URL/auth/tenancy operations; the static page and pure calculation modules remain available.
- **Scan execution:** single-process BackgroundTasks. DB claim/lease prevents duplicate execution; interrupted scans fail rather than resume.
- **Deployment controls** (egress policy, sandbox verification, resource limits) remain required; `ignore_https_errors=True` weakens certificate validation during inspection. Application validation errors no longer echo submitted content (CP0.5).

Full findings, severities, and mitigations: `docs/validation/ARCHITECTURE_RECONCILIATION_REPORT.md`.

---

## 9. Source map

| Area | Source |
|---|---|
| Routes / lifespan / scan execution | `app.py` |
| Contracts | `core/schemas.py` |
| Durable intelligence | `persistence/*`, `db/models.py`, `migrations/versions/0005_persistent_intelligence.py` |
| Deterministic engine | `core/models.py`, `scoring.py`, `permutations.py`, `triage.py`, `analysis/*` |
| Live collection | `core/resolver.py`, `core/enrichment/*` |
| Inspection + SSRF policy | `core/inspection/browser.py`, `network.py`, `orchestrator.py` |
| Exports | `core/exporters.py` |
| URL risk | `core/url_risk.py` |
| AI | `core/ai_analyst.py` |
| Rate limiting | `core/ratelimit.py` |
| Database foundation | `db/*`, `migrations/*`, `alembic.ini` |
| Identity | `auth/*`, `db/models.py`, `migrations/versions/0003_identity.py`, `scripts/invite_user.py` |
| Tenancy | `tenancy/*`, `db/models.py`, `migrations/versions/0004_tenancy.py` |
| Frontend shell/routes | `frontend/src/App.tsx`, `app/*` |
| Auth UI | `frontend/src/app/auth/AuthProvider.tsx`, `app/pages/{Login,Register,ResetPassword}Page.tsx`, `api/auth.ts`, `styles/auth.css` |
| Organization UI | `frontend/src/app/organizations/*`, `app/pages/OrganizationsPage.tsx`, `api/organizations.ts`, `lib/organization.ts`, `styles/organizations.css` |
| Scan/URL persistence UI | `ProteusWorkbench.tsx` (org headers, history, switch reset), `UrlRiskEvaluator.tsx` (org headers, history) |
| Workspace | `frontend/src/components/ProteusWorkbench.tsx`, `workbench/*` |
| URL/AI UI | `UrlRiskEvaluator.tsx`, `DomainAiPanel.tsx`, `FloatingAiAssistant.tsx` |
| Landing | `SiteStickyHeader.tsx`, `DemoDashboardPreview.tsx`, `ProteusLandingSections.tsx`, `ProteusAboutUs.tsx` |
| Tests | `tests/*.py`, `frontend/tests/*` |

---

## 10. Known limitations

1. Scan and URL data is organization-owned and authenticated; AI explanation/assistant remain public and customer-data authorization for AI history is deferred.
2. Scans, findings, clusters, summaries, and URL inspections persist. Screenshot refs and AI conversations do not; interrupted running scans become failed and are not resumable.
3. AI requires `GEMINI_API_KEY`; model IDs documented externally but not account-verified; no quotas/cost tracking.
4. URL evaluator: CGNAT is now blocked (CP0.5); DNS-rebinding residual and no egress isolation remain; screenshots orphaned.
5. Stage 1 incomplete: URL state, context wiring, inline styles, Tailwind cleanup, no Stage 1 validation report.
6. Single-process architecture limits job execution and rate limiting; scan execution uses DB claims but no distributed workers.
7. Legacy static UI remains at `/`; React is served by Vite in development only.
8. Identity gaps: no production email delivery, no password-change/session-management/account-deletion endpoints, no multi-worker session coordination, and no client-side expiry timer.
9. Tenancy gaps: no member self-leave endpoint, no organization deletion/reactivation, one owner per organization, and memberships are the only role source (no custom roles).
10. Persistence gaps: no scan deletion or configurable scan retention, no cancellation endpoint, no idempotency keys, no screenshot durability, and no AI usage/conversation persistence.
