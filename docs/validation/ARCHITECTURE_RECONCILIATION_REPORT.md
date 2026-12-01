# PROTEUS — Architecture Reconciliation & Stage 2 Readiness Report

**Date:** 2026-11-22
**Scope:** Analysis and documentation only. No application source, dependency, schema, migration, or configuration was changed. Nothing was committed or pushed.
**Baseline:** `main` / `abc75a4`, `0 0` vs `origin/main`, no stash, uncommitted working tree preserved.
**Method:** Direct source inspection of `app.py`, `core/*`, `core/inspection/*`, `core/enrichment/*`, `frontend/src`, tests, and prior validation documents; live probes against the running local services; browser checks. Claims below cite files/functions; where a property could not be verified, it is marked **UNVERIFIED**.

---

## 1. Repository baseline

| Item | Value |
|---|---|
| Branch / HEAD | `main` / `abc75a43046774f915daae53c1a357ded3681ad6` |
| Ahead / behind | `0 / 0` vs `origin/main` |
| Stash | none |
| Commits this increment | none |
| Working tree | substantial uncommitted work (listed below) |

**Modified:** `app.py`, `core/schemas.py`, `frontend/src/App.tsx`, `ProteusBriefing3D.tsx`, `ProteusVoxelHero.tsx`, `ProteusWorkbench.tsx`, `workbench/DossierPane.tsx`, `index.css`, `main.tsx`, `proteus/editorial.css`, `proteus/scenario-data.js`, `proteus/workbench.css`, `types/proteus-api.ts`.

**Added (untracked):** `core/url_risk.py`, `core/ai_analyst.py`, `core/ratelimit.py`, `tests/test_url_risk_api.py`, `tests/test_ai_api.py`, `docs/architecture/*`, `frontend/src/app/*`, `frontend/src/styles/*`, `frontend/src/components/{UrlRiskEvaluator,DomainAiPanel,FloatingAiAssistant,DemoDashboardPreview,ProteusLandingSections,ProteusAboutUs,SiteStickyHeader}.tsx`, `frontend/src/data/demoExampleScan.ts`.

**Test baseline (last fresh runs):**

| Suite | Result |
|---|---|
| Backend `pytest -q` | **351 passed, 1 skipped, 8 subtests passed** |
| New endpoint tests (URL + AI) | **21 passed** |
| Frontend `tsc --noEmit` | pass |
| Frontend unit tests | **18/18 pass** |
| `dev-integration.mjs` | **12/12 PASS** |
| `vite build` | pass (chunk-size warning pre-existing) |

**Implication:** the repository is a working single-process demo with uncommitted changes. Any deployment or handoff must carry the working tree, not HEAD alone.

---

## 2. Actual API inventory

The app registers **12 routes** (verified from `app.py` decorators and `openapi.json`):

| # | Route | Purpose | Auth | Rate limit | State |
|---|---|---|---|---|---|
| 1 | `POST /api/scan` | Start scan | none | none | in-memory job |
| 2 | `GET /api/scan/{id}/status` | Progress | none | none | in-memory |
| 3 | `GET /api/scan/{id}/results` | Results | none | none | in-memory |
| 4 | `GET /api/export/csv` | CSV | none | none | regenerated |
| 5 | `GET /api/export/json` | JSON | none | none | regenerated |
| 6 | `GET /api/export/misp/{domain}` | MISP | none | none | regenerated |
| 7 | `GET /api/takedown/{domain}` | Takedown draft | none | none | regenerated |
| 8 | `GET /api/screenshot/{scan_id}/{ref}` | PNG | none | none | in-memory refs + disk |
| 9 | `GET /` | Legacy static UI | public | none | static files |
| 10 | `POST /api/inspect-url` | URL risk | none | 10/min/IP | ephemeral |
| 11 | `POST /api/ai/explain-domain` | AI explanation | none | 12/min/IP | ephemeral |
| 12 | `POST /api/ai/assistant` | AI assistant | none | 12/min/IP | ephemeral |

**Correction to prior wording:** the “nine pre-existing endpoints” includes `/`; there are **8 original `/api` routes**, not nine. There is no health endpoint.

---

## 3. New URL intelligence architecture

### 3.1 Pipeline (verified)

`POST /api/inspect-url` → `core/url_risk.evaluate_url_risk`:

1. `_prepare` parses the URL, enforces `http`/`https`, rejects localhost/internal suffixes, and rejects private/loopback/link-local/reserved **literal** addresses. Userinfo is stripped from the navigation target and scored as a signal.
2. `DynamicResolver(online=True).resolve(host, registrable)` performs bounded live collection. Collectors query public services: system DNS, RDAP bootstrap, crt.sh, VirusTotal/URLHaus when keys exist. **They do not connect to the submitted host.**

   **Documented vs actual:** the evaluator does **not** perform a direct TLS handshake and does not use a GeoIP database. TLS fields are certificate-transparency metadata from crt.sh; location is derived from RDAP IP-network registration. UI copy saying "GeoIP" is an overstatement and should be corrected. The live probe returned `SOURCE_UNAVAILABLE` for certificates, so TLS fields were empty.
3. Optional `BrowserService.inspect(url)` performs the only direct HTTP navigation. It runs pre-flight SSRF validation, per-request interception, redirect validation, and post-navigation validation.
4. Signals are assembled from lexical structure, brand similarity, live registration/mail posture, and observed page/forms/redirects. Scores are capped at 100; severity is score-based.
5. Confidence uses `core.analysis.calculate_confidence`; impact uses `assess_business_impact`. Neither alters scan scoring.
6. The response includes per-signal provenance (`lexical | static | observed`), registration/infrastructure data, the full inspection schema, and `evaluated_at`.

### 3.2 Verified protections

| Control | Status |
|---|---|
| Scheme allowlist | ✅ |
| localhost/internal host suffix rejection | ✅ |
| Private/loopback/link-local/reserved literal rejection | ✅ |
| DNS-based pre-navigation hostname validation | ✅ in browser policy; **not in the resolver pre-check** (resolver does not connect to the host) |
| Redirect validation | ✅ per request + post-navigation |
| Private resolved addresses filtered from response | ✅ |
| Inspection failure surfaced, not treated clean | ✅ |
| Per-IP rate limit | ✅ process-local |
| CGNAT/shared space `100.64.0.0/10` | ✅ **blocked** (CP0.5); DNS rebinding remains a TOCTOU |
| DNS rebinding | ⚠️ TOCTOU residual; requires egress controls |
| Egress isolation | ❌ not in application; required at deployment |
| IPv6 literal branch | ⚠️ unreachable (`urlsplit().hostname` strips brackets); hostname path still blocks |
| IPv4-mapped IPv6 | ✅ `is_private=True` in Python 3.14 for mapped private/loopback addresses |
| Screenshot retention/ownership | ❌ URL-inspection screenshots are orphaned; refs are in-memory |

### 3.3 Architecture judgment

The URL evaluator is a **distinct capability**, not a scan subtype. It should become its own durable `url_inspections` record (optional MVP) with organization ownership, not a `scan_findings` row. Its signals, scoring, and provenance must remain separate from brand-candidate scoring.

---

## 4. New Gemini AI architecture

### 4.1 Flow (verified)

`core/ai_analyst` uses Gemini REST (`generateContent`) over stdlib `urllib` in `asyncio.to_thread`:

- Key: `GEMINI_API_KEY`, sent in `x-goog-api-key`; absent → 503.
- Primary model `gemini-4-hydrogen`, fallback `gemini-3.1-flash-lite` on model-unavailable errors.
- `temperature 0.2`, `maxOutputTokens 1024`; JSON mode for explanations.
- Per-IP limiter (12/min), 30 s timeout.
- Findings are reduced to a bounded snapshot (signals ≤14, strings capped, control chars stripped); history is trimmed (4 turns explain, 8 assistant).
- Injection/abuse patterns are refused before the provider call.
- Upstream bodies are not echoed; errors map to 429/503/404/502/504.
- The assistant prompt describes only shipped capabilities and explicitly denies accounts, saved history, monitoring, alerts, and billing.

### 4.2 Verified gaps

| Gap | Evidence | Consequence |
|---|---|---|
| No provider abstraction | Gemini-specific URL/body in one module | Provider switch requires rewriting the module, not a config change |
| No token/cost capture | `usageMetadata` is not read or stored | No quotas, cost attribution, or abuse analysis |
| No user/org attribution | No identity exists | Cannot meter per customer |
| Unbounded request body | `AiExplainRequest.finding: dict`, history text unbounded | **Remediated in CP0.5:** 1 MiB body cap + explicit schema limits |
| Prompt injection residual | `inspection.title` and signal evidence are attacker-influenced and included in the prompt | Model may be swayed despite framing; output validation is structural, not factual |
| Sensitive data to third party | Domain, IPs, registrar, abuse contact, TLS, signals are sent to Google | Privacy/compliance exposure; no redaction or DPA |
| Model availability | `gemini-4-hydrogen` is publicly documented (Nov 2026); no key exists here | **UNVERIFIED** against this account; demo must verify before use |
| No persistence | Analyses/chats are in-memory | No audit/reproducibility; no billing basis |

### 4.3 Long-term design

Introduce a `ModelProvider` protocol (request, model, tokens, latency, error) with Gemini as the first adapter. Persist **`ai_usage_events`** for every request (org, user, endpoint, model, tokens, estimated cost, status, latency) and optionally **`ai_analyses`** for saved explanations. Do **not** persist conversations by default.

---

## 5. Updated frontend architecture

| Area | State | Evidence |
|---|---|---|
| Routes: `/`, `/how-it-works`, `/scan/{id}`, `/dashboard` redirect, `/demo` redirect, 404 | ✅ | `app/router.tsx`, `App.tsx` |
| ErrorBoundary with recovery + dev-only diagnostics | ✅ | `app/ErrorBoundary.tsx` |
| Public sticky header + landing + example dashboard + About | ✅ uncommitted | new components, `editorial.css` |
| `/scan/{id}` restore after refresh | ✅ | `loadScan` in `ProteusWorkbench.tsx`; browser test restored 262 findings |
| URL-synced view/filter state | ❌ | `useQueryParam` has no consumers |
| Session/launch context wiring | ❌ | only `getLastScanId` used; other `scanContext` helpers unused |
| Inline styles | ◐ 19 remain (18 workbench, 1 briefing); new URL/AI components clean |
| Tailwind | ◐ CSS import removed; deps and Vite plugin remain |
| URL Check workspace tab | ✅ | `UrlRiskEvaluator` as fifth view |
| AI Analyst dossier tab + global assistant | ✅ | `DomainAiPanel`, `FloatingAiAssistant` |
| Auth UI / profile / history / preferences | ⏸ deferred | not present |
| Stage 1 validation report | ❌ missing | `docs/validation/` has no Stage 1 report |
| Background token consistency | ✅ `#07080a` via tokens | body computed `rgb(7,8,10)` |
| No horizontal overflow (1440/768) | ✅ verified | browser probes |

The frontend is internally coherent for an unauthenticated demo. It is **not** an authenticated product shell, and Stage 1 is not fully closed (F-2/F-3/F-4/F-5/F-6/F-7).

---

## 6. Database requirements

**Current:** CP1 established a PostgreSQL foundation (async SQLAlchemy, Alembic, owner/application roles, RLS helper). **There are no business tables yet**; all scan state is still in `scan_jobs`, screenshot refs are in memory, and PNGs are on disk. See `docs/validation/CP1_POSTGRESQL_FOUNDATION_REPORT.md`.

### 6.1 Required for the original target (CP1–CP4)

Identity/tenancy: `users`, `user_credentials`, `sessions`, `password_reset_tokens`, `organizations`, `organization_memberships`, `organization_invitations`; intelligence: `scans`, `scan_findings`, `scan_clusters`; operations: `security_events`. See the design doc §4 for columns/constraints.

### 6.2 Additive entities for new capabilities

| Entity | Why | MVP | Ownership | Retention | Shape |
|---|---|---|---|---|---|
| `url_inspections` | Durable URL evaluation history / reports | Optional (recommended) | Org + creator | 90–365 days configurable | scalar columns + JSONB signals/registration/infrastructure/inspection |
| `ai_usage_events` | Quotas, cost, abuse, billing basis | Required when AI is exposed | Org + user | 13 months | scalar token/cost/status columns |
| `ai_analyses` | Saved explanations for audit | Optional | Org + user + subject | 90 days | scalar metadata + JSONB output |
| `ai_conversations/messages` | Chat history | No | — | — | Deferred; privacy cost, no requirement |

**Do not** persist every URL check or chat turn. Treat URL evaluations as temporary operational data unless saved; treat AI usage as metering data, not customer content.

### 6.3 RLS and privileges

RLS must cover `scans`, `scan_findings`, `scan_clusters`, `url_inspections`, `ai_usage_events`, `ai_analyses`, and `organization_*`. The application role must be **non-owner**, with `FORCE ROW LEVEL SECURITY`; migrations run as a separate owner role. This remains unimplemented.

**Updated ER diagram:** design doc §21.3.

---

## 7. Identity and tenant architecture

### 7.1 Current state

No users, sessions, cookies, CSRF, roles, or organizations. Every `/api` route is public. Scan IDs are effectively bearer tokens.

### 7.2 Target security per endpoint

| Endpoint | Target | Role | Ownership |
|---|---|---|---|
| `POST /api/scan` | auth | Analyst | org; creator |
| status/results/exports/screenshot | auth | Viewer | scan org |
| takedown | auth | Analyst | scan org |
| `POST /api/inspect-url` | auth (or metered anon) | Analyst | org; creator |
| `POST /api/ai/*` | auth | Analyst/Viewer | subject org; usage record |
| `GET /` | public | — | — |

Cross-tenant reads return **404**; same-tenant insufficient role returns **403**. Organization IDs are never accepted from the client for scoping.

### 7.3 Invitation design

1. **New user:** owner/admin creates an invitation (email, role, expiring hashed token) → invitee registers with token, email, password → user + personal org + membership created in one transaction.
2. **Existing user:** authenticated user accepts the invitation → membership added; no second identity created. Email mismatch requires owner/admin reissue.
3. Self-service registration stays disabled by default until verification/abuse controls exist.

### 7.4 Sessions and CSRF

Opaque 256-bit session token hashed at rest, `HttpOnly`/`Secure`/`SameSite=Lax`, idle + absolute expiry, rotation on login/password change, revoke-all, reuse detection. CSRF via per-session token header + Origin checks. None of this is implemented.

### 7.5 Anonymous data migration

There is no durable anonymous data today. Once identity exists, old in-memory scans cannot be backfilled. URL inspections and AI usage created before auth are ephemeral; no ownership migration is required unless persistence is added first. **Decision needed if URL evaluations become durable before auth.**

---

## 8. Security assessment

Severity reflects the current deployment (single-process, no auth) and the intended public product.

| ID | Severity | Finding | Evidence | Scenario / impact | Mitigation | Blocks public? |
|---|---|---|---|---|---|---|
| S1 | **Critical** | No authentication/authorization on 11 `/api` routes | `app.py` route decorators; no `Depends` | Anyone can create scans, read results, export data, trigger takedowns if they know/guess IDs | Implement CP2/CP3; require session + org scope on every route | **Yes** |
| S2 | **High** | Scan IDs act as bearer tokens (IDOR) | `scan_jobs.get(scan_id)` in status/results/exports/screenshot | Cross-user data access once multiple users exist | Ownership-scoped repository + uniform 404 | **Yes** |
| S3 | **High** | Public URL evaluator is expensive and abuse-prone | `POST /api/inspect-url`; per-IP 10/min; browser + outbound collectors | IP rotation/scripted abuse drives CPU, browser, provider traffic | Auth or anonymous quota; per-user/org limits; egress budget | **Yes** |
| S4 | **High** | SSRF policy misses CGNAT `100.64.0.0/10` | `core/inspection/network.py::_is_private_or_reserved`; Python `is_private=False` | In CGNAT environments, browser could reach shared-space services | Add `100.64.0.0/10` to policy; enforce egress firewall | **Yes** |
| S5 | **High** | AI endpoints are public and cost-bearing | `app.py` AI routes; no auth/quota | Cost abuse, denial of wallet, data exposure via prompts | Auth + quota + usage records + budget alerts | **Yes** |
| S6 | **High** | Sensitive investigation data sent to Google | `core/ai_analyst._safe_finding_snapshot` includes IPs, registrar, abuse contact, TLS | Privacy/compliance breach; customer data leaves the boundary | Redaction option, DPA, explicit disclosure, opt-in | **Yes** |
| S7 | **Medium** | DNS rebinding TOCTOU | `network.py` doc; browser resolves then Chromium re-resolves | A rebinding host could reach an internal address between checks | Egress deny-by-default; pin resolved IPs where possible | Yes, absent egress |
| S8 | **Medium** | URL request body has no size cap on `finding`/history; AI JSON unbounded | `AiExplainRequest.finding: dict`; history text unbounded | Memory/CPU DoS | Server/proxy body limit (e.g. 256 KB) + schema max lengths | No, but fix before public |
| S9 | **Medium** | Prompt injection via attacker-controlled page title / signal text | `inspection.title` included in AI snapshot; system framing only | Model may deviate, leak instructions, or assert false claims | Treat output as untrusted, validate/refuse, strip rich text, limit telemetry | No, residual |
| S10 | **Medium** | Screenshot refs are in-memory; scan and URL inspections use different browser instances | `BrowserService._screenshot_refs`; `app.py` lifespan creates two services; screenshot route checks scan findings | Evidence lost on restart; URL screenshots unreachable; disk grows without retention | Durable evidence table/object store; unify browser instance; retention/cleanup | No, but evidence integrity |
| S11 | **Medium** | In-process, per-IP limiter | `core/ratelimit.py`; `request.client.host` | Multi-worker bypass; proxy concentrates all users; IP rotation bypass | Shared store; user/org keys; trusted proxy handling | No, but required to scale |
| S12 | **Medium** | `ignore_https_errors=True` in inspection | `browser.py` context | MITM/self-signed pages accepted as evidence; trust issue | Decide policy; record certificate errors; do not silently trust | No, document |
| S13 | **Medium** | No CSRF/session/security headers (future) | No auth implemented | Once auth lands, misconfiguration could expose sessions | Implement design §8/§10; same-origin; headers | N/A now, yes later |
| S14 | **Medium** | No tenant isolation / RLS | No DB | Cross-tenant leakage when persistence lands | CP3 + RLS + non-owner role | Future blocker |
| S15 | **Medium** | Scan jobs lost on restart | `scan_jobs` dict; app warning | Data loss; unreachable mid-scan work | CP4 persistence + reaper | Product blocker |
| S16 | **Low** | Dead IPv6 literal branch | `is_destination_allowed` checks `host.startswith("[")`; `urlsplit().hostname` strips brackets | No bypass (hostname resolution still blocks), but misleading | Parse `::`/bracketed literals explicitly | No |
| S17 | **Low** | No AI/URL audit or usage records | No persistence | No abuse forensics, cost attribution, or quotas | `ai_usage_events`, request IDs, structured logs | No |
| S18 | **Low** | Model IDs not account-verified | `GEMINI_API_KEY` absent; public docs exist | Demo may fail with 404/503 | Verify key/model before demo; keep fallback | No |
| S19 | **Low** | Legacy `/` static and duplicate `/static` mount | `app.py` | No auth on legacy UI; confusion | Retire/redirect when React serving is authorized | No |
| S20 | **Info** | No CORS; dev relies on Vite proxy | `vite.config.ts` | Split-origin deployment would need CORS + SameSite=None | Keep same-origin | No |

### 8.1 Post-CP0.5 status (2026-11-22)

CP0.5 remediated the application-layer items below. This does **not** authorize public deployment.

| Finding | Status after CP0.5 |
|---|---|
| S4 — CGNAT policy gap | **Fixed** in `core/inspection/network.py`; 34 regression tests; live `422` |
| S8 — unbounded AI bodies/fields | **Fixed**: 1 MiB ASGI body cap + schema finding/history/context limits |
| S9 — prompt injection residual | **Unchanged** (mitigated framing/refusal only) |
| S16 — dead IPv6 literal branch | **Fixed** via generic `ipaddress.ip_address` parsing |
| Validation errors echoing input | **Fixed**: sanitized `loc`/`msg`/`type` only |
| Source copy (TLS handshake / GeoIP) | **Corrected** in frontend and AI prompt |
| S1/S2/S3/S5/S6/S7/S10–S15/S18/S19 | **Remain**; tracked in the roadmap |

See `docs/validation/CP0_5_SECURITY_REMEDIATION_REPORT.md`.

**Deployment blockers:** S1–S3, S5–S7, S10 (evidence), S13/S14 when auth lands, and the deployment egress/sandbox gates in `DEPLOYMENT_SECURITY_REQUIREMENTS.md`. Rate limiting alone does **not** make public endpoints safe. CP0.5 removes the CGNAT/body-size gaps; authentication, tenancy, quotas, persistence, screenshot lifecycle, and DNS-rebinding egress controls remain.

**Documentation corrections:** the deployment-security document is stale on browser sandboxing (code now sets `chromium_sandbox=True`, no `--single-process`); effective sandboxing still requires runtime verification. `gemini-4-hydrogen` is publicly documented but not operationally verified here.

---

## 9. Stage 1 discrepancy reconciliation

| Item | Claimed | Verified | Status |
|---|---|---|---|
| F-1 `/scan/{id}` restore | fixed | `loadScan` fetches status/results; refresh restored 262 findings | ✅ Fixed |
| F-2 URL-synced view/filter | — | `useQueryParam` exported, no consumers | ❌ Not done |
| F-3 session context wiring | — | only `getLastScanId` used; launch/context helpers unused | ❌ Not done |
| F-4 inline styles | zero | 19 remain (18 workbench, 1 briefing); new components clean | ◐ Partial |
| F-5 dead CSS (`inline-tokens.css`) | — | imported, effectively unused | ❌ Not done |
| F-6 Tailwind cleanup | removed | CSS import gone; deps + Vite plugin remain | ◐ Partial |
| F-7 Stage 1 validation report | — | absent from `docs/validation/` | ❌ Not done |
| New public UI | — | sticky header, landing, demo (fixture-labelled), About | ✅ (uncommitted) |
| New AI/URL UI | — | URL tab, AI dossier tab, floating assistant | ✅ (AI needs key) |
| Real 404 / ErrorBoundary / titles / skip links | — | present and browser-verified | ✅ |

---

## 10. Updated implementation roadmap

| Checkpoint | Scope | Depends on | Acceptance | Rollback | Complexity |
|---|---|---|---|---|---|
| **CP0 — Reconciliation & approval** | This report, current architecture, API spec, design §21; sign-off on identity, URL/AI persistence, SSRF remediation | — | Documents approved; decisions recorded | n/a | XS |
| **CP0.5 — Pre-public security remediation** | Add `100.64.0.0/10` to SSRF policy; fix IPv6 literal parsing; body-size limits for AI; screenshot reference plan; decide egress controls | CP0 | Policy tests for CGNAT/IPv6/rebinding assumptions; body limit enforced | Code revert | S |
| **CP1 — PostgreSQL foundation** | SQLAlchemy async, Alembic, schema, RLS policies, DB tests, non-owner role | CP0 | Fresh upgrade/downgrade; RLS zero-rows test; app starts; existing behavior unchanged | `alembic downgrade base` | M |
| **CP2 — Identity** | Users, Argon2id, sessions, reset tokens, invite-only bootstrap, auth routes, CSRF skeleton | CP1 | Login/logout/me/reset/session expiry; no plaintext tokens | Feature flag/routes off | L |
| **CP3 — Workspaces & authorization** | Orgs, memberships, invitations, roles, personal workspace, switch, RLS context | CP2 | Role matrix; cross-tenant 404; last-owner invariants | Disable routers | L |
| **CP4 — Persistent intelligence** | Scans/findings/clusters + optional URL inspections; progress writer; reaper; ownership | CP3 | Golden scan round-trip; refresh/restart restore; URL inspection history (if approved) | Repository flag/downgrade | L |
| **CP5 — AI usage & hardening** | `ai_usage_events`, quotas, shared rate limiting, auth on URL/AI, headers, audit | CP1–CP4 | Usage recorded; quotas enforced; auth matrix passes; shared limiter | Config disable | L |
| **CP6 — Frontend integration** | Accounts, workspace switch, history, preferences, URL-state completion (F-2/F-3) | CP2–CP5 | End-to-end journeys; refresh/deep links; no overflow | Frontend revert | L |

**Sequence notes:** CP1 can start while CP0.5 runs; CP4 must not start before the URL-inspection persistence decision; CP5 depends on identity and persistence for attribution; CP6 depends on stable contracts.

**CP6 closure (2026-11-26):** CP6.1–CP6.3 are implemented and accepted **PASS WITH LIMITATIONS** after real browser/database validation in an isolated environment; see `docs/validation/CP6_3_END_TO_END_ACCEPTANCE_REPORT.md`.

---

## 11. Remaining risks

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| Public endpoints abused before auth | Cost/data exposure | High | Keep deployment internal; add auth/quota |
| SSRF CGNAT/rebinding | Internal reachability | Medium | Egress deny-by-default + policy fix |
| AI data/privacy | Compliance breach | Medium | Redaction/DPA/consent; trusted demo only |
| AI cost runaway | Financial | Medium | Budget alerts, quotas, usage records |
| Scan loss on restart | User data loss | High | CP4 persistence |
| Evidence mismatch (screenshots) | Lost evidence | Medium | Durable evidence store; retention |
| Model unavailable | Demo failure | Medium | Verify model/key; fallback |
| Stage 1 debt | UX inconsistency | High | Finish F-2–F-7 |
| Rate-limit bypass at scale | Abuse | Medium | Shared limiter |
| Documentation drift | Wrong operational assumptions | High | This reconciliation; re-verify before deploy |

---

## 12. Decisions requiring approval

1. **Identity model:** first-party FastAPI sessions (design recommendation) vs Firebase token verification (matches downloaded UI). Required before CP2.
2. **URL inspection persistence:** ephemeral-only vs durable `url_inspections` (recommended) — required before CP4.
3. **AI usage/analysis persistence:** `ai_usage_events` only vs also `ai_analyses`; conversation storage (recommended: no).
4. **AI data handling:** approve sending finding telemetry to Google; redaction/DPA/consent policy.
5. **SSRF remediation:** add CGNAT range + egress deny-by-default; who owns deployment network controls.
6. **Shared rate-limit store:** PostgreSQL-backed counters vs Redis (start with Postgres).
7. **Public URL checks:** allowed anonymously with quota, or auth-only.
8. **Model defaults:** accept `gemini-4-hydrogen`/fallback after key verification, or pin different models.
9. **Stage 1 closure:** schedule F-2–F-7 and the missing validation report.
10. **Production serving:** FastAPI static serving of `dist/` and `/legacy` remain unauthorized.

---

## Final assessment

### 1. Is the current architecture internally consistent?
**Partially.** The code is coherent for a single-process, unauthenticated internal demo: one FastAPI app, deterministic engine, bounded collectors, SSRF-guarded browser, explicit provenance. It is not consistent with the target SaaS architecture (no identity/tenancy/persistence), and several documents were stale (browser sandboxing, endpoint count, model verification, screenshot lifecycle). The Stage 1 shell is also incomplete (URL state, context wiring, inline styles, Tailwind cleanup, no validation report).

### 2. Is the AI integration ready for controlled demonstration?
**Yes, with conditions.** It is ready for a controlled, trusted-audience demo once `GEMINI_API_KEY` is configured and the model is verified; it fails closed (503) without a key, refuses obvious injection prompts, grounds prompts in bounded telemetry, labels output as AI-generated, and does not advertise unimplemented features. It is **not** ready for public or customer-data use: no auth, quotas, usage attribution, cost limits, persistence, or data-processing agreement, and request-body limits are missing.

### 3. Is the URL evaluator sufficiently protected for its intended deployment environment?
**Not for public deployment.** Application-layer protections are substantial (scheme/host/literal checks, redirect validation, post-navigation validation, private-IP response filtering, browser request interception). The CGNAT gap and AI body limits were fixed in CP0.5. DNS-rebinding TOCTOU, absence of egress isolation, public unauthenticated access, and orphaned screenshots remain, so it is still only appropriate for a controlled internal demo behind network egress controls.

### 4. What must change before PostgreSQL implementation?
- Approve the additive schema (`url_inspections`, `ai_usage_events`, `ai_analyses`) and retention.
- Decide URL-inspection durability/ownership and whether anonymous records exist.
- Define the non-owner application role, `FORCE RLS`, and migration ownership.
- CGNAT/IPv6 and AI body-size limits are complete (CP0.5); remaining: approve URL/AI persistence, define RLS/non-owner role, test database, retention.
- Establish a disposable test database and migration rehearsal.
- Ensure no PII/secrets are written to logs or stored without a retention rule.

### 5. What must change before authentication implementation?
- Choose the identity model (first-party vs Firebase) and approve it.
- Finalize invitation flows for new and existing users.
- Finalize session lifetime/cookie/CSRF policy and same-origin deployment.
- Approve the endpoint auth/role/ownership matrix (all 12).
- Decide rate-limit keys and AI usage attribution.
- Decide how pre-auth ephemeral data is handled (no durable anonymous records before auth).

### 6. What must change before external customer onboarding?
- Authentication, tenancy, roles, CSRF, session hardening (CP2/CP3).
- Durable scans/evidence with backups and retention (CP4).
- AI quotas, usage records, cost alerts, and a data-processing/consent position (CP5).
- SSRF/egress fixes and deployment security gates (sandbox verification, deny-by-default egress).
- Security headers, observability/audit, incident response, and Stage 1 closure.
- No public exposure of the URL/AI endpoints until the above are verified.

### 7. What is the exact next implementation checkpoint?
**CP0 — Architecture reconciliation and sign-off**, followed immediately by **CP1 — PostgreSQL foundation** once the decisions in §12 are approved. CP0.5 (SSRF/body-limit remediation) runs in parallel and is a **pre-public** gate, not a reason to delay the schema work.

### Readiness

**READY FOR CP1 WITH DOCUMENTED LIMITATIONS.**

Conditions: CP1 is limited to database foundation and does not expose new public surface; the CP0.5 CGNAT/body-limit fixes are complete, while DNS-rebinding egress controls remain a pre-public deployment gate; the URL-inspection/AI persistence decisions are made before CP4; and public deployment remains blocked until CP2–CP5 and the deployment egress/sandbox gates are complete.
