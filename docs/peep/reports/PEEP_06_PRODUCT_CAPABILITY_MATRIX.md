# PEEP-06 — Product Capability Matrix

**Validated baseline:** `7489c54bb8e71f1507ee7edb398445c09438420d` + PEEP-06 changes  
**Runtime scope:** disposable PostgreSQL 16 with restricted roles, real FastAPI, real Vite/React, headless Chromium, deterministic provider fixture. No live provider calls.

| Feature | Frontend entry point | Backend endpoint/service | Required configuration | Persistence | Authorization | Status | Runtime validation | Known limitation |
|---|---|---|---|---|---|---|---|---|
| Registration / login / logout | `/register`, `/login`, auth provider | `/api/auth/*` | `PROTEUS_RATE_LIMIT_SECRET`, DB, mailer optionally | users, sessions | public + session | Implemented | PASS (browser login, auth suites) | Password recovery depends on mailer configuration |
| Session persistence / expiry | App shell / auth provider | session + CSRF middleware | cookie/secret config | DB/session store | session | Implemented | PASS (refresh/reload checks, expiry tests) | — |
| Personal workspace | `/` dashboard | `/api/organizations/*` | DB | organizations, memberships | authenticated | Implemented | PASS | — |
| Organization creation / switching | `/organizations`, switcher | `/api/organizations/*` | DB | organizations, memberships | owner/admin for mutations | Implemented | PASS (API/browser tenant checks) | — |
| Invitations / membership / roles | `/organizations` | membership endpoints | DB, mailer optional | memberships, invitations | owner/admin | Implemented | PASS (role/revocation suites) | Invitation delivery needs mailer |
| Domain scan creation | Home launch form, `/scan/{id}` | `/api/scan/*` | scan/provider config | scans, findings, evidence | authenticated + org header | Implemented | PASS (DIE08, DIE13) | — |
| Scan progress / failure / recovery | Scan workspace | scan status/results | provider/fixture config | scans | tenant-owned | Implemented | PASS (DIE08, DIE14 restart) | Live provider availability varies |
| Similarity / DNS / RDAP / TLS / IP evidence | Dossier tabs | scan results + enrichment services | DNS/RDAP/TLS live or fixtures | durable observations | tenant-owned | Implemented | PASS with controlled/available evidence | Controlled fixtures do not prove live data quality |
| Website / visual / behavioral evidence | Dossier tabs | inspection evidence service | inspection fixture or approved live access | evidence artifacts | tenant-owned | Implemented | PASS (controlled browser) | Live inspection is separately gated |
| Threat-intel / ownership / impact / confidence | Dossier summary | analysis/confidence/impact services | enrichment config | findings/assessments | tenant-owned | Implemented | PASS (evidence state tests) | Unavailable intel is never a confirmed negative |
| Historical intelligence / relationships | Dossier history/infra tabs | temporal/relationship services | DB | observations, edges | tenant-owned | Implemented | PASS (DIE09/DIE11; relationship UI may be UNAVAILABLE if no edge) | Shared hosting is not common ownership |
| Monitoring / alerts | `/monitoring` | monitoring services/endpoints | scheduler config | watchlists, alerts, jobs | owner/admin/member | Implemented | PASS (DIE12 suites) | Scheduler is local/worker-based |
| Cases / assignments / dispositions | `/cases` | case service/endpoints | DB | cases, activity, links | role + membership | Implemented | PASS (DIE14 browser) | Legacy case-summary check UNAVAILABLE |
| AI investigation analysis | Dossier “AI Analyst” tab | `/api/ai/explain-domain`, gateway | org AI config or controlled transport | usage ledger | authenticated + org AI enabled | Implemented | PASS (DIE13 browser/API) | Advisory only |
| Contextual assistant | `/scan/{id}` assistant panel | `/api/ai/chat`, conversations | org AI config | conversations/turns | authenticated + tenant | Implemented | PASS (persistence/context suites; controlled transport) | Live model not used |
| AI report creation | Scan workspace “Generate AI report” | `POST /api/reports` → report pipeline | org AI config or controlled transport | `ai_reports`, snapshots, versions | authenticated + tenant | Implemented (PEEP-06 fix) | PASS (browser POST 200, report rendered) | AI quota consumed |
| Report edit / version / finalize | Scan workspace report card | `PATCH /api/reports/{id}` | DB | report versions/snapshots | tenant-owned; CSRF | Implemented | PASS (report version/CSRF suites) | — |
| Executive / detailed PDF | Report card presentation selector | `GET /api/reports/{id}/pdf?mode=` | PDF library | snapshot + report | tenant-owned | Implemented | PASS (browser downloads; `%PDF` verified) | PDF is generated from persisted snapshot |
| Saved report history | Report card | `GET /api/reports`, `GET /api/reports/{id}` | DB | reports/snapshots | tenant-owned | Implemented | PASS | — |
| JSON / CSV / STIX / PDF evidence export | Dossier + `/settings/integrations` | report/export endpoints | DB | frozen evidence | tenant-owned | Implemented | PASS (backend export suites; PDF browser) | SIEM is structured export, not a live SIEM connector |
| Webhook / generic SIEM / SMTP delivery | `/settings/integrations` | integration endpoints | destination + secret + mailer | integrations, outbox | owner/admin | Implemented | PASS (controlled receivers) | No real third-party delivery |
| AI provider selection / BYOK | `/settings/organization` | org AI settings | keyring + encrypted slots | org AI config | owner/admin | Implemented | PASS (settings/credential suites) | Live provider not exercised |
| Anonymous demo AI | demo scan/report/assistant | demo adapters + Kilo | demo mode + allowlist + synthetic evidence | usage ledger | allowlisted demo org only | Implemented | PASS (synthetic/quota/security suites) | Live compatibility PENDING |
| Usage visibility / quotas | Settings / API | usage endpoints | DB | usage events | tenant-scoped | Implemented | PASS (quota suites) | — |
| Health / readiness | `/health/*` | health endpoints | DB | — | public | Implemented | PASS (browser harness readiness) | — |

## Inaccessible / disconnected items found

| Item | Finding | Action |
|---|---|---|
| AI report creation | `SavedInvestigationReport` could open/read/export but had **no create control**; `POST /api/reports` existed without a usable scan-workspace entry point | Fixed: “Generate AI report” button calls POST, reloads, renders versions and PDF actions |
| Historical `report_draft_ui` benchmark | Expected a takedown-draft control, which is a different local-draft feature | Not a product defect; historical check remains UNAVAILABLE, while persisted AI report creation now passes |
| Legacy case-summary sink | Returns no resolving citations in this build | Documented UNAVAILABLE; DIE13 covers the presentation-critical AI path |
| Relationship explanation | Returns 422 when the synthetic dataset has no relationship edge | Documented UNAVAILABLE for that fixture; relationship suites cover actual edges |

## Runtime status summary

- **PASS:** auth, organizations, scans, evidence presentation, historical/relationship services, monitoring, cases, AI analysis, contextual assistant, report creation/edit/persistence, PDFs, exports/integration paths, tenant isolation, health/restart.
- **UNAVAILABLE / unverified:** live external providers, live Kilo smoke, human operational effectiveness, historical takedown-draft control, one legacy case-summary check, relationship explanation without an edge.
- **Not claimed:** live-model accuracy, detection-effectiveness targets, analyst productivity, commercial readiness.
