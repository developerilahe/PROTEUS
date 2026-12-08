# PEEP-06 — Complete Platform Acceptance Report

**Validated baseline:** `7489c54bb8e71f1507ee7edb398445c09438420d`  
**Documentation follow-up:** `49b09326`  
**PEEP-06 code SHA:** `92d28dec07744305d74b1d511fd46239da304ddf` — Backend, Frontend and Evaluation CI **PASS**. A documentation-only follow-up records this text; the validated code SHA is unchanged.  
**Runtime:** disposable PostgreSQL 16, restricted roles, current migration head, real FastAPI, real Vite/React, headless Chromium. Controlled provider fixture; **zero live inference requests**.

## 1. Overall decisions

| Decision | Result |
|---|---|
| **Engineering acceptance** | **PASS WITH LIMITATIONS** |
| **Capstone demonstration readiness** | **READY WITH LIMITATIONS** |
| **Human operational effectiveness** | **PENDING HUMAN PARTICIPATION** |
| **Commercial readiness** | **NOT ESTABLISHED** |

Engineering acceptance is limited to the tested local environment and controlled-provider behaviour. It does not establish live-provider availability, model accuracy, detection effectiveness, analyst productivity or commercial readiness.

## 2. What was validated

- Fresh disposable PostgreSQL 16 with `proteus_owner`, `proteus_app`, `proteus_maint` and `proteus_operator`, none superuser/BYPASSRLS; migrations through `0023_demo_pool_function_owner`.
- Backend startup, frontend startup and production build.
- Authentication, session persistence, organization isolation and foreign-tenant denial.
- Scan creation/completion, persisted evidence, historical observations and relationships.
- AI analysis, contextual assistant, report creation, editing/versioning and both PDFs through the real browser.
- Existing exports, controlled integration receivers, monitoring and case workflows.
- Restart and persisted-data recovery, demo quota enforcement and provider degradation.
- Full backend/frontend regression, lint, typecheck and production build.

## 3. Defects found and corrected

The P1 defect was real, not a harness artifact: **the scan workspace had no control to create an AI report**. `POST /api/reports` existed, but a user could only open/edit/download an existing report. This made browser-driven AI report acceptance impossible.

Corrections:

1. Added **“Generate AI report”** to `SavedInvestigationReport`, with tenant header, CSRF, loading/error state and automatic reload of the persisted report.
2. Verified the report-persistence RLS refresh fix under the restricted application role.
3. Repaired the DIE-13/DIE-14 controlled fixtures to the current prompt/report contract and retained fabricated-citation rejection assertions.
4. Updated two migration-head assertions to `0023`.
5. Normalised the Windows LF/CRLF artifact hashing problem without changing frozen digests.

Open **P0: 0**, open **P1: 0**. See [defect register](PEEP_06_DEFECT_REGISTER.md).

## 4. End-to-end browser results

| Scenario | Status |
|---|---|
| E2E-01 Fresh install, registration, login | PASS |
| E2E-02 Organization creation and membership | PASS |
| E2E-03 Scan creation, progress and completion | PASS |
| E2E-04 Suspicious investigation and evidence | PASS |
| E2E-05 Ambiguous/benign lookalike | PASS |
| E2E-06 Historical intelligence and relationships | PASS |
| E2E-07 AI investigation analysis | PASS |
| E2E-08 Multi-turn contextual assistant | PASS |
| E2E-09 AI report creation, editing and persistence | **PASS** (new browser control) |
| E2E-10 Executive and detailed PDFs | PASS |
| E2E-11 Existing exports/integration paths | PASS |
| E2E-12 Monitoring and notification workflows | PASS |
| E2E-13 Organization switching and tenant isolation | PASS |
| E2E-14 Provider failure and degradation | PASS |
| E2E-15 Restart and persisted-data recovery | PASS |
| E2E-16 Demo quota exhaustion/concurrency | PASS |
| E2E-17 Presentation rehearsal | PASS (controlled) |

DIE-13 browser artifact: **26 PASS / 0 FAIL / 2 UNAVAILABLE**. DIE-14: **20 PASS / 0 FAIL / 1 UNAVAILABLE** across 12 workflow steps. DIE-08, DIE-09C, DIE-11 and DIE-12 real-browser suites also PASS. Machine-readable map: [peep06_e2e_results.json](../manifests/peep06_e2e_results.json).

The two DIE-13 UNAVAILABLE checks are historical scope limits, not failed journeys: a takedown-draft control that is not part of persisted AI reporting, and a relationship explanation on a fixture with no relationship edge. The DIE-14 UNAVAILABLE check is the legacy case-summary sink; the presentation-critical AI path is covered by DIE-13.

**Browser evidence:** [report creation screenshot](../artifacts/peep06_screenshots/peep06_report_created.png), [executive PDF](../artifacts/peep06_pdf/peep06_executive_report.pdf), [detailed PDF](../artifacts/peep06_pdf/peep06_detailed_report.pdf).

## 5. AI workflow

| Capability | Result | Notes |
|---|---|---|
| Investigation analysis | PASS | Evidence-grounded, citations resolved, advisory only; authoritative scores unchanged |
| Contextual assistant | PASS | Investigation context, follow-up persistence and tenant isolation verified |
| AI reporting | PASS | Browser creation 200, report rendered, edit/version persistence, both PDFs downloaded |

All AI validation used deterministic controlled transports. **No external inference was made.** Demo mode remains disabled by default; unknown provenance, non-allowlisted organizations, invalid credentials and quota exhaustion fail closed. Provider expenditure: **$0.00**.

Post-hardening live compatibility: **PENDING / NOT EXECUTED** (no owner approval for the four-attempt smoke).

## 6. Intelligence providers

Inventory: DNS, RDAP/WHOIS, TLS, IPinfo, WhoisJSON, website inspection, and AI adapters (Gemini, Kilo demo, OpenAI, Anthropic, OpenAI-compatible, Ollama).

- Controlled request/response, timeout, malformed-response, empty-response and authentication-failure contracts PASS.
- Unavailable intelligence is preserved as unavailable/unknown, never a confirmed negative.
- No credentials were printed or transmitted.
- Live external verification was not executed; controlled fixtures do not prove live availability.
- No subscription, credit or paid fallback was activated.

See [peep06_provider_status.json](../manifests/peep06_provider_status.json).

## 7. Reporting and integrations

- Persisted AI report with executive and detailed PDF generation verified by `%PDF` magic and browser download.
- Report history/version endpoints and tenant authorization verified.
- JSON, CSV and STIX export paths and controlled webhook/generic-SIEM/SMTP receivers pass their suites.
- SIEM support is **structured export/controlled delivery**, not a claim of a live customer SIEM connector.
- No real third-party notification was sent.

## 8. Security and reliability

- Authentication, CSRF, role authorization, tenant isolation, FORCE RLS, restricted roles and SECURITY DEFINER review regression PASS.
- URL inspection/SSRF controls and safe frontend rendering regression PASS.
- Demo privacy, provenance, allowlist, quota reservation and atomic final-slot tests PASS.
- Restart/recovery PASS (1,858.6 ms observed).
- No new security defect was found in the integrated product. This is a regression check, **not an independent penetration test or certification**.

## 9. Regression counts

| Suite | Result |
|---|---|
| Backend | **3,064 collected; 3,043 passed / 21 skipped / 0 failed / 0 errors; 20 subtests passed** (exit 0, 858.41 s) |
| Frontend | **156 tests; 154 passed / 2 skipped / 0 failed** |
| Frontend lint/typecheck | PASS |
| Frontend production build | PASS (chunk-size warning only) |
| Browser E2E | DIE-13 26/26 applicable; DIE-14 20/20 applicable; DIE-08 PASS |
| Hosted CI | **PASS on `92d28dec07744305d74b1d511fd46239da304ddf`** — Backend, Frontend, Evaluation |

The 2 frontend skips are the live dev-proxy tests, skipped because Vite/FastAPI were not running in that invocation; they are environmental, not presentation-critical. The 21 backend skips break down as: 5 absent optional ML dependencies, 2 absent approved benchmark snapshots, 1 opt-in 1M streaming test, 9 DIE-07C tests pinned to historical revision `0012` (current provider-accounting tests at head `0023` pass), 2 live DNS/enrichment opt-ins, 1 absent pinned PEEP-04 model bundle, and 1 Playwright/Vite PDF test not enabled. None covers a presentation-critical workflow; the browser PDF path is covered by DIE-13. No previously passing assertion was removed or weakened.

PEEP-05F's 57 skips included suites that this environment now executes (DIE-09C/11/12, relationship persistence and provider accounting); the 21 remaining skips are all intentional/environmental. The first PEEP-06 full attempt had 7 provider-accounting failures caused by using the owner URL where the validator requires the app role; the app-role run passes and is the recorded result.

The small frontend outcome-count variance from PEEP-05F (159→156) occurs with the identical test script and no removed test; it is a test-runner/subtest accounting difference, not disabled coverage. This is recorded as a limitation rather than hidden.

## 10. Remaining limitations

- Live AI/provider compatibility after hardening is pending separate owner approval; all AI claims here are controlled.
- Human operational effectiveness remains pending; no productivity or accuracy improvement is claimed.
- Historical takedown-draft UI unavailable; persisted AI report workflow passes.
- Legacy case-summary citations unavailable; the main AI path passes.
- Relationship explanation requires an actual edge in the synthetic dataset.
- Local performance only; no enterprise-scale or ten-user capacity claim.
- No commercial validation; commercial readiness not established.

## 11. Presentation readiness

Primary synthetic brand-impersonation rehearsal, benign contrast, offline saved-report contingency and a step-by-step runbook are ready: [PEEP_06_DEMONSTRATION_RUNBOOK.md](PEEP_06_DEMONSTRATION_RUNBOOK.md).

## 12. Final commit and hosted CI

**Code SHA:** `92d28dec07744305d74b1d511fd46239da304ddf` (pushed to `main`).

| Workflow | Result | Run |
|---|---|---|
| Backend CI | **success** | 48031192186 |
| Frontend CI | **success** | 48031192423 |
| Evaluation CI (DIE-02 offline) | **success** | 48031192201 |

All three workflows were queried by `head_sha=92d28dec07744305d74b1d511fd46239da304ddf` and completed successfully. This is the exact validated code SHA; the subsequent commit is documentation-only and does not alter application or test code.
