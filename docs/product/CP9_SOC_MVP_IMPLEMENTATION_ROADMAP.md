# CP9 SOC MVP Implementation Roadmap

This roadmap follows the audit in `docs/product/CP9_SOC_MVP_PRODUCT_GAP_AUDIT.md`. It proposes small, independently testable checkpoints. **No feature implementation is authorized by CP9.** Deployment remains paused.

## 1. Recommended MVP scope

Four P0 capabilities close the analyst loop without new infrastructure:

1. Finding triage and decision records with audit history.
2. Saved watchlist with scan/domain comparison for change detection.
3. Provenance-preserving investigation report export.
4. Analyst triage UX: bulk decisions, sorting, false-positive controls.

P1 follows after a pilot: minimal alerting, CT/registration wiring, durable screenshots, AI executive summary. P2/deferred: SIEM/SOAR/ticket integrations, multi-channel monitoring, automated takedown, SSO/MFA, billing.

## 2. Priority definitions

- **P0 — required before a meaningful SOC pilot.** Without these, an analyst cannot finish or defend an investigation.
- **P1 — high-value post-pilot.** Improves recurring operations or evidence quality.
- **P2 — later commercial expansion.** Requires external accounts/contracts or significant scope.
- **OUT OF SCOPE — unnecessary for the initial product.**

## 3. Checkpoint CP10 — Finding triage and decision records

**Objective / user problem:** let an analyst record what they decided about a finding and why.

**Reuse:** existing authenticated org membership, `get_scan_context`, persisted findings, dossier UI, CSRF/origin guard.

**Backend:** decision API (GET/PUT per finding), typed lifecycle `NEW → INVESTIGATING → CONFIRMED / FALSE_POSITIVE → RESOLVED`, notes, actor, organization scoping, reopen path, append-only decision history table/migration.

**Frontend:** decision control in `DossierPane`, status badge distinct from risk tier, note editor, history view.

**Data model:** new `finding_decisions` / `finding_decision_events` tables; no change to risk fields; migration owned by migration role, RLS/FORCE RLS, no app DELETE.

**Security:** tenant id mandatory; authorization via existing scan context; audit events immutable to app role; never conflate decision with verified maliciousness.

**Tests:** API authorization, cross-tenant denial, invalid transitions, CSRF, RLS, audit immutability, UI flow.

**Acceptance:** analyst can set a decision with justification; another org user cannot read/modify it; history shows who changed what and when; risk tier remains unchanged.

**Dependencies:** none beyond current persistence. **Complexity:** M. **Outcome:** a defensible investigation decision.

## 4. Checkpoint CP11 — Watchlist and scan/domain comparison

**Objective / user problem:** track domains of interest and see meaningful changes over time.

**Reuse:** persisted scans/findings/summaries, `/api/scans`, `RiskTrendChart.tsx`, existing `core/intel.py:get_drift_status` honesty rules, single-process scheduler option.

**Backend:** watchlist table/API (per org), on-demand comparison of two scans or same domain across saved scans, new/changed risk/finding counts, optional in-process scheduled rescan for watched brands (no distributed queue).

**Frontend:** watchlist management, "compare with previous" in dossier, change summary with provenance labels.

**Data model:** `watch_targets`, `scan_comparisons` (or computed on demand); RLS by org.

**Security:** watched target is not proof of maliciousness; no automatic external writes; scheduler must respect single-process topology and fail closed if multiple workers detected.

**Tests:** comparison determinism, empty/no-change cases, live-vs-fixture separation, stale-request protection, org isolation, scheduler single-worker guard.

**Acceptance:** analyst can save a brand/domain, rescan on demand, and see a cited diff; no duplicate scans are created by refresh; scheduling never starts a second worker.

**Dependencies:** CP10 optional for decision context. **Complexity:** M–L. **Outcome:** recurring investigation workflow without new infrastructure.

## 5. Checkpoint CP12 — Evidence investigation report

**Objective / user problem:** produce a shareable, defensible report.

**Reuse:** `core/exporters.py`, `ScanResults`, dossier evidence, provenance helpers, AI explain endpoint (optional later).

**Backend:** deterministic HTML/PDF report endpoint using stored scan results; include risk, evidence, confidence, cluster context, decision state from CP10, and explicit fixture/live/stale labels; report provenance metadata (scan ID, generated time, migration head, data sources).

**Frontend:** report preview/download from scan and dossier.

**Data model:** optional `investigation_reports` metadata table; no change to findings.

**Security:** no secrets in report; no unsanitized HTML from untrusted page content; tenant authorization on report generation; no live provider calls unless already authorized.

**Tests:** deterministic output, escaping, provenance labels, authorization, PDF/HTML availability, no sensitive strings.

**Acceptance:** analyst can download a report that fully matches the UI evidence and cannot misinterpret fixture data as live.

**Dependencies:** CP10 for decision state, otherwise independent. **Complexity:** M. **Outcome:** customer-facing deliverable.

## 6. Checkpoint CP13 — Analyst triage UX

**Objective / user problem:** reduce time from scan to decision.

**Reuse:** `ProteusWorkbench.tsx`, `DossierPane.tsx`, filters/search, CP6 F-2/F-3 state.

**Backend:** minimal endpoints only if required for bulk decisions (reuse CP10).

**Frontend:** sort controls, bulk select/apply decision, false-positive suppression view, per-domain investigation timeline, clearer "next action" panel; do not flatten provenance labels.

**Data model:** none, unless CP10/CP11 require it.

**Security:** bulk actions must be server-authorized per finding; no client-side trust.

**Tests:** frontend unit tests, browser flows, CP6 regression, responsive 1440/768/390.

**Acceptance:** median analyst steps to record a decision materially reduced; no provenance regression.

**Dependencies:** CP10. **Complexity:** M. **Outcome:** faster SOC triage.

## 7. Checkpoint CP14 — Minimal alerting (P1)

**Objective / user problem:** notify analysts when watched domains meaningfully change.

**Reuse:** CP11 comparison results, existing mailer abstraction (currently `unconfigured`/`file`), webhooks only if owner approves.

**Backend:** alert rules/events, deduplication by domain+change type, notification dispatch behind explicit config; no default external delivery.

**Frontend:** alert list and ack action.

**Data model:** `alerts`, `alert_events`, `alert_acknowledgements`; RLS by org.

**Security:** no secrets in notifications; opt-in endpoints; no uncontrolled external calls; rate limits.

**Tests:** dedupe, ack, disabled-by-default behavior, org isolation.

**Acceptance:** a watched-domain change creates one deduplicated alert and can be acknowledged; no notification without explicit config.

**Dependencies:** CP11. **Complexity:** M. **Outcome:** recurring SOC operations.

## 8. Deferred / out of scope

- P1: wire CT and registration discovery into the main scan; durable screenshot evidence; AI executive summary with citations.
- P2: Microsoft Sentinel/Splunk/Wazuh/Elastic/TheHive/Jira integrations, automated takedown, social/dark-web monitoring, SSO/MFA, billing.
- Out of scope for initial product: full SIEM/EDR/SOAR replacement, enterprise-scale multi-tenancy, distributed worker architecture.

## 9. Technical risks

- New tables require controlled migrations; shared Neon must remain untouched until migration approval.
- Single-process scheduler limits alerting scale; no silent multi-worker deployment.
- Live provider keys/costs; no paid AI calls in tests.
- False-positive suppression must not hide confirmed threats; decisions are distinct from risk scores.
- Large monolithic frontend files increase regression risk; surgical changes only.
- Hosted Playwright sandbox remains an unverified deployment gate.

## 10. Test and acceptance strategy

Each checkpoint: focused backend tests, frontend tests/lint/build, browser flow where applicable, security regression (auth, CSRF, RLS, provenance), no shared-Neon destructive tests, and documented migration verification before applying to any shared database. CI must remain green.

## 11. Owner decisions required

1. Approve the P0 scope and defer P1/P2.
2. Approve new RLS-protected tables and migration sequence.
3. Decide whether PDF generation library is acceptable.
4. Decide email/webhook provider for CP14.
5. Decide whether CT/registration live lookups are permitted in customer deployments (cost/privacy).
6. Approve any deployment only after CP8 owner gate.

No CP9 recommendation authorizes implementation, infrastructure, or deployment.

## 12. Closure reconciliation (2026-12-08)

This section is status-only and does not authorize CP10–CP14.

- CP10 (decision records), CP11 (watchlist/comparison), CP12 (evidence report)
  and CP14 (minimal alerting) were subsequently satisfied by DIE-14 (analyst
  case lifecycle), DIE-12 (monitoring/alerts) and DIE-15 (reporting/SOC
  delivery). They are therefore **SUPERSEDED — EQUIVALENT REQUIREMENTS
  VERIFIED**, not outstanding CP work.
- CP13 (analyst triage UX) is **PARTIALLY IMPLEMENTED**: a case evidence
  timeline exists, but bulk decisions, a false-positive suppression view and a
  measured reduction in analyst steps were not delivered. It remains an
  unauthorized proposal and an optional input to FINAL-03.
- CP9 itself remains an audit/roadmap checkpoint; no deployment is authorized
  and Gate B remains an owner decision.

See `docs/validation/PROTEUS_MASTER_ROADMAP_CLOSURE_REPORT.md` and
`docs/validation/PROTEUS_MASTER_STAGE_CLOSURE_MATRIX.md`.
