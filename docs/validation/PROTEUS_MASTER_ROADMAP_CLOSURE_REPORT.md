# PROTEUS — Master Roadmap Closure Report

**Date:** 2026-12-08  
**Scope:** Documentation-only reconciliation and closure. No application, test, migration, scoring, AI, provider or deployment change.  
**Reconciled HEAD:** `1a6d65f9b590004df23f64b223755ee26a3fb732` (`main`)  
**Validated code SHA:** `92d28dec07744305d74b1d511fd46239da304ddf`  
**PEEP-06 baseline:** `7489c54bb8e71f1507ee7edb398445c09438420d`

## 1. Decision

**ENGINEERING ROADMAP COMPLETE WITH LIMITATIONS.**

Every authorized CP, DIE and PEEP *engineering* checkpoint is implemented and has an acceptance disposition, or is an explicitly owner-gated research/commercial stage that was never an engineering-closure condition. No Category A (mandatory engineering blocker) remains. The outstanding items are operational validation, empirical effectiveness, commercial validation and two documentation/evidence gaps. They are recorded in [PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md](PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md).

This is a closure decision for the original capstone engineering roadmap. It is **not** a product-effectiveness claim, a live-provider validation, a deployment authorization or a commercial-readiness claim.

## 2. Authoritative documents and chronology

The repository contains several generations of planning documents. The following were treated as authoritative for checkpoint order and scope, in this order:

| Workstream | Authoritative source | Role |
|---|---|---|
| CP | `docs/validation/ARCHITECTURE_RECONCILIATION_REPORT.md` §10 | Original CP0–CP6 roadmap and acceptance contract |
| CP | `docs/validation/CP7_MVP_DEPLOYMENT_READINESS_REPORT.md`, `CP8_STAGING_READINESS_REPORT.md` | Authorized extensions after CP6 |
| CP | `docs/product/CP9_SOC_MVP_IMPLEMENTATION_ROADMAP.md` | CP9 audit and CP10–CP14 **proposals** (explicitly not authorized) |
| CP | `docs/validation/CP9_1_PLANNING_REVIEW_REPORT.md`, `CP9_2A…CP9_2I*` | Authorized CP9.1/CP9.2 execution records |
| DIE | `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` §0 | Owner-specified consolidated DIE sequence and subsequent status records |
| DIE | `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md` §§1–3 | Preserved historical gate/label definitions |
| PEEP | `docs/peep/PEEP_MASTER_ROADMAP.md`, `docs/peep/PEEP_PROGRESS_REGISTER.md` | PEEP-01…PEEP-06 and sub-stages |
| PEEP | `docs/peep/PEEP_DECISION_LOG.md` | Binding owner decisions, including DIE-16B/C naming |

Where documents conflict, the rule applied was: later **status-only** records update status but do not rewrite historical gate meanings; an owner-specified sequence overrides earlier label mappings; an acceptance report is evidence, not by itself a closure decision.

Notably, the DIE §2 table is historical. Under the owner-specified sequence, DIE-08 is visual/behavioural (not the analyst lifecycle), DIE-09 is temporal evidence, and the analyst lifecycle/reporting/SOC work is DIE-14/DIE-15. This report uses the owner-specified labels and preserves the historical table.

## 3. CP reconciliation

### 3.1 Original CP roadmap (CP0–CP6)

| Checkpoint | Disposition | Evidence |
|---|---|---|
| CP0 — Reconciliation & approval | **COMPLETE — ACCEPTED** | `ARCHITECTURE_RECONCILIATION_REPORT.md` |
| CP0.5 — Pre-public security remediation | **COMPLETE — ACCEPTED** | `CP0_5_SECURITY_REMEDIATION_REPORT.md` (PASS; no public deployment authorization) |
| CP1 — PostgreSQL foundation | **COMPLETE — ACCEPTED** | `CP1_POSTGRESQL_FOUNDATION_REPORT.md` (PASS) |
| CP2 — Identity | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP2_IDENTITY_IMPLEMENTATION_REPORT.md` (PASS; §15 limitations accepted) |
| CP3 — Workspaces & authorization | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP3_MULTI_TENANCY_IMPLEMENTATION_REPORT.md` (no core isolation failure) |
| CP4 — Persistent intelligence | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP4_PERSISTENT_INTELLIGENCE_IMPLEMENTATION_REPORT.md`, `CP4_SECURITY_CLOSURE_REVIEW.md` |
| CP5 — AI usage & hardening | **COMPLETE — ACCEPTED WITH LIMITATIONS** | CP5.1–CP5.4 closure reports |
| CP6 — Frontend integration | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP6_3_END_TO_END_ACCEPTANCE_REPORT.md` (PASS WITH LIMITATIONS) |

CP5 was delivered as four formally closed sub-checkpoints: CP5.1 (database foundation), CP5.2 (AI usage ledger), CP5.3 (organization quotas/atomic reservations) and CP5.4 (final closure). Each is **COMPLETE — ACCEPTED WITH LIMITATIONS**; the accepted limitations L-001–L-006 and F-001/C-003/C-004 remain documented and were not reclassified as resolved.

CP6 was delivered as CP6.1 (frontend integration), CP6.2 (history/settings/preferences) and CP6.3 (end-to-end acceptance).

### 3.2 Authorized extensions (CP7–CP9)

| Checkpoint | Disposition | Evidence |
|---|---|---|
| CP7 — MVP deployment readiness | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP7_MVP_DEPLOYMENT_READINESS_REPORT.md` — READY WITH LIMITATIONS; no deployment |
| CP8 — Staging readiness | **IMPLEMENTED — VALIDATION PENDING** | `CP8_STAGING_READINESS_REPORT.md` — PREPARED, awaiting explicit owner approval |
| CP9 — SOC MVP audit/roadmap | **COMPLETE — ACCEPTED** | `docs/product/CP9_SOC_MVP_PRODUCT_GAP_AUDIT.md`, `CP9_SOC_MVP_IMPLEMENTATION_ROADMAP.md` — audit only; no implementation authorized |
| CP9.1 — Planning review | **COMPLETE — ACCEPTED** | `CP9_1_PLANNING_REVIEW_REPORT.md` |
| CP9.2A — Detection quality baseline | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2A_DETECTION_QUALITY_BASELINE_REPORT.md` |
| CP9.2B — Experimental discovery benchmark | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2B_EXPERIMENTAL_DISCOVERY_BENCHMARK_REPORT.md` |
| CP9.2C — Independent coverage validation | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md` |
| CP9.2D — Discovery efficiency | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2D_DISCOVERY_EFFICIENCY_REPORT.md` |
| CP9.2E — Passive discovery spike | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md` |
| CP9.2F — Discovery decision | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2F_DISCOVERY_DECISION_REPORT.md` |
| CP9.2G — Domain ownership Phase A | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2G_DOMAIN_VERIFICATION_READINESS_REPORT.md` |
| CP9.2G Phase B — Implementation | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2G_PHASE_B_IMPLEMENTATION_REPORT.md`, migration `0011` |
| CP9.2H — Production readiness | **COMPLETE — ACCEPTED WITH LIMITATIONS** | `CP9_2H_PRODUCTION_READINESS_REPORT.md` — READY WITH LIMITATIONS; live DNS blocked |
| CP9.2I — Staging readiness | **IMPLEMENTED — VALIDATION PENDING** | `CP9_2I_GATE_B1_PREPARATION_REPORT.md` (PASS, ready for owner authorization); `CP9_2I_AR_POST_RECOVERY_REVALIDATION_REPORT.md` (Gate A-R PASS) |
| CP9.2I-R — Integration recovery | **COMPLETE — ACCEPTED** | `CP9_2I_R_DOMAIN_OWNERSHIP_INTEGRATION_RECOVERY_REPORT.md` |

CP9.2I Gate B has **not** been executed. Staging/DNS/deployment remain owner-authorization items, not engineering defects.

CP10–CP14 in the CP9 SOC MVP roadmap were **proposals**, explicitly not authorized. Their intent was subsequently satisfied by DIE work: CP10/CP11/CP12/CP14 map to DIE-14/DIE-12/DIE-15; CP13 is only partially represented (case evidence timeline exists; bulk triage, false-positive suppression view and a measured step reduction do not). They are therefore not outstanding CP requirements.

## 4. DIE reconciliation

### 4.1 Top-level checkpoints

DIE-01..DIE-16 were the planned checkpoints in the owner-specified sequence. The detailed row-level evidence is in [PROTEUS_MASTER_STAGE_CLOSURE_MATRIX.md](PROTEUS_MASTER_STAGE_CLOSURE_MATRIX.md).

- **Accepted (with or without limitations):** DIE-01, DIE-02, DIE-03, DIE-04, DIE-05 (A/B/BR/C/D), DIE-07 (A/B/C), DIE-08, DIE-09/09C, DIE-10, DIE-11, DIE-12, DIE-13, DIE-14/14B, DIE-15, DIE-16A/B/C.
- **Deferred by gate, not by omission:** DIE-06 production independent discovery is **DEFERRED — OWNER APPROVED** because G3-B/G3-C/G4 are not passed. This is exactly what the roadmap required; it is not an unclosed implementation.
- **Post-engineering stages:** DIE-16D (operational readiness) and DIE-16E (commercial acceptance) remain **NOT IMPLEMENTED**. They are operational/commercial milestones, not engineering checkpoints. They map to FINAL-02 and FINAL-03/04.

### 4.2 Was DIE-16A the final planned engineering checkpoint?

**Yes.** DIE-16A was the engineering-closure audit: it closed the five carried-forward outstanding issues and recorded **ENGINEERING ACCEPTANCE — PASS** with no critical/high engineering or security defect (`DIE_16A_ENGINEERING_CLOSURE_REPORT.md`).

DIE-16B/C were subsequently executed as *research/evaluation* work under PEEP-01 and are recorded in `PEEP_DECISION_LOG.md` as research complete at the acquisition boundary. They are not additional engineering implementation checkpoints. DIE-16D/E are operational/commercial, not engineering.

Caveat: DIE-16B/B1/B2/C/C1 are referenced by the PEEP decision log and PEEP reports but do not have dedicated validation reports or committed artifacts under those identifiers. This is a documentation/evidence gap, not evidence that the work was not done; PEEP-01/02/03 carry the substantive results.

### 4.3 Is further DIE implementation required?

**No, not for engineering closure.** The remaining DIE requirements are:

1. **DIE-06 production discovery** — gated on licensed independent discovery (G3-B), independently labelled incremental coverage (G3-C) and measured equal-budget value (G4).
2. **DIE-16D operational readiness** — live provider/deployment validation.
3. **DIE-16E commercial acceptance** — licensing, customers, pricing, DPAs.

None is a missing engineering capability. Another broad DIE implementation cycle would duplicate existing controlled capability. The minimum corrective work, if the owner later authorizes it, is a bounded discovery/licensing validation, not a new DIE engineering stage.

### 4.4 DIE capability distinctions

The following are **not** interchangeable and are preserved:

| Property | Current state |
|---|---|
| Implemented engineering functionality | Broad: discovery generation, enrichment, DNS/RDAP/TLS, IP infrastructure, website inspection, visual/behavioural seams, detection/scoring, risk/confidence/impact, temporal history, relationships, ownership verification, monitoring/alerts, cases, reporting/SOC delivery, AI advisory operations |
| Controlled validation | Extensive: disposable PostgreSQL, real FastAPI/React/Chromium, frozen synthetic/controlled benchmarks, 17/17 PEEP-06 browser scenarios |
| Live-provider validation | **PENDING** — 0 live requests in PEEP-06; earlier live provider work was bounded research, not production validation |
| Empirical detection effectiveness | **NOT ESTABLISHED** — precision/recall on independent real-world labels remain UNKNOWN; PEEP-03/04 targets not met |
| Commercial readiness | **NOT ESTABLISHED** — no licensing resolution, customer validation or pricing evidence |

## 5. PEEP reconciliation

| Stage | Disposition | Notes |
|---|---|---|
| PEEP-01 — Independent benchmark construction | **PARTIALLY IMPLEMENTED** | Infrastructure/partitions/coverage established; acquisition blocked on external sources; decision PARTIAL |
| PEEP-02 — Discovery effectiveness | **COMPLETE — ACCEPTED WITH LIMITATIONS** (engineering) | HCD5 delivered; empirical effectiveness pending independent prospective validation; 0 independent corroboration |
| PEEP-02-HCD2/HCD3 | **PARTIALLY IMPLEMENTED** | Preserved historical partial states |
| PEEP-02-HCD4/HCD5 | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Controlled research delivery; no promotion; G3 unchanged |
| PEEP-03 — Multimodal detection effectiveness | **PARTIALLY IMPLEMENTED** | Empirical baseline below all PEEP-04 objectives; M5/M6 unavailable; M7/M8 not computable; no promotion |
| PEEP-04 — Detection intelligence/fusion | **PARTIALLY IMPLEMENTED** | Engineering delivered; empirical acceptance NOT met; further research deferred |
| PEEP-04R A–F | **PARTIALLY IMPLEMENTED** | Engineering corrections and measurements delivered; final acceptance FAIL (FPR 5.70% > 5%; visual top-1 66.99% < 80%) |
| PEEP-05 — AI analyst effectiveness (umbrella) | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Sub-stages below |
| PEEP-05A / 05A-R / 05A-FINAL | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Engineering acceptance; live evaluation not executed (0 requests) |
| PEEP-05B | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Live AI effectiveness PROVISIONAL; provider-qualified; $0 |
| PEEP-05C (+ PDF integrity) | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Live AI evaluation completed; PDF integrity/visual QA pass; owner visual approval pending |
| PEEP-05D | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Delivered with limitations; assistant browser path later covered by PEEP-06 |
| PEEP-05-DEMO | **COMPLETE — ACCEPTED** (demo scope) | Live Kilo free-model demo verified; demo-only, default off |
| PEEP-05E | **COMPLETE — ACCEPTED WITH LIMITATIONS** | Security/privacy hardening; adversarial pass |
| PEEP-05F | **COMPLETE — ACCEPTED WITH LIMITATIONS** (engineering) | Human operational effectiveness **PENDING HUMAN PARTICIPATION** |
| PEEP-06 | **COMPLETE — ACCEPTED WITH LIMITATIONS** | 17/17 controlled browser scenarios; 0 open P0/P1; live AI compatibility pending |

No failed empirical evaluation (PEEP-03, PEEP-04/04R, PEEP-05B provisional quality) was retroactively marked successful because later engineering checkpoints passed. Sealed datasets were not reopened.

## 6. Baseline verification

| Item | Verified state |
|---|---|
| Branch | `main` |
| HEAD | `1a6d65f9b590004df23f64b223755ee26a3fb732` |
| Working tree at reconciliation start | 74 dirty entries: pre-existing CRLF/normalisation changes, benchmark artifact rewrites, `core/ai_quota_config.py`, `core/temporal/*`, `package.json`/`package-lock.json` devDependency edits, and untracked local files. **None is part of this documentation change.** |
| PEEP-06 code commit | `92d28dec07744305d74b1d511fd46239da304ddf` — parent `49b09326` |
| Documentation follow-up | `1a6d65f9` — documentation only; no code/test change |
| Migration head | `0023_demo_pool_function_owner` |
| Hosted CI | Backend/Frontend/Evaluation **success** on `92d28dec` (runs 48031192186 / 48031192423 / 48031192201) and on the docs follow-up, as recorded in PEEP-06. Live re-query was not possible in this environment (`gh` unavailable); the recorded result is used. |
| Backend regression | 3,064 collected / 3,043 passed / 21 skipped / 0 failed / 0 errors / 20 subtests (PEEP-06) |
| Frontend regression | 156 collected / 154 passed / 2 skipped / 0 failed (reproduced during this reconciliation) |
| Open P0 / P1 | 0 / 0 |
| Product acceptance | PASS WITH LIMITATIONS (PEEP-06) |

### 6.1 Frontend test-count variance — corrected finding

PEEP-05F recorded 159 frontend tests (157 passed, 2 skipped). PEEP-06 recorded 156 (154 passed, 2 skipped). The PEEP-06 report attributed the difference to "test-runner/subtest accounting". **That explanation is incorrect.**

Evidence:

- `frontend/tests/peep05a-evidence.test.mjs` existed at PEEP-05F (`f81fbbf9`) with **3** tests.
- Teammate commit `d1e6c4ba` ("Update frontend UI and build assets") deleted that file and removed it from the `test` script in `frontend/package.json`. It also deleted `frontend/vite.acceptance.config.ts`.
- The merge `7489c54b` brought `d1e6c4ba` into the PEEP-06 baseline. PEEP-06 inherited the deletion.
- Current `npm --prefix frontend test`: **156 tests, 154 pass, 2 skip, 0 fail** — exactly 3 fewer than PEEP-05F.
- The three deleted assertions were re-run against current code during this reconciliation and **all 3 pass**.

Conclusion: the variance is a real removal of a dedicated PEEP-05A regression file by a teammate commit, not runner accounting. The functions it covered remain exercised in `frontend/tests/die13-ai.test.mjs`, so no product defect is implied. Severity: LOW. Classification: Category F (documentation/evidence gap). Corrective action: either restore the file or record the supersession explicitly; do not repeat the "accounting" explanation.

## 7. Cross-workstream dependencies

| Original requirement | Satisfied by | Evidence |
|---|---|---|
| CP4 persistence supporting DIE historical intelligence | CP4 + DIE-09/09C durable evidence | migrations `0013`; `DIE_09_IMPLEMENTATION_REPORT.md` |
| CP3 multi-tenancy supporting investigation isolation | CP3 + DIE-09/11/12/14 FORCE-RLS tables | migrations `0013`–`0016`; cross-tenant E2E |
| CP5 AI quotas supporting PEEP AI security | CP5.1–CP5.4 + PEEP-05E | quota/accounting tests; `PEEP_05E_AI_SECURITY_PRIVACY_REPORT.md` |
| DIE reporting supporting PEEP AI-assisted reports | DIE-13/14/15 + PEEP-05C/06 | `/api/reports`, both PDFs, browser 200 |
| PEEP-06 browser acceptance validating existing DIE workflows | DIE-08/09C/11/12/13/14 suites | PEEP-06 §4; artifacts |
| CP9 CP10–CP12/CP14 proposals | DIE-14/15/12 | case lifecycle, reports, monitoring/alerts |
| DIE-16B/C research | PEEP-01/02/03 | PEEP decision log; PEEP reports |

No duplicate implementation checkpoint is required merely because an older roadmap was not updated.

## 8. Remaining gaps by category

- **Category A — mandatory engineering blocker:** none.
- **Category B — operational validation:** live AI compatibility after hardening; live intelligence-provider availability; hosted staging/deployment (CP8/CP9.2I Gate B); live DNS/ownership validation.
- **Category C — empirical effectiveness:** independent real-world detection precision/recall; AI quality/factual consistency; PEEP-05F human productivity; discovery incremental coverage under G3-C.
- **Category D — commercial validation:** provider licensing/rights (G3-B, G4), customer discovery, pricing, DPAs, commercial readiness.
- **Category E — optional future enhancement:** CP13 bulk triage/FP suppression; DIE-16D/E only if the owner authorizes; further detection research.
- **Category F — documentation/evidence gap:** missing dedicated DIE-16B/B1/B2/C/C1 reports/artifacts; incorrect PEEP-06 frontend-variance explanation and the removed PEEP-05A regression file.

Details, severity and blocking assessment are in [PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md](PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md).

## 9. Final operational path

The project may proceed to the proposed FINAL-01..FINAL-04 milestones in [PROTEUS_FINAL_OPERATIONAL_ROADMAP.md](PROTEUS_FINAL_OPERATIONAL_ROADMAP.md). These are proposals, not authorization. FINAL-01 and FINAL-02 require explicit owner approval and credentials; FINAL-03 requires human participants; FINAL-04 depends on the preceding evidence.

## 10. Limitations of this report

- It is a documentation reconciliation; it did not re-run the full regression suite or live providers.
- Hosted CI was not re-queried live; recorded run IDs are used.
- DIE-16B/C results are accepted from PEEP decision-log/PEEP-report references; their dedicated artifacts are absent.
- The working tree contains unrelated pre-existing modifications that were deliberately excluded from the closure commit.
