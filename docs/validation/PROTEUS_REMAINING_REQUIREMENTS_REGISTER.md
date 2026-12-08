# PROTEUS — Remaining Requirements Register

**Date:** 2026-12-08  
**Reconciled HEAD:** `1a6d65f9b590004df23f64b223755ee26a3fb732`  
**Decision:** ENGINEERING ROADMAP COMPLETE WITH LIMITATIONS

This register classifies every unresolved requirement found by the reconciliation. It does not invent requirements. Severity reflects impact on the stated target, not on the historical roadmap alone.

## 1. Category summary

| Category | Count | Engineering blocker? |
|---|---:|---|
| A — Mandatory engineering blocker | 0 | Yes by definition |
| B — Operational validation | 5 | No |
| C — Empirical effectiveness | 6 | No |
| D — Commercial validation | 5 | No |
| E — Optional future enhancement | 3 | No |
| F — Documentation/evidence gap | 3 | No |

No Category A item was found. The PEEP-06 conclusion of 0 open P0 and 0 open P1 defects is consistent with this review; the historical DIE-12 alert-durability seam was subsequently implemented and verified (see F-03).

## 2. Register

Legend for blocking columns: **D** = capstone demonstration, **E** = engineering closure, **C** = commercial readiness. "No (controlled)" means the controlled demonstration path works; the live/real path does not.

| ID | Cat | Original requirement | Current evidence | Severity | Blocks D? | Blocks E? | Blocks C? | Recommended next action |
|---|---|---|---|---|---|---|---|---|
| A-01 | A | Any original mandatory engineering requirement unimplemented or critical capability broken | None found. All authorized CP/DIE/PEEP engineering checkpoints have dispositions; PEEP-06 found 0 P0/P1; 17/17 controlled scenarios pass | — | No | No | No | None |
| B-01 | B | Post-hardening live AI compatibility (DIE-13/14B, PEEP-05E/06) | Controlled provider only; `live_ai_requests=0` in PEEP-06; four-attempt smoke not authorized | High | Yes for live AI segment; No for controlled demo | No | Yes | FINAL-01: obtain owner approval for the bounded four-attempt smoke; record ledger and failure modes |
| B-02 | B | Live intelligence-provider availability (DNS, RDAP/WHOIS, TLS, IPinfo, WhoisJSON) | Adapters and fail-closed policy implemented; no live verification in PEEP-06; earlier live research was bounded and not production validation | High | No (controlled fixtures) | No | Yes | FINAL-01/02: provider-by-provider live probe with $0/free-tier limits and explicit unavailable states |
| B-03 | B | Hosted staging/deployment (CP7/CP8/CP9.2I Gate B) | CP7 READY WITH LIMITATIONS; CP8 PREPARED; Gate B1 PASS; Gate B not authorized; no infrastructure provisioned | High | No (local demo ready) | No | Yes | FINAL-02: owner Go/No-Go B-01–B-15, separate DB, secrets, HTTPS, migration 0023 |
| B-04 | B | Live public DNS/domain-ownership validation (CP9.2H/2I) | Controlled DNS fixture PASS; live public DNS blocked pending owner domain/TXT permission | Medium | No | No | Yes | FINAL-02: owner-controlled test domain and TXT permission |
| B-05 | B | Restart/replica durability evidence (DIE-09C, DIE-12, PEEP-06) | PEEP-06 restart/recovery PASS (1,858.6 ms); DIE-14 closure durable alerts survive restart; multi-replica/host-loss NOT MEASURED | Medium | No | No | Yes | FINAL-02: one controlled multi-process/replica test if deployment topology requires it |
| C-01 | C | Independent real-world detection precision/recall (DIE-02/G0, DIE-GAP-400/414/415) | PEEP-03/04 measurements below objectives (PEEP-04R-D: FPR 5.70% > 5%; visual top-1 66.99% < 80%); 0 independent threat labels in discovery | High | No | No | Yes | Do not reopen sealed data; a new owner-authorized independent labelled evaluation is required |
| C-02 | C | AI factual consistency/quality (PEEP-05B, DIE-16C1) | PEEP-05B live effectiveness PROVISIONAL; controlled schema/citation/injection checks pass; no measured hallucination/factuality rate on a representative corpus | High | No (controlled AI path ready) | No | Yes | FINAL-01: bounded live quality sample with predeclared rubric; report as provisional |
| C-03 | C | Human operational effectiveness and analyst productivity (PEEP-05F) | 12/12 automated workflow, 54/54 citations, browser replay PASS; 0 human participants; productivity/report-preparation improvement PENDING | High | No | No | Yes | FINAL-03: run the prepared package with 5–10 practitioners; do not fabricate results |
| C-04 | C | Independently labelled incremental discovery under equal budgets (G3-C) | DIE-05C NO SELECTION; 1,248 observed hostnames, 0 overlap, 113 matcher-relevant not independently labelled; G3-C NOT PASSED | High | No | No | Yes | Owner-authorized licensed source + independent labels; then measure equal-budget coverage |
| C-05 | C | PEEP-03 multimodal empirical targets | Baseline below all PEEP-04 objectives; M5/M6 unavailable; M7/M8 NOT COMPUTABLE; no promotion | High | No | No | Yes | Preserve as negative result; only reopen with new data/owner approval |
| C-06 | C | Real-world visual/behavioural effectiveness (DIE-08) | 13/13 controlled browser E2E; synthetic-controlled benchmark; real phishing precision/recall NOT MEASURED; OCR UNAVAILABLE | Medium | No | No | Yes | Optional research only; do not claim detection effectiveness |
| D-01 | D | Provider licensing/rights for commercial use (G3-B, G4, DIE-GAP-416) | 15 sources assessed, 0 fully resolved; WhoisDS internal research only; display/derived/retention rights unresolved; no accounts/purchases | High | No | No | Yes | Owner legal/commercial decision; do not activate providers before rights are resolved |
| D-02 | D | Customer discovery / product-market fit (DIE-16E, PEEP-05F business value) | Business value assessment prepared; no interviews or customer evidence | High | No | No | Yes | FINAL-03: 5–10 practitioner interviews; capture pain points and adoption signals |
| D-03 | D | Pricing, unit-cost and cost model (DIE-GAP-421) | Hosting options estimated (~$12–25/month single-process); per-tenant detection/storage cost not measured at volume | Medium | No | No | Yes | FINAL-02/03: instrument a staging pilot and publish assumptions separately from measurements |
| D-04 | D | Commercial data-processing/DPA and AI data-handling terms | AI provider policy and minimization implemented; no DPA, consent or commercial data-processing agreement | High | No | No | Yes | Owner legal review before any customer data |
| D-05 | D | Enterprise/SIEM/SOAR readiness | Structured JSON/CSV/STIX export and signed webhook/SMTP delivery pass controlled tests; no live customer SIEM connector or vendor certification | Medium | No | No | Yes | Position as structured export/controlled delivery; integrate per customer after contracts |
| E-01 | E | CP13 analyst triage UX (bulk decisions, FP suppression, measured step reduction) | CP13 was an unauthorized proposal; case evidence timeline exists; no bulk action/FP suppression view; no measured reduction | Low | No | No | No | Defer to FINAL-03 findings; implement only if participants show the need |
| E-02 | E | Further detection/model optimization (PEEP-04 deferred research) | PEEP-04/04R explicitly deferred further research; no acceptance-ready model | Low | No | No | No | Owner-authorized research only; sealed data stays sealed |
| E-03 | E | P2 commercial expansion (SSO/MFA, billing, ticketing, social/dark-web, automated takedown) | Explicitly P2/out of scope in CP9 roadmap; not implemented | Low | No | No | No | Post-commercial decision |
| F-01 | F | DIE-16B/B1/B2/C/C1 formal reports and artifacts | Referenced as complete in `PEEP_DECISION_LOG.md` and PEEP reports, but no dedicated reports/artifacts under those identifiers exist | Medium | No | No | No | Add a short consolidated DIE-16B/C evidence annex pointing to PEEP-01/02/03 artifacts, or label them as absorbed sub-stages |
| F-02 | F | PEEP-06 frontend test-count reconciliation | PEEP-06 said "runner/subtest accounting". Actual cause: teammate commit `d1e6c4ba` deleted `frontend/tests/peep05a-evidence.test.mjs` (3 tests) and removed it from the test script; 159→156 exactly. The 3 assertions still pass on current code and related functions are covered in `die13-ai.test.mjs` | Low | No | No | No | Correct the PEEP-06 wording; restore the file or record an explicit supersession |
| F-03 | F | Stale historical status rows for DIE-09/09C/12 | DIE-12 roadmap says alert rows are not durable; `persistence/service.py` now persists alert conditions/occurrences and `die14_closure.json` verifies durable alert generation, ack and restart recovery. DIE-09 restart/browser artifacts remain historically FAILED/SKIPPED, but PEEP-06 restart/history scenarios PASS | Low | No | No | No | Add status-only annotations to the roadmap/register; do not rewrite the historical artifacts |

## 3. Category notes

### Category A — Mandatory engineering blocker

No item. The closest historical candidates were:

- DIE-12's alert-durability seam — **fixed** after DIE-12 and verified in `die14_closure.json` (`durable_alert_generation`, acknowledgement, restart recovery).
- DIE-09's failed restart/browser artifacts — operationally re-covered by PEEP-06 E2E-06/E2E-15; the historical artifacts remain recorded as failed and are not rewritten.
- PEEP-05A frontend test removal — no functional failure (all 3 assertions pass on current code); it is a coverage/documentation gap, not an engineering blocker.

### Category B — Operational validation

These require live credentials, owner authorization or hosted infrastructure. Controlled fixtures prove application control flow, not live availability. None blocks the controlled capstone demonstration.

### Category C — Empirical effectiveness

These are measurement gaps, not missing features. Later engineering checkpoints (DIE-16A, PEEP-06) do **not** convert them into successes. Precision/recall remain `UNKNOWN`, never `0`; `NO_THREAT_VERDICT` is not benign.

### Category D — Commercial validation

These are outside engineering closure and require owner/legal/commercial action. No claim of commercial readiness is made.

### Category E — Optional future enhancement

These were proposed or explicitly deferred (CP9 P2, PEEP-04 deferred research). They are not mandatory capstone requirements. CP13's partial state is recorded rather than hidden.

### Category F — Documentation/evidence gap

These do not change product behavior. F-01 and F-02 should be corrected before the final presentation so the evidence trail is accurate. F-03 is a status-only drift.

## 4. What would change the decision

The decision would change to **MANDATORY ENGINEERING WORK REMAINS** only if a new reproducible P0/P1 defect were found in an authorized workflow, or if an owner declares a deferred stage mandatory. It would change to **INSUFFICIENT EVIDENCE FOR FORMAL CLOSURE** if the cited acceptance reports/artifacts could not be located. Both conditions were checked and did not occur.

The decision does **not** become "complete without limitations" while B/C/D items remain. The correct owner-facing statement is: engineering roadmap complete with limitations; controlled demonstration ready; live, human and commercial validation pending.
