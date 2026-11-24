# Phase 4 Progress Tracker

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`
**Scope note:** Phase 4 validation is **not complete**. The product is **not production-ready**, and no real-world detection-accuracy claim is made.

| Stage | Status |
|---|---|
| Stage 1 — Domain Detection Validation | Implementation validation complete; real-world validation pending |
| Stage 2A — Enrichment Implementation Audit | Complete |
| Stage 2B — Live Enrichment Validation | Complete with limitations |
| Stage 3 — Website Inspection & Security Validation | **PASS WITH LIMITATIONS — CLOSED** |
| Stage 4 — Risk Scoring & Campaign Correlation | Not started |
| Stage 5 — API, Frontend & Operational QA | Not started |
| Stage 6 — Real-World Evaluation & Demonstration | Not started |

## Stage 3 closure record

- Initial validation completed and recorded in `docs/validation/STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md` (preserved unchanged).
- Four HIGH defects remediated: sandbox disabled, browser dies after first inspection, screenshot API 500, incorrect/duplicated redirect evidence.
- MEDIUM/LOW findings addressed or explicitly carried forward in `docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md`.
- Independent review completed: **PASS WITH LIMITATIONS** (`docs/validation/STAGE_3_INDEPENDENT_REVIEW.md`).
- Test result: **245 passed, 1 skipped (opt-in live DNS), 8 subtests passed**.
- Opt-in live DNS test independently passed with `PROTEUS_LIVE_DNS=1`.
- Original validation report preserved (SHA-256 `263EA1DE7C0FA693289CEBD05BFB3A8BBFB2A1288395DF5E0214F017E1711B51`).
- Follow-up register created: `docs/validation/STAGE_3_FOLLOW_UP_REGISTER.md`.
- Closure report: `docs/validation/STAGE_3_CLOSURE_REPORT.md`.

## Explicit non-claims

- Phase 4 overall is not complete.
- The MVP/product is not declared production-ready.
- No real-world detection accuracy is claimed.
- Stage 4 has not started.

## Neon development migration closure (2026-11-24)

- **Decision:** **NEON DEVELOPMENT MIGRATION — OPERATIONALLY CLOSED WITH DOCUMENTED LIMITATIONS**. See [closure report](NEON_DEVELOPMENT_MIGRATION_CLOSURE_REPORT.md).
- **Authoritative development DB:** Neon PostgreSQL 18.7, project `wandering-sun-72716466` (`proteus-development`), branch `br-icy-meadow-bg6zkn75` (`production` name; development environment scope only), endpoint `ep-floral-wildflower-bgjt7zkh`, db `neondb`, Alembic `0008_cp53_quota_admission`, runtime role `proteus_app`, TLS `verify-full`.
- **Previous source preserved:** local PostgreSQL 16.16 `proteus-cp1-postgres:127.0.0.1:55432/proteus_cp1_test`, Alembic `0005_persistent_intelligence` — preserved for recovery; not configured authoritative dev DB. Do not retire without explicit owner approval (C-007).
- **Evidence:** [Gate 3](NEON_GATE_3_FINAL_MIGRATION_READINESS_REPORT.md), [Gate 4A](NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md), [Gate 4B preflight](NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md), [Gate 4B execution](NEON_GATE_4B_CUTOVER_EXECUTION_REPORT.md), [stabilization](NEON_POST_CUTOVER_STABILIZATION_REPORT.md), [follow-up register](NEON_MIGRATION_FOLLOW_UP_REGISTER.md).
- **Open limitations:** C-001..C-007 remain OPEN (writer isolation, PK-MD5 sync coverage, missing quota HTTP admin endpoint, quota-update audit boundary, helper PUBLIC EXECUTE, sensitive temp backups, local PG retirement).
- **No production deployment occurred. CP5.4 was not implemented as part of this migration.**

## CP5 checkpoint progress — owner closure decision, 2026-11-23

This CP5 record supplements the historical stage tracker above. It does not close Phase 4 or declare production readiness. Checkpoint assignments follow [CP5 implementation specification §30](../architecture/CP5_IMPLEMENTATION_SPEC.md#30-implementation-roadmap-after-owner-approval-only); historical design-only headers describe the design baseline, not current checkpoint progress.

| Checkpoint | Current status |
|---|---|
| CP5.1 — Database foundation | **PASS WITH ACCEPTED LIMITATIONS — CLOSED** |
| CP5.2 — Usage ledger and accounting state machine | **PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED** |
| CP5.3 — Organization quotas and atomic reservations | **PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED** |
| CP5.4 — Idempotency and concurrency handling | **PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED** |
| CP5.5 — PostgreSQL shared rate limiting | NOT STARTED |
| CP5.6 — API hardening and usage endpoints | NOT STARTED |
| CP5.7 — Frontend quota and rate-limit visibility | NOT STARTED |
| CP5.8 — Integration, security, concurrency, regression | NOT STARTED |

Closure evidence, preserved as separate records:
- [Implementation report](CP5_1_DATABASE_FOUNDATION_IMPLEMENTATION_REPORT.md)
- [Independent acceptance review](CP5_1_INDEPENDENT_ACCEPTANCE_REVIEW.md)
- [Targeted remediation report](CP5_1_TARGETED_SECURITY_REMEDIATION_REPORT.md)
- [Final independent closure review](CP5_1_FINAL_INDEPENDENT_CLOSURE_REVIEW.md)
- [Formal closure report](CP5_1_FORMAL_CLOSURE_REPORT.md), including the subsequently authorized 4→5 rejection correction and its executed evidence

Owner decisions: FCR-001 accepted with §10.1.5/§28.4 wording alignment; FCR-002 remains **OPEN** as [FUP-QA-001](STAGE_3_FOLLOW_UP_REGISTER.md#fup-qa-001-fcr-002--full-suite-browser-cleanup-instability), mandatory before final product acceptance; FCR-003 carried below.

CP5.2 formal owner closure (2026-11-23):

- **Decision: CP5.2 — PASS WITH ACCEPTED LIMITATIONS — FORMALLY CLOSED.** Owner authority and conditions: [formal closure report](CP5_2_FORMAL_CLOSURE_REPORT.md).
- Original independent acceptance was **C — REMEDIATION REQUIRED**. After [targeted remediation](CP5_2_TARGETED_REMEDIATION_REPORT.md), [independent remediation re-review](CP5_2_INDEPENDENT_REMEDIATION_REVIEW.md) concluded **B — ACCEPT REMEDIATION WITH CONDITIONS**. Historical reports remain unchanged.
- **AR-001 (HIGH, tenant-read isolation): RESOLVED — INDEPENDENTLY VERIFIED.** Current-org/active-membership event and attempt SELECT isolation, actual app-role matrix and reused-connection clearing pass.
- **AR-002 (MEDIUM, attempt completion timing): RESOLVED — INDEPENDENTLY VERIFIED.** Observed per-attempt completion/duration, fallback ordering, delayed finalization and unknown/cancelled-worker behavior pass.
- **AR-003 (MEDIUM, reconciliation operations): ACCEPTED AS A DEPLOYMENT PREREQUISITE — NOT OPERATIONALLY COMPLETE.** CLI/manual invocation verified; [runbook](../../deploy/dev/CP5_RECONCILIATION_RUNBOOK.md) exists. Named owner, inventory automation, recurring schedule, isolated production credentials, no-overlap configuration, logs/retention, failure/missing-run alerts, backlog monitoring/SLO and scheduled-run/alert demonstration remain **PENDING DEPLOYMENT** before operational reliance. The proposed five-minute schedule is not installed.
- **AR-004 / FUP-QA-001 (LOW, browser cleanup): ACCEPTED FOR CP5.2 CHECKPOINT CLOSURE ONLY — REMAINS OPEN.** Predates CP5.2 and still fails; exact cause remains inconclusive, not proven environmental-only. No suppression, skip, quarantine or weakening; resolution remains mandatory before final product acceptance.
- **AR-005 (INFO): RESOLVED.** Current tracker now records formal closure.
- **Migration head: `0007_cp52_ledger_rls_isolation`.** Disposable fresh install, real 0006→0007 upgrade and security-blocked downgrade verified. Production deployment requires separate authorization, backup/recovery planning and post-deployment verification.
- Latest independent results: targeted **21 passed**; CP5.2 **46 passed**; CP5.1 **22 passed**; PostgreSQL regressions **17 passed**; fresh independent probes **17 passed**; original reproductions **2 passed**. Full backend **565 passed, 1 failed (FUP-QA-001), 1 skipped, 2 warnings; 8 subtests passed**. These are retained evidence, not new closure test runs.
- No live provider/billing, authenticated browser, distributed clock-skew, full HTTP latency, production migration or installed scheduler/monitoring certification is claimed. CP5.1 accepted limitations and deferred gates remain.
- At CP5.2 closure, CP5.3 was **NOT STARTED — READY FOR SEPARATE OWNER AUTHORIZATION**. The owner subsequently authorized the implementation recorded below; CP5.2 closure itself did not grant that authorization.

### CP5.3 — Owner-authorized implementation and formal closure

- [Implementation report](CP5_3_ORGANIZATION_QUOTAS_IMPLEMENTATION_REPORT.md): atomic organization-day/month and user-day admission integrated with both authenticated AI routes. Request charges are retained for every later outcome; token/cost conversion/release remains outside MVP.
- Owner-approved ceilings: org day 10000, org month 100000, user day 1000; existing provisioning defaults remain 100/1000/25. Invalid configurations fail closed; missing quota rows are not lazily repaired during admission.
- Forward migration `0008_cp53_quota_admission` adds UTC/retry corrections and reservation-marker protection. 0006/0007 remain unchanged; production deployment is not authorized or verified.
- Independent acceptance review (2026-11-24): **B — CP5.3 ACCEPTED WITH DOCUMENTED LIMITATIONS** (`docs/validation/CP5_3_INDEPENDENT_ACCEPTANCE_REVIEW.md`). Disposable PG16 evidence: `tests/test_cp53_quotas.py` **75 passed, 0 failed**.
- Owner explicitly approved formal closure on 2026-11-24 with accepted limitations F-001, F-002, C-003, C-004. See [formal closure report](CP5_3_FORMAL_CLOSURE_REPORT.md).
- **CP5.3 — FORMALLY CLOSED WITH ACCEPTED LIMITATIONS.** F-001/F-002/C-003/C-004 remain OPEN/accepted per [Neon migration follow-up register](NEON_MIGRATION_FOLLOW_UP_REGISTER.md); acceptance does not mean resolution.
- AR-003 remains deployment-pending; AR-004/FUP-QA-001 remains open through final product acceptance. CP5.1/CP5.2 accepted limitations and deferred gates remain.
- **CP5.4:** FORMALLY CLOSED WITH ACCEPTED LIMITATIONS (owner-accepted L-001–L-006, 2026-11-24; see [formal closure report](CP5_4_FORMAL_CLOSURE_REPORT.md)).
- **CP5.4 migration:** forward migration `0009_cp54_idempotency` implemented and tested on disposable PG16 (upgrade/downgrade/re-upgrade PASS); **not deployed to Neon** — separate owner authorization required before any Neon migration deployment (see [Neon deployment readiness report](CP5_4_NEON_DEPLOYMENT_READINESS_REPORT.md)).
- **CP5.5–CP5.8:** NOT STARTED. **CP5 overall:** INCOMPLETE.

### CP5.4 — Owner-authorized implementation and formal closure

- Implementation delivered under separate owner authorization (2026-11-24).
- Independent acceptance review (2026-11-24): **B — CP5.4 ACCEPTED WITH DOCUMENTED LIMITATIONS** (`docs/validation/CP5_4_INDEPENDENT_ACCEPTANCE_REVIEW.md`).
- Owner formally closed CP5.4 on 2026-11-24 with accepted LOW limitations L-001 through L-006; formal closure: **CP5.4 — FORMALLY CLOSED WITH ACCEPTED LIMITATIONS** (`docs/validation/CP5_4_FORMAL_CLOSURE_REPORT.md`).
- Migration head (repo): `0009_cp54_idempotency`; authoritative Neon dev DB remains at `0008_cp53_quota_admission` (no Neon writes performed).

The retained gate register below describes complete remaining integration obligations. The independent review and formal closure report record CP5.2's executed subsets; closure does not silently complete later-checkpoint or final acceptance gates.

### FCR-003 — Deferred gate register

Every row below concerns **remaining** evidence, not a reversal of executed CP5.1 tests. Status for every row is **DEFERRED / NOT EXECUTED** for the complete listed integration verification. Each blocks acceptance of its responsible checkpoint; CP5.8 repeats all G1–G26 as final verification and is not a substitute for earlier gates. Ownership is the implementing checkpoint's backend/security/QA workstream.

| Gate | Required behavior / remaining evidence | Responsible checkpoint | Blocks future acceptance |
|---|---|---|---|
| G1 | Reproducible bootstrap, fresh/0005 upgrade, ownership transfer and disposable downgrade; revalidate final migration artifacts on representative data | CP5.8 final revalidation; deployment prerequisite before integration | Yes |
| G2 | Exact/idempotent backfill and personal/shared atomic quota init; integration rollback checks | CP5.3, repeat CP5.8 | Yes |
| G3 | Exhaustive actual-role tenant SELECT/INSERT/UPDATE/DELETE and FORCE RLS matrix, including inherited policy effects | CP5.8; enforce at each integrating checkpoint | Yes |
| G4 | All maintenance/operator/app identities and exact EXECUTE/role grants, actual allowed/denied calls | CP5.2 recovery/reconciliation, CP5.4 cleanup, CP5.5 rate cleanup; complete CP5.8 | Yes |
| G5 | N-way last-unit org day/month/user races; missing/mismatched context, inactive/cross-org/disallowed membership and revocation rejection, zero mutation | CP5.3 | Yes |
| G6 | Admission fault injection leaves zero counters, orphan events or committed reservations; commit failures tested | CP5.3 admission; CP5.4 idempotency integration | Yes |
| G7 | Quota 429, Retry-After/X-Quota headers and committed-counter consistency | CP5.3; HTTP integration CP5.6 | Yes |
| G8 | All 20 §3.9.1 PG16 cases, expiry equality, first-insert/reuse contention, cleanup/event-transition races, no-FK ordering | CP5.4 | Yes |
| G9 | T1–T6 only reuse; active/N1–N6 preserved; missing-event quarantine | CP5.4 | Yes |
| G10 | At most three fresh complete transactions; 40001/40P01 retry/failure injection; success only after COMMIT | CP5.4 | Yes |
| G11 | Independent processes/instances share limits; synchronized competing transactions, boundaries and atomic counters | CP5.5 | Yes |
| G12 | Later-tier rejection/DB error rolls back every earlier tier increment in fixed order | CP5.5 | Yes |
| G13 | DB fail-closed, invalid limits/windows no writes, 60/900/3600 and non-UTC boundaries; explicit emergency restart/gauge/restore | CP5.5 | Yes |
| G14 | Bounded cleanup versus active rate consumption, SKIP LOCKED behavior, runtime counter DML denied | CP5.5 | Yes |
| G15 | Marker and started attempt commit before provider I/O; crash/commit-failure probes prove zero premature calls | CP5.2 | Yes |
| G16 | Ledger transitions, durable evidence, finalization/reconciliation and two-worker races, terminal immutability; recovery audit failure rollback and same-connection GUC lifecycle | CP5.2; cleanup/reconciliation/reservation interaction CP5.4; complete security matrix CP5.8 | Yes |
| G17 | Partial/unavailable token metadata, fallback aggregation and reproducible price-as-of-start; no invented usage | CP5.2 | Yes |
| G18 | Active org/role authorization, viewer denial, own/admin visibility and uniform cross-tenant 404 | CP5.6 | Yes |
| G19 | Exact HTTP contracts, headers and invalid key 400; client key lifecycle matches retries/new submissions | CP5.6 API, CP5.7 frontend (CP5.4 key semantics prerequisite) | Yes |
| G20 | Full CP1–CP4/backend/frontend regression and promised response shapes; resolve FUP-QA-001 before final product acceptance | Every checkpoint regression; complete CP5.8 | Yes |
| G21 | Exhaustive actual-role runtime/definer grant and policy tests, quota-owner membership visibility | CP5.3 quota coverage; complete CP5.8 | Yes |
| G22 | Every definer rejects unauthorized roles; prove SQL versus RLS enforcement separately | Each definer integration; complete CP5.8 | Yes |
| G23 | Metrics label audit; identifiers only in controlled logs; no sensitive label cardinality | CP5.8, preserve during CP5.2–CP5.7 instrumentation | Yes |
| G24 | Untrusted forwarded headers ignored; client host used; emergency gauge/log correctness | CP5.5; API integration CP5.6; repeat CP5.8 | Yes |
| G25 | Server statement/idle-in-transaction timeouts and bounded maintenance work; timeout/cancellation tests | CP5.2 reconciliation, CP5.4 idempotency cleanup, CP5.5 rate cleanup | Yes |
| G26 | §26 startup invalid-combination matrix; timing/deadline consistency, quotas, TTL, HMAC length/placeholders and emergency boolean | CP5.2 timing, CP5.3 quotas, CP5.4 TTL, CP5.5 rate config; complete CP5.8 | Yes |
| §30 CP5.7 (G18/G19/G20 integration) | Frontend org/CSRF, sign-in/role visibility, new/retry keys, 28 s abort, component/contract tests, Firefox flow, typecheck/build | CP5.7 | Yes |

The independent review's broad CP5.2 labels for quota/API work are not scheduling authority: §30 assigns quotas to CP5.3, idempotency to CP5.4, API to CP5.6 and frontend to CP5.7. Reconciliation invocation and its races belong to CP5.2; idempotency cleanup interaction belongs to CP5.4. These requirements have not been postponed to final integration to simplify earlier acceptance.
