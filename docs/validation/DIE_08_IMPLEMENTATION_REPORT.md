# DIE-08 — Implementation Report (visual/behavioural; documentation delivery)

**Status:** this report covers the DIE-08 documentation deliverables and the integrated visual/behavioural implementation produced by parallel agents. It creates no code, test, CI, acquisition, provider activation, human annotation or gate pass. **Date:** 2026-11-29.

## 1. SHA, tests and CI

| Item | Value / scope |
|---|---|
| Baseline SHA at writing | **`bbdfd3c1011ab451c18967e01939c8db3ed9e5d9`** — verified directly with `git rev-parse HEAD` (tracked tree clean apart from pre-existing untracked `node_modules/`). |
| Final integrated SHA | **VERIFIED by the parent session on the final integrated SHA** after all four parallel implementation agents landed; the exact final SHA is recorded in the parent's final owner response. This documentation delivery neither creates nor re-derives commits. |
| Tests / CI | **VERIFIED by the parent session on that final integrated SHA**; exact suite counts and CI check IDs are recorded in the parent's final owner response. Passing tests/CI establish engineering correctness only and do not change a gate or an empirical metric. |
| Live provider requests by this delivery / DIE-08 | **0** |
| Gate pass | **None** — G3-B, G3-C and G4 remain not passed; DIE-06 production promotion remains DEFERRED. |

No interim verification status is claimed here: the verification statement above refers only to the final integrated SHA, not to any intermediate working-tree state.

## 2. Deliverables owned by this documentation track

| File | Purpose |
|---|---|
| `docs/intelligence/DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md` | Component/data-flow architecture, per-capability verdicts, technology and licence selection, omissions, DIE-09 handoff. |
| `docs/intelligence/DIE_08_CONTROLLED_VISUAL_BENCHMARK.md` | Synthetic-controlled fixtures, splits, denominators, per-method and V0–V5 results, performance scope and non-claims. |
| `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md` | Security boundary, capability-specific verdicts, licence posture and the short DIE-05D follow-up register. |
| `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md` | This report. |
| `docs/intelligence/DIE_01_GAP_REGISTER.md` | Status-only DIE-08 annotations (010, 015, 223–228, 003/225/408, 407 and unchanged empirical gaps). |
| `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` | Status-only §0 order/row and new §3h; historical §2 table and gate meanings preserved. |

No other file was modified by this documentation track.

## 3. What was re-read before finalizing

1. **Engine and seam:** `core/visual/{config,hashing,ocr,reference,dom,analyzer}.py`, `core/inspection/{browser,models,orchestrator}.py`, `core/intelligence/{adapters,evidence}.py`, `core/intel.py`, `core/schemas.py`, `app.py`, `deploy/requirements.txt`, relevant frontend presentation/type changes. Claims about statuses, defaults and bounds come from those files, not from earlier drafts.
2. **Controlled artifacts:** `die08_fixture_manifest.json`, `die08_algorithm_results.json`, `die08_v0_v5_comparison.json`, `die08_performance.json` in `docs/intelligence/benchmarks/artifacts/`; denominators, labels and omissions are quoted from the artifact bytes actually re-read after the benchmark agent's final regeneration, with full SHA-256 values retained in each artifact rather than copied into this report.
3. **DIE-05D evidence:** acquisition/annotation manifests, real-observation and performance artifacts, `BENCHMARK_ANNOTATION_INSTRUCTIONS.md`, DIE-05D source/results/annotation/implementation documents. No completed annotation CSV was present; the DIE-05D follow-up register is unchanged in scope.
4. **Status sources:** `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3`, `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`; historical gate meanings preserved verbatim.

## 4. Verification by gap, gate and boundary

| Check | Result | Evidence scope |
|---|---|---|
| Visual/behavioural capability implementation | **IMPLEMENTED — CONTROLLED / DEFAULT-OFF** | Local opt-in engine; no network, no HTML/JS execution, no scoring credit; capability-by-capability verdicts in the architecture and security documents. |
| Synthetic Brand-DNA and frontend honesty | **IMPLEMENTED — CONTROLLED** | Hash-generated visual booleans/invented phrases removed from live path; null legacy fields and lexical-only similarity; frontend renders legacy booleans only when explicitly observed and eligible. |
| Inspection/evidence integration | **IMPLEMENTED — CONTROLLED** | Passive form/destination semantics, page/console errors, main HTTP status, bounded render/favicon observation; URL-scoped inconclusive credit-free evidence with shared-source correlation. |
| Controlled visual benchmark | **SYNTHETIC-CONTROLLED ONLY — NOT GATED** | Explicit denominators, 0 live visits/provider calls/independent labels; controlled similarity is **not** real-world phishing detection. |
| Controlled browser E2E | **PASSED — CONTROLLED, NOT A FIELD/GATE RESULT** | `die08_browser_e2e.json`: 13/13 checks, real Chromium/FastAPI/Vite over loopback with disposable Mode-B PostgreSQL, 0 live requests, 9 aborted browser external requests, 16 blocked Python sockets; verifies honest UI/API persistence and tenant denial on fixtures only. |
| Durable screenshots/reference history/retention/temporal change/cross-restart | **DEFERRED — DIE-09 HANDOFF** | DIE-GAP-003/225/408 remain open; replica behaviour NOT MEASURED; no migration or blob store introduced. |
| Empirical discovery gaps (006/237/402/406/416) | **OPEN / UNCHANGED** | No licensed source, production discovery integration or measured incremental coverage; G3-B/C/G4 not passed. |
| Empirical detection gaps (400/414/415) | **OPEN / UNCHANGED** | 0 independent threat labels; precision/recall `UNKNOWN`, never 0; `NO_THREAT_VERDICT` is not benign. No completed human annotations. |
| Owner inventory / G2 and live provider validation | **OPEN / BLOCKED — 0 REQUESTS** | No owner-signed inventory and no new authorization by DIE-08; no provider active. |
| No new acquisition / no discovery-gate change | **MAINTAINED** | DIE-05D source remains FURTHER RESEARCH ONLY; no new snapshot, site visit or label authoring. |

## 5. Ordering and follow-up

Authoritative immediate order after DIE-08: **DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. DIE-09 owns durable screenshot storage, content-addressed dedup, reference version history, retention, temporal visual changes and cross-restart availability. The short DIE-05D follow-up register (one-day NRD limits, zero M4 positives, missing registrable-domain layer, matcher diagnostics, 99.7× amplification, acquisition timestamp discrepancy, annotation hash-scope reconciliation, increased CI skips, corrected annotation taxonomy) is in `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md §5`; all items remain OPEN and are not closed by DIE-08.

## 6. Non-authorization and evidence inventory

Nothing here authorizes account creation, agreement acceptance, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, label authoring, production discovery integration or any gate pass. Evidence read: the DIE-08 artifacts and source files cited in §3, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3,3h`, DIE-05D documents/artifacts, and `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`.
