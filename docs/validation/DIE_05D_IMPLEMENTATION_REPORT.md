# DIE-05D — Implementation Report (documentation delivery; evidence scope)

**Status:** this report covers **documentation only**. No code, test, CI, account, credential, purchase, download, live request, deployment, label creation or gate-pass change is made by this document or by the DIE-05D documentation deliverables. **Date:** 2026-11-29.

## 1. SHA and evidence scope

| Item | Value / scope |
|---|---|
| Baseline SHA at writing | **`ec4e420974a90f805e888e7a15c8659a1db58f4a`** — verified directly with `git rev-parse HEAD`; tracked working tree clean apart from pre-existing untracked `frontend/dist/` and `node_modules/`. |
| Final SHA | **VERIFIED on the final integrated SHA by the parent session**; the exact final SHA is recorded in the parent's final owner response. This documentation delivery neither creates nor re-derives commits. |
| Tests / CI | **VERIFIED on that final integrated SHA by the parent session**; exact suite counts and CI check IDs are recorded in the parent's final owner response. Passing tests/CI establish engineering correctness only and change no gate or empirical metric. |
| Live provider requests by this delivery | **0** |
| Gate pass | **None** — G3-B, G3-C and G4 remain not passed; DIE-06 promotion remains deferred |

All scientific conclusions remain scoped to the artifacts cited below and their own recorded hashes and denominators.

## 2. Deliverables (documentation only)

| File | Purpose |
|---|---|
| `docs/intelligence/DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md` | Frozen-manifest facts, exact WhoisDS permission assessment, four result levels, scoped DIE-05C corrections, decision and non-authorization |
| `docs/intelligence/DIE_05D_ANNOTATION_PROTOCOL.md` | L1/L2/L3/L4 evidence contracts, explicit denominators, annotation and equal-budget requirements, `UNKNOWN`/`UNDEFINED`/`BLOCKED` rules |
| `docs/validation/DIE_05D_IMPLEMENTATION_REPORT.md` | This report |
| `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` | Status-only update (new DIE-05D status section; §0 sequence/row) |
| `docs/intelligence/DIE_01_GAP_REGISTER.md` | Status-only update (new DIE-05D annotations section) |

No other file was modified by this delivery.

## 3. What was verified, and how

1. **Repository state:** `HEAD` and tracked-file cleanliness read directly at baseline `ec4e4209…`; no files staged or committed by this delivery. The two DIE-05D manifests were present as untracked frozen artifacts at authoring time; their bytes were read, not rewritten, and inclusion in the final integrated commit is the parent/owner step.
2. **Frozen manifests:** `die05d_acquisition_manifest.json` (SHA-256 `4236219d…`: WhoisDS free domain-only 2026-11-28 NRD list, 70,000 domains, access date 2026-11-29, scope 1 snapshot / ≤100,000 records / ≤100 MiB / 5 brands / $0 / 7-day raw retention / 0 site visits / 0 enrichment calls, exact-use cells) and `die05d_brand_profiles.json` (SHA-256 `eef81057…`: 5 real research brands, `ownership_state: UNKNOWN`, `freeze_precedes_acquisition: true`) were read directly.
3. **Gate definitions:** read verbatim from `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3` and `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§2–3`; historical meanings preserved, not redefined.
4. **DIE-05C baseline:** `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md §3`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md §§7–9`, `DIE_05C_IMPLEMENTATION_REPORT.md`, `die05c_frozen_config.json` (SHA-256 `b64b247e6…`; **6** synthetic brand profiles) and `die05c_correction_record.json` were re-read. DIE-05C records synthetic-controlled results only, `NO_SELECTION`, G3-B/C/G4 `NOT_PASSED`, and 0 independent labels.
5. **Experiment/annotation artifacts:** the packaged blinded instrument `docs/intelligence/BENCHMARK_ANNOTATION_INSTRUCTIONS.md` (three independent dimensions, no live visits, no LLM verdicts, `UNKNOWN` valid, all status columns initially `UNKNOWN`) was re-read; no completed annotation CSV was present. At authoring time no DIE-05D experiment-result artifact was present in the repository. Until such artifacts are re-read directly, L1 is **MEASURABLE FROM REAL OBSERVATIONS — NOT RE-READ**, L2 **AWAITING_HUMAN_ANNOTATION (instrument packaged)**, L3 **BLOCKED**, L4 **BLOCKED**. No result value is fabricated; a re-read alone never upgrades a `BLOCKED`/`UNKNOWN` metric.
6. **Browser rerun evidence:** repository artifacts were re-read — the `379eaacf…` blob of `die07c_browser_e2e.json` records `PASSED`, and `tests/test_die07c_browser_e2e.py` implements `_unexpected_browser_errors` / `browser_error_assessment` / `no_unexpected_browser_javascript_errors`. `die05c_correction_record.json` DIE05C-C6 retains the earlier JavaScript-error qualification (uncaught `loopGate` `pageerror`; run at `9043f0b7…`), and the baseline `ec4e4209…` artifact records `SKIPPED`. No committed artifact proves a full run at the final integrated SHA; the parent's final verification supplies that. Historical bytes and gate meanings are preserved.

## 4. Scoped corrections to experiment-affecting DIE-05C discrepancies

| # | Discrepancy | Value used here | Evidence |
|---|---|---|---|
| 1 | Three synthetic brand profiles reported | **6** authoritative synthetic profiles; DIE-05D has **5** real brands | `die05c_frozen_config.json::brand_profiles.count`, `die05d_brand_profiles.json` |
| 2 | Global eight-slot budget reading | **8 slots per brand scan** in production; DIE-05C `K=8` is an offline ranking depth | `core/permutations.py`, `core/resolver.py`, `app.py`, `die05c_frozen_config.json::budgets` |
| 3 | Canonical hostname counts tied to ranking depth | **1,248 / 1,250** is a source-layer count, independent of `K`; 250 is a retention cap | `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md §4`, `DIE_05C_RESUMPTION_HANDOFF.md §5` |
| 4 | Source-neutral M4 baseline treated as production scheduler | Offline control only; production scheduling path untested for G4 | `experiments/discovery/die05c_scheduler.py`, `die05c_frozen_config.json::scheduler` |
| 5 | Missing browser-rerun execution evidence | Execution evidence **exists**: committed `379eaacf…` artifact `PASSED`, JS-error classifier in test code, and the 2-test browser E2E pass recorded in `DIE_05C_IMPLEMENTATION_REPORT.md` / parent final verification — subject to the preserved DIE05C-C6 qualification | committed `die07c_browser_e2e.json` blobs, `tests/test_die07c_browser_e2e.py`, `die05c_correction_record.json`, `DIE_05C_IMPLEMENTATION_REPORT.md` |

## 5. Verification by gap / gate

| Check | Result | Evidence scope |
|---|---|---|
| G3-B source/licence approval | **NOT PASSED** — internal research may qualify; commercial activation, customer display and persistent-derived use `UNRESOLVED_BLOCKED`; raw redistribution `PROHIBITED` | Acquisition and results §1 |
| G3-C independent-label incremental coverage | **LIKELY NOT PASSED / BLOCKED** — 0 independent labels, 0 equal-budget labelled arms | Annotation protocol §§4,7 |
| G4 equal-budget production improvement | **NOT PASSED BY DIE-05D — owned by DIE-06**; no production scheduling-path ablation or lineage/idempotency evidence | Acquisition and results §5; DIE-06 handoff §9 |
| Empirical discovery gaps | **OPEN** — DIE-GAP-006/237/402/406/416 not closed | Gap register (new annotations) |
| Empirical effectiveness gaps | **OPEN** — DIE-GAP-400/414/415; precision/recall `UNKNOWN`, 0 independent threat labels | Annotation protocol §5 |
| Provider governance / durable quota defaults | **PRESERVED** — default-disabled, no new live request by this delivery | DIE-07B/07C status rows |
| No product effectiveness claim | **MAINTAINED** — L1 is not L2/L3/L4; `NO_THREAT_VERDICT` is not benign | Annotation protocol §2 |
| Final SHA / tests / CI | **VERIFIED on the final integrated SHA by the parent session**; recorded in the parent's final owner response | §1 |

## 6. Non-authorization

Nothing here authorizes account creation, agreement acceptance, balance checks, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, label authoring, production discovery integration or any gate pass. Source selection is **FURTHER RESEARCH ONLY**; commercial activation is blocked; DIE-06 production promotion is **DEFERRED** on G3-B/C/G4.

## 7. Evidence inventory

`BENCHMARK_ANNOTATION_INSTRUCTIONS.md` (packaged instrument only; no completed labels), `DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md`, `DIE_05D_ANNOTATION_PROTOCOL.md`, `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `DIE_05C_IMPLEMENTATION_REPORT.md`, `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`, `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`, `docs/intelligence/benchmarks/artifacts/die05d_acquisition_manifest.json`, `die05d_brand_profiles.json`, `die05c_frozen_config.json`, `die05c_correction_record.json`, `die07c_browser_e2e.json` (blobs at `379eaacf…` and `ec4e4209…`), `tests/test_die07c_browser_e2e.py`, `experiments/discovery/die05c_scheduler.py`, `core/permutations.py`, `core/resolver.py`, `app.py`.


## Final verification addendum

Real acquisition and experiment artifacts were re-read after generation. L1 is MEASURED (69,970 eligible observations, 0 M4-positive brand matches across five brands, 9/70,000 duplicates). L2 is PACKAGED / AWAITING_HUMAN_ANNOTATION (100 blinded pairs, 0 completed reviews). L3 and L4 remain BLOCKED. G3-B remains NOT PASSED for commercial activation although internal research processing is permitted by the explicit free-list reuse clause; G3-C and G4 remain NOT PASSED. Final SHA, suite counts and CI IDs are recorded in the owner-facing response; no gate pass follows from them.
