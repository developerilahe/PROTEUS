# CP9.1D Evidence-Aware Risk Scoring — Implementation Report

**Status:** implemented and validated. No migration, no shared Neon changes, no deployment, no new provider calls. CP9.1E not started.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, `main`, initial SHA `a716ee7ff304d2e0d8db87f379a2778295d23fee` (local == remote, clean, 0/0 ahead/behind).
- Source of truth: actual code at that SHA, plus the CP9.1 architecture/research and CP9.1A/B/C-1/C-2 reports.

## 2. Existing scoring audit

The authoritative path is `core/analysis/risk.py::calculate_risk` (using helpers from `core/scoring.py`), followed by `analyze_candidate`, optional `assess_domain` reassessment for inspected findings, `calculate_confidence`, `assess_business_impact`, cluster aggregation and exports. Key findings:

- **Discovery-priority signals dominate:** `technique_baseline` (up to 45 points; `core/scoring.py:82-89`) and lexical signals (`brand_in_subdomain_only` 15, `homoglyph_clone` 15, `typosquat_distance_1` 12, `brand_in_registrable` 12) require no evidence at all. A generated-only candidate therefore scores 47 / WATCH (reproduced by `tests/cp91a/test_baseline_detection.py`).
- **Heuristic lure/TLD signals overstate maliciousness:** `lure_present` (6) is a substring match over a generic lexicon; `technique_combo` (4) is pure metadata; `risky_tld` (2) uses a set explicitly documented as "not inherently malicious" (`core/lures.py:26-27`).
- **Infrastructure signals conflate absence with failure:** `spf_absent`/`dmarc_absent` can fire when enrichment is `None` because "not collected" is treated as "absent" (`core/scoring.py:147-162`); `fresh_domain` inherits the fixture/live provenance of DNS facts rather than RDAP authority.
- **Existence is scored like suspicion:** `a_record` (5) and `mx_present` (4) contribute risk points despite only establishing infrastructure.
- **Confidence logic is separate but incomplete:** `core/analysis/confidence.py` deliberately excludes technique classification from corroboration, gives +25 for DNS resolution, +15 for clean inspection, +15 for intel hits and +5 for "queried, no reports"; it does not model source independence, shared upstream, contradictions or evidence freshness, and `source_coverage` is dropped by the API (`app.py:740-745`).
- **Double counting exists across layers:** the same signal feeds `risk_score`, `confidence` corroboration and `business_impact`/cluster narrative (`core/analysis/impact.py:47-90`, `core/intel.py:667-999`); cluster size feeds back into impact via `related_domains_count`.
- **Impact signal-key mismatch:** `assess_business_impact` checks `homoglyph_visual_clone`/`subdomain_spoof`, which are produced by standalone extractors and never emitted by `calculate_risk`; active keys are `homoglyph_clone`/`brand_in_subdomain_only`. Documented as a pre-existing defect; not changed here.
- **Tier thresholds:** CRITICAL ≥75 (or ≥60 for subdomain impersonation), HIGH ≥55, WATCH ≥35 (`core/scoring.py:169-177`). Stale intel is excluded from risk (`core/analysis/risk.py:366`) but can still leave a heuristic tier.

These legacy fields and behaviors are **preserved unchanged** for compatibility; the new assessment is additive.

## 3. New scoring dimensions

`core/intelligence/assessment.py` introduces four explicitly separate concepts:

1. **Discovery priority** — unchanged existing candidate ranking (`rank_candidates`, generation order, per-technique budgets). It only decides investigation order.
2. **Verification** — the CP9.1B axes are consumed as-is; registration/DNS/website/intelligence are never collapsed into one Boolean.
3. **Evidence confidence** — a deterministic completeness/reliability score, explicitly not a probability and not a measure of maliciousness.
4. **Threat risk** — a provisional policy score representing how strongly evidence supports impersonation abuse.

## 4. Risk contribution rules (provisional policy weights)

| Category | Cap | Rules |
|---|---:|---|
| A — Lexical resemblance | 15 | Only counted when positive evidence exists: high similarity (8) / moderate (5) + deceptive technique (5). Never creates a HIGH/CRITICAL tier by itself. |
| B — Existence/infrastructure | **0** | Registration, DNS and certificate observations establish existence; they contribute confidence, never risk points. |
| C — Suspicious behavior | 40 | Observed credential form (25), payment form (20), multi-hop redirect (5), brand in page title (6). Derived only from inspection data actually present. |
| D — Reported abuse | 30 | Attributed blocklist / ≥3 malicious votes (30), 1–2 votes (15). Stale reports contribute zero; shared-upstream reports are not multiplied. |

Overall cap 85. Tiers: CRITICAL ≥70 and behavior/abuse evidence present; HIGH ≥45 with behavior/abuse; WATCH ≥20; LOW otherwise; **UNDETERMINED** when no positive observation exists. Weights are documented as provisional policy weights, not empirically calibrated.

## 5. Evidence confidence

Score 0–100 from deterministic bonuses/penalties: attributed source +25, current observation +20, independent observation +20, multiple dimensions +10, verification completeness +10; contradictions −20, provider failures −15, shared-upstream-only −10, stale evidence −10, legacy provenance −15, inconclusive −10. Levels HIGH ≥70, MEDIUM ≥40, LOW ≥15, else INSUFFICIENT. Provider failures reduce completeness, never increase maliciousness. Two providers sharing an upstream source do not add independence. Unknown source independence remains unknown.

## 6. Evidence independence handling

`core/intelligence/evidence.py::correlate()` provides `independence_counts`; the assessment consumes `INDEPENDENT` for confidence only and records `SHARED_UPSTREAM` observation IDs in the explanation. Abuse risk is capped per category and never multiplied by provider count.

## 7. Contradiction handling

Contradictions from correlation are listed in the explanation and reduce confidence. Temporal evolution (>24 h apart) is classified separately and is not treated as a simultaneous contradiction. No "highest-risk wins" selection is performed.

## 8. Negative-evidence treatment

NXDOMAIN, RDAP not-found and no-known-report are negative observations. If no positive observation exists, the assessment returns score 0 and tier UNDETERMINED even when the verification label mentions a current state. Negative evidence never contributes positive risk points.

## 9. Structured explanations

Each finding exposes `threat_assessment.explanation` with: investigation reason, supporting observation IDs, risk contributions (category, key, points, reason, evidence IDs), confidence contributions, confidence limitations, historical evidence, contradictions, shared-upstream IDs, unknown verification dimensions and a deterministic summary. Explanations are derived from actual evidence; no LLM or generated prose is used. No raw provider payloads are exposed.

## 10. Risk-tier semantics

`score`/`tier` retain their legacy heuristic meaning for API compatibility. New `threat_risk_tier` is an evidence-aware *investigation* tier: UNDETERMINED explicitly means insufficient evidence, and LOW never means "safe". CRITICAL requires observed behavior or credible abuse evidence. Legacy findings use assessment version `legacy` and UNDETERMINED.

## 11. API changes

Additive `FindingSchema.threat_assessment: ThreatAssessmentSchema` with typed `RiskContributionSchema` and `StructuredExplanationSchema`; default is the explicit legacy assessment. No existing field was reinterpreted. No new endpoint. `ScanResults` is unchanged.

## 12. Persistence decisions

No migration and no new tables. The assessment is an additive field inside the existing `scan_findings.payload` JSONB with a default, so old rows validate as `legacy`; `PAYLOAD_VERSION` remains 1. Historical findings are not recomputed. Tenant isolation and RLS are unchanged.

## 13. Frontend changes

Minimal: optional `ThreatAssessmentDto`; DossierPane shows the deterministic explanation summary in place of the static "Evidence-grounded explanation" label, plus a "Threat Assessment" fact row showing tier and confidence level. No redesign and no raw telemetry.

## 14. Export changes

JSON exports include `threat_assessment`; CSV appends `assessment_version`, `threat_risk_tier`, `threat_risk_score`, `evidence_confidence_level`, `evidence_confidence_score`; takedown reports include a `RISK ASSESSMENT` block; MISP events gain `assessment:` and `threat-tier:` tags. All prior verification/evidence fields remain.

## 15. Benchmark before/after

Command: `python -m tests.cp91d.benchmark --out tests/cp91d/data/benchmark_results.json`

| Metric | Legacy heuristic | Evidence-aware |
|---|---|---|
| Tier distribution (18 fixtures) | HIGH ×18 | HIGH 1, WATCH 5, LOW 8, UNDETERMINED 4 |
| Unsupported positive risk claims | not represented | 0 |
| Negative-only HIGH/CRITICAL cases | possible | 0 |
| Duplicate-source score inflation | not represented | 0 |
| Contradictions retained | not represented | 1 |
| Explanations complete | signal labels only | 18/18 |
| Confidence distribution | legacy levels only | HIGH 1, MEDIUM 11, LOW 3, INSUFFICIENT 3 |
| Processing overhead | baseline | 25.9 ms for all 18 fixtures (no provider calls) |
| Real-world precision/recall | not measured | not measured |

Representative movements: generated-only (47/WATCH → 0/UNDETERMINED), registration-only (WATCH → WATCH with zero behavior/abuse points), DNS-only (WATCH → WATCH/LOW), negative-only (WATCH → UNDETERMINED), provider timeout (WATCH → UNDETERMINED), stale abuse (HIGH → no abuse points + staleness limitation), duplicate upstream abuse (abuse contribution capped once), suspicious login/credential collection (HIGH retained with behavior contribution), mixed signals (HIGH retained). A reduction in HIGH findings is not claimed as an accuracy improvement; it reflects explicit evidence interpretation.

## 16. Real-world dataset status

No appropriately licensed labeled malicious/benign lookalike dataset is approved in the repository. No restricted data was downloaded, no labels were invented, and no statistical calibration, precision or recall is claimed. All numeric weights are documented as provisional policy weights. CP9.1E requires an owner-approved dataset with separated tuning/evaluation splits before calibration.

## 17. Security validation

No new network destinations, credentials, paid APIs, infrastructure or deployment. Existing SSRF, DNS-rebinding, URL normalization, browser sandbox, tenant/RLS, CSRF, session, rate-limit, provenance, fixture/live and verification-budget regressions remain green. Explanations and exports are bounded and carry no raw provider payloads.

## 18. Test results

- New: `tests/test_cp91d_assessment.py` (18 fixture conditions plus semantics tests) and `tests/cp91d/test_cp91d_benchmark.py`.
- Full backend suite: **660 passed, 417 skipped, 8 subtests passed** (44.33 s). All CP9.1A/B/C-1/C-2 tests remain passing; one CP9.1A contract field-set constant was extended additively.
- Frontend: 99 passed; lint exit 0; production build exit 0 (pre-existing chunk-size warning).
- Database/RLS tests run in CI with disposable PostgreSQL; no schema change, so migration validation was not applicable. Shared Neon untouched.

## 19. Known limitations

- Provisional weights are not empirically calibrated; no labeled dataset exists.
- Legacy heuristic signals and tiers remain visible for compatibility and can still overstate maliciousness; the new assessment is the authoritative evidence-aware view.
- Business-impact and cluster code still reuse heuristic signals and the pre-existing signal-key mismatch; they were audited but not redesigned.
- Confidence is a deterministic completeness heuristic, not a calibrated probability.
- Stale detection relies on adapter `error_class="stale report"` or stale threat-intel flags.
- The frontend shows a concise summary only; a full structured evidence panel is deferred.

## 20. CP9.1E handoff

Prerequisites: owner-approved labeled dataset with licensing/provenance, separated tuning and evaluation splits, explicit calibration procedure, and a decision on whether to expose `threat_assessment` as the primary tier in a future API version. Recommended scope: calibrate provisional weights and thresholds on labeled data, measure precision/recall with confidence intervals, fix the impact signal-key mismatch, and evaluate whether cluster/impact aggregation needs de-duplication of observations. No CP9.1E code was written here.

## 21. Final decision

**CP9.1D — PASS WITH LIMITATIONS.** Evidence-aware threat risk, independent confidence, conservative source-independence and contradiction handling, explicit negative-evidence treatment, structured traceable explanations, additive API/persistence/export/frontend changes and deterministic before/after benchmarks are complete. Full regression suites are green. Numerical weights remain provisional pending an approved labeled dataset; the legacy heuristic scorer remains for compatibility. No migration, shared Neon change or deployment occurred.

**Implementation SHA:** `ed3e1f60cab07bddda3a7f98e4ba0de5d5d7bc55`.

## GitHub CI (verified)

- Backend Tests — `success`, check run `139968724768` (https://github.com/developerilahe/PROTEUS/actions/runs/45837093592/job/139968724768), 1075 passed, 2 skipped, 8 subtests passed.
- Frontend Tests, Lint and Build — `success`, check run `139968724340` (https://github.com/developerilahe/PROTEUS/actions/runs/45837093470/job/139968724340).
