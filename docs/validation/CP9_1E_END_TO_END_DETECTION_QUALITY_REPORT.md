# CP9.1E End-to-End Detection Quality — Final Validation Report

**Status:** engineering validation complete with documented limitations. No deployment, no shared Neon changes, no CP10–CP14 work.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, `main`, initial SHA `c130df54b0506b52be5fb7bc81f2d286a5d228b8` (local == remote, clean, 0/0 ahead/behind).
- Migration head unchanged at `0010_user_preferences`; no migration created or applied. CI config: `backend-ci.yml`, `frontend-ci.yml`.
- All five CP9.1A–D reports were reviewed before editing. Discrepancies found between documentation and code are recorded in sections 2–6.

## 2. CP9.1A–D integration audit

- CP9.1A/B/C-1/C-2/D modules are present and reachable: 18 permutation techniques, verification-first gate, normalized evidence/correlation, scheduling/caching, and `threat_assessment`.
- Audit discrepancies corrected here:
  1. `threat_assessment` existed but legacy `score`/`tier` were still used by frontend filters, list rows, cluster cards, AI context and ad-hoc MISP/takedown objects — contradictory classifications were possible.
  2. `assess_business_impact` checked standalone extractor keys (`homoglyph_visual_clone`, `subdomain_spoof`) never emitted by `calculate_risk`.
  3. Cluster objects carried only legacy `highest_severity`/`threats`; modern assessments were not represented.
  4. `export_json`/CSV lacked `primary_threat_tier`/`assessment_basis`; MISP/takedown endpoints built partial ad-hoc objects.
  5. `discovery_candidates_total` is not preserved on DB reload (capped list length is used) — documented as remaining technical debt.

## 3. Primary risk-classification policy

`app.py::apply_primary_classification()` is the single policy point:

- Modern CP9.1D+ findings (`assessment_version == "cp91d-1"`): `primary_threat_tier = threat_assessment.threat_risk_tier`, `assessment_basis = "evidence_aware"`.
- Legacy findings: `primary_threat_tier = tier.value`, `assessment_basis = "legacy"`, threat assessment remains version `legacy`/UNDETERMINED.
- UNDETERMINED is never mapped to LOW or "safe".

Consumers aligned: finding rows (tier badge via `primaryTier()`), list filters (`ELEVATED`/`LOW`), DossierPane "Primary Classification" row, scan-level `evidence_tier_counts`, cluster cards (evidence-aware severity), AI snapshot, JSON/CSV exports, MISP/takedown reports.

## 4. Legacy compatibility

No existing field removed: `score`, `tier`, `confidence_score/level/factors/missing`, scan statuses, finding IDs, `tiers`, cluster `highest_severity`/`threats` remain. Additive fields: `primary_threat_tier`, `assessment_basis`, `evidence_tier_counts`, cluster `evidence_aware_highest_severity`, `threat_tier_basis`, `assessment_versions`. Old persisted findings validate with legacy defaults; no recomputation of historical evidence.

## 5. Business-impact defect and correction

Root cause: `core/analysis/impact.py:66` recognized only `homoglyph_visual_clone`/`subdomain_spoof` from unused standalone extractors, so active signals `homoglyph_clone`, `brand_in_subdomain_only`, `tld_swap_same_label` and `typosquat_distance_1` never produced the "Brand Deception & Customer Phishing" harm category. Correction: a `brand_deception_keys` set now covers both vocabularies. Tests demonstrate the old keys, the corrected active keys, no unsupported escalation (credential form without intel → HIGH, not CRITICAL), and that high impact can exist without maliciousness evidence.

## 6. Cluster consistency

`app.py::_align_cluster_assessments()` adds evidence-aware fields to each cluster without rewriting legacy values: it collects member assessment versions, sets `threat_tier_basis` (`evidence_aware`/`legacy`/`mixed`/`none`), records `assessment_versions`, and computes `evidence_aware_highest_severity` from primary tiers while ignoring UNDETERMINED. Frontend shows this severity and labels `threats` as legacy flags. Generated-only candidates never enter clusters (no score/tier and separate persistence discriminator).

## 7. End-to-end pipeline validation

Validated chain: brand → 18-technique generation with strict IDNA validity → dedup with canonical metadata → similarity ranking → budgeted scheduling → DNS/RDAP/CT/reputation/inspection stubs → normalized observations → correlation → verification assessment → eligibility gate → evidence-aware threat scoring → confidence → business impact → clustering → JSONB persistence → API serialization → frontend normalization → exports. Checks confirm preservation of domain identity, provenance, verification state, polarity, observation timestamps, fixture/live distinction, assessment version and tenant ownership. Integration tests use mocked provider responses; DB-backed reload tests use disposable PostgreSQL in CI.

## 8. False-positive safeguards

20 deterministic scenarios were exercised (generated-only high similarity, negative RDAP, NXDOMAIN, benign registered/resolving lookalikes, authorized brand, CT-only, unavailable site, outage, stale report, shared-upstream duplicates, conflicts, suspicious login, credential collection, credible abuse, independent observations, legacy finding, incomplete verification, budget-exhausted candidate, high priority/low threat). Results: no generated-only finding, no negative-only existence or maliciousness claim, no duplicate-source inflation, no unsupported high-risk from registration/DNS alone, while suspicious behavior and credible abuse still produce HIGH/CRITICAL assessments. Strong evidence remains detectable — the benchmark does not reward blanket LOW/UNDETERMINED classification (1 HIGH remains in the evidence-aware tier distribution).

## 9. Frontend consistency

Types expose primary/basis fields, evidence tier counts and cluster assessment fields. Presentation helpers `primaryTier()`, `formatPrimaryTier()`, `isLegacyAssessment()` are used by filters, list rows and DossierPane. Discovery candidates remain separate with no risk score. Frontend tests cover modern, legacy, negative-only, conflicting and generated-only cases; 104 tests pass.

## 10. Export consistency

JSON/CSV include `primary_threat_tier`, `assessment_basis`, `threat_assessment`, verification and evidence fields. Takedown reports show a `RISK ASSESSMENT` block with version, tier, confidence and limitations; MISP events carry `assessment:`/`threat-tier:` tags. MISP and takedown endpoints now export the persisted finding instead of partial ad-hoc objects, removing the previous LEGACY_UNKNOWN/default-UNDETERMINED inconsistency. AI snapshot includes bounded assessment context. UNDETERMINED is never exported as safe; generated-only candidates are never exported as verified threats.

## 11. Consolidated benchmark

Command: `python -m tests.cp91e.benchmark --out tests/cp91e/data/benchmark_results.json`

| Stage | Key results |
|---|---|
| CP9.1A baseline (21 fixtures) | 20 heuristic findings, 14 evidence-backed, 6 discovery candidates, 2 generated-only risk-scored; score range 47–84 |
| CP9.1C-1 generation | acmecorp.com 309 candidates; long synthetic brand 1,266 → 4 valid with 1,636 invalid rejected |
| CP9.1C-2 enrichment | 8 provider requests, 301 candidates skipped by budget, 3 duplicate candidates collapsed, 16 successful observations, 2 duplicates collapsed, 6 independent, 1 contradiction, 4 failures, 0 retries |
| CP9.1D scoring | legacy 18×HIGH → evidence-aware HIGH 1, WATCH 5, LOW 8, UNDETERMINED 4; confidence HIGH 1/MEDIUM 11/LOW 3/INSUFFICIENT 3; 0 unsupported positive claims |
| CP9.1E consistency | 2 findings checked, modern primary match 1, legacy labelled 1, negative-only incorrect claims 0, generated-only exposed 0, cluster basis mismatches 0, impact mismatches 0, API/export parity true |

All figures are synthetic fixture counts. Consolidated processing: 4,048 ms locally (includes re-running all four stage benchmarks); not production latency.

## 12. Performance measurements

No new provider calls were introduced. Assessment and presentation operate on already-collected evidence. Backend suite runtime 55.10 s locally (previous checkpoint 44.33 s; added integration/consistency tests account for most of the increase). API payload fields are bounded; observation arrays are capped at 20 per finding; candidate and verification budgets unchanged. No material response-size regression observed.

## 13. Security validation

SSRF, DNS-rebinding, URL normalization, Playwright sandbox, tenant RLS, CSRF, session auth, rate limits, evidence provenance, fixture/live separation and API size-limit regressions remain green. No new destinations, paid services, credentials, infrastructure, deployment or shared Neon access.

## 14. Test results

- Full backend: **673 passed, 417 skipped, 8 subtests passed** (55.10 s).
- Full frontend: 104 passed; lint exit 0; production build exit 0 (pre-existing chunk-size warning).
- Database/RLS: CI-disposable PostgreSQL; green. No schema change, so migration validation not applicable.
- Consolidated benchmark and all CP9.1A–D suites pass; no test weakened or deleted.

## 15. Dataset approval status

**PENDING OWNER DATASET APPROVAL.** Acceptance specification for a future labeled dataset: explicit commercial-use licensing and provenance; malicious and benign lookalike examples with documented ground-truth definitions; geographic and language representation; collection dates and temporal-leakage controls; train/tuning/test separation; minimum sample sizes per class; false-positive evaluation against legitimate brand domains; precision/recall with confidence intervals; reproducible collection and hashing. No restricted data was downloaded and no labels were invented. Statistical calibration, real-world precision/recall and accuracy superiority are not claimed.

## 16. Known limitations

- Weights and thresholds remain provisional policy values; no labeled calibration.
- `discovery_candidates_total` is not preserved on DB reload when the 250-candidate cap is reached.
- Map/globe components derive severity from legacy `geo.threats`; no modern aggregate field exists for those visualizations.
- Legacy static `static/app.js` still uses legacy risk fields (React workbench is the primary analyst surface).
- AI context now includes the assessment but still describes legacy thresholds in its system prompt.
- Stale detection depends on adapter flags; confidence is a completeness heuristic.

## 17. Remaining technical debt

1. Preserve full discovery-candidate totals across persistence (add summary storage or derive from row count).
2. Add evidence-aware geo aggregates for map/globe visualizations.
3. Migrate legacy static UI to the React workbench or mirror primary-tier semantics.
4. Update AI system prompts to describe evidence-aware tiers.
5. Calibrate weights after dataset approval; fix cluster/impact cross-layer double counting.

## 18. Recommended next product checkpoint

**CP10 — SOC Workflow Integration**, gated on owner approval: dataset approval/calibration plan, provider licensing decisions, and a decision on the remaining debt items above. CP9.1E does not authorize deployment or CP10 implementation.

## 19. Final decision

**CP9.1E — PASS WITH LIMITATIONS.** All required integration, correctness, compatibility, benchmark and security gates pass; modern findings consistently use evidence-aware assessment as the primary analyst-facing classification, legacy fields remain compatible and explicitly labelled, the business-impact defect is corrected, cluster presentation is aligned, and API/frontend/exports agree. Limitations are the pending labeled dataset, synthetic-only benchmark, non-preserved candidate totals on reload, and secondary visualization debt. No deployment or shared Neon modification occurred.

**Implementation SHA:** `414c8c878d2706aeeda3ee4ab485e86de74dac35`.

## GitHub CI (verified)

- Backend Tests — `success`, check run `139991414477` (https://github.com/developerilahe/PROTEUS/actions/runs/45843606139/job/139991414477), 1088 passed, 2 skipped, 8 subtests passed.
- Frontend Tests, Lint and Build — `success`, check run `139991414575` (https://github.com/developerilahe/PROTEUS/actions/runs/45843606097/job/139991414575).
