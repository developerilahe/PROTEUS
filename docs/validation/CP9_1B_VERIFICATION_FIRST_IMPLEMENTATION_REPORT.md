# CP9.1B Verification-First Domain Findings — Implementation Report

**Status:** implemented and validated. No deployment. CP9.1C-1 not started.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, branch `main`.
- Initial synchronized SHA: `b7b919e99bccae28d8d8cb89489ca258a1343595` (local HEAD and `origin/main`, clean tree, 0/0 ahead/behind).
- Design baseline: `docs/architecture/CP9_1_DOMAIN_INTELLIGENCE_IMPROVEMENT_PLAN.md`, CP9.1 research documents, and `docs/validation/CP9_1A_DETECTION_BASELINE_REPORT.md`.
- One deliberate deviation from the paper design is recorded in section 7 and in the architecture plan's CP9.1B implementation note.

## 2. Root cause addressed

CP9.1A reproduced a generated-only candidate being emitted as a `WATCH` finding (score 47) from `technique_baseline` + `brand_in_registrable` signals with no existence evidence. The engine still computes lexical risk, but `app.py` now applies a backend-controlled eligibility gate before a finding enters the results list. Hypotheses are preserved separately with no score or tier.

## 3. Verification model

New module `core/verification.py` implements independent axes (no cross-inference):

| Axis | States | Derivation |
|---|---|---|
| Registration | `REGISTERED`, `NOT_REGISTERED`, `UNKNOWN` | RDAP FOUND / NO_RECORDS only; timeout, rate limit, outage and NXDOMAIN never produce `NOT_REGISTERED` |
| DNS | `RESOLVING`, `NON_RESOLVING`, `UNKNOWN` | Resolved/A/AAAA/MX vs authoritative NXDOMAIN/NODATA; timeout → UNKNOWN |
| Website | `ACTIVE`, `INACTIVE`, `NOT_CHECKED`, `UNKNOWN` | Inspection result; HTTP failure/timeout → UNKNOWN, not INACTIVE |
| Intelligence | `REPORTED_ABUSE`, `NO_KNOWN_REPORT`, `UNAVAILABLE`, `CONFLICTING` | Attributable provider observation; no result is not safety |
| Observation | `CURRENT_OBSERVATION`, `HISTORICAL_OBSERVATION`, `GENERATED_ONLY`, `INCONCLUSIVE`, `LEGACY_UNKNOWN` | Computed from axes plus CT/staleness/failure state |

`LEGACY_UNKNOWN` is an additive compatibility value for findings persisted before CP9.1B; it never claims generated-only status for a historical finding. Each assessment carries `eligible`, `reason`, human-readable `label`, `evidence_sources`, `certificate_observed`, `contradictory` and `provenance` (`fixture`/`live`/`unknown`).

## 4. Finding eligibility rules

`should_emit_finding()` requires both a heuristic finding and `assessment.eligible`. Eligibility is true when there is at least one authoritative or independently sourced observation: RDAP registration or authoritative negative, DNS resolution or authoritative non-resolution, active/inactive website observation, reported abuse, or a CT certificate observation (historical CT remains eligible but is labelled historical). Missing reputation reports, provider failures and generated-only lexical similarity are never eligibility evidence. This implements the approved decision table conservatively; the ambiguous "RDAP 404 only" case is treated as an authoritative observation with an explicit "Registry reports domain not registered" label rather than being silently discarded.

## 5. Candidate preservation

All non-allowlisted candidates are still generated deterministically (cap 2,000, deduped, technique metadata intact). Ineligible candidates are appended to `ScanResults.discovery_candidates`, capped at 250 rows in deterministic generator order, counted in `discovery_candidates_total`, and carry verification state but **no score or tier**. They are excluded from `tiers`, impact, clusters and finding counts. No candidate is duplicated across findings and hypotheses: the gate is exclusive.

## 6. API changes

Additive only:

- `FindingSchema.verification: VerificationSchema` (default `LEGACY_UNKNOWN`).
- `ScanResults.discovery_candidates: list[DiscoveryCandidateSchema]`, `discovery_candidates_total: int`.
- `VerificationSchema.from_assessment()` maps the backend model to the API contract.
- All pre-existing fields, status values and tier values are unchanged. `ScanRequest` is unchanged. No new endpoint was required.

## 7. Persistence changes

No migration, no shared Neon access, no destructive operation. `FindingSchema.verification` round-trips inside the existing `scan_findings.payload` JSONB column. Discovery candidates use discriminator rows in the same table (`status = DISCOVERY CANDIDATE`, `tier = N/A`, `score = 0`, `similarity_pct = 0`, payload marked `disposition`), and `load_results()` partitions rows back into findings and candidates. `findings_so_far` counts only evidence-backed findings. `PAYLOAD_VERSION` remains 1 so existing scans still load. **Deviation:** the approved plan proposed five new tenant-owned tables; they were not created because schema changes would require isolated PostgreSQL migration/RLS validation and shared Neon must not be touched. Dedicated tables remain recommended for CP9.1C+. The architecture plan was updated with this note.

A DB-gated round-trip test (`tests/test_persistence.py::test_cp91b_discovery_candidates_round_trip_and_partition`) was added; it is skipped locally without test database URLs and is exercised by CI where the disposable PostgreSQL test endpoint is configured.

## 8. Frontend changes

Small and targeted:

- `types/proteus-api.ts`: optional `VerificationDto`, `DiscoveryCandidateDto`, `FindingDto.verification`, `ScanResultsDto.discovery_candidates(_total)`. All optional so legacy scans still render.
- `presentation.ts`: `describeVerification()`; `getPlainTakeaway()` no longer says "No active hosting is currently observed." when verification is absent, inconclusive, generated-only or historical. New wording distinguishes registration, DNS, historical CT and inconclusive states. `getRecommendedStep()` reflects those states.
- `DossierPane.tsx`: a Verification fact row in the Overview card.
- `ProteusWorkbench.tsx`: a separate, clearly labelled "Discovery candidates (unverified)" block showing up to 50 candidates with their verification label and no score. Main findings list, filters, routing and CP6 URL state are unchanged. No takeaway text is fabricated for legacy findings.

## 9. Export compatibility

JSON and CSV exports append verification fields; all prior columns/keys remain. Takedown reports include a `VERIFICATION (CP9.1B)` block. MISP events gain `verification:<observation>` and `provenance:<source>` tags. Discovery candidates are never exported as findings because they never enter the findings collection. Export semantics for existing findings are unchanged.

## 10. Activated regression tests

The eight CP9.1A future expectations are now executable in `tests/cp91a/test_cp91b_activation.py`: generated-only exclusion; registration/DNS separation; unknown ≠ unregistered; provider failure ≠ safety; historical CT ≠ current activity; provenance preservation; fixture/live distinction; API/frontend verification contracts. All 21 deterministic fixture cases are classified. The CP9.1A spec file now records `activated_by: CP9.1B`. No CP9.1A test was deleted; three characterization assertions were updated where CP9.1B intentionally changed the wording, with inline comments recording the transition.

## 11. Benchmark before/after

Command: `python -m tests.cp91a.benchmark --out tests/cp91a/data/baseline_results.json`

| Metric | CP9.1A baseline | CP9.1B |
|---|---|---|
| Total candidates | 21 | 21 |
| Generated-only candidates | 2 | 2 |
| Raw heuristic findings (`findings_emitted`) | 20 | 20 |
| **Evidence-backed findings** | not separated | **14** |
| **Discovery candidates** | not separated | **6** (2 generated-only, 4 inconclusive) |
| Risk-scored generated-only findings | 2 | 0 exposed as findings |
| Tier counts (main findings) | CRITICAL 2, HIGH 4, WATCH 14 | CRITICAL 2, HIGH 4, WATCH 8 |
| Score range | 47–84 | 47–84 (scoring unchanged) |
| Fixture processing time | 5.386 ms | 5.546 ms (local measurement only) |

Existing evidence-backed cases remain represented. No fabricated verification evidence was introduced. Real-world precision and recall are not claimed or measured.

## 12. Security validation

No network calls, provider credentials, paid APIs, third-party scans, cloud resources or deployment. All fixture domains are reserved `.example` names and provider results are in-memory stubs. SSRF, DNS-rebinding, browser sandbox, provenance, tenant RLS, CSRF, session auth and rate-limit regression tests remain in the suite and passed. No secrets introduced. Shared Neon and the recovery branch were untouched.

## 13. Known limitations

- Database-backed persistence/RLS tests are skipped locally without disposable PostgreSQL URLs; CI validates them. No schema change was made, so migration validation was not applicable.
- Historical findings persisted before CP9.1B use `LEGACY_UNKNOWN`; they are not retroactively verified, by design.
- `discovery_candidates_total` on live scans is the full ineligible count; after reload it reflects the bounded persisted sample (250 cap).
- The frontend takeaway helpers are unit-characterized; `DossierPane` renders the actual verification row, but no browser E2E run was performed (Windows Playwright cleanup limitation remains).
- Full CP9.1D scoring recalibration and multi-source correlation are out of scope.

## 14. CP9.1C-1 handoff — Evidence-Based Permutation Intelligence Upgrade

**Existing 17 techniques:** substitution, omission, insertion, repetition, transposition, hyphenation, prefix, suffix, combosquat, TLD substitution, homoglyph, IDN/Punycode, subdomain impersonation, abbreviation, geography, service, typo+keyword (`core/permutations.py:11-29`). All have regression coverage.

**Weak/noisy techniques (benchmark needed before expansion):** brand geography, abbreviation, generic prefix/suffix, typo+keyword and bare combosquatting — similarity alone produces findings only when verification supplies existence evidence; measure rule-level precision before weighting them higher.

**Confirmed defects to triage:** (1) `CATEGORY_CAPS` KeyError in unused `extract_registration_signals`/`extract_dns_infra_signals` (not called by `calculate_risk`, no current impact); (2) `generate()` does not enforce DNS 63-character label limits; (3) dedup merges provenance and takes max weight while retaining the first technique label, so weight can diverge from the reported technique. None directly affects verification eligibility, API integrity or safe candidate handling in CP9.1B, so they were not fixed here.

**Research references:** `docs/research/CP9_1_INTERNATIONAL_DOMAIN_ABUSE_PATTERN_RESEARCH.md` (MITRE ATT&CK T1583.001 and G1015, ICANN IDN guidelines and 2005 homograph statement, IETF RFC 9224, UK NCSC registrar guidance, US CISA Domain Doppelgänger, APWG Q1/Q2 2026, USENIX typosquatting study, M³AAWG look-alike guidance). Country-specific rules remain unverified and must not be added without data.

**Candidate techniques to evaluate (verify existing coverage first):** contextual brand impersonation tokens, localized/ccTLD terminology backed by licensed data, additional Unicode/IDN confusables, compound-word impersonation, subdomain deception variants, evidence-informed TLD selection, and documented campaign-pattern variants. Certificate-derived discovery must be classified as a discovery source, not a permutation technique. Generation budget stays capped (currently 2,000) and each technique must be measured for verification cost and false-positive rate.

**Required benchmark cases:** registered-malicious, registered-benign, unregistered, registered-non-resolving, certificate-only, conflicting, IDN, regional tokens, provider outage, stale evidence and fixture-only. Dependencies: owner decision on provider licensing, benchmark dataset source/licensing, and CP9.1D scoring calibration.

## 15. Final decision

**CP9.1B — PASS WITH LIMITATIONS.** Generated-only permutations are excluded from evidence-backed findings while remaining available as labelled discovery candidates; all four verification axes remain distinct; provider failures and historical evidence are represented conservatively; API, exports and frontend enforce the same semantics; the eight CP9.1A expectations are executable and passing; full regression suites are green. Limitations are the locally skipped DB-backed tests (validated in CI), legacy `LEGACY_UNKNOWN` findings, and the deferred latent defects/scoring recalibration listed above. No migration, shared Neon modification or deployment occurred.

**Implementation SHA:** `19875f89af2c41812debdbc7d8e9a54de9b2fda6` (backend, API, persistence, frontend, exports and tests).
**CI-fix SHA:** `5cb554dbcced8037f576ae9c0d59a7831e2c7607` (test-only: supplied registration evidence to six DB-backed inspection tests whose mocked candidates were correctly reclassified as discovery candidates by CP9.1B).

## GitHub CI (verified)

The first publication commit initially failed CI: six database-backed tests in
`tests/test_inspection_pipeline.py` mocked candidates with no existence evidence,
which CP9.1B correctly moved to discovery candidates. A test-only follow-up gave
those mocks authoritative registration evidence without changing risk scores or
DNS facts. Final CI result for `5cb554db`:

- Frontend Tests, Lint and Build — `success`, check run `139844649058` (https://github.com/developerilahe/PROTEUS/actions/runs/45801229808/job/139844649058)
- Backend Tests — `success`, check run `139844648293` (https://github.com/developerilahe/PROTEUS/actions/runs/45801229693/job/139844648293), **1012 passed, 2 skipped, 8 subtests passed**, including the DB-gated discovery-candidate round-trip test and all RLS/persistence suites.
