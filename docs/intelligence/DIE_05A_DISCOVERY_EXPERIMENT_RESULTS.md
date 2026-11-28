# DIE-05A — Discovery Experiment Results (no experiment executed)

**Status:** documentation only. No code, test, CI, provider account, dataset download, paid subscription, live API call, scan or Neon access was performed by this document. **No DIE-05A experiment has been run.** Consequently this document reports static verification of the experimental code that exists and marks every empirical measure **PENDING**. It explicitly makes **no claim of real-world discovery effectiveness**. Read on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`; concurrent implementation work means the file state must be re-verified before use.

**DIE-05B Stage 1 corrections (2026-11-29, corrections only):** the sections below retain their authoring-time snapshots, with these verified corrections. (1) The historical artifact's `registrable_domain="example.test"` was a hardcoded fixture field in `experiments/discovery/experiments.py`; derived fields now come from `core.identity` (`acmebank-status.example.com` → `example.com`), source-supplied values are retained in metadata, and conflicting values are rejected. (2) Accounting is generated from executed JSON steps: **11 named demonstration steps, all 11 passing**, and **16 mutation cases, all 16 rejected** (the original eleven plus five identity/scope cases) — not 12 steps and not 11 total mutations. (3) `DiscoveryCandidate.independently_observed` now requires observation-level validation, traceable source and record, source type, temporal eligibility, no ground-truth seed, and licence authorization in real mode; historical observations remain historical only. (4) The threat verdict is the explicit `NO_THREAT_VERDICT`; `is_malicious` is a documented compatibility alias. (5) `scripts/audit/die05b_benchmarks.py` executes DIE-05A only on a clean commit and writes a new versioned artifact; in this working tree it correctly **refused to run** (dirty tree), so no new artifact or empirical result was fabricated. Nothing here changes Gate G3.

**Governing standard:** a domain counts as discovered only if it enters the funnel without being generated first and it passes the same ownership/evidence gates; a CT re-observation of a known domain is enrichment (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:28`; `CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:12,35`). Gate G3 requires a licensed source **and** measured incremental coverage before any discovery claim (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`).

## 1. What was actually performed

| Activity | Performed | Evidence |
|---|---|---|
| Authoritative public-documentation research on source licensing, access and price | Yes — `webfetch`/`websearch`, access date 2026-11-29 | URL register in `DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §9` |
| Read-only inspection of experimental discovery code | Yes — three files | `experiments/discovery/{__init__,contracts,source_registry}.py`, read in full |
| Search for DIE-05A tests / adapters / runner | Yes — none found | `glob **/*die05*` returned no files; no `experiments/discovery/adapters/`; `tests/` matches are CP9.2E/F/G only |
| Execution of any DIE-05A suite, adapter, replay or live query | **No** | No runner, no tests, no authorized provider evaluation |
| Empirical discovery coverage, freshness, latency, cost-per-name measurement | **No** | No data acquired or replayed |
| Production detection change | **No** | DIE-05 is E only |

## 2. Static verification results (verified this session)

These are properties of the source text, not experimental findings.

| Check | Result | Evidence |
|---|---|---|
| Experimental types are self-contained and import no production discovery/provider code | PASS | `contracts.py:1-13` docstring and imports (`dataclasses`, `enum`, `typing`) only |
| Positive discovery origins are enumerated and separated from non-discovery origins | PASS | `contracts.py:66-77`; `POSITIVE_ORIGINS` = independent / historical-independent / external-report; `NON_DISCOVERY_ORIGINS` = generated / user / ground-truth / unknown / known-entity-enrichment |
| A positive observation requires `SUCCESS_WITH_VALUE`, non-negative type, and positive origin | PASS (contract level) | `contracts.py:106-118` |
| Failures, no-match, staleness and `NOT_ATTEMPTED` are distinct typed outcomes | PASS (contract level) | `contracts.py:37-45,47-53` |
| Discovery never establishes maliciousness | PASS (corrected) | `contracts.py` — explicit `THREAT_VERDICT = "NO_THREAT_VERDICT"`; `is_malicious` returns `False` only as a documented compatibility alias |
| Provenance fields needed for lineage are retained | PASS (contract level) | `contracts.py:120-143` (`upstream_source_id`, `source_record_id`, timestamps, `snapshot_id`, `content_fingerprint`, `license_ref`, `transformation_version`) |
| Candidate independence flag | PASS (corrected) | `contracts.py` now derives `independently_observed` from observation-level eligibility: validated positive origin/outcome/type, traceable source and record, scope, temporality, no ground-truth seed, and licence authorization in real mode. Origin unions remain lineage only, never a vote |
| Source registry declares four sources, all offline-only with UNRESOLVED licence | PASS (declarative) | `source_registry.py:7-40`; defaults `offline_only=True`, `license_status="UNRESOLVED"` |
| Adapter modules named by the registry are importable | **PENDING / FAIL at verification** | `experiments/discovery/` contains only `__init__.py`, `contracts.py`, `source_registry.py`; `adapters/` absent |
| DIE-05A tests exist and pass | **PENDING — not present** | no `die05` test files found in `tests/` |
| Fail-closed invariant “no positive finding from failure/cache/no-match/staleness” | **PENDING** | type support exists; no adapter, runner or test executes the invariant |
| Offline boundary / no-live-collection guard applied to a DIE-05A run | **PENDING** | no runner exists (`evaluation/offline.py:18-48` is the required guard) |

## 3. Declared (not measured) source capabilities

`source_registry.py:19-40` declares four sources. These are **declarations**, not performance results:

| source_id | Category | discovery_capability | enrichment_capability | Registry note | Measurement |
|---|---|---|---|---|---|
| `ct_observation` | certificate_transparency | True | True | “Broad CT snapshot observations; exact-domain lookup is enrichment only.” | PENDING |
| `zone_observation` | registry_zone | True | False | “Zone presence is not registration recency.” | PENDING |
| `threat_report` | external_threat_report | True | True | “Report scope must remain URL/hostname-specific.” | PENDING |
| `passive_dns` | passive_dns | True | True | “Source-specific first-seen semantics; no global novelty claim.” | PENDING |

Licence status for every entry remains `UNRESOLVED` in code; research findings that would need to be recorded after owner action are in `DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §6`.

## 4. Metrics required but not yet produced

No value is reported because no experiment ran. A blank cell means **not measured**, never zero (`DIE_02_BENCHMARK_SPECIFICATION.md:85`). Required denominators follow B2 and the DIE-05 handoff (`DIE_02_BENCHMARK_SPECIFICATION.md:63`; handoff :40).

| Metric | Definition / denominator | Status |
|---|---|---|
| Unique discovered names | Names entering without generation, after ownership/evidence gates | PENDING |
| Overlap with generation | \|discovered ∩ generated\| / \|discovered\| | PENDING |
| Incremental coverage | Newly observed positives not generated by B1 / all scoped positives in the source coverage window | PENDING |
| Recall delta at equal request budget | Discovery-added hits at fixed 8-request/250-candidate budget vs generation-only baseline | PENDING |
| Candidate-volume delta | Retained candidates with source vs without, at the same caps | PENDING |
| Freshness distribution | CURRENT / HISTORICAL / STALE / UNKNOWN per observation type | PENDING |
| Provider failure and staleness rates | Failed + unavailable + stale outcomes / attempted collections; failures must not become negatives | PENDING |
| Cost per unique name | Fully loaded acquisition + processing + egress + retention + analyst time / unique accepted names | PENDING |
| Ownership safety | PROTECTED / ABSTAIN / ESCALATE outcomes and false-suppression count | PENDING |
| Leakage report | Duplicate canonical entities, brand overlap, campaign overlap across partitions | PENDING |

If no licensed source is approved, the B2 suite must report `UNKNOWN`, not 0 (`DIE_02_BENCHMARK_SPECIFICATION.md:63`). That is the current state.

## 5. Inherited context — explicitly not DIE-05A evidence

The following repository records are quoted for context only. They are historical, were produced by earlier checkpoints, and must not be represented as DIE-05A results:

- CP9.2E issued **one** approved unauthenticated SSLMate "List Issuances for a Domain" query for `example.com`; it returned six observations, all reserved sibling TLDs (`example.edu/.net/.org` and `www.*`) that were **not** owned lookalikes (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:16-22`; `DIE_01_INFORMATION_GATHERING_MATRIX.md:180-184`). Label-only association classified all six STRONG — measured ambiguity, not discovery success.
- CP9.2E hybrid prioritization produced **no** passive-only positives; real incremental passive coverage was **NOT MEASURABLE** and the report states that reconstructing a passive-hit benchmark would require label leakage (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:32-41`).
- Generation Recall@250 is 2.27% historical / 0% independent strict; these are regeneration numbers, not discovery coverage (`DIE_02_BASELINE_RESULTS.md:13,19`; handoff :28).
- B2 and B5 are BLOCKED, B7 FAIL 0.667 (4/6) pending owner numbers, B8 `production_equivalent=False` (handoff :30; `DIE_02_BASELINE_RESULTS.md:37-46`).
- CP9.2C's broader cohort failed its cost gate (+61.4% candidate volume; no promotion authorized), and its strict cohort has **one** brand, making brand-clustered intervals degenerate (`CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md:70,104`; `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:43`).

**None of the above demonstrates that any source discovers real-world lookalike domains in PROTEUS.**

## 6. Failure modes that would invalidate a future run

1. **Label leakage:** eligibility rules or brand-reference maps authored after seeing the source data; CP9.2C's documented failure mode (`DIE_02_BENCHMARK_SPECIFICATION.md:97`).
2. **Degenerate brand population:** one-brand strict cohorts cannot support generalization claims (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:43`).
3. **Reserved sibling TLDs / generic labels:** lexical association is not ownership; `example.edu`-style results must be ABSTAIN (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:20-22`; handoff :20).
4. **Shared upstream:** multiple observations from one upstream must not be counted as independent evidence (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:24-26`).
5. **Origin-flag weakness (corrected):** the earlier origin-only `DiscoveryCandidate.independently_observed` check was replaced by observation-level eligibility (outcome, type, validation, traceability, scope, temporality, no ground-truth seed, real-mode licence); historical observations are labelled historical only.
6. **Partial datasets:** Hugging Face viewer `partial: true` yields a deterministic subset, not the full test split (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:20`).
7. **Provider volatility:** crt.sh throttled to 5 req/min with common 502s; SSLMate free functionality may change without notice (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §1`).
8. **Budget distortion:** production caps 2,000/8/250/20 must be preserved; a variant with a different budget must be named and not presented as production behaviour (`DIE_02_BENCHMARK_SPECIFICATION.md:104-116`).
9. **Licence drift:** a source that is free for evaluation may be restricted for product/ML use; public access is not commercial rights (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §0.3`).

## 7. Conclusion

**Gate G3: NOT PASSED — no discovery claim is permitted.** The only DIE-05A assets verified are experimental type contracts and a declarative source registry; the adapters, replay runner, tests and licensed data needed to produce results are **PENDING**. All empirical metrics are PENDING/UNKNOWN. Any future result payload must carry explicit denominators, an offline/frozen-manifest audit trail, `synthetic` flags where applicable, licence ref for every observation, and a separate statement of discovery vs enrichment counts.


## Final experiment results

Controlled demonstration: D0 generation-only produced 4 entities/4 selections; D1 observation-only produced 1 independently observed entity absent from generation; D2 combined produced 5 entities/5 selections, with 1 unique incremental candidate (`acmebank-status.example.com`) and 25% candidate increase over D0. The benchmark rejected **all 16 mutation cases** (the original eleven plus five conflicting-identity, private-suffix, wildcard and URL/hostname-scope cases). **All 11 named demonstration steps passed**; the count is generated from the executed `steps` array in `die05a_discovery_metrics.json`, not asserted from prose. Results are synthetic only; no empirical real-world discovery effectiveness is claimed. B2 negative/mention semantics were corrected and B7 ownership safety retained. The DIE-05B clean-commit re-execution script has not been run successfully here because the working tree is dirty, so no new artifact is claimed.
