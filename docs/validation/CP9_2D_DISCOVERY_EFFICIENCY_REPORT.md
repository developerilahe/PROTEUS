# CP9.2D — Discovery Efficiency and Architecture Validation Report

**Checkpoint:** CP9.2D — Domain Discovery Strategy and Candidate Efficiency
**Decision:** **PASS WITH LIMITATIONS** — the architecture audit, taxonomy, frozen efficiency experiments and roadmap are evidence-backed, but content/external-intelligence categories are not measurable from retained data and all improvements are exploratory.

## 1. Repository baseline

Initial SHA `888008b6eb70610f2a00ae5040dac5c0a8bf4158`; clean tree, branch `main`, remote synchronized 0/0. No production file changed: `git diff` over `core/`, `app.py`, `frontend/src/` and `migrations/` is empty. All code is under `tests/cp92d/` plus three documents.

## 2. Existing benchmark reproduction

The CP9.2D harness reproduced the previously reported generator behaviour under identical definitions:
- CP9.2A strict cohort: production Recall@250/@2000 2.27%, MRR 0.0204, 3,629 candidates.
- CP9.2B frozen experimental: Recall@250 22.73%, Recall@2000 31.82%, 5,555 candidates.
- CP9.2C broader independent cohort: production 0%, frozen experimental 0.24%, MRR 0.0132; strict cohort experimental 4.55%.

No benchmark definition from CP9.2A–CP9.2C was changed. The CP9.2D configuration (`tests/cp92d/data/frozen_config.json`) was hashed and verified before any comparison run (`{"status":"verified","files":3}`).

## 3. Discovery taxonomy

Five categories were defined (A lexical, B semantic, C infrastructure, D content, E external intelligence); categories may overlap. Counts from retained fields:

| Cohort | n | A | B | C | D/E |
|---|---:|---:|---:|---:|---|
| CP9.2A strict lookalikes | 44 | 44 | 2 | 0 | UNKNOWN 44 |
| CP9.2A branded registrable | 1,541 | 44 | 155 | 1 | UNKNOWN 1,541 |
| CP9.2C strict lookalikes | 22 | 22 | 0 | 0 | UNKNOWN 22 |
| CP9.2C broader | 410 | 22 | 55 | 0 | UNKNOWN 410 |

Permutation-addressable samples: A = 44 (CP9.2A strict), 44/1,541 (CP9.2A broader), 22 (CP9.2C strict), 22/410 (CP9.2C broader). Known source-dependent (C) = 1 of 1,541; the rest are UNKNOWN because no CT/passive-DNS/registration fields were retained. Content-based (D) is never inferred from strings. The taxonomy module is offline and deterministic.

## 4. Miss categorization from CP9.2A–CP9.2C

Previously measured misses were not re-labelled with new definitions. CP9.2B failure analysis found 20 missing lexical and 13 affix capability gaps with 0 cap/ranking losses; CP9.2C independent strict analysis found 19 missing lexical and 2 affix gaps with 0 other causes. Both are transformation-coverage gaps, not evidence that all phishing domains should be permutation-discoverable. The semantic and infrastructure cohorts (B/C counts above) are explicitly outside the permutation engine's intended scope.

## 5. Experimental optimization

`tests/cp92d/optimization.py` reuses the frozen CP9.2B generator and applies:
- fixed family allocation: tld 12%, letter substitution 20%, adjacent affix 20%, token composition 16%, composed TLD 32%;
- at most 6 TLD variants per identical brand label in fixed priority order;
- similarity sort within family followed by deterministic round-robin interleaving;
- maximum optimized pool 900; global cap 2,000 unchanged.

Configuration was frozen before comparison. No production generator or scoring rule was changed.

## 6–9. Comparative results

| Cohort / metric | A Production | B Experimental | C Optimized |
|---|---:|---:|---:|
| CP9.2A strict Recall@50 | 2.27% | 4.55% | 0.00% |
| CP9.2A strict Recall@100 | 2.27% | 6.82% | 2.27% |
| CP9.2A strict Recall@250 | 2.27% | 22.73% | 15.91% |
| CP9.2A strict Recall@500 | 2.27% | 31.82% | 25.00% |
| CP9.2A strict Recall@2000 | 2.27% | 31.82% | 25.00% |
| CP9.2A strict MRR | 0.0204 | 0.0097 | 0.0048 |
| CP9.2C broader Recall@250/@2000 | 0.00% | 0.24% | 0.24% |
| CP9.2C broader MRR | undefined | 0.0132 | 0.0286 |
| CP9.2C strict Recall@250/@2000 | 0.00% | 4.55% | 4.55% |
| CP9.2C strict MRR | undefined | 0.0132 | 0.0286 |
| CP9.2C strict best rank of recovered positive | none | 75 | 34 |

Candidate counts (CP9.2A strict / CP9.2C broader / CP9.2C strict): A 3,629 / 4,817 / 401; B 5,555 / 7,774 / 480; C 4,907 / 6,856 / 426. Optimized volume is 11.7%–11.8% below the experimental generator but still above production. No invalid or duplicate candidates were produced by any strategy.

Ranking effects: the optimized family interleaving improved MRR on both CP9.2C cohorts (recovered case moved from rank 75 to 34) but reduced recall on the already-inspected CP9.2A development cohort. Because the independent cohort has one recovered sample, the MRR improvement is exploratory only.

Benign overlap: CP9.2A strict A 2, B 5, C 0; CP9.2C broader and strict A/B/C all 0. Generated candidates are hypotheses; overlap is an investigation-workload measure, not a maliciousness false-positive rate. No generated domain was scanned or visited.

## 10. Runtime and memory

Five repeated runs across 29 distinct official domains (145 runs per strategy): median / P95 generation+ranking time A 147.38 / 280.48 ms, B 267.15 / 391.86 ms, C 257.07 / 373.95 ms. Peak traced memory 2,298.7 KiB. The optimized C strategy is slightly faster than B but still slower than production A; these are local offline measurements, not production latency.

## 11. Source-assisted simulation

**NOT MEASURABLE.** No approved retained CT, passive-DNS or registration observation can be reconstructed from the datasets without feeding the dataset's malicious label into the simulated source result. No source was enabled and no external data was downloaded for this checkpoint. Provider feasibility is documented separately, not simulated.

## 12. Dataset limitations

CP9.2A–CP9.2C datasets were already inspected and influenced experimental design; all results here are exploratory, not held-out generalization. CP9.2C strict has 22 samples from one brand. D/E categories and source-discovery coverage cannot be assessed from retained fields. The datasets are historical (2022–2025) and do not establish current production effectiveness.

## 13. Security validation

All benchmark runs were offline with sockets blocked; a regression test asserts an attempted connection raises `OfflineViolation`. No malicious URL was visited, no generated domain was actively inspected, no restricted data was downloaded, no provider or credential was enabled, no shared Neon was touched, no migration or deployment was performed. SSRF/DNS-rebinding protections, allowlists, IDNA validation, tenant isolation and evidence provenance remain unchanged.

## 14. Test results

- CP9.2D framework tests: **15 passed** (budgets, determinism, family dedup, ranking stability, IDNA/validity, technique attribution, source provenance/timestamps, licensing, leakage, offline prohibition, volume/benign accounting, simulation integrity, freeze integrity, taxonomy, runtime bounds).
- Targeted CP9.1 permutation + CP9.2A/B/C/D tests: **91 passed**.
- Full backend suite after changes: **747 passed, 418 skipped, 8 subtests passed** (baseline 732 passed; +15 CP9.2D).
- No prior test was weakened; no frontend contract changed. CI status on the final SHA is recorded below.

## 15–16. CI and recommendation

CI checks are verified on the final SHA (IDs in final response). **Recommended next implementation checkpoint: CP9.2E — Owner-approved source-adapter spike** using SSLMate Certificate Search evaluation access and/or ICANN CZDS for selected gTLDs, with the typed `CandidateObservation` interface and unchanged verification budget.

## 17. Explicit approval gates

1. Owner approval before promoting any generator allocation or suppression into `core/permutations.py`.
2. Owner approval and licence review before enabling crt.sh in production (no published license) and before SSLMate paid tiers.
3. Per-TLD ICANN CZDS agreements before zone ingestion; no ccTLD coverage assumed.
4. Explicit product-integration rights before any commercial WHOIS/passive-DNS/abuse feed.
5. Independent, larger dataset with multiple unseen brands before claiming generalization.
6. No scoring, provider, migration or deployment change without a separate approved checkpoint.

## 18. Final decision

**PASS WITH LIMITATIONS.** The current discovery architecture was audited, a five-category taxonomy was produced with explicit denominators, frozen efficiency experiments were measured under identical budgets, source feasibility was researched with publisher evidence, and a concrete MVP roadmap was delivered. Improvements are exploratory; content/external-intelligence discovery and source-assisted simulation remain unmeasured.
