# CP9.2A — Detection Quality Baseline Report

**Checkpoint:** CP9.2A — Real-World Detection Quality Baseline
**Decision:** **PASS WITH LIMITATIONS** — a defensible partial real-world baseline was established on one approved labeled dataset; complete real-world maliciousness precision/recall remains unmeasured.

## 1. Repository baseline

- Initial SHA: `1ec25d83933cc0c9f09d8205b749eb16727bbaac` (branch `main`, clean working tree, remote synchronized 0/0 before edits).
- No production scoring weight, finding-eligibility rule, intelligence provider, database migration or deployment setting was changed. All new code lives under `tests/cp92a/` plus the two CP9.2A documents.
- Prior state confirmed by the CP9.1 reports and `EXAMPLE_COM_REAL_APPLICATION_VALIDATION_REPORT.md`: real-world precision and recall explicitly "not measured", no approved labeled dataset in the repository.

## 2. Dataset candidates investigated

PhishTank, OpenPhish, URLhaus, Tranco, Zenodo record 8041387 and PhishVN v4. Full criteria, URLs, access dates and evidence are in `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md`.

## 3. Licensing decisions

| Source | Decision | Basis |
|---|---|---|
| Zenodo 8041387 | **APPROVED FOR EVALUATION** | Zenodo API record: `license.id = cc-by-4.0`, `access_right = open`, publication date 2023-07-02 |
| PhishTank | CONDITIONAL | Archived terms ambiguous; current terms delegate to Cisco EULA; no brand ground truth |
| OpenPhish | RESTRICTED | Terms prohibit commercial detection/enrichment/product use and redistribution |
| URLhaus | RESTRICTED | Possible paid commercial tier; submission policy excludes phishing |
| Tranco | CONDITIONAL | Upstream includes CC BY-NC 4.0; no benign labels |
| PhishVN v4 | CONDITIONAL | CC BY 4.0 published files, but 2026 observations violate the frozen cutoff and brand scenarios are rule-derived |

No UNKNOWN source was treated as approved. No data was obtained from any non-approved source.

## 4. Approved datasets

One: **Phishing Website Dataset (Putra, 2023), DOI 10.5281/zenodo.8041387, version 1, CC BY 4.0**. Only `brands.csv`, `phishing.csv` and `not-phishing.csv` were downloaded, to a temporary directory outside the repository. Raw data is not committed.

## 5. Evaluation methodology

Four tasks are evaluated separately, calling production functions without modification:

- **Task A — candidate discovery:** production `core.permutations.generate(brand, max_candidates=2000, rank_by_similarity=True)`. Scope is fixed *before* generation: phishing label from the dataset, named brand from `brands.csv`, registrable domain (not a shared-hosting subdomain), and pre-registered lexical similarity ≥ 0.70 between the malicious label and the brand label. Misses are categorized by cause. A secondary "all branded registrable domains" coverage figure is reported explicitly as a lower bound that includes compromised non-lookalikes.
- **Task B — verification:** production `assess_verification`, `should_emit_finding`, `make_observation`, `correlate`. Historical WHOIS/IP/TLS metadata are replayed as observations with their capture timestamps; freshness is computed with `now` fixed at the cutoff and `historical=True`, so no observation can be treated as a current lookup.
- **Task C — threat classification:** production `assess_evidence` with `similarity_pct` from `core.scoring.compute_similarity_pct`. No dataset label, reputation result or inspected-page behaviour is passed to the model. UNDETERMINED is recorded as abstention and excluded from the confusion matrix; it is never counted as benign.
- **Task D — end-to-end:** stage attribution (generation → verification → classification) for each scoped malicious lookalike. Failures are not collapsed into one accuracy number.

**Evaluation cutoff:** `2023-07-02T00:00:00+00:00` (dataset publication). Samples with later timestamps are rejected by schema validation. The benchmark blocks network sockets for the whole run.

## 6. Dataset schema

`tests/cp92a/schema.py` defines `DatasetSample(source_id, sample_id, domain, original_domain, label, label_source, observed_at, brand_id, official_domain, license_status, historical)` and `HistoricalEvidence(registration_created_at, registration_expired_at, registrar, ip_addresses, tls_state, tls_issuer, tls_not_before, tls_not_after)`. Validation rejects unapproved source, invalid label, unapproved license, invalid domain, missing/invalid timestamp, future observation and phishing without a brand. Deduplication is by `(domain, label, brand_id)`; domains with both PHISHING and BENIGN labels are quarantined as conflicts.

## 7. Benchmark implementation

- `tests/cp92a/manifest.py` — license/approval records and enforcement (`approved()`).
- `tests/cp92a/dataset.py` — offline CSV adapter, brand mapping, deterministic hard-negative construction, file and snapshot hashing.
- `tests/cp92a/schema.py` — schema, timestamp parsing, validation, deduplication and conflict handling.
- `tests/cp92a/metrics.py` — confusion matrix, Wilson 95% intervals, recall@k, MRR, coverage, abstention rate; `None` for zero denominators.
- `tests/cp92a/candidate_eval.py` — Task A.
- `tests/cp92a/evidence_eval.py` — Tasks B/C/D replay and FP/FN analysis.
- `tests/cp92a/runner.py` — reproducible runner with an offline socket guard.
- `tests/cp92a/data/baseline_results.json` — machine-readable output (no raw rows or page content).
- `tests/cp92a/test_cp92a_benchmark.py`, `tests/cp92a/fixtures.py` — framework tests using synthetic fixtures only.

## 8. Reproducibility instructions

```powershell
$env:PROTEUS_CP92A_DATA_DIR = 'C:\path\to\downloads\zenodo-8041387'
cd 'C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main'
python -m tests.cp92a.runner --data-dir $env:PROTEUS_CP92A_DATA_DIR `
  --out tests/cp92a/data/baseline_results.json
python -m pytest -q tests/cp92a
```

The three source files must match these SHA-256 values recorded in the output:
`brands.csv 038b324c…fac61`, `phishing.csv 3869a4e0…cd23dc`, `not-phishing.csv af07ef04…00e195b` (full values in the JSON). Derived snapshot hash: `255b3fbb4d57b183a7cc9ff4c164eb6d7dd4abd6ef6188fb01fadf789a0112bb`. No network, database, credential or API key is needed. Without the raw snapshot, the real-data test is skipped and only framework tests run.

## 9. Actual dataset sizes

- Raw rows: 10,395 (5,151 phishing, 5,244 benign).
- Accepted after validation/dedup: **7,289** (2,806 phishing, 4,483 benign).
- Rejected: 72 invalid domains; 45 conflicting registrable domains; 2,007 duplicates removed after registrable normalization.
- Phishing rows by scope: 1,185 shared-hosting subdomains, 80 without a mapped official brand, 1,497 branded non-lookalikes, 0 official-domain rows, **44 lookalike-eligible**.
- Replay population: 44 lookalike phishing + 157 benign hard negatives + 250 branded non-lookalikes (from a pool of 1,497) = 451 samples.

## 10. Candidate-generation results (Task A)

| Metric | Result |
|---|---|
| Lookalike-eligible malicious samples | 44 |
| Generated within top 250 | 1 |
| Generated within 2,000 | 1 |
| Recall@250 / Recall@2000 | **2.27%** (1/44), 95% Wilson CI 0.40%–11.81% |
| Mean reciprocal rank | 0.0204 |
| Only match | `kuronekoyamato.top` vs `kuronekoyamato.co.jp`, technique `tld_substitution`, rank 48 |
| Failure categories | 25 lexical variants not generated, 16 affix/combosquat not generated, 2 TLD substitutions outside generator TLD set |
| Lower bound over all 1,541 branded registrable domains | 3/1,541 = 0.19% (includes compromised non-lookalikes; **not** lookalike recall) |

## 11. Verification results (Task B)

All 451 replayed samples carry historical observations only; the verification class is `HISTORICAL_OBSERVATION` in every case (294 phishing, 157 benign). Positive existence evidence is present in 294/294 phishing and 157/157 benign replayed samples. Verification emits findings for 294/294 phishing and 108/157 benign samples; the remaining 49 benign samples are discovery candidates/undetermined. The model therefore separates existence evidence from maliciousness as intended, but the dataset supplies no authoritative negative (NXDOMAIN) cases, so negative-evidence handling remains untested on real data.

## 12. Threat-classification results (Task C)

Population 201 (44 lookalike phishing + 157 benign hard negatives). Escalation is defined as HIGH or CRITICAL.

| Metric | Result |
|---|---|
| Primary tier, phishing lookalikes | LOW 44 |
| Primary tier, benign hard negatives | LOW 108, UNDETERMINED 49 |
| Abstention rate | 24.38% (49/201) |
| Escalation TP / FP / TN / FN | 0 / 0 / 108 / 44 (decided population 152) |
| Precision | undefined (no escalations) |
| Recall | 0.00%, 95% Wilson CI 0.00%–8.03% |
| False-positive rate | 0.00%, 95% Wilson CI 0.00%–3.43% |
| Evidence confidence | phishing HIGH 42 / MEDIUM 2; benign HIGH 104 / MEDIUM 4 / INSUFFICIENT 49 |
| Assessment version | `cp91d-1` for all 152 decided samples |

These figures measure escalation under **missing reputation and website-behaviour evidence**, not general maliciousness accuracy. Confidence is evidence completeness, never a probability of maliciousness.

## 13. False-positive analysis

No benign hard negative was escalated to HIGH or CRITICAL (`benign_escalated: []`). All 108 decided benign samples landed at LOW, driven only by lexical contributions: `high_lexical_similarity` 61 and `moderate_lexical_similarity` 12 (some rows have both/zero). No registration, DNS, CT, reputation or behaviour contribution produced a threat point. The benign FPR upper bound is 3.43% at 95% confidence with 108 decided negatives — this does not establish a production FPR.

## 14. False-negative analysis

All 44 scoped phishing lookalikes failed escalation. Stage attribution (mutually exclusive): 43 failed at candidate generation, 0 at verification, 1 at classification. The single generated sample reached verification and classification but stayed LOW because no behaviour or abuse evidence existed. The dominant missed techniques are lexical variants not generated (25), affix/combosquat not generated (16) and TLD substitution outside the generator's TLD set (2). No scoring weight was changed in response.

## 15. Missing-data limitations

- No labeled dataset with simultaneous brand impersonation, reputation hits and inspected credential-harvesting behaviour; therefore no defensible maliciousness precision/recall.
- No authoritative negative observations; NXDOMAIN/negative-polarity handling is untested on real data.
- Single-source 2023 labels, no published noise estimate; benign set may include compromised pages.
- 80 brand-labelled rows lack an official-domain mapping and 1,497 branded non-lookalikes are outside generation scope; both are excluded from primary metrics rather than guessed.
- Brand reference domains are static, not time-versioned.
- Benchmark wall time (~19.6 s) is a local offline measurement, not production latency.

## 16. Test results

- CP9.2A framework tests: **13 passed** with raw snapshot present; **12 passed, 1 skipped** without it.
- Full backend suite after all changes: **701 passed, 418 skipped, 8 subtests passed** (baseline was 688 passed; the 13 additional tests are the CP9.2A framework tests).
- No existing test was weakened or modified.
- CI status: both required checks green on the final SHA (see below).

## 17. Security validation

- Network sockets are disabled during `runner.run_offline`; a regression test asserts an attempted connection raises `OfflineViolation` and that sockets are restored afterwards.
- No malicious URL was navigated, no page body or screenshot from the dataset was read, no malware was downloaded, no credential was submitted.
- No shared Neon, no paid API, no deployment, no production risk-weight or eligibility change.
- Raw dataset CSVs remain outside the repository; only hashes and aggregate metrics are committed.

## 18. Recommended next improvement

Prioritize **candidate-generation coverage for lexically close lookalikes**, not scoring: 43/44 scoped malicious samples were never generated, with 16 affix/combosquat and 25 lexical-variant misses. A separate, owner-approved dataset with per-sample brand, reputation and inspected-page evidence is required before any weight calibration. The next checkpoint should remain a measurement-only expansion of Task A with a larger frozen snapshot; production weights must stay unchanged until then.

## 19. Final decision

**PASS WITH LIMITATIONS.** The framework is complete and validated, and a real candidate-discovery baseline (1/44, 2.27%) plus constrained historical verification/classification results were produced from an approved, licensed dataset. Full real-world maliciousness precision/recall is not claimed.
