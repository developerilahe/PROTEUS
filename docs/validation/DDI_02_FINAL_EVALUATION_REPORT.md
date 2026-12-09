# PROTEUS — DDI-02 Final Evaluation Report

**Checkpoint:** DDI-02B.5 (experiment closure)
**Baseline commit:** `c8f0c6658cb585e147c11369835b9a80fadfe50c`
**Execution mode:** offline, frozen historical runner, upstream `test` partition
**Expenditure:** **$0.00** — no new infrastructure, subscriptions, datasets, deployment or database use

---

## 1. Decision

| Area | Decision |
|---|---|
| **HISTORICAL EVALUATION INFRASTRUCTURE** | **ACCEPTED** |
| **DETECTION EFFECTIVENESS IMPROVEMENT** | **NOT DEMONSTRATED** |

Engineering acceptance covers acquisition, conversion, adaptation, manifest registration, runner implementation and independent offline execution. It does **not** constitute evidence that PROTEUS detects more phishing, discovers more lookalike domains, or attributes brands more accurately.

---

## 2. Checkpoint history and engineering deliverables

### DDI-01 — dataset acquisition (closed)

| Dataset | File | Bytes | SHA-256 | Records | Status |
|---|---|---:|---|---:|---|
| LegitPhish V2 | `datasets/ddi01/legitphish_v2.csv` | 8,963,838 | `8685e7901c3b4e73eb43c106cb166cc932dd14f76960a032c713c2c32f09dbcd` | 101,219 | acquired, **not eligible** for brand-scoped benchmark |
| PhiUSIIL V2 | `datasets/ddi01/phiusiil_v2.csv` | 56,854,345 | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` | 235,795 | acquired, **not eligible** for brand-scoped benchmark |

Quality: LegitPhish 63,678 phishing / 37,540 legitimate / 1 blank label, 346 duplicate URLs, 64,001 hosts, 57,791 registrable domains. PhiUSIIL 100,945 phishing / 134,850 legitimate, 425 duplicate URLs, 220,077 hosts, 171,233 registrable domains. Both are generic URL-classification corpora with no monitored-brand context, so they were not forced into an incompatible manifest and no binary metrics were calculated.

### DDI-02 — brand-labeled acquisition

PhreshPhish (`https://huggingface.co/datasets/phreshphish/phreshphish`), bounded upstream `test` shard `0000.parquet`: 55,340,975 bytes, SHA-256 `9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851`, 1,000 records (453 `phish`, 547 `benign`), 927 hosts, dates 2025-09-08 → 2025-12-16. Schema: `sha256`, `url`, `label`, `target`, `date`, `lang`, `lang_score`, `html`. Targeted-brand labels are present for phish records. The HTML corpus was not downloaded or executed.

### DDI-02B.1 — conversion

`evaluation/phreshphish.py` converts the Parquet shard to inert JSONL, preserving the seven approved fields and excluding `html`. Output: `datasets/ddi02/phreshphish_test_0000.jsonl`, 1,000 lines, SHA-256 `e470206db548654aa691f114b2877ebef229e7f7410dce88b7135a02bf2f5e5c`; metadata records source checksum, partition `test`, label distribution and excluded fields. Three synthetic unit tests pass.

### DDI-02B.2 — adapter

`evaluation/phreshphish_adapter.py` produces three isolated typed representations: `HistoricalSource`, `HistoricalAssessmentInput`, `HistoricalGroundTruth`. All seven infrastructure evidence dimensions are explicitly `UNAVAILABLE` with reason `not_available_in_offline_historical_record`. Brand context comes only from `target` in brand-conditioned mode; missing target produces `missing_monitored_brand_context` abstention, never an invented brand. Eight synthetic tests pass, including label-flip equivalence and target isolation.

### DDI-02B.3 — manifest registration

`datasets/ddi02/manifest.json` registers `phreshphish-historical-test-shard` (`historical_brand_conditioned`) with source/converted checksums, record count, label mapping, upstream `test` partition, adapter ID and machine-readable supported/unsupported capabilities. `python -m evaluation.cli list` reports `count: 1`. Four manifest tests pass.

### DDI-02B.4 — runner implementation

`evaluation/historical_runner.py` plus the `evaluation.cli historical` subcommand load the manifest, verify checksums, resolve the upstream shard id to the local JSONL, run inside `offline_boundary()` with `assert_no_live_collection()`, adapt records and invoke only existing offline components. Ground truth is isolated and no detection claim is made. `partition_id_kind: upstream_shard` and `partition_files: {"test": ["phreshphish_test_0000.jsonl"]}` resolved the upstream-id/local-file distinction without changing the upstream designation. A demonstrated pytest collection collision (`tests/evaluation` package shadowing the repository `evaluation` package) was fixed in root `conftest.py` without adding `tests/__init__.py`, preserving bare test imports. Synthetic smoke: 7 records, 5 adapted, 2 excluded, 4 eligible, 1 abstention, 35 unavailable evidence cells, 0 findings, 118.54 ms. Eight runner tests pass.

### DDI-02B.5 — independent execution

Executed once against the registered upstream test shard; labels were not used for tuning or comparison.

```powershell
python -m evaluation.cli historical --manifest datasets\ddi02\manifest.json --partition test --out docs\validation\ddi02b5\historical_evaluation.json
```

Result artifact: `docs/validation/ddi02b5/historical_evaluation.json` (3,322,951 bytes, schema `ddi02b4-historical-result-v1`). Supporting artifacts: `baseline_state.json`, `result_summary.json`.

---

## 3. Independent execution results

### Baseline preservation

| Check | Result |
|---|---|
| Commit before/after | `c8f0c6658cb5` / unchanged |
| Converter SHA-256 | `d39cecfb83affeb0ab0d019e376d797b8b16639436eb4db162c4731c9db2f8ac` — unchanged |
| Adapter SHA-256 | `3e23552110222a05b1b9738cc457017e4eb661dee2f64bfe067e07b35f23c83c` — unchanged |
| Manifest SHA-256 | `cbaf0470e33bdbed646e20c56cbbb004f5f60f10efd8dd443eda4b68ab340c3b` — unchanged |
| Runner SHA-256 | `c5cd5eaadcbef258b8d297f50a56091938e7f8eba147f4e917cee80be094884f` — unchanged |
| Parquet checksum | `9ae7908b…` verified |
| JSONL checksum | `e470206d…` verified |
| Working-tree delta | only new artifacts; no detection/scoring/verification/eligibility code changed |

### Population and structural adaptation

| Metric | Value |
|---|---:|
| Total source records | 1,000 |
| Successfully adapted | 1,000 |
| Excluded | 0 (no exclusion reasons) |
| Brand-conditioned eligible | 453 |
| Abstained | 547 |
| Abstention reason | `missing_monitored_brand_context` (547) |
| Unavailable evidence cells | 7,000 (1,000 × 7 dimensions) |
| Processing errors | 0 |
| Runtime | 231.95 ms |
| Ground-truth comparison | not performed; labels isolated |

Structural adaptation means the record was typed, normalized and given explicit unavailable-evidence states. It is **not** an assessment result and **not** a detection.

### Normalization and domain identity

| Result | Count |
|---|---:|
| `core.identity.parse_url_identity` validation `valid` | 993 |
| validation `rejected` | 7 |
| canonical hostname present | 993 |
| `host_is_ip` | 1 |
| `core.normalize.is_valid_domain` true | 992 |
| `core.normalize.has_mixed_script` true | 0 |
| scripts detected (`latin`) | 992 |
| `core.identity.extract_domain_identity` registrable domain present | 992 |
| public suffix present | 992 |
| distinct registrable domains | 795 |

### Component invocations

| Component | Calls |
|---|---:|
| `core.identity.parse_url_identity` | 1,000 |
| `core.identity.extract_domain_identity` | 1,000 |
| `core.identity.scripts_in` | 1,000 |
| `core.normalize.has_mixed_script` | 1,000 |
| `core.normalize.is_valid_domain` | 1,000 |
| `core.normalize.normalize` | 453 |
| `core.verification.assess_verification` | 453 |
| `core.verification.should_emit_finding` | 453 |

Brand-dependent components are `not_applicable` for the 547 records without a monitored brand.

### Verification and emission

| Outcome | Count |
|---|---:|
| `assess_verification` executed | 453 |
| observation `GENERATED_ONLY` | 453 |
| verification `eligible: true` | 0 |
| evidence sources present | 0 |
| `historical_representation_valid: true` | 0 |
| `should_emit_finding` emitted `false` | 453 |
| `should_emit_finding` not applicable | 547 |
| findings emitted | 0 |

With all evidence arguments `None`, PROTEUS maps the input to `GENERATED_ONLY` with reason `No registration, DNS, certificate, website or reputation observation`. This is **not** a historical observation and **not** a phishing prediction. Zero emitted findings is **not** zero phishing recall: no valid binary detection contract exists for this dataset representation.

---

## 4. Documented limitations

- **Positive-only brand-conditioned eligible population:** 453 eligible records all carry phishing labels; there are no benign comparison records in the eligible population.
- **Missing monitored-brand context for benign samples:** all 547 benign records lack `target` and abstain; their absence of a brand is never used as a phishing predictor.
- **Missing infrastructure evidence:** DNS, IP, RDAP/WHOIS, TLS, reputation, current website availability and HTML/visual evidence are all unavailable for every record.
- **Excluded HTML and visual evidence:** `html` was excluded at conversion; no scripts were executed and no screenshots were rendered.
- **Verification semantic mismatch:** no-evidence historical inputs yield `GENERATED_ONLY`, which cannot be reported as a historical or current observation; the mismatch is recorded in the machine-readable output.
- **Unsupported candidate scoring:** `core.scoring.analyze_candidate` requires a generated brand candidate plus evidence; lexical similarity alone is not a phishing verdict.
- **Unsupported independent attribution:** `target` is isolated from attribution inputs and no attribution prediction component exists.
- **Unsupported prospective discovery measurement:** supplied historical URLs cannot measure prospective lookalike-domain discovery.
- **Unsupported binary classification metrics:** no precision, recall, F1, specificity, FPR, PR-AUC or threshold was introduced or calculated.
- Seven URL identities were rejected by the strict identity parser (including one IP-literal host); no production behavior was changed to accommodate them.

---

## 5. Regression validation

```powershell
python -m pytest tests\test_phreshphish_conversion.py tests\test_phreshphish_adapter.py tests\test_phreshphish_manifest.py tests\test_historical_runner.py -q
```
→ **24 passed, 0 failed** in 0.29s

```powershell
python -m pytest tests\evaluation -q
```
→ **219 passed, 0 failed** in 58.92s

No tests were removed or weakened. One known non-failing `StarletteDeprecationWarning` from the environment remains.

---

## 6. Closure statement

The PhreshPhish experiment is closed at DDI-02B.5. It produced a working, checksum-verified, offline-only historical evaluation path from raw shard to reproducible result artifact: converter, adapter, manifest, CLI runner, tests and independent execution evidence. It did **not** produce a legitimate detection-effectiveness measurement, because the available representation lacks the evidence and balanced comparison population that PROTEUS's brand-scoped assessment requires. No further dataset integration checkpoint is proposed; any future effectiveness claim must come from evidence that supplies monitored-brand context, benign comparison examples and current, independently sourced infrastructure observations.

**HISTORICAL EVALUATION INFRASTRUCTURE — ACCEPTED.**
**DETECTION EFFECTIVENESS IMPROVEMENT — NOT DEMONSTRATED.**
