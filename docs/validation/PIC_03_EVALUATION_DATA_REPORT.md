# PROTEUS PIC-03 — Independent Evaluation Data Foundation

**Branch:** `feature/pic-03-evaluation-data` (from PIC-02 `14b955be`)
· **Expenditure: $0** · No scoring/detection changes, no provider activation,
no AI inference, no production DB writes, no push/deploy. Frozen artifacts
untouched; no held-out evaluation executed.

**Reproduce:**

```
python -m evaluation.pic03_acquire   # network: official HF API only (optional; data already acquired locally)
python -m evaluation.pic03_data      # offline: inventory/integrity/eligibility/manifests
python -m pytest tests/test_pic03_data.py -q
```

## Verdicts (§14, separate)

| Dimension | Verdict |
|---|---|
| Dataset engineering | **PASS** — inventory, integrity checks, frozen manifests, adapters tested offline |
| Licensing and provenance | **PASS with one blocker recorded** — PhreshPhish CC BY 4.0 verified at official source and acquired; Phish360 license unconfirmed → not acquired |
| Controlled assessment evaluation readiness | **READY** (DEMO-03A development + PIC-02 synthetics, preserved) |
| Historical evidence evaluation readiness | **READY** for eligibility/availability interpretation on the new train subset (Tasks B/F) |
| Brand attribution evaluation readiness | **POPULATION ACQUIRED** (406 eligible train records, 51 target brands); accuracy evaluation deliberately not run in PIC-03 |
| Visual evaluation readiness | **NOT READY** — no screenshots held; Phish360 blocked on license |
| Independent effectiveness evaluation readiness | **NOT READY** — no brand-mapped legitimate population exists; precision/FPR NOT EVALUABLE |

Overall checkpoint: **PARTIAL PASS** — at least one additional evaluation
task (B/C/F on PhreshPhish train) gained a usable, independently sourced
population with documented eligibility and a frozen manifest; Task D and
independent effectiveness remain blocked, precisely as recorded below.

## 1. Preflight (§3)

PIC-02 results preserved verbatim and NOT recomputed into new scores:
elevated negatives 11/26→1/26, elevated positives 30/43→28/43, candidate
inclusion 69→69, evaluated abstentions 9/9, coverage unchanged. The two
downgraded positives (HIGH→WATCH after existence-point removal) and the
remaining lexical-only elevated negative (`umibankhelp.net`, HIGH 55) are
carried in `dataset-inventory.json:pic01_pic02_reconciliation` as research
residuals (PIC-02 gaps G4/G1). PIC-01 frozen artifacts still describe the
11/26 measurement at `bc3c5dd1`; PIC-01 *tests* reflect current (PIC-02)
semantics since `14b955be`. No scoring code was touched in PIC-03
(`core/scoring.py`, `core/analysis/risk.py` unchanged by this checkpoint).

## 2. Inventory (§4) — measured, details in `dataset-inventory.json`

| Dataset | Records | Labels | Duplicates / conflicts | Brand identity | License |
|---|---:|---|---|---|---|
| LegitPhish V2 | 101,219 | 0:63,678 · 1:37,540 · 1 empty | 346 dup URLs · 0 conflicting | none | not documented locally |
| PhiUSIIL V2 | 235,795 | 0:100,945 · 1:134,850 | 425 dup URLs · 0 conflicting | none | not documented locally |
| PhreshPhish train subset (new) | 1,000 | phish 406 · benign 594 | 0 / 0 | phish target names (51 distinct); benign none | **CC BY 4.0** |
| PhreshPhish test shard (held-out) | 1,000 | phish 453 · benign 547 | 0 / 0 | phish targets (157 distinct); benign none | CC BY 4.0 |
| DEMO-03A controlled | 120 | construction classes | family-partitioned | monitored brand per record | project-owned |

Checksums re-verified this run (LegitPhish `8685e790…`, PhiUSIIL `a236549c…`,
train subset `fa052b43…`, test shard `e470206d…` matches its manifest).
Temporal coverage: PhreshPhish train 2024-07-04→2025-09-08, test
2025-09-08→2025-12-16 (upstream temporal split); CSV datasets none.
Previously completed DDI-02 conversion work was reused, not repeated.

## 3. Acquisition (§6, §9)

Acquired, from the official PhreshPhish distribution only (HF datasets-server
rows API; dataset non-gated, CC BY 4.0, arXiv:2507.10854): deterministic
first-1,000 train rows (offsets 0–900). The API refuses deep offsets for this
dataset (300 MB scan limit) — documented in `evaluation/pic03_acquire.py`.
HTML was stripped in-stream; no record URL was visited; no archived content
executed. Output is inert JSONL (sha256/url/label/target/date/lang/lang_score)
kept **outside Git** under `datasets/pic03/` (datasets/ is untracked), with a
loader-compatible frozen manifest (`datasets/pic03/manifest.json`, validated
by `evaluation.datasets.validate_manifest` → ok).

Phish360 (official page confirms Brand field + screenshots + splits) was
**not acquired**: no license statement exists on its official page, and
PIC-03 §6 forbids unclear-rights acquisition. It is the recorded blocker
for Task D (see `acquisition-and-license-register.md`).

## 4. Integrity & leakage (§10) — `partition-integrity.json`

- Train subset vs test shard: sha256 overlap **0**, URL overlap **0**;
  registrable-domain overlap 55, target-brand overlap 16 — reported, not
  hidden, as related-family risk for any future effectiveness run.
- Temporal: upstream split is temporal with shared boundary date only.
- DEMO-03A partitions unchanged (80 dev / 40 held-out); PhreshPhish test
  shard remains frozen held-out and was used for overlap counting only —
  no development decision, tuning, or effectiveness evaluation.
- Label leakage: existing adapter keeps source/truth/assessment-input
  separate; PIC-03 test proves flipping a ground-truth label (including
  benign→phish on a brand-less record) does not change the assessment input
  or manufacture eligibility.

## 5. Readiness (§12) — `task-eligibility.json`, `evidence-coverage.json`

Acquired 1,000 → converted 1,000 → unique 1,000 → brand-conditioned eligible
**406** (all phish-with-target), abstained 594 (`missing_monitored_brand_context`).
Records with source-provided brand annotations: 406. Independently supported
reference context: 0. Archived visual evidence: 0. Usable historical
evidence: inert url/date/lang metadata for all 1,000 (Tasks B/F); all seven
infrastructure dimensions UNAVAILABLE by adapter design. **No brand-mapped
legitimate population exists in any held dataset** (benign-with-target = 0 in
both PhreshPhish subsets; CSV negatives are URL-class only), so
precision/recall/specificity/FPR are not calculated anywhere in PIC-03.

## 6. Validation

```
python -m pytest tests/test_pic03_data.py tests/test_pic01_baseline.py tests/test_pic02_invariants.py \
  tests/test_demo03a_corpus.py tests/test_demo03b_invariants.py tests/test_demo03c_metrics.py -q
  → 56 passed
python -m pytest tests/evaluation -q           → 219 passed
```

PIC-03 code is additive (new modules/tests/docs + untracked data dir);
existing adapter/manifest infrastructure reused. Frozen DEMO-03A corpus
checksum re-verified in tests. Network activity: HF metadata + 10 rows-API
pages during the one-time acquisition only; all tests socket-blocked/offline.

## 7. Files changed

- `evaluation/pic03_acquire.py` (new; explicit network acquisition, CC BY 4.0 source)
- `evaluation/pic03_data.py` (new; inventory/integrity/eligibility/manifests, task contracts A–F)
- `tests/test_pic03_data.py` (new, 9 tests)
- `docs/validation/PIC_03_EVALUATION_DATA_REPORT.md`, `docs/validation/pic-03/*` (5 JSON + register + matrix)
- Untracked (not committed): `datasets/pic03/phreshphish_train_subset_1000.jsonl` + metadata + generated `manifest.json`

**Total expenditure: $0.** Stopping for owner review; PIC-04 not begun.
