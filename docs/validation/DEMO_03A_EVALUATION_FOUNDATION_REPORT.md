# DEMO-03A — Brand-Scoped Evaluation Dataset and Ground-Truth Foundation: Report

**Date:** 2026-12-11 · **Baseline:** `fdbe06c1` (DEMO-03 local) · **Expenditure: $0** · No push/deploy, no production data, no provider activation, no external collection, no detection-algorithm changes.

## Verdict: **PASS** (controlled-corpus foundation delivered and frozen; historical effectiveness remains NOT EVALUABLE — §4)

## 1. Evaluation contract (§2)

Typed record (`evaluation/demo03a_corpus.py:EvalRecord`, serialized to `corpus.jsonl`): `sample_id` (stable SHA-derived), `monitored_brand`, `candidate_domain`, `label`, `label_source`, `label_justification`, `evidence` (scenario, available dimensions, collected_at, source, provenance, data_provenance), `evidence_conflicts`, `dataset_source`, `dataset_version`, `provenance_type`, `eligible_binary`, `expected_abstention`, `partition`, `family_id`.

Labels are construction classes, **never derived from PROTEUS predictions** and never collapsed into an unsupported binary at record level: `synthetic_impersonation`, `legitimate_activity`, `benign_similarity`, `insufficient_evidence`, `similarity_without_supporting_evidence`. Binary metrics (where computed) are derived views with explicit denominators (§5). Confirmed historical phishing is **not** represented — no synthetic record claims it.

## 2. Existing-resource audit (§3, §4)

| Resource | Present | License/provenance in workspace | Usable for brand-scoped assessment? |
|---|---|---|---|
| DIE synthetic scenarios (`evaluation/scenarios.py`, 47 records) | ✅ | project synthetic | Contract/expectation fixtures (evidence states, temporal policy); entities are `*.synthetic.test` hostnames without brand-scoped candidates or evidence bundles — reused as design precedent, not as corpus records |
| PhreshPhish test shard 0000 | ✅ sha256 `e470206d…` (jsonl) / `9ae7908b…` (parquet), both match DDI-02 manifest | CC BY 4.0 per manifest | **NOT EVALUABLE** for generation coverage or precision/FPR: targets are brand *names* (157 distinct, 0 domain-like), no brand→domain mapping in data; eligible population has 0 benign-with-target. Supported uses (ingestion, eligibility/abstention behaviour) already covered by existing adapter tests. Held-out test partition not tuned against |
| LegitPhish V2 | ✅ sha256 `8685e790…`, 101,219 rows | **No license/readme artifact in workspace** — unverified | **NOT EVALUABLE**: generic URL lexical features; no brand fields, no evidence dimensions |
| PhiUSIIL V2 | ✅ sha256 `a236549c…`, 235,795 rows | **No license/readme artifact in workspace** — unverified | **NOT EVALUABLE**: same incompatibility |
| DEMO-02 fixtures / PDEI recorded responses | ✅ | synthetic / PDEI-01 evidence | Reused as scenario-design precedent (evidence states, provenance) |

No brand→domain reference mapping exists in permitted workspace resources, and none was invented. Benign records were not assigned fabricated brand context. Historical effectiveness therefore remains **NOT EVALUABLE** with exact missing prerequisites: (1) brand-domain mapping, (2) benign-with-target population, (3) recorded evidence dimensions, (4) dev/held-out separation in source data.

## 3. Controlled corpus (§5)

Deterministic generator (`evaluation/demo03a_corpus.py:build_corpus`, no randomness beyond SHA-based IDs): **120 records** = 5 brands (`acmecorp.com`, `pashabank.az`, `globexbank.com`, `umibank.net`, `ziraatbank.com.tr`) × 24 scenario templates. Labels: synthetic_impersonation 70, legitimate_activity 25, benign_similarity 10, insufficient_evidence 10, similarity_without_supporting_evidence 5. Scenario families cover: combosquatting (login/secure/verify/support), character substitution, transposition, homoglyph, TLD swap, prefix, hyphenation (positives); established-registration alternate-TLD/geography/repetition/prefix (legitimate); help-embedding/insertion (benign similarity hard negatives); conflicting reputation (impersonation + legitimate), stale intel, stale DNS, shared-infrastructure, timeout, not-collected, and multi-record domains (25 domains carry 2 records with different evidence states). Every record carries synthetic provenance, collection timestamp (fixture time), availability per dimension (dns 100/120, registration 105/120, tls 105/120, mail 35/120), and conflicts where applicable. Equivalent templates across brands are distinct families only when the brand differs; counts were not inflated by duplicating a case within a brand.

## 4. Partitions & leakage (§6)

Family = `(brand, template_group)` (50 families). Partition by SHA-256 of family_id (mod 4 == 0 → heldout): **development 80 records / 34 families, heldout 40 records / 16 families**, frozen in `manifest.json` with the corpus file SHA-256 (`source_files`). Verified: no family crosses partitions; no candidate domain crosses partitions (multi-record domains stay together); manifest loads through the existing `evaluation.datasets.load_manifest` validator. **Held-out is frozen as of this checkpoint** — subsequent assessment changes must be evaluated against it without tuning to it. The manifest is compatible with the existing `DatasetManifest` schema (`dataset_type: "scenario"`).

## 5. Adapter & baseline execution (§7, §8)

Offline adapter consumes only recorded evidence (`prediction_input` returns facts/enrichment/threat-intel; labels are never passed — proven by label-flip test). It reuses production interfaces unchanged: `generate` → `VerificationScheduler` → `analyze_candidate` → `assess_verification` → `should_emit_finding`. Missing evidence stays unavailable (timeout/not-collected scenarios abstain); conflicting observations stay distinguishable (flagged, no corroboration bonus after DEMO-03 fix); duplicates are distinct records, never double-counted within a prediction.

Reproduce everything with one command:

```
python -m evaluation.demo03a_corpus
```
(writes `corpus.jsonl`, `manifest.json`, `baseline-results.json` under `docs/validation/demo-03a/`; deterministic — two runs produce identical rows.)

Baseline metrics (WATCH/HIGH are triage tiers, **not** phishing verdicts; "emitted" = passed the heuristic+eligibility gate):

| Mode / partition | Samples | Evaluated | Not generated | Deferred (budget) | TP/FN/FP/TN | Recall (eval) | Precision (eval) | Specificity (eval) | Abstention class |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| unlimited / all | 120 | 117 | 3 | 0 | 67/0/35/0 | 1.00 | 0.66 | 0.00 | 15/15 abstained |
| unlimited / development | 80 | 78 | 2 | 0 | 43/0/26/0 | 1.00 | 0.62 | 0.00 | 9/9 |
| unlimited / heldout | 40 | 39 | 1 | 0 | 24/0/9/0 | 1.00 | 0.73 | 0.00 | 6/6 |
| budget-8 / all | 120 | 2 | 3 | 115 | 2/0/0/0 | 1.00 (n=2) | 1.00 (n=2) | n/a | 15/15 |
| budget-8 / heldout | 40 | 0 | 1 | 39 | — | n/a | n/a | n/a | 6/6 |

Reading: under unlimited evaluation the pipeline emits every evidence-backed candidate (positives and legitimate-evidence negatives alike) — consistent with DEMO-03's finding that tiers are name-pattern triage priorities. Under the production 8-request budget, 115/120 records are deferred. These are **controlled-fixture assessment measurements, not real-world detection effectiveness**; the FP-heavy negative behaviour is reported unchanged and unexplained-away.

## 6. Regression & reproducibility (§9)

New `tests/test_demo03a_corpus.py` (8 tests): corpus size ≥100 + ID stability/uniqueness; required label classes present; provenance on every record; partition family/domain disjointness; label-flip prediction invariance; missing-evidence abstention + metric denominator recomputation; determinism + no-network (socket blocked); manifest checksum + existing-loader compatibility. **All pass.**

Batches run: demo03a + demo02-flow + static-serving + `tests/evaluation` + evidence-contract + DIE-09 change-detection + relationships — **297 passed, 16 skipped** (pre-existing DB/env gates). Frontend suite 218/0 (unchanged frontend). No existing tests weakened; no production detection code modified.

## 7. Files changed

New: `evaluation/demo03a_corpus.py`, `tests/test_demo03a_corpus.py`, `docs/validation/demo-03a/{corpus.jsonl,manifest.json,baseline-results.json}`, this report. No other files changed. Large third-party datasets were not committed (they remain untracked workspace artifacts; only checksums/labels are recorded above).

## 8. Remaining data gaps

1. No brand-mapped, benign-with-target labeled population exists in workspace resources → historical precision/FPR/recall remain NOT EVALUABLE.
2. LegitPhish/PhiUSIIL licenses are unverified in-workspace; do not redistribute or commit them.
3. Corpus positives/negatives are synthetic constructions; expanding diversity (real recorded evidence with reliable timestamps) requires authorized sources not currently present.
4. Held-out partition is frozen; any future corpus extension must mint new families/partitions rather than editing held-out records.

**Total expenditure: $0.** Committed locally only; stopping for owner review. DEMO-03B not begun.
