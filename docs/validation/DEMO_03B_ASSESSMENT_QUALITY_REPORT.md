# DEMO-03B — Controlled Defensive Assessment Quality and Validation: Report

**Date:** 2026-12-11 · **Frozen implementation revision:** `ef017be82c0c4eff0f6e8c83b0776631dbf7d458` · **Corpus:** `demo03a-controlled-brand-scoped-v1`, SHA-256 `bf79bd94…f918` (matches manifest) · **Expenditure: $0** · No push/deploy, no external collection, no live inference, no scheduling/generation/budget changes.

## Verdict: **PASS** (assessment semantics corrected, invariants enforced, held-out executed once post-freeze; detection effectiveness unchanged and not claimed)

## 1. Corrected metric semantics (§2)

The DEMO-03A baseline reported emission as if it were detection ("recall 1.00 / precision 0.66 / specificity 0.00"). That conflated candidate inclusion with assessment decisions. Corrected definitions (frozen in `evaluation/demo03b_metrics.py`, applied identically to baseline rows and the held-out run; original artifacts untouched):

- **Emission** — candidate passed heuristic + eligibility gates. Inclusion for analyst review, **not a verdict**.
- **Investigative priority** — WATCH tier. **Elevated priority** — HIGH/CRITICAL.
- **Evidence-supported suspicious** — emitted AND verification polarity POSITIVE.
- **Confirmed maliciousness** — **NOT EVALUABLE** in this corpus: no scenario supplies independent confirmation (clean blocklist hit or inspected credential form); conflicting/stale intel explicitly does not count.
- **Correct abstention** — insufficient-evidence classes not emitted.

Recomputed corrected baseline (development, unlimited): positives emitted 43/43, negatives emitted 26/26 (emission is non-discriminative by design); elevated priority: positives 30/43, negatives 11/26 (42% of emitted hard negatives reach HIGH); evidence-supported: positives 43/43; abstention 9/9. Budget-8 development: 2 evaluated (both homoglyph positives, both HIGH), 76 deferred, 2 not generated.

## 2. Corpus audit (§3)

Checksum verified against manifest. 120 records / 50 families; labels by construction (never from predictions); multi-record domains: 25 (combosquat families carry the timeout second records). Known corpus limitations (documented, corpus preserved unfrozen-changes-free): char-substitution templates for brands without "o" (`pashabank`, `umibank`) construct domains the generator does not produce (2 dev + 1 heldout `not_generated`); `alerts`-keyword domains are not generated (generator keyword set limitation, counts in §5). Development partition (80 records, 34 families) was used for all diagnosis; individual held-out failures were not inspected to guide implementation.

## 3. Defensive assessment invariants (§4)

`tests/test_demo03b_invariants.py` — 11 executable invariants, all passing against frozen implementation:
missing evidence ⇒ neither safety nor maliciousness (INCONCLUSIVE polarity, gate blocks emission, confidence lists it missing); no-evidence ⇒ GENERATED_ONLY; conflicting intel ⇒ zero positive signals; duplicates collapsed (not corroboration); stale intel/DNS ⇒ no corroboration bonus; shared infrastructure ⇒ CONTEXT_ONLY, no strong claim; name similarity alone never emits (eligibility gate); legitimate registration evidence retained in assessment sources; DNA-only visual similarity ⇒ no branding signals; contradictions flagged and labelled; AI verdicts confined to verdicts section (never observed facts).

## 4. Confirmed defects corrected (§5, §6)

1. **Mixed evidence snapshots discarded embedded evidence** when durable rows existed → now merged with dedup (`core/reporting/snapshots.py`). 
2. **Report classification arbitrarily reduced conflicting legacy tiers to the highest** (introduced in DEMO-02) → now `MIXED` when tiers conflict, single tier only when unanimous (`threat_report.py`).
3. **Legacy assessments silently dropped from AI context** — loader's `hasattr(legacy, "to_dict")` guard is false for pydantic schemas → fixed via `_legacy_assessment_data` (snapshot evidence 16 → 20 live).
4. **`ai_reports.snapshot` NULL** — reproduced in isolation: unflushed `db.refresh()` discards the pending snapshot assignment; fixed with flush-before-refresh, verified persisted live.
5. **Report replay returned HTTP 500** — `IdempotencyConflict` now mapped to 409 in the report path (verified live).
6. **Counter semantics** — workspace now distinguishes unresolved (authoritative negative) from unavailable (attempted, no usable result); outcome chips computed over distinct-domain representatives.
7. **Alert investigation UUID** — resolved to authoritative scan brand with `/scan/<id>` link.

Diagnosed but **not** defects (documented triage semantics, unchanged): legitimate-evidence hard negatives reach HIGH via technique-baseline + similarity + live-DNS signals (established age/DMARC give no negative credit — re-weighting from fixture labels would be tuning to assumed ground truth); homoglyph budget monopolization (scheduling explicitly out of scope); generator keyword gaps.

## 5. Frozen held-out execution (§7, §8)

Implementation frozen at `ef017be8…` with corpus/manifest checksums re-verified and metric definitions frozen in `docs/validation/demo-03b/results.json`. Held-out executed **once** post-freeze (40 records / 16 families):

| Mode | Evaluated | Emission | Elevated (pos / neg) | Evidence-supported pos | Abstention | Identical to baseline rows |
|---|---:|---|---|---|---|---|
| unlimited | 39 (24 pos, 9 neg, 6 abstain-class) | pos 24/24, neg 9/9 | 21/24 pos, 4/9 neg | 24/24 | 6/6 correct | ✅ semantically identical (stage/tier/score/eligibility/polarity) |
| budget-8 | 0 | — | — | — | 6/6 (deferred counts as not emitted) | ✅ identical |

No implementation change was made based on held-out results. Family-level tables, confusion counts, and tier distributions per partition/mode are in `results.json` (`corrected_baseline` recomputed from frozen DEMO-03A rows with the corrected definitions; `heldout_final` from the single post-freeze run).

## 6. Downstream compatibility (§9)

DEMO-02 flows re-verified post-change: investigation workspace counts/grouping unchanged; evidence dossier unchanged; report generation produces persisted snapshots (merged sources) and exportable PDFs (synthetic banner + MIXED classification verified live); historical report versions remain exportable via version snapshots (die13/die15 suites green); alert→case linkage and investigation labelling verified in DEMO-03B browser checks. No evidence removed; AI context gains legacy assessments (verdicts section only).

## 7. Regression results (§10)

- New: `tests/test_demo03b_invariants.py` (11 passed).
- Batches: invariants + demo03a + demo02-flow + cp91c2/cp91d + nist-risk + die13 + die15 + evidence-contract + static-serving — **132 passed**; demo03a/demo02/static/evaluation/die09/relationships batch — **297 passed, 16 skipped** (pre-existing DB/env gates); provider contracts 188 passed (DEMO-03 run, unchanged code paths); historical/relationship 77 passed.
- Frontend: **218 pass / 0 fail / 2 skipped**; `tsc --noEmit` clean; canonical production build green (`static/` rebuilt).
- No existing tests weakened; two DEMO-02 tests were updated to the corrected MIXED classification semantics.

## 8. Files changed

`app.py` (flush-before-refresh, `_legacy_assessment_data`, loader use), `core/reporting/snapshots.py` (merge+dedup), `core/reporting/threat_report.py` (MIXED), `frontend/src/components/ProteusWorkbench.tsx` (unresolved/unavailable), `frontend/src/app/pages/MonitoringPage.tsx` (investigation labels), `evaluation/demo03b_metrics.py` (new), `tests/test_demo03b_invariants.py` (new), `tests/test_demo02_evidence_flow.py` (MIXED/merge/conflicting tests), `static/` rebuilt, this report + `docs/validation/demo-03b/results.json`. Committed locally; **not pushed**.

## 9. Remaining limitations

1. Prospective/historical effectiveness remains NOT EVALUABLE (no brand-mapped labeled dataset with benign-with-target — DEMO-03A §4).
2. Production budget-8 scheduling still evaluates only top-similarity candidates (explicit owner decision, unchanged per constraints).
3. Elevated-priority rate on legitimate-evidence hard negatives (42% dev) reflects documented triage semantics; any re-weighting requires independently labeled data, not fixture tuning.
4. `ai_reports.snapshot` dual-write (report + version) is now consistent; removing the mirror remains an optional later simplification.

**Total expenditure: $0.** Stopping for owner review; DEMO-03C not begun.
