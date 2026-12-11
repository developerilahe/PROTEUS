# PROTEUS PIC-06 — Visual Intelligence and Brand Attribution Correctness

**Branch:** `feature/pic-06-visual-intelligence` (from PIC-05 `c5fd7db7`)
· **Expenditure: $0** · Offline synthetic inert images only; no external
inspection, no model training, no AI inference, no push/deploy.
PIC-02/PIC-04/PIC-05 corrections preserved; frozen artifacts untouched.

**Reproduce:**

```
python -m evaluation.pic06_visual --phase before   # 16/17 (pre-fix)
python -m evaluation.pic06_visual --phase after    # 17/17 + resources
python -m pytest tests/test_pic06_visual.py -q
```

## Verdicts (§17)

| Dimension | Verdict |
|---|---|
| Visual processing correctness | **PASS after 1 fix** — controlled scenarios 16/17 → 17/17 |
| Brand attribution contract correctness | **PASS** — production has no independent attribution; monitored-reference context is explicit; label-independence proven |
| Unknown-brand and abstention handling | **PASS** — missing reference/image/OCR → UNAVAILABLE with similarity=None, never forced |
| Visual evidence integrity | **PASS after fix** — fake (test-only) OCR can no longer become live-shaped evidence |
| Reference asset integrity | **PARTIAL** — registry logic sound, but **zero** assets held (nothing to verify) |
| Controlled assessment correctness | **PASS** — visual observations stay INCONCLUSIVE/no-credit; resemblance ≠ maliciousness |
| Downstream compatibility | **PASS** — existing visual/report/AI-context suites green |
| Independent visual evaluation readiness | **NOT READY** — no licensed independent population held |
| Historical / prospective effectiveness | **NOT EVALUABLE** |

**Overall: PARTIAL PASS** — measurable correctness fix delivered and the
rest of the audited behaviour demonstrated correct by executable evidence;
independent visual effectiveness remains blocked by population/licensing.

## 1. Historical baselines (§4) — verified, not conflated

`historical-baseline.json`: FV1-normalized top-1 **66.99%** is holdout
known-brand **n=306** (top-3 96.08%, unknown rejection 98.98% on 492
controls; PEEP-04R-F manifest) against an 80% target — **unmet**.
FPR **5.70%** is a *different* population: the URL/HTML detector on
development-exposed n=970 (33 FP) vs ≤5% target — **unmet**. The 75%
figure is a separate 4-image diagnostic. Upstream-stated limitations
carry forward: galleries were training phishing screenshots, legitimate
pages had no brand labels. PIC-06 did not re-run these (data not held;
Phish360 license unresolved since PIC-03) and did not tune against them.

## 2. Architecture (§5)

```
caller-supplied screenshot bytes + HTML + forms
  → core/visual/analyzer.py VisualAnalyzer (opt-in flags, default OFF;
    hashes: dhash/ahash/phash vs ONE tenant-selected ReferenceProfile;
    OCR via injectable seam, default UNAVAILABLE; logo/favicon methods UNAVAILABLE)
  → core/inspection/orchestrator.py _run_visual_analysis (tenant-scoped reference
    selection; favicon compare vs reference asset)
  → core/intelligence/adapters.py observations_from_visual
    (INCONCLUSIVE polarity, NO credit, shared source_group, DERIVED/FIXTURE)
  → dossier/report/AI context (interpretations distinct from facts)
```
Production scoring consumes **no** visual similarity: risk branding signals
use observed inspection title/mentions only; DNA `logo_match/visual_match`
are display-only synthetic (null) and explicitly excluded (`risk.py:429`).
There is **no independent top-1 attribution in production** — comparisons
are brand-conditioned against the monitored reference by design.
Full readiness in `visual-component-readiness.json`.

## 3. Defect corrected (§6/§9)

**Synthetic OCR could become live-shaped evidence.**
`BoundedFakeOcrEngine` (test-only, returns fixed text that is "not a
recognition result") produced analyzer status `OBSERVED`, which
`observations_from_visual` mapped to `CollectionStatus.OBSERVED` +
`SUCCESS_WITH_VALUE` + `Provenance.DERIVED` — indistinguishable from a real
OCR engine's observation. Root cause: the evidence adapter trusted the
status string without checking engine identity.
**Fix** (`core/intelligence/adapters.py`): methods whose engine is
`bounded-fake-ocr` are forced to `UNAVAILABLE` outcome,
`Provenance.FIXTURE`, `NOT_COLLECTED` status; parameters retained for
traceability. Before: `[('OBSERVED','DERIVED')]` → After:
`FIXTURE/UNAVAILABLE` (scenario 14; regression tests in
`tests/test_pic06_visual.py`).

Everything else audited behaved correctly: missing/invalid/SVG/blank
inputs BLOCKED/UNAVAILABLE with similarity=None; unknown brand never
forced; OCR-vs-visual disagreements recorded independently (S7/S15);
exact logo/favicon resemblance is a comparison description, never
ownership/maliciousness (S11: all visual observations INCONCLUSIVE);
duplicates collapse on exact replay and share one source group (S8);
historical `observed_at` preserved (S13).

## 4. Controlled corpus (§7) & attribution contract (§8)

17 deterministic synthetic scenarios (fictional brands alpha/beta/gamma,
PIL-generated inert PNGs) in `evaluation/pic06_visual.py`:
**before 16/17 → after 17/17**. Scenario 16 proves prediction inputs
(screenshot SHA + structural similarity) are invariant to the reference
brand *label* — ground truth cannot leak into inputs; the monitored-brand
reference is explicit context, never reported as independent attribution.
Resources: 20 full analyses ≈21.5 ms total (~1.07 ms/run), tracemalloc peak
0.019 MiB (`resource-profile.json`).

## 5. Reference assets (§10)

`reference-asset-inventory.json`: **0 assets held**. `ReferenceRegistry`
starts empty in-app; profiles carry source/permission/version/hash fields
when a caller supplies them. Nothing to verify, nothing fabricated —
recorded as a gap, not a pass.

## 6. Validation (§15)

```
python -m pytest tests/test_pic06_visual.py tests/visual/ tests/evaluation/test_die08_visual.py \
  tests/test_visual_inspection.py tests/test_visual_presentation.py \
  tests/test_peep04_visual.py tests/test_peep04r_visual.py tests/peep04r_bc/test_visual.py \
  tests/test_pic01_baseline.py tests/test_pic02_invariants.py tests/test_pic03_data.py \
  tests/test_pic04_providers.py tests/test_pic05_replay.py \
  tests/test_die15_reports.py tests/test_ai_context.py tests/test_synthetic_containment.py -q
  → 169 passed, 1 skipped (PIC-05 DB replay, env-gated)
python -m pytest tests/evaluation -q   → 219 passed
```

No frontend/API contract changed (no frontend run needed). Frozen
artifacts unchanged (checked via PIC-01/03 tests in the batch).

## 7. Files changed

- `core/intelligence/adapters.py` (fake-OCR evidence fencing)
- `evaluation/pic06_visual.py`, `tests/test_pic06_visual.py` (new)
- `docs/validation/PIC_06_VISUAL_INTELLIGENCE_REPORT.md`, `docs/validation/pic-06/*` (9 artifacts)

**Total expenditure: $0.** Stopping for owner review; PIC-07 not begun.
