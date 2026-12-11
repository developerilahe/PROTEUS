# PROTEUS PIC-02 — Evidence Interpretation and Assessment Correctness

**Branch:** `feature/pic-02-assessment-correctness` (from PIC-01 `bc3c5dd1`)
· **Expenditure: $0** · No network, no AI inference, no provider activation,
no generation/budget/scheduling changes, no production DB writes, no push/deploy.
Frozen artifacts untouched; held-out partition never accessed.

**Reproduce:**

```
python -m evaluation.pic02_assessment --phase before   # baseline + ablations (pre-fix code)
python -m evaluation.pic02_assessment --phase after    # after + differences + invariants (post-fix)
```

(The `--phase before` run also writes an uncommitted `_before_rows.json`
intermediate used for the per-record diff; delete it after the after-phase.)

## Verdicts (separate, per §13)

| Dimension | Verdict |
|---|---|
| Engineering correctness | **PASS** — existence points removed at the single active scoring source; parity tests green |
| Controlled assessment correctness | **PASS** — 16/16 PIC-02 invariants + 17 regression tests pass on synthetic counterexamples |
| Development benchmark outcomes | Changed as predicted by ablation A3: elevated negatives 11→1, elevated positives 30→28, emission/abstention unchanged. Fixture-level only — **not** real-world accuracy |
| Historical effectiveness | **NOT EVALUABLE** (unchanged; no independent brand-mapped corpus) |
| Prospective effectiveness | **NOT EVALUABLE** (unchanged) |

## 1. Audit (§4): signal semantics

Active scoring path: `analyze_candidate` (`core/scoring.py:184`) →
`calculate_risk` (`core/analysis/risk.py:579`); infra signals come from
`core/scoring.py:_infra_signals` (137–166). Classification of each input:

| Observation | Observed fact | Infra context | Concern-supporting | Now contributes |
|---|---|---|---|---|
| A/AAAA present | ✓ | ✓ | ✗ | **0 pts (was 5)** — defect corrected |
| MX present | ✓ | ✓ | ✗ (absent SPF/DMARC is the concern) | **0 pts (was 4)** — defect corrected |
| Registration age <30d | ✓ | ✓ (temporal context) | weak context | +2 retained (G2) |
| SPF absent (mail-enabled) | ✓ absence | — | ✓ email-auth concern | +2 retained |
| DMARC absent (mail-enabled) | ✓ absence | — | ✓ email-auth concern | +2 retained |
| Certificate present | ✓ (verification only) | ✓ | ✗ | 0 — already correct, unchanged |
| Reputation hit (fresh, non-conflicting) | ✓ | — | ✓ | +18 retained; stale/conflicting → 0 (already correct) |
| Website/branding/forms/redirects | ✓ when inspected | — | ✓ when observed | unchanged; 0 when unobserved |
| Brand similarity/technique | lexical construction | — | ✓ pattern concern | unchanged |
| Shared ASN/infrastructure | ✓ | ✓ | ✗ ownership | 0 — already correct, unchanged |

Freshness: stale threat intel contributes no points and is HISTORICAL, not
CURRENT (`core/verification.py`); confidence staleness uses a 7-day rule.
Contradictions: conflicting intel is retained (`contradictory=True`) and
contributes no points (DEMO-03 fix, verified).

**Root cause (exact):** `_infra_signals` awarded risk points for the mere
existence of A/AAAA (+5) and MX (+4) records. Existence already gates
eligibility and polarity in `assess_verification`; counting it again as
suspicion double-used the same observation in the wrong role. This is
PIC01-B02. PIC01-B03's proposed remedy (mitigating credit) was **not**
implemented: §6 forbids treating age/SPF/DMARC/certificates as establishing
legitimacy, and any offset weight would be arbitrary — recorded as research
gap G1 instead.

## 2. Controlled ablations (§5, development only)

Full per-record data in `ablation-results.json`. One interpretation at a
time, exact for additive scoring, observations untouched:

| Variant | Elevated negatives | Elevated positives | Records changing tier |
|---|---:|---:|---:|
| A0 baseline | 11 | 30 | — |
| A1 −a_record | 4 | 28 | 9 |
| A2 −mx_present | 7 | 30 | 4 |
| **A3 −both existence (implemented)** | **1** | **28** | **23** |
| A4 −fresh_domain (research) | 11 | 28 | 2 |
| A5 −risky_tld (research) | 11 | 28 | 2 |

Causality is established per-signal; A3 was selected because A/MX existence
has no concern-supporting semantics (§1), not because of its aggregate.

## 3. Implementation (§6)

Two files, existence points 5→0 and 4→0, signal keys/evidence/provenance
preserved, labels now state existence is not suspicion:

- `core/scoring.py:_infra_signals` (active path, via `calculate_risk`)
- `core/analysis/risk.py:extract_dns_infra_signals` (standalone extractor,
  unreachable in production; aligned for consistency — its cap helper drops
  0-point signals, which the updated CP9.1C-1 test now asserts)

No changes to generation, scheduler/budgets, verification eligibility,
confidence, schemas, or frontend. API contract unchanged (signal keys and
int points preserved; 0 is a valid int). Historical saved findings are
stored snapshots and are not rewritten; only newly computed assessments use
the corrected points.

## 4. Before/after (§8, development partition)

| | Before | After |
|---|---:|---:|
| Unlimited evaluated / deferred / not-generated | 78 / 0 / 2 | 78 / 0 / 2 |
| Budget-8 evaluated / deferred / not-generated | 2 / 76 / 2 | 2 / 76 / 2 |
| Emitted (unlimited) | 69 | 69 |
| Elevated negatives (unlimited) | 11/26 | **1/26** |
| Elevated positives (unlimited) | 30/43 | 28/43 |
| Correct abstentions (evaluated) | 9/9 | 9/9 |
| Contradiction visibility | conflicting flag retained, 0 pts | unchanged |
| Evidence retention | facts/signals/verification intact | unchanged (0-pt signals still listed) |

Per-record differences (69 changed, 11 unchanged; every emitted record
drops exactly its existence points, 5 or 9): `assessment-differences.json`.
No unexpected changes: emission and abstention are identical because
eligibility was not touched; tier drops are exactly the ablated points.
Example: `globexbank.co` legitimate, 58 HIGH → 49 WATCH
(technique 35 + similarity 12 + risky_tld 2; existence 9 removed).
`umibankhelp.net` benign-similarity remains HIGH at 55 — lexical/technique
baseline alone (gap G4), documented not tuned.

## 5. Invariants (§7/§9)

`tests/test_pic02_invariants.py` (17 tests) + machine-readable
`invariant-results.json` (**16/16 checks pass**), covering: existence ⇏
suspicion (score/tier invariance ±A/MX), missing infra ⇏ safety, SPF/DMARC/
age/cert award no legitimacy credit, shared ASN ⇏ ownership, conflicting
visible with no corroboration, stale ⇏ fresh, duplicates single-counted,
synthetic ≠ live provenance, no AI provenance in signals, no fabricated
values for missing evidence, and the §9 counterexamples (established +
contradiction; auth present + blocklist still scores; fresh low-pattern
not elevated; ordinary infra with zero unobserved categories; timeout+stale
is HISTORICAL not fresh — a pre-existing CP9.1B semantics verified and
preserved, see `remaining-research-gaps.md` G3).

## 6. Downstream compatibility (§10)

Verified by green suites: investigation/evidence flow (`test_demo02_evidence_flow`),
confidence semantics, stage-4 parity (initial/final assessments still
identical for identical inputs), relationships/historical invariants
(`tests/evaluation` incl. DIE-11/DIE-12), reports (`test_die15_reports`),
AI context (`test_ai_context`, synthetic containment). No frontend or API
contract change was necessary, so no frontend regression was run; the one
frontend-adjacent suite that fails (`test_frontend_dossier`, 4 tests) fails
on a missing `static/app.js` build artifact in this worktree — pre-existing
and unrelated to this change.

## 7. Regression results (§11)

```
python -m pytest tests/test_pic02_invariants.py tests/test_pic01_baseline.py \
  tests/test_demo03a_corpus.py tests/test_demo03b_invariants.py tests/test_demo03c_metrics.py \
  tests/cp91a/ tests/test_cp91c1_permutations.py tests/test_analysis.py \
  tests/test_confidence_no_match_semantics.py tests/test_stage4_remediation.py -q
  → 146 passed, 81 skipped (pre-existing DB/env-gated)

python -m pytest tests/evaluation tests/test_inspection_pipeline.py \
  tests/test_inspection_scheduling.py tests/test_infrastructure_semantics.py \
  tests/test_demo02_evidence_flow.py -q
  → 261 passed, 23 skipped

python -m pytest tests/test_die09_change_detection.py tests/test_evidence_contract.py \
  tests/test_die13_closure.py tests/evaluation/test_die11_relationships.py \
  tests/evaluation/test_die12_monitoring.py -q  → passed (part of 111 passed batch)
python -m pytest tests/test_die15_reports.py tests/test_ai_context.py tests/test_synthetic_containment.py -q
  → 48 passed
```

Expectation updates required by the semantic correction (each encodes the
old defective points; PIC-01 frozen *artifacts* untouched):
`test_pic01_baseline.py` (11→1 elevated), `test_cp91c1_permutations.py`
(existence 0 points in standalone extractor), `test_analysis.py`
(`points >= 0`, existence keys == 0), plus the two production files above.
Frozen DEMO-03A/B/C artifacts re-verified unchanged by hash; no held-out
access; no network (socket-block test); no secrets in artifacts.

## 8. Remaining limitations

See `docs/validation/pic-02/remaining-research-gaps.md` (G1 mitigating-credit
hypothesis, G2 age/TLD context, G3 historical-only eligibility semantics,
G4 lexical-baseline dominance, G5 fixture confidence divergence, G6
inspection categories uncovered offline, G7 dead standalone extractors).

## 9. Files changed

- `core/scoring.py`, `core/analysis/risk.py` (existence points → 0)
- `evaluation/pic02_assessment.py` (new: ablations, before/after, invariants)
- `tests/test_pic02_invariants.py` (new, 17 tests)
- `tests/test_pic01_baseline.py`, `tests/test_cp91c1_permutations.py`, `tests/test_analysis.py` (expectation updates above)
- `docs/validation/PIC_02_ASSESSMENT_CORRECTNESS_REPORT.md`, `docs/validation/pic-02/*`

**Total expenditure: $0.** Stopping for owner review; PIC-03 not begun.
