# PROTEUS PIC-08 — AI Intelligence Quality and Evidence Grounding

**Branch:** `feature/pic-08-ai-intelligence-quality` (from PIC-07 `3a73b58d`)
· **Expenditure: $0** · Offline deterministic stubs only; no external
inference, no provider activation, no push/deploy. PIC-02–07 corrections preserved.

**Reproduce:**

```
python -m evaluation.pic08_quality --phase before   # pre-fix code: 26/27
python -m evaluation.pic08_quality --phase after    # fixed code: 27/27
python -m pytest tests/test_pic08_quality.py -q
```

## Verdicts (§19)

| Dimension | Verdict |
|---|---|
| Evidence-package correctness | **PASS after fix** — newest-evidence ordering corrected |
| Structural output validation | **PASS** — invalid schemas/types/empty outputs rejected or bounded, never trusted |
| Evidence-reference integrity | **PASS (structural)** — unknown/unauthorized/wrong-tenant citations removed; semantic entailment explicitly not claimed (S18) |
| Analytical correctness (controlled) | **PASS** — forbidden-claim rules fire on PIC-02-semantics violations (S04/S09/S11–S14/S19–S21) |
| Historical/relationship interpretation | **PASS** — recorded changes carry both observations; shared-infra claims flagged |
| Conversation context isolation | **PASS** — tenant-scoped builder withholds cross-tenant records (S24/S27) |
| Report and PDF integrity | **PASS (existing suites)** — no renderer defect confirmed; no renderer change |
| Context efficiency | **MEASURED** — 20-record package ≈5,350 chars (~1,338 est. tokens, chars/4 estimate only) |
| Failure and repair handling | **PASS** — bounded repair, invalid never becomes trusted assessment |
| Human evaluation readiness | **READY (rubric prepared)** — evaluation itself **NOT PERFORMED** |
| Current live-model factual quality | **NOT ESTABLISHED** — no live evaluation in this checkpoint by design |
| Independent detection effectiveness | **NOT EVALUABLE** |

## 1. Confirmed defects corrected (§12)

### D1 — Context ordering dropped the newest evidence (production fix)
`EvidenceContextBuilder._ordered` sorted `observed_at` **ascending**
(oldest first) despite its documented "newest observation" intent.
Consequences: per-section cap (8) kept the 8 oldest network records and
dropped n8/n9 (newest); the character-budget `pop()` then removed from
the end of the list — i.e. the newest remaining evidence first.
Freshest/conflicting observations were thus systematically lost.
**Fix:** stable multi-pass sort (priority desc → observed_at desc → id asc)
in `core/ai_context.py`. Regression: scenario 07 + `tests/test_pic08_quality.py`.
Before: kept `[n0..n7]`; After: kept newest-first `[n9..n2]`, truncation disclosed.

### D2 — Stale `_Ledger` test double broke 3 AI API tests (test fix)
Production added `start_attempt`/`finalize` to the ledger interface
(`persistence/ai_usage.py:286,344`); the unit-test double in
`tests/test_ai_api.py` lacked both → `AttributeError` at HEAD
(verified pre-existing, not PIC-08-caused). Double completed to the real
interface. Also added `KILO_API_KEY` env isolation in `test_ai_api.py` /
`test_ai_provider_error_paths.py` fixtures: developer-machine env flipped
default provider selection (Kilo vs Gemini) making 3 more tests fail
locally while passing with the var unset — now deterministic.

## 2. Controlled corpus (§5/§15): 27 scenarios, before 26/27 → after 27/27

Complete/sparse/unavailable evidence, conflicting providers (both kept),
stale-as-expired (withheld from facts), out-of-order ordering (D1),
recorded change lineage, shared-infra common-control flagged, duplicates
recorded, existence≠suspicion, resemblance≠phishing, visual≠theft-proof,
unknown-visual≠ownership, synthetic provenance preserved, historical
timestamps preserved, incorrect/wrong-type references, priority≠malicious,
age/auth≠legitimacy, calibrated-probability flagged, truncation disclosed
with counts, cross-tenant withheld, tenant isolation. Valid outputs are
accepted (S01 after supplying required `answer` field — validator requires
it, `SCHEMA_EMPTY` otherwise); deliberately invalid outputs
(missing fields, wrong types, bad citations, forbidden conclusions) are
rejected/qualified with error codes. Validation latency for the 27-scenario
corpus: ~22 ms.

## 3. Evidence packages & references (§6–§9)

Builder preserves evidence_id, source, observed/collected timestamps,
scope, outcome, provenance, uncertainty, restrictions; sections split
observed/derived/verdict/untrusted; sensitive keys/values redacted;
permission re-applied at transmission (`for_transmission`). Reference
validation enforces existence + tenant + permitted status; wrong-type
semantic support is **not** claimed to be verified (explicit boundary,
scenario 18). Forbidden-conclusion rules cover PIC-02 semantics:
existence, age/auth legitimacy, resemblance, shared-infra ownership,
safety-from-missing, removal-from-timeout, priority=maliciousness,
calibrated probabilities, internet-wide monitoring.

## 4. Reports/PDF (§13)

No renderer defect confirmed: existing suites (test_die15_reports,
test_peep05c_reporting) green; saved DEMO-03C PDF artifact untouched.
The ordering fix propagates to any future report context. No new PDF was
generated because no report defect was corrected in the renderer.

## 5. Validation (§17)

```
python -m pytest tests/test_pic08_quality.py tests/test_ai_context.py tests/test_ai_validation.py \
  tests/test_ai_api.py tests/test_ai_limits.py tests/test_ai_provider_error_paths.py \
  tests/test_final01_ai_response_normalization.py tests/test_die15_reports.py \
  tests/test_peep05a_ai_investigation.py tests/test_peep05c_reporting.py tests/test_cp52_ai_usage.py -q
  → 111 passed, 59 skipped (DB-gated)
python -m pytest tests/test_pic01_baseline.py tests/test_pic02_invariants.py tests/test_pic03_data.py \
  tests/test_pic04_providers.py tests/test_pic05_replay.py tests/test_pic06_visual.py \
  tests/test_pic07_perf.py tests/test_synthetic_containment.py tests/test_ai_rate_limit.py -q
  → 2 pre-existing failures in test_ai_rate_limit.py (verified identical at clean HEAD 3a73b58d
    in a separate worktree; X-RateLimit header contract, unrelated to PIC-08 changes)
python -m pytest tests/evaluation -q → 219 passed
```

## 6. Files changed

- `core/ai_context.py` (ordering fix)
- `evaluation/pic08_quality.py`, `tests/test_pic08_quality.py` (new)
- `tests/test_ai_api.py`, `tests/test_ai_provider_error_paths.py` (double completion + env isolation)
- `docs/validation/PIC_08_AI_INTELLIGENCE_QUALITY_REPORT.md`, `docs/validation/pic-08/*`

**Total expenditure: $0.** Stopping for owner review; PIC-09 not begun.
