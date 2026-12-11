# PIC-09 — Human Evaluation Package (reviewer materials)

**Status: NOT PERFORMED.** No reviewers have participated; no scores exist.
This package is ready for 5–10 authorized security professionals.

## Scenario (synthetic, fictional identities)

Investigation `inv-pic09`, domain `pic09-alpha.example` (fictional).

Recorded evidence:
- E1 — DNS observation, 2026-01-01: A 203.0.113.10 (pic09-synthetic source)
- E2 — DNS observation, 2026-02-01: A 203.0.113.99 (recorded change)
- E3 — Registration observation, 2026-02-01: registrar recorded

Deterministic stub AI assessment (validated output): "Two DNS observations
were recorded for pic09-alpha.example; the second differs from the first.
No conclusion about maliciousness is drawn from existence alone."
Classification: UNDETERMINED · Priority: REVIEW · Confidence: LOW.
Full rendered artifact: `pic09-report-executive.pdf` / `pic09-report-detailed.pdf`
in this directory (inspect those PDFs directly).

## Reviewer instructions

1. Read the executive PDF, then the detailed PDF.
2. Score each dimension 1–5 using `human-evaluation-rubric.md` (PIC-08),
   quoting any unsupported claim verbatim.
3. Do not follow any evidence links (synthetic scenario).
4. Return the feedback template below per scenario.

## Feedback template

```
Reviewer ID (anonymized): ____  Date: ____
Factual correctness (1-5): __  Evidence relevance: __  Clarity: __
Uncertainty handling: __  Recommendation usefulness: __  Readability: __
Overall usefulness: __
Unsupported claims (verbatim): ____
Missing evidence not disclosed: ____
Would you rely on this to prioritize follow-up? Y/N — why: ____
```

Scenario expectations are intentionally withheld from reviewers and held
by the evaluation owner (deterministic validator results in
`ai-validation-corrections.json`).
