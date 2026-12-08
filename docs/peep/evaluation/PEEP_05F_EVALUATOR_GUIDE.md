# PEEP-05F Evaluator Guide

## Purpose and boundary

This package measures **human operational effectiveness** using the frozen synthetic corpus in `docs/peep/manifests/peep05f_case_manifest.json`. It does not measure live-model accuracy and does not authorise additional external inference. Run it only after the owner authorises a live/provider session or configures the controlled provider transport for the study.

Do not present synthetic cases as real detected phishing. Do not invent participants, timings, ratings, or findings.

## Before the session

1. Confirm written owner approval for the session, provider/model (if any), request budget, data policy, and expenditure ceiling.
2. Freeze the code commit and corpus. Record the commit SHA in the execution log.
3. Prepare a disposable, non-production PROTEUS environment. Use only synthetic accounts and data.
4. Verify login, investigation workspace, evidence panels, AI analysis, contextual assistant, report generation, and PDF export.
5. Print or open: participant guide, consent notice, questionnaire, rubric, timing sheet, and results CSV.
6. Assign anonymous IDs (`P01`…`P10`). Do not store names with task data.
7. Confirm the participant has no access to external search or personal accounts during the tasks.

## Session schedule (45–60 minutes)

| Minutes | Activity |
|---|---|
| 0–5 | Welcome, consent, voluntary-participation notice, anonymous ID |
| 5–10 | Experience questionnaire and standardised PROTEUS onboarding |
| 10–25 | Condition 1: investigate one case and prepare a short report |
| 25–28 | Break and questionnaire for Condition 1 |
| 28–43 | Condition 2: matched case, other condition, same reporting requirement |
| 43–48 | Questionnaire for Condition 2 and final comparison |
| 48–55 | Optional short interview |
| 55–60 | Debrief and withdrawal instructions |

If a task exceeds **20 minutes**, record `TIMEOUT` and the evidence available at that point. Do not silently drop unsuccessful tasks.

## Counterbalanced assignments

Each participant sees a matched pair once. The pair is chosen for comparable difficulty; the two cases are never identical across conditions.

| Participant | Pair | Manual case | AI-assisted case | Order |
|---|---|---|---|---|
| P01 | 1 | P05F-A01 | P05F-A02 | Manual → AI |
| P02 | 1 | P05F-A02 | P05F-A01 | AI → Manual |
| P03 | 2 | P05F-A03 | P05F-B03 | Manual → AI |
| P04 | 2 | P05F-B03 | P05F-A03 | AI → Manual |
| P05 | 3 | P05F-B01 | P05F-E02 | Manual → AI |
| P06 | 3 | P05F-E02 | P05F-B01 | AI → Manual |
| P07 | 4 | P05F-B02 | P05F-C01 | Manual → AI |
| P08 | 4 | P05F-C01 | P05F-B02 | AI → Manual |
| P09 | 5 | P05F-C02 | P05F-D02 | Manual → AI |
| P10 | 5 | P05F-D02 | P05F-C02 | AI → Manual |
| P11 (optional) | 6 | P05F-D01 | P05F-E01 | Manual → AI |
| P12 (optional) | 6 | P05F-E01 | P05F-D01 | AI → Manual |

If fewer than 12 participants are available, report which cases were not used. Never reuse a participant's own case in the other condition.

## Condition A — Manual investigation

The participant may use the investigation workspace, evidence panels, historical intelligence, infrastructure relationships, and existing non-AI reporting/export functions. AI analysis, the contextual assistant, and AI report generation must be unavailable or clearly disabled. Do not degrade the evidence, search, or export functions.

## Condition B — AI-assisted investigation

The participant uses the same platform and evidence, with AI investigation analysis, the contextual assistant, and AI-assisted report generation. Do not add evidence or hints that were unavailable in Condition A.

## Observation and timing sheet

Record start/end with a single clock. Log:

- participant ID, pair, condition order, case ID;
- task start, submission, total seconds;
- completion state (`COMPLETE`, `TIMEOUT`, `ABANDONED`);
- whether a report was produced;
- blockers (UI error, missing control, provider failure);
- evaluator notes, without interpreting the participant's competence.

## Scoring

Two reviewers independently score each submission with `PEEP_05F_SCORING_RUBRIC.md`, using the frozen case reference answer and the participant's cited evidence. Reviewers must not see the other reviewer's scores first. Resolve differences over 15 points by discussion; record both original scores.

The AI system's own output is never the reference answer. Evidence references must resolve in the frozen package and support the associated claim.

## Data entry

Use `peep05f_participant_results_template.csv`. One row per participant-condition (two rows per participant). Use empty cells for missing observations; never impute zeros. Record the actual denominator in the analysis.

## Analysis

Run:

```bash
python scripts/eval/peep05f_analyze.py docs/peep/evaluation/peep05f_participant_results.csv
```

The script reports sample size, missing cells, paired per-participant differences, medians, and percentage time reduction using:

`(manual time − AI-assisted time) / manual time × 100`

It does not claim statistical significance. With a small convenience sample, report individual variation and label commercial conclusions as hypotheses.

## Withdrawal and retention

If a participant withdraws before analysis, remove their rows and note the withdrawal count. Do not retain names, employer details, customer data, credentials, or unrelated personal information. Store the anonymous CSV in the project evaluation folder only.

## Debrief

Explain that all cases are synthetic, that AI output was advisory, and that the study evaluates workflow usefulness rather than the participant's ability. Provide the project contact and withdrawal deadline.
