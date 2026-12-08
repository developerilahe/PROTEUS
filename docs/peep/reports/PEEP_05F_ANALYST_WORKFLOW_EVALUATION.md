# PEEP-05F — Analyst Workflow Evaluation

## Objective

Determine whether the existing PROTEUS AI capabilities improve investigation efficiency, evidence comprehension, reporting quality and analyst decision-making. The evaluation uses the real application, persisted intelligence, evidence presentation and reporting pipeline. It does not add capabilities or change detection scores.

## Evaluation status

**Protocol:** READY
**Corpus:** FROZEN — 12 synthetic cases
**Automated workflow:** PASS — 12/12
**Human participants:** PENDING HUMAN PARTICIPATION
**Measured productivity:** PENDING
**Measured report-preparation improvement:** PENDING

No participant timings, ratings, interview statements or satisfaction scores are reported because no participants were available during this checkpoint. The package is executable by the project team.

## Four workflows

### Workflow A — Suspicious domain investigation

The analyst receives a potentially impersonating domain and must explain why it was flagged, identify the strongest indicators, separate observations from interpretations, state missing evidence and recommend next steps.

Cases: `P05F-A01`, `P05F-A02`, `P05F-A03`.

### Workflow B — Ambiguous or benign lookalike

The analyst investigates a similar-looking domain with incomplete or contradictory evidence, avoids premature maliciousness, interprets legitimate infrastructure and valid TLS correctly, identifies alternatives and decides whether further investigation is justified.

Cases: `P05F-B01`, `P05F-B02`, `P05F-B03`, plus benign controls `P05F-C01`, `P05F-C02`.

### Workflow C — Related infrastructure and historical intelligence

The analyst examines multiple related entities, distinguishes meaningful relationships from coincidental hosting, identifies historical changes, explains the relationship from evidence and avoids unsupported common-ownership or campaign attribution.

Cases: `P05F-D01`, `P05F-D02`.

### Workflow D — Incident reporting

The analyst prepares a management summary and a technical report, communicates risk and uncertainty, references supporting evidence, recommends actions and produces executive/detailed reports.

Cases: all 12; reporting is scored separately for the subset completed by each participant.

## Comparison conditions

**Condition A — Manual investigation.** Existing investigation workspace, evidence panels, historical intelligence, infrastructure relationships, and non-AI reporting/export. AI analysis, contextual assistant and AI report generation are unavailable.

**Condition B — AI-assisted investigation.** Same platform and evidence, with AI investigation analysis, contextual assistant and AI-assisted report generation.

The manual condition is not artificially weakened. Both conditions use the same frozen evidence and the same reporting requirement. Each participant completes a matched pair of different cases; condition order is counterbalanced. No participant sees the same case in both conditions.

## Metrics and measurement

| Metric | Measurement |
|---|---|
| Investigation completion time | Task start to submission, seconds |
| Evidence comprehension | Rubric correctness against frozen reference |
| Factual accuracy | Supported factual claims / evaluated factual claims |
| Unsupported claims | Count and severity of prohibited/unsupported conclusions |
| Evidence coverage | Required observations correctly identified |
| Citation correctness | References exist and support the associated claim |
| Uncertainty handling | Correct treatment of missing, stale and contradictory evidence |
| Recommendation quality | Relevance, safety, actionability |
| Report preparation time | Time to an acceptable report |
| Report completeness | Required sections and findings present |
| Analyst corrections | Count and severity of reviewer corrections |
| Usability | Five-point questionnaire |
| Perceived usefulness | Five-point questionnaire |
| Confidence calibration | Stated confidence versus rubric correctness |
| Failure/timeout/abandonment | Recorded, never excluded |

Automated engineering metrics are kept separate from human performance metrics.

## Automated workflow evidence

The frozen corpus was loaded through the real `build_package` and `validate_report_narrative` paths with a deterministic controlled narrative. Results:

- 12/12 cases loaded and passed validation.
- 60 evidence items processed; unavailable and contradictory states remained visible.
- 54 citations checked; 0 unresolved citations.
- No authoritative score was modified.
- No live provider call was made.
- Per-case latency is recorded in `peep05f_workflow_results.json`; it is package-building/validation latency, not analyst task time.

This validates workflow correctness and evidence integrity. It does **not** demonstrate model accuracy or that an analyst becomes faster.

## Human analysis plan

For completed evaluations, the analysis script reports:

- manual and AI-assisted median investigation time;
- manual and AI-assisted median report-preparation time;
- participant-level paired differences and individual spread;
- factual accuracy, evidence coverage, prohibited-conclusion and citation scores;
- usability and perceived-usefulness medians;
- missing observations and denominators.

Percentage time reduction is exactly:

`(manual time − AI-assisted time) / manual time × 100`

The script does not compute or claim statistical significance. With 5–10 convenience participants, results describe this sample only. Individual variation must be reported alongside medians.

## Historical live PEEP-05-DEMO outputs

Historical live outputs may be discussed qualitatively where their evidence and scope match a frozen case, but they are not treated as newly generated output and are not used to populate human metrics. No historical output is relabelled as controlled evaluation evidence.

## Known workflow limitations

1. Human effectiveness is unmeasured; the automated result is a readiness check.
2. The browser benchmark lacks a driveable report-draft control; report correctness is verified at API/persistence level.
3. Synthetic cases cannot establish real-world prevalence, attacker behaviour or commercial willingness to pay.
4. A small convenience sample cannot support generalisable productivity claims.
5. The AI output remains advisory; authoritative detection scores are unchanged by design.
