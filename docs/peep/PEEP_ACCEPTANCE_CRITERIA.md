# PEEP Acceptance Criteria

## PEEP-02-HCD4 checkpoint disposition

Coverage and evidence implementation demonstrated against the frozen 30 profiles;
E0–E8 uses global K=8/25/50/100/250 plus separate per-brand budgets.
Physical expiry/tombstones, passive mail states, tenant authorization, CSRF and
committed rate limits remain required. Final-code browser and exact-SHA CI
evidence live in `manifests/peep02_hcd4_acceptance.json` and the delivery receipt.
Overall effectiveness remains **PARTIAL**: no independent threat truth or human
decisions; exact HCD2 identity comparison NOT COMPUTABLE. No gate promotion.

## Provisional initial effectiveness targets (proposed, not achieved)

- Known-domain precision: at least 90%.
- Known-domain recall: at least 70%.
- False-positive rate: at most 5%, with stricter prevalence-adjusted limits for actionable alerts.
- Brand identification accuracy: at least 80%.
- Independent discovery: statistically supported incremental recall under identical investigation budgets.
- AI factual consistency: at least 95%.
- Fabricated AI citations: zero observed.
- Unauthorized data disclosure: zero observed.

These are proposed owner-review criteria, not achieved results or industry standards.

## Requirements

- Minimum classification coverage and acceptable abstention defined.
- Confidence interval requirements.
- Sample-size adequacy.
- Group-aware statistical analysis.
- Realistic prevalence-adjusted precision.
- Analyst workload.
- Discovery latency.
- Per-brand and per-campaign results.

## Separation of concerns

- Investigation priority, threat assessment, relevance, confidence and maliciousness classification must remain distinct.
- No arbitrary conversion of nonzero priority into confirmed phishing.
- Do not tune production scoring during PEEP.

## Current status

No targets achieved. All capabilities remain at controlled-validated or partially-validated status. G3-B/C/G4 remain NOT PASSED. DIE-06 promotion DEFERRED. Unified assessment SHADOW/UNCALIBRATED. Product effectiveness NOT DEMONSTRATED.
