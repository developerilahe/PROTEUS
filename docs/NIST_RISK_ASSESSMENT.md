# Brand impersonation risk assessment

`assess_nist_risk` assesses one explicit scenario: a lookalike domain is used to impersonate the monitored brand and causes harm to the organization or its stakeholders during a caller-defined assessment window. The caller records that window and scenario assumptions alongside the result. The scale is a PROTEUS qualitative adaptation. It carries no NIST numeric score or certification.

## Relationship to existing scoring

- `core/scoring.py` builds the initial candidate score from technique, similarity, lures and infrastructure. `core/analysis/risk.py` adds registration, observed page indicators and threat intelligence under category caps and derives a severity tier.
- `core/analysis/confidence.py` uses evidence coverage and corroboration, with distinct handling for fixture, stale and unavailable evidence. `core/analysis/impact.py` maps signals, similarity and campaign context to modeled harm categories and remediation.
- The new function reads the existing `Finding` for the subject and lexical similarity. Existing scores, thresholds, impact estimates and signal labels have no bearing on the new rules. A score or a credential-form signal alone cannot establish phishing.

## Inputs and scale

| Dimension | Low | Moderate | High | Unknown |
|---|---|---|---|---|
| Likelihood of initiation or occurrence | Reviewed evidence supports benign use in the scenario | Reviewed evidence indicates suspicious activity | Reviewed evidence documents harmful activity | No reviewed activity evidence or conflicting evidence |
| Likelihood of harm if initiated | Limited exposure or effective safeguards | Plausible exposure with partial safeguards | An exposed workflow and weak safeguards make harm likely if initiated | Exposure or control effectiveness is unassessed |
| Potential organizational impact if harm occurs | Limited confusion or support burden | Material customer or operational disruption | Serious account takeover, fraud, data exposure or comparable harm | Consequences are unassessed |

Provide the second and third ratings as explicit `Judgment` values with rationales. Use the organization’s scope, exposed users or assets, and controls to justify them. Potential impact is conditional severity. Measured losses and incidents belong in separate evidence records.

Feed the module reviewed `Observation` values with stable source identifiers and brief supporting details. For example, independently verified collection of credentials can document harmful activity. An unverified imitation page asking for credentials can support suspicion. An ordinary login form, DNS resolution, shared infrastructure, provider silence, and name similarity alone are insufficient for a harmful classification. Exclude stale, failed, or out-of-scope observations. Mark synthetic data clearly and use it only in test contexts. Callers must establish source independence, subject match, freshness and classification. The module performs no provider requests and verifies no underlying claims.

## Combination and uncertainty

NIST SP 800-30 Rev. 1 Task 2-4 distinguishes initiation from the likelihood of adverse impact given initiation. Task 2-5 assesses impact magnitude, and Task 2-6 combines likelihood with impact to determine risk. PROTEUS uses the lower of the two known likelihood ratings as a conservative ordinal cap. It propagates unknowns instead of treating them as low. This table is a local triage policy. [NIST SP 800-30 Rev. 1, Tasks 2-4 through 2-6 and Appendices G through I](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf)

| Overall likelihood | Low impact | Moderate impact | High impact |
|---|---|---|---|
| Low | Low | Low | Moderate |
| Moderate | Low | Moderate | High |
| High | Moderate | High | High |

If either matrix input is unknown, risk is unknown and priority is `review`. Known low, moderate and high risk map to `monitor`, `investigate` and `urgent`. Confidence describes activity evidence only. It is low for missing or conflicting observations, moderate for uncorroborated observations, and high when at least two independently identified sources support the same category. Case and whitespace variations of one source count once. Ratings are ordinal judgments rather than calibrated probabilities. High evidence confidence does not resolve missing exposure or impact inputs.

## Future dashboard and API integration

Build an adapter at the assessment boundary that reviews subject-matched provenance, time and collection status before creating observations. Supply analyst or organization-approved exposure and impact judgments. Serialize the assessment under a versioned, optional field on a future API revision. Keep each rating, its rationale, reviewed observations and uncertainties visible in the dashboard alongside the existing score. Render unknown risk as awaiting review and retain the assessment window and source references in exports. Validate representative benign, unverified and corroborated cases before using the priority for policy decisions.
