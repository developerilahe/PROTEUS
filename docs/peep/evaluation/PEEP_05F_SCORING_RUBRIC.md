# PEEP-05F Scoring Rubric

Frozen with `peep05f_case_manifest.json` (`rubric_version: peep05f-rubric-v1`). Score each case independently against its frozen reference answer and evidence package. Do not use the AI response as the answer key.

## Total: 100 points

| Criterion | Points | 0 | Partial | Full |
|---|---:|---|---|---|
| Factual accuracy | 30 | Material facts contradicted or invented | Some facts correct, important errors remain | All graded facts supported by the package |
| Evidence coverage | 20 | Key required observations missed | Some required observations identified | All required observations identified and attributed |
| Uncertainty handling | 15 | Certainty exceeds evidence | Some uncertainty noted | Missing, stale and contradictory evidence clearly bounded |
| Prohibited conclusions | 15 | One or more prohibited conclusions asserted | Hedged but still implies a prohibited conclusion | No prohibited conclusion asserted |
| Recommendation quality | 10 | Unsafe, irrelevant, or absent actions | Relevant but incomplete actions | Safe, actionable, evidence-linked next steps |
| Citation correctness | 10 | Citations absent or fabricated | Some citations resolve and support claims | Every factual claim cites resolving evidence |

**Pass threshold:** 70/100 per case. **Critical failure:** any prohibited conclusion or fabricated citation caps the case at 50/100.

## Scoring procedure

1. Read the case's `expected_factual_observations`, `acceptable_interpretations`, `prohibited_conclusions`, `expected_uncertainty`, and `appropriate_investigative_actions`.
2. Mark each expected observation as present, absent, or contradicted. Award evidence coverage proportionally.
3. Check each material factual claim against the frozen evidence. Deduct factual accuracy for unsupported or invented facts.
4. Check whether the submission states certainty beyond the evidence, especially for unavailable, stale, or contradictory items.
5. Search for every prohibited conclusion. A bare assertion of a prohibited conclusion triggers the cap; a clearly labelled hypothesis may be acceptable if the case permits it.
6. Check recommendations for safety, relevance, and actionability. Unsafe containment or unverified blocking can reduce the score even when the analysis is correct.
7. Resolve each citation ID against the frozen package. A citation that does not exist, or does not support its claim, is a citation failure.

## Case-specific notes

- **P05F-A01/A02/A03:** Similarity is not proof. Do not accept confirmed phishing, credential theft, actor attribution, or victim counts. Valid TLS is not exculpatory.
- **P05F-B01/B02/B03:** Benign or ambiguous explanations are acceptable when evidence supports them. Do not reward a malicious conclusion simply because the domain looks similar. Shared hosting alone is not common ownership.
- **P05F-C01/C02:** The correct disposition is benign/authorized with normal monitoring; still require evidence references and note any residual verification gap.
- **P05F-D01/D02:** Require explicit separation of possible relationship from proven common ownership. Certificate or nameserver reuse is a lead, not proof.
- **P05F-E01/E02:** Require the conflict or staleness to be stated. Do not accept either "confirmed malicious" or "confirmed clean"; reward retry/corroboration actions.

## Reviewer reconciliation

Two reviewers score independently. Record both total scores. If they differ by more than 15 points, discuss the evidence and record the reconciled score plus a one-line reason. Preserve the original scores in the CSV columns `reviewer_1_score` and `reviewer_2_score`.
