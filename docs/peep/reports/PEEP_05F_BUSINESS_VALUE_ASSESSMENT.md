# PEEP-05F — Business Value Assessment

## Purpose and evidence boundary

This assessment translates the evidence actually available at PEEP-05F into a realistic capstone view. It does not invent monetary savings, customer willingness to pay, enterprise ROI or productivity improvements. Human effectiveness is **PENDING**, so no commercial benefit is claimed as measured.

## 1. Technically demonstrated capabilities

| Capability | Evidence |
|---|---|
| Evidence-grounded investigation analysis | Controlled browser/API replay; evidence IDs come from server context; unsupported output rejected |
| AI-assisted executive/technical reporting | Report generation, validation, persistence and snapshot tests; report UI control remains unavailable in the browser benchmark |
| Contextual multi-turn assistant | Conversation persistence and controlled provider tests; prior turns are now transmitted as bounded untrusted history |
| Persistent reports and conversations | Existing persistence suites and the post-hardening report-refresh fix |
| Provider-independent architecture and BYOK | Existing provider registry and credential tests; BYOK behaviour preserved |
| Anonymous Kilo demonstration mode | Synthetic-only gate, bounded demo interaction policy, quota and pool accounting |
| Security and privacy controls | Redaction/minimisation, prompt-injection boundary, tenant isolation, quota enforcement, restricted-role database validation |

These are engineering capabilities. They show that the product can perform the workflow safely under controlled conditions; they do not prove analyst benefit.

## 2. Measured operational results

| Measurement | Actual result |
|---|---|
| Frozen evaluation corpus | 12 cases, 5 required categories |
| Automated workflow validation | 12/12 passed |
| Citation failures | 0 of 54 citations |
| Unavailable/contradictory evidence retained | 5 and 8 cases respectively |
| Authoritative detection score changes | 0 |
| Additional live inference requests | 0 |
| Additional provider spend | $0.00 |
| Human investigation-time reduction | PENDING |
| Human report-time reduction | PENDING |
| Human usability / perceived usefulness | PENDING |

The 0–12 automation results establish readiness and integrity, not commercial value.

## 3. Participant-reported usefulness

**PENDING HUMAN PARTICIPATION.** No participants were available. No ratings, interviews, satisfaction scores or willingness-to-use statements are reported.

The questionnaire is ready to measure ease of understanding, usefulness of AI explanations, trust in evidence references, usefulness of the contextual assistant, report quality, perceived time savings, willingness to use PROTEUS, missing functionality, concerns about incorrect AI conclusions and perceived SOC value.

## 4. Commercial hypotheses requiring validation

These are hypotheses, not findings:

- Faster triage of suspicious domains could reduce analyst time per alert.
- Evidence-grounded explanations could shorten onboarding for junior analysts.
- Draft reports could reduce documentation effort and improve consistency.
- BYOK could reduce procurement friction for organisations with existing model contracts.
- Consistent uncertainty labelling could reduce escalation of benign lookalikes.

None has a measured effect size. None supports a pricing, ROI or willingness-to-pay claim. A later study would need a larger sample, real workflow integration and cost data.

## 5. Highest-value product improvements identified by this checkpoint

These are improvements suggested by actual engineering and evaluation evidence, not speculative new AI features:

1. **Expose a driveable report-generation control in the investigation UI.** The browser benchmark still records `report_draft_ui` as UNAVAILABLE; report correctness is only verified through API/persistence. This is the clearest workflow gap.
2. **Make provenance and evidence state visible at the point of AI citation.** The corpus relies on observed/derived/contradictory/unavailable distinctions; analysts need those labels beside every AI statement.
3. **Keep the demo question surface deliberately bounded.** The synthetic-only interaction policy is a trust feature; user-facing suggested synthetic prompts would reduce accidental refusal and confusion.
4. **Continue the report-persistence hardening.** The post-commit RLS refresh defect shows that persistence paths need the same tenant-context discipline as read paths.
5. **Use the frozen corpus as a regression gate for prompt/model changes.** It makes evidence coverage and prohibited conclusions testable without live inference.

## 6. Provider flexibility (BYOK)

The architecture remains provider-independent and BYOK functionality is preserved. That is a technical and procurement option, not demonstrated commercial demand. No claim is made that organisations will pay for provider choice.

## 7. Bottom line

PROTEUS has demonstrated a credible, security-hardened AI-assisted investigation workflow and a ready-to-run human evaluation. The business case is **not yet measured**. The correct current position is:

- **Engineering:** PASS WITH LIMITATIONS.
- **Human operational effectiveness:** PENDING HUMAN PARTICIPATION.
- **Commercial value:** hypothesis only; no monetary or ROI claim.
