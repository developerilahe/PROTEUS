# PROTEUS — Phase 4 Product Validation Plan

**Date:** 2026-11-20  
**Branch:** `main`  
**Commit:** `37d85b0`  
**Status:** Planning — no implementation started  
**Team size:** 5 members

## 1. Project Context

PROTEUS is a Lookalike Domain and Brand Abuse Detection System. Phase 3 (website inspection + evidence-aware risk reassessment) has been implemented, merged into `main`, and frozen. Phase 4 is a validation and stabilization phase — no new features, no architecture redesigns, no feature creep.

The goal is to prove that PROTEUS can reliably turn a potentially impersonating domain into an explainable, evidence-backed security finding.

## 2. Phase 4 Acceptance Criteria

Phase 4 is complete only when:

| Category | Criterion |
|----------|-----------|
| Detection | All implemented permutation techniques have validation cases; domain normalization and registrable-domain parsing tested; false positives and missed cases documented |
| Enrichment | Existing providers individually validated; failure/timeout behavior tested; provenance and observation timestamps handled correctly; fixture and live data clearly distinguished |
| Website inspection | DOM extraction validated; forms and redirects tested; screenshot integrity and retrieval tested; security boundaries tested; sensitive form values not collected or exposed |
| Assessment | Risk scoring consistent; confidence separate from risk; business impact does not claim unsupported harm; explanations traceable to evidence; fixture-derived data does not influence live assessment |
| Correlation | Relationship evidence explainable; shared infrastructure does not automatically imply common control; false correlations tested |
| Product | Primary API endpoints work; frontend and exports agree; operational failures handled; complete demonstration reproducible |
| Documentation | All required reports exist; test results reproducible; remaining limitations explicit; no unsupported accuracy claims |

## 3. Team Organization (5 Members)

| Member | Workstream | Primary Documentation |
|--------|-----------|----------------------|
| Member 1 | Domain Detection | `docs/validation/DETECTION_QUALITY_REPORT.md` |
| Member 2 | Intelligence & Enrichment | `docs/validation/ENRICHMENT_RELIABILITY_REPORT.md` |
| Member 3 | Website Inspection & Security | `docs/validation/WEBSITE_INSPECTION_VALIDATION.md` |
| Member 4 | Scoring & Correlation | `docs/validation/SCORING_AND_IMPACT_VALIDATION.md`, `docs/validation/CAMPAIGN_CORRELATION_VALIDATION.md` |
| Member 5 | Integration & Product QA | `docs/validation/API_FRONTEND_OPERATIONAL_QA.md`, `docs/DEMO_GUIDE.md` |

### Team Coordination Rules

- Assign one owner per workstream
- Agree on shared test data formats before parallel work
- Do not allow multiple members to independently modify shared schemas or scoring modules
- Report findings before making changes to shared components
- Integrate changes through reviewed branches and pull requests
- Every correction must have a reproducible test
- Keep a shared list of blockers and unresolved defects

## 4. Phase 4 Execution Order

### Step 1 — Audit (COMPLETE)

Initial audit complete. See `docs/PHASE_4_INITIAL_AUDIT.md`.

Baseline: 182 tests pass, 0 fail. Phase 3 merged into `main` at commit `37d85b0`.

### Step 2 — Validation Design (This Document)

Prepare test cases, ground truth, controlled fixtures, and acceptance criteria.

### Step 3 — Parallel Validation

Execute the five-member workstream allocation. Each member reports findings with evidence and reproduction steps.

### Step 4 — Defect Prioritization

Classify issues:

- **Critical:** Security vulnerability, incorrect evidence, data leakage, severe application failure
- **High:** Incorrect detection, materially misleading risk assessment, broken primary workflow
- **Medium:** Inconsistent results, partial functionality, degraded reliability
- **Low:** Minor UI, documentation, non-critical usability defects

Resolve critical and high-priority issues before demo preparation.

### Step 5 — Controlled Corrections

Implement only justified changes and add regression tests.

### Step 6 — Full Regression Testing

Run full test suite and all relevant integration tests.

### Step 7 — Product Evaluation

Calculate detection metrics using labeled dataset. Document limitations. Avoid unsupported claims.

### Step 8 — Demo Preparation

Create reproducible end-to-end scenario.

### Step 9 — Final Audit

Verify all deliverables and completion criteria.

## 4. Workstream 1 — Domain Detection Quality (Member 1)

### Objective

Validate accuracy, coverage, normalization, and reliability of the domain discovery engine.

### 4.1 Validate All Permutation Techniques

Inspect `core/permutations.py` and test every supported technique:

| Technique | Test Cases | Expected |
|-----------|-----------|----------|
| Character substitution | `ex4mple.com` (e→4) | Generated, flagged as substitution |
| Character omission | `exaple.com` (missing m) | Generated |
| Character insertion | `exxample.com` (extra x) | Generated |
| Character repetition | `exammple.com` (repeated m) | Generated |
| Character transposition | `examlepl.com` | Generated |
| Hyphenation | `example-corp.com` | Generated |
| Prefix addition | `secure-example.com` | Generated |
| Suffix addition | `example-login.com` | Generated |
| Combosquatting | `example-login.com`, `login-example.com` | Generated |
| TLD substitution | `example.org`, `example.net` | Generated |
| Homoglyph substitution | `аcmecorp.com` (Cyrillic а) | Generated, flagged as IDN |
| Subdomain impersonation | `login.example.com.evil.com` | Generated, registrable = evil.com |
| Brand abbreviations | `fb.com` for Facebook | Generated |
| Brand plus geography | `example-uk.com` | Generated |
| Brand plus service keywords | `example-support.com` | Generated |
| Combined techniques | `secure-login-example.com` | Generated |

### 4.2 Normalization and Parsing

| Test | Input | Expected |
|------|-------|----------|
| Lowercase | `EXAMPLE.COM` | `example.com` |
| Trailing dot | `example.com.` | `example.com` |
| Punycode conversion | `xn--acmecorp-1fg.com` | Unicode `аcmecorp.com` |
| Unicode normalization | `аcmecorp.com` | Normalized form |
| Invalid domain | `not a domain` | Rejected |
| Duplicate removal | `example.com`, `example.com` | One candidate |
| Registrable domain | `login.example.com` | `example.com` |
| Public Suffix List | `example.co.uk` | `example.co.uk` is registrable |
| Subdomain vs registrable | `login.example.com` vs `example.attacker.com` | First is subdomain of example.com; second is registrable attacker.com |

### 4.3 Candidate Generation Quality

- Count candidates per brand
- Measure duplicate rate
- Measure invalid candidate rate
- Measure coverage by technique
- Measure generation performance
- Check for common legitimate-domain collisions

### 4.4 Expected Output

Create `docs/validation/DETECTION_QUALITY_REPORT.md`.

**Do not add new permutation techniques** unless a documented validation gap demonstrates an existing requirement is unmet.

## 5. Workstream 2 — Intelligence and Enrichment Reliability (Member 2)

### Objective

Verify that all enrichment integrations return accurate, correctly interpreted, appropriately attributed information.

### 5.1 DNS

Test A records, AAAA records, MX records, NS records, CNAME records, missing records, NXDOMAIN, SERVFAIL, timeout, multiple records, expired domains, DNS resolution changes.

**Critical:** Verify MX-only resolution is NOT treated as website reachability. Check CNAME chains and final A/AAAA records affect website inspection eligibility correctly.

### 5.2 RDAP and Registration Data

Test creation date, updated date, expiration date, registrar, nameservers, redacted registrant info, missing registration data, provider errors.

**Verify:** Unavailable registration data is NOT treated as suspicious evidence.

### 5.3 Certificate Transparency

Validate certificate retrieval, SANs, wildcard certificates, duplicate certificates, expired certificates, multiple certificates, certificate/domain relationships.

**Do not interpret** certificate issuance as proof of maliciousness.

### 5.4 Reputation Integrations

Inspect VirusTotal and URLhaus implementations. Test positive results, no results, conflicting results, provider errors, rate limiting, invalid API keys, unavailable APIs, stale results.

Document provenance and retrieval time of each observation. Avoid counting correlated reputation providers as independent evidence.

### 5.5 Infrastructure Enrichment

Validate IP address, ASN, hosting provider, PTR records, nameservers, shared infrastructure. Explicitly test CDN and shared-hosting scenarios.

### 5.6 Expected Output

Create `docs/validation/ENRICHMENT_RELIABILITY_REPORT.md`. Distinguish live integration tests from fixture-based tests. Do not claim integration works if only mocked responses tested.

## 6. Workstream 3 — Website Inspection Accuracy and Security (Member 3)

### Objective

Verify Playwright inspection engine extracts accurate evidence, handles failures correctly, maintains security boundaries.

### 6.1 Controlled Inspection Test Environment

Create local test websites for:

1. Legitimate website without login form
2. Legitimate website with login form
3. Legitimate website with brand mentions
4. Lookalike website with brand imitation
5. Website with credential form
7. Website with payment fields
8. Website with external form destination
9. Website with HTTP redirect
10. Website with JavaScript redirect
11. Website with meta-refresh redirect
11. Website with multiple redirect hops
12. Website with no title/minimal body
13. Website that times out
14. Website returning HTTP error
15. Website with many images
16. Website with dynamically rendered content

Use deterministic local fixtures. Do not use real third-party login pages or submit forms.

### 6.2 DOM Evidence Validation

Verify page title, visible text, metadata, brand mentions, image URLs, logo candidates, form field classification, external form action detection, redirect observations, screenshot generation.

For each: source, timestamp, status, value, error info.

### 6.3 Evidence Integrity

Enforce:
- Brand mentions ≠ impersonation proof
- Logo candidates ≠ confirmed visual matches
- Login forms ≠ phishing proof
- Payment fields ≠ fraud proof
- HTTPS ≠ legitimacy proof
- Inspection failure ≠ safety evidence
- Fixture-derived values ≠ live observations
- Missing evidence ≠ negative finding

**Do not collect, persist, or export credentials, OTP values, payment card numbers.** Only retain presence and structural attributes needed for classification.

### 6.4 Screenshot Validation

Test creation, viewport, full-page, SHA-256 integrity, reference generation, reference authorization, retrieval, invalid reference, missing screenshot, path traversal protection.

Never expose arbitrary filesystem paths through API.

### 6.5 Security Validation

Test localhost, loopback, RFC1918 private IPv4, IPv6 loopback/link-local, cloud metadata (169.254.169.254), redirects to prohibited destinations, DNS resolution changes, unsupported schemes, malformed URLs, redirect loops, browser download attempts, unexpected ports.

**Document gaps** that cannot be eliminated in current deployment architecture. Application-level validation alone does not prevent DNS rebinding.

### 6.6 Expected Output

Create `docs/validation/WEBSITE_INSPECTION_VALIDATION.md`.

## 7. Workstream 4 — Risk Scoring, Confidence, Business Impact (Member 4)

### Objective

Determine whether system assessment is consistent with evidence and whether results are explainable.

### 7.1 Risk Scoring Validation

Create scenario matrix:

| Scenario | Expected Behavior |
|----------|-------------------|
| Typo domain, no DNS | Suspicious candidate, limited evidence |
| Typo domain, live DNS | Increased concern, not proof of abuse |
| Brand mention only | Weak evidence |
| Login form only | Insufficient evidence of phishing |
| Payment form only | Insufficient evidence of fraud |
| Brand imitation + credential form | Stronger concern |
| Brand imitation + credential form + suspicious infra | Potentially high risk |
| Failed inspection | Preserve uncertainty |
| No reputation result | No artificial safety assumption |
| Known legitimate brand domain | Avoid false positives |

### 7.2 Score Integrity

Inspect signal weights, category caps, similarity contributions, technique contributions, DNS/infrastructure signals, threat intel contributions, signal deduplication, correlated evidence, tier thresholds, initial/final scores.

**Ensure:** same underlying evidence not counted multiple times through different signal names.

### 7.3 Confidence Calibration

Confidence must reflect evidence quality/completeness, not risk score.

Test: successful inspection, partial inspection, failed inspection, missing enrichment, conflicting intelligence, multiple independent sources, fixture-only evidence.

### 7.4 Business Impact

Validate translation of technical observations into potential business impact. Test credential collection indicators, payment collection indicators, brand exposure, customer exposure, infrastructure relationships.

**Do not claim** confirmed financial loss, affected customers, successful credential theft without evidence.

### 7.5 Explanation Quality

Every high-priority finding should explain: why discovered, why prioritized, which evidence influenced assessment, which evidence missing, what remains uncertain, why confidence level assigned.

### 7.6 Expected Output

Create `docs/validation/SCORING_AND_IMPACT_VALIDATION.md`. Do not adjust scoring weights to make demonstration results look better.

## 8. Workstream 5 — Infrastructure and Campaign Correlation (Member 4)

### Objective

Validate PROTEUS identifies potentially related domains without overstating common ownership/malicious coordination.

### 8.1 Relationship Types

Test shared IP, shared nameserver, shared TLS certificate, shared registrar, shared hosting provider, redirect relationships, similar page content, shared infrastructure attributes.

### 8.2 False Relationship Scenarios

Test unrelated websites behind same CDN, multiple domains using same public DNS, shared cloud infrastructure, wildcard certificates, large hosting providers with unrelated customers, domains with historical infrastructure changes.

### 8.3 Evidence Representation

Every relationship must distinguish: directly observed, inferred, weak indicator, stronger indicator, unknown.

**Shared IP alone must not be presented as proof of common control.**

### 8.4 Expected Output

Create `docs/validation/CAMPAIGN_CORRELATION_VALIDATION.md`.

## 9. Workstream 6 — API, Frontend, Operational Reliability (Member 5)

### Objective

Verify application behaves consistently under realistic usage and failure conditions.

### 9.1 API Validation

Test all endpoints: scan submission, status, results, CSV export, JSON export, MISP export, takedown output, screenshot retrieval.

Verify: HTTP status codes, response schemas, missing/invalid params, error responses, serialization, scan ID isolation, screenshot authorization.

### 9.2 Pipeline Reliability

Test concurrent scans, multiple inspected candidates, DNS failures, RDAP failures, reputation timeouts, browser launch failure, browser crash, inspection timeout, scan failure during enrichment, partial results, server restart behavior.

Document in-memory scan job and screenshot-reference architecture limitations.

### 9.3 Frontend Consistency

Verify scan progress updates, failed scans show errors, findings display final scores, initial/final assessments distinguishable, confidence displayed correctly, evidence provenance visible, inspection status clear, screenshots load through authorized references, exports match dashboard, empty/partial results handled.

### 9.4 Export Validation

Compare dashboard output against CSV, JSON, MISP, takedown outputs. Check missing fields, inconsistent scores, incorrect tiers, serialization errors, misleading claims.

### 9.5 Expected Output

Create `docs/validation/API_FRONTEND_OPERATIONAL_QA.md`.

## 10. Workstream 7 — Detection Evaluation and Metrics (Member 5)

### Objective

Measure detection effectiveness using reproducible, independently labeled dataset.

### 10.1 Build Labeled Evaluation Dataset

Use balanced set: legitimate domains, confirmed malicious lookalike domains, suspicious but unconfirmed domains, inactive domains, unregistered candidates, brand-related legitimate domains, shared infrastructure domains.

For each: domain, protected brand, ground-truth category, source of ground truth, date collected, relevant evidence, independently verified status.

**Do not use system's risk score to assign ground-truth labels.**

### 10.2 Calculate Metrics

Where ground truth sufficient: true positives, false positives, true negatives, false negatives, precision, recall, F1 score. Also: detection rate by technique, candidate generation volume, false-positive rate by category, inspection success rate, enrichment success rate, average processing time, percentage of findings with traceable evidence.

Clearly state dataset size, composition, time period, limitations.

**Do not claim** small demonstration dataset establishes production-grade accuracy.

### 10.3 Threshold Evaluation

Evaluate whether current risk tiers provide useful prioritization. Identify low-risk cases incorrectly prioritized, high-risk cases missed, cases where evidence completeness changes result, cases where confidence misleading.

Recommend threshold adjustments only when supported by evaluation results.

### 10.4 Expected Output

Create `docs/validation/DETECTION_PERFORMANCE_EVALUATION.md`. Include dataset description, confusion matrix, calculated metrics, limitations, recommendations.

## 11. Workstream 8 — End-to-End Product Demonstration

### Objective

Prepare reproducible demonstration showing actual value of PROTEUS.

### 11.1 Demonstration Scenario

1. Enter protected brand/domain
2. Generate lookalike candidates
3. Select candidate
4. Verify existence
7. Retrieve DNS information
8. Retrieve registration/certificate info
9. Retrieve reputation info
10. Inspect accessible website
11. Extract DOM evidence
12. Calculate final risk and confidence
13. Show why finding prioritized
14. Display infrastructure relationships
15. Generate evidence-backed report
16. Export findings

### 11.2 Demonstration Quality

Explain: what discovered, why suspicious, what evidence supports conclusion, what evidence missing, confidence level, what analyst should investigate next.

**Avoid presenting high risk score as proof of maliciousness.**

### 11.3 Reproducibility

Prepare: stable demo dataset, controlled local fixtures, setup instructions, env config, expected output, screenshots, demo script, known limitations.

Create `docs/DEMO_GUIDE.md`.

## 12. Bug Fixing and Change Control

### Allowed Changes

- Reproducible bug fixes
- Incorrect API behavior corrections
- Incorrect evidence extraction corrections
- Security fixes
- Scoring corrections supported by validation
- False-positive reduction supported by evidence
- Export consistency fixes
- Frontend defects
- Performance corrections preserving behavior
- Regression tests

### Not Allowed Without Approval

- New major product capabilities
- New intelligence integrations
- AI/LLM investigation features
- Machine-learning classification
- Scheduled monitoring
- New dashboard modules
- Major architecture redesign
- Redis/Celery adoption
- New deployment infrastructure

### Change Procedure

1. Record defect
2. Provide reproduction case
3. Explain expected behavior
4. Explain actual behavior
5. Identify root cause
6. Propose minimum correction
7. Add regression test
8. Implement correction
9. Run relevant tests
10. Run full suite before closing issue

## 13. Documentation Structure

```
docs/
├── PHASE_4_INITIAL_AUDIT.md
├── PHASE_4_VALIDATION_PLAN.md
├── DEMO_GUIDE.md
└── validation/
    ├── DETECTION_QUALITY_REPORT.md
    ├── ENRICHMENT_RELIABILITY_REPORT.md
    ├── WEBSITE_INSPECTION_VALIDATION.md
    ├── SCORING_AND_IMPACT_VALIDATION.md
    ├── CAMPAIGN_CORRELATION_VALIDATION.md
    ├── API_FRONTEND_OPERATIONAL_QA.md
    └── DETECTION_PERFORMANCE_EVALUATION.md
```

Do not put sensitive API keys, credentials, or private URLs into documentation or committed fixtures.

## 14. Phase 4 Execution Order

1. **Audit** — Inspect repo, record baseline (COMPLETE — see `docs/PHASE_4_INITIAL_AUDIT.md`)
2. **Validation design** — Prepare test cases, ground truth, controlled fixtures, acceptance criteria (this document)
3. **Parallel validation** — Five-member workstream execution
4. **Defect prioritization** — Classify critical/high/medium/low
5. **Controlled corrections** — Implement justified changes, add regression tests
6. **Full regression testing** — Run full suite
7. **Product evaluation** — Calculate detection metrics
8. **Demo preparation** — Create reproducible scenario
9. **Final audit** — Verify all deliverables

## 15. Phase 4 Acceptance Criteria

| Category | Criterion |
|----------|-----------|
| Detection | All permutation techniques have validation cases; normalization and registrable-domain parsing tested; false positives/missed cases documented; detection performance measured |
| Enrichment | Providers individually validated; failure/timeout tested; provenance/timestamps handled; fixture/live clearly distinguished |
| Website inspection | DOM extraction validated; forms/redirects tested; screenshot integrity/retrieval tested; security boundaries tested; sensitive form values not exposed |
| Assessment | Risk scoring consistent; confidence separate from risk; business impact no unsupported harm; explanations traceable; fixture data not influencing live assessment |
| Correlation | Relationship evidence explainable; shared infrastructure ≠ common control; false correlations tested |
| Product | API endpoints work; frontend/exports agree; operational failures handled; reproducible demonstration |
| Documentation | All reports exist; test results reproducible; limitations explicit; no unsupported claims |

Final assessment levels: NOT READY / READY FOR CONTROLLED DEMONSTRATION / READY FOR MVP PILOT / (not) PRODUCTION-READY

## 16. Strict Instructions

1. Do not assume functionality exists because documentation claims it
2. Inspect actual source code and tests
3. Do not fabricate test results
4. Do not fabricate ground-truth labels
5. Do not modify scoring to improve appearance
6. Do not treat unknown observations as safe
7. Do not treat brand similarity as proof of abuse
8. Do not treat shared infrastructure as proof of common ownership
9. Do not expose credentials or sensitive form contents
10. Do not weaken security controls to make tests pass
11. Do not add unrelated features
12. Do not delete tests to hide failures
13. Do not make broad refactors without demonstrated need
14. Document every known limitation
15. Preserve Phase 3's frozen scope
16. Keep application reproducible and demonstrable

**Phase 4 is successful when the team can defend the accuracy and credibility of its findings — not merely demonstrate that the software runs.**

---

**Next step:** Begin Step 1 (Audit) — this document serves as the validation plan. Each member begins their workstream with the test cases and acceptance criteria defined above.