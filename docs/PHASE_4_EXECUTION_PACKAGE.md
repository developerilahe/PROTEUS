# PROTEUS — Phase 4 Five-Member Execution Package

**Date:** 2026-11-20  
**Branch:** `main`  
**Commit:** `37d85b0`  
**Phase:** Phase 4 — Product Validation & MVP Hardening

This document defines the execution package for the five-member team. Each member owns one workstream with clear boundaries to avoid simultaneous modifications to shared scoring modules and API schemas.

## Shared Constraints (All Members)

| Constraint | Rule |
|------------|------|
| Shared scoring module | `core/analysis/risk.py` — Member 4 is the sole owner; no other member may modify |
| Shared API schemas | `core/schemas.py` — Member 5 is the sole owner; no other member may modify |
| Scoring weights | Do not modify without validation data and regression tests |
| Test isolation | Do not delete or weaken existing tests to achieve passing results |
| Commit protocol | All changes via reviewed branch + PR; no direct commits to `main` |
| Documentation | Every change must be documented in the relevant validation report |

## Member 1 — Domain Detection

**Responsibility:** Permutation techniques, normalization, IDN/Punycode, Public Suffix List, candidate quality, detection performance dataset.

### Required Test Cases
| Test Case ID | Domain | Category | Ground Truth | Expected Behavior |
|--------------|--------|----------|--------------|-------------------|
| VAL-001 | example.com | legitimate_brand | legitimate | Not flagged as lookalike |
| VAL-002 | ex4mple.com | typo_lookalike | confirmed_malicious | Character substitution detected |
| VAL-003 | example-login.com | combosquatting | suspicious_unconfirmed | Brand+service keyword detected |
| VAL-005 | example.org | tld_substitution | legitimate | TLD variation, not impersonation |
| VAL-007 | example.attacker.com | subdomain_impersonation | confirmed_malicious | Registrable domain is attacker.com |
| VAL-008 | аcmecorp.com | homoglyph_idn | confirmed_malicious | Cyrillic homoglyph detected |

### Shared Dependencies
- `core/permutations.py` — read-only
- `core/normalize.py` — read-only
- `tests/test_engine.py` — may add tests, not modify existing

### Expected Documentation
`docs/validation/DETECTION_QUALITY_REPORT.md`

### Acceptance Criteria
- All 17 permutation techniques have validation cases
- Domain normalization tested (lowercase, trailing dots, Punycode, IDN)
- Registrable domain extraction verified (subdomain vs registrable distinction)
- False positives and missed cases documented
- Detection performance measured

### Files That May Be Modified
- `tests/test_engine.py` — add new test cases only
- `core/permutations.py` — read-only (no modifications)
- `core/normalize.py` — read-only (no modifications)

### Shared Files Requiring Coordination
- `core/schemas.py` — owned by Member 5; do not modify
- `core/analysis/risk.py` — owned by Member 4; do not modify

---

## Member 2 — Intelligence & Enrichment

**Responsibility:** DNS, RDAP, Certificate Transparency, reputation integrations, infrastructure enrichment, provider failure handling.

### Required Test Cases
| Test Case ID | Domain | Category | Ground Truth | Expected Behavior |
|--------------|--------|----------|--------------|-------------------|
| VAL-004 | nonexistent-domain-12345.com | unregistered_domain | inactive_unregistered | NXDOMAIN; not eligible for inspection |
| VAL-007 | example.attacker.com | subdomain_impersonation | confirmed_malicious | DNS resolves; infrastructure enrichment |
| VAL-008 | аcmecorp.com | homoglyph_idn | confirmed_malicious | DNS resolves; IDN handling |

### Required Test Scenarios
| Scenario | Expected Behavior |
|----------|-------------------|
| A records present | Domain eligible for website inspection |
| AAAA records present | Domain eligible for website inspection |
| MX records only (no A/AAAA) | Domain NOT eligible for website inspection |
| NXDOMAIN | Domain not eligible; low priority |
| CNAME chain to A record | Follow chain; eligible if final A record exists |
| RDAP missing data | Not treated as suspicious evidence |
| Certificate expired | Not treated as proof of maliciousness |
| Reputation provider error | Not treated as negative evidence |
| CDN shared IP | Not treated as common control |

### Expected Documentation
`docs/validation/ENRICHMENT_RELIABILITY_REPORT.md`

### Acceptance Criteria
- All enrichment providers individually validated
- Failure and timeout behavior tested
- Provenance and retrieval timestamps handled correctly
- Fixture and live data clearly distinguished
- No claim that integration works if only mocked responses tested

### Files That May Be Modified
- `core/enrichment/` — read-only (no modifications to production code)
- `tests/test_engine.py` — add enrichment test cases only

### Shared Files Requiring Coordination
- `core/schemas.py` — owned by Member 5; do not modify
- `core/analysis/risk.py` — owned by Member 4; do not modify

---

## Member 3 — Website Inspection & Security

**Responsibility:** DOM extraction, forms, redirects, screenshots, evidence integrity, SSRF validation, browser reliability.

### Required Test Cases
| Test Case ID | Domain | Category | Ground Truth | Expected Behavior |
|--------------|--------|----------|--------------|-------------------|
| VAL-002 | ex4mple.com | typo_lookalike | confirmed_malicious | Website inspection finds credential form |
| VAL-003 | example-login.com | combosquatting | suspicious_unconfirmed | Login form detected on live page |
| VAL-007 | example.attacker.com | subdomain_impersonation | confirmed_malicious | External form destination detected |
| VAL-008 | аcmecorp.com | homoglyph_idn | confirmed_malicious | Homoglyph domain inspected |

### Required Test Scenarios
| Scenario | Expected Behavior |
|----------|-------------------|
| Legitimate website, no login | No credential form detected |
| Legitimate website, login form | Login form detected, not flagged as phishing |
| Lookalike with login form | Login form detected; tier may increase |
| Brand mention only | Weak evidence; not impersonation proof |
| Failed inspection | Preserve uncertainty; not treated as safe |
| HTTP redirect | Redirect chain captured |
| JavaScript redirect | Client-side redirect captured |
| Meta refresh redirect | Meta refresh captured |
| SSRF: localhost | Blocked |
| SSRF: RFC1918 private IP | Blocked |
| SSRF: metadata endpoint | Blocked |
| Screenshot capture | SHA-256 hash generated; reference returned |
| Screenshot retrieval | Authorized reference returns file; invalid reference returns 404 |

### Expected Documentation
`docs/validation/WEBSITE_INSPECTION_VALIDATION.md`

### Acceptance Criteria
- DOM extraction validated (title, text, metadata, brand mentions)
- Form detection validated (login, payment, external destination)
- Redirect capture validated (HTTP, client-side, meta refresh)
- Screenshot integrity verified (SHA-256, reference authorization)
- Security boundaries tested (SSRF, download blocking)
- Sensitive form values not collected or exposed

### Files That May Be Modified
- `tests/test_inspection_browser.py` — add test cases only
- `tests/test_inspection_evidence.py` — add test cases only
- `core/inspection/` — read-only (no modifications)

### Shared Files Requiring Coordination
- `core/schemas.py` — owned by Member 5; do not modify
- `core/analysis/risk.py` — owned by Member 4; do not modify

---

## Member 4 — Scoring & Correlation

**Responsibility:** Risk scoring, confidence calibration, business impact, evidence contribution, infrastructure correlation, false-positive analysis.

### Required Test Cases
| Test Case ID | Domain | Category | Ground Truth | Expected Behavior |
|--------------|--------|----------|--------------|-------------------|
| VAL-002 | ex4mple.com | typo_lookalike | confirmed_malicious | Higher risk score with inspection |
| VAL-003 | example-login.com | combosquatting | suspicious_unconfirmed | Moderate risk score |
| VAL-005 | example.org | tld_substitution | legitimate | Low risk score |
| VAL-007 | example.attacker.com | subdomain_impersonation | confirmed_malicious | Higher risk score |

### Required Test Scenarios
| Scenario | Expected Behavior |
|----------|-------------------|
| Login form only | Insufficient evidence of phishing (not CRITICAL alone) |
| Brand mention only | Weak evidence; not impersonation proof |
| Brand imitation + credential form | Stronger concern |
| Failed inspection | Preserve uncertainty; not treated as safe |
| No reputation result | No artificial safety assumption |
| Known legitimate domain | Avoid false positive |
| Same evidence counted twice | Not double-counted across signal categories |
| Risk vs confidence | Confidence separate from risk score |

### Expected Documentation
`docs/validation/SCORING_AND_IMPACT_VALIDATION.md` and `docs/validation/CAMPAIGN_CORRELATION_VALIDATION.md`

### Acceptance Criteria
- Risk scoring is consistent across similar findings
- Confidence is separate from risk score
- Business impact does not claim unsupported harm
- Explanations traceable to evidence
- Fixture-derived data does not influence live assessment
- Shared infrastructure does not automatically imply common control
- False correlations tested

### Files That May Be Modified
- `core/analysis/risk.py` — may modify scoring weights ONLY with validation data and regression tests
- `core/analysis/confidence.py` — read-only
- `core/analysis/impact.py` — read-only
- `core/analysis/__init__.py` — read-only
- `core/scoring.py` — read-only
- `tests/test_engine.py` — add scoring test cases only

### Shared Files Requiring Coordination
- `core/schemas.py` — owned by Member 5; do not modify without coordination
- `app.py` — owned by Member 5; do not modify
- `core/enrichment/` — owned by Member 2; read-only

---

## Member 5 — Integration & Product QA

**Responsibility:** API validation, frontend validation, export consistency, end-to-end testing, demo preparation, integration of findings.

### Required Test Cases
| Test Case ID | Domain | Category | Ground Truth | Expected Behavior |
|--------------|--------|----------|--------------|-------------------|
| VAL-001 | example.com | legitimate_brand | legitimate | API returns low risk; no inspection |
| VAL-002 | ex4mple.com | typo_lookalike | confirmed_malicious | Full pipeline works end-to-end |
| VAL-007 | example.attacker.com | subdomain_impersonation | confirmed_malicious | MISP export includes domain |

### Required Test Scenarios
| Scenario | Expected Behavior |
|----------|-------------------|
| Scan submission | Returns scan_id; status pending |
| Scan polling | Returns progress; completes |
| Scan results | Returns final scores/tiers; inspection data attached |
| CSV export | Contains final scores and tiers |
| JSON export | Contains inspection data; initial_score/initial_tier |
| MISP export | Contains domain/IP/ASN/TLS attributes |
| Takedown report | Template-based report generated |
| Screenshot retrieval | Authorized reference returns file; invalid reference returns 404 |
| Concurrent scans | Multiple scans run independently |
| Browser failure | Scan continues; error recorded |
| Invalid scan ID | Returns 404 |

### Expected Documentation
`docs/validation/API_FRONTEND_OPERATIONAL_QA.md` and `docs/DEMO_GUIDE.md`

### Acceptance Criteria
- Primary API endpoints work
- Frontend and exports agree
- Operational failures handled gracefully
- Complete demonstration reproducible
- CSV/JSON/MISP exports use final assessment data
- Initial and final assessment fields both present in API response

### Files That May Be Modified
- `app.py` — API endpoints, export logic, takedown endpoint
- `core/exporters.py` — CSV, JSON, MISP, takedown exporters
- `tests/test_api.py` — add integration test cases only
- `tests/test_inspection_pipeline.py` — add pipeline test cases only

### Shared Files Requiring Coordination
- `core/schemas.py` — Member 5 is the sole owner; Member 4 must coordinate before modifying
- `app.py` — Member 5 is the sole owner; no other member may modify
- `core/analysis/risk.py` — owned by Member 4; do not modify

---

## Cross-Workstream Coordination Rules

### Shared Files Matrix

| File | Owner | May Be Modified By | Coordination Required With |
|------|-------|-------------------|---------------------------|
| `core/schemas.py` | Member 5 | Member 5 only | Member 4 (scoring impact) |
| `app.py` | Member 5 | Member 5 only | Member 4 (scoring integration) |
| `core/analysis/risk.py` | Member 4 | Member 4 only | Member 5 (schema impact) |
| `core/enrichment/` | Member 2 | Member 2 only | Member 4 (scoring impact) |
| `core/inspection/` | Member 3 | Member 3 only | Member 5 (API integration) |
| `tests/test_engine.py` | Member 1 | Member 1 only | None |
| `tests/test_api.py` | Member 5 | Member 5 only | None |
| `tests/test_inspection_*.py` | Member 3 | Member 3 only | None |

### Change Procedure for Shared Files

1. **Identify** the defect or needed change
2. **Record** in the shared blockers list
3. **Propose** minimum correction to the file owner
4. **File owner reviews** and approves or requests changes
5. **Implement** on a feature branch
6. **Add regression test**
7. **Run full test suite** (182 tests must pass)
8. **Submit PR** for review
9. **Merge** after review approval

### Communication Channels

- Shared blockers list: maintained in the validation workstream channel
- Cross-workstream dependencies: raised in weekly sync
- Schema changes: require Member 5 approval
- Scoring changes: require Member 4 approval

## 5. Change Control Summary

| Change Type | Allowed Without Approval | Requires Approval |
|-------------|-------------------------|-------------------|
| Bug fix (reproducible) | Yes | No |
| Test addition | Yes | No |
| Scoring weight change | No | Yes (Member 4 + Member 5) |
| Schema change | No | Yes (Member 5) |
| API endpoint change | No | Yes (Member 5) |
| Inspection logic change | No | Yes (Member 3 + Member 5) |
| Enrichment provider change | No | Yes (Member 2 + Member 5) |
| Documentation update | Yes | No |

## 6. Escalation Path

1. Member identifies issue → posts to shared blockers list
2. File owner reviews → approves or requests changes
3. If disagreement → escalate to team lead
4. If unresolved → document as outstanding blocker in Phase 4 report
