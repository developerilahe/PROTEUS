# PROTEUS Phase 4 Validation Dataset

This directory contains controlled test fixtures and the validation dataset schema for Phase 4 product validation.

## Directory Structure

```
tests/validation/
├── dataset.json              # Main validation dataset with labeled test cases
├── validation_dataset.schema.json  # JSON Schema for dataset validation
├── fixtures/
│   ├── domains/              # Placeholder for domain fixture data
│   ├── dns/
│   │   └── domains.json      # Controlled DNS fixture data (NOT live lookups)
│   └── html/                 # Controlled HTML fixtures for website inspection testing
│       ├── legitimate_brand.html      # Legitimate brand website without login
│       ├── legitimate_login.html      # Legitimate brand website with login form
│       ├── lookalike_login.html       # Lookalike domain with credential form (external destination)
│       └── homoglyph_login.html       # Homoglyph domain with credential form
```

## Dataset Format

Each test case in `dataset.json` includes:

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Unique test case ID (format: VAL-###) |
| `brand` | string | Protected brand/domain being impersonated |
| `domain` | string | Candidate domain under test |
| `category` | string | Test category (typo_lookalike, combosquatting, homoglyph_idn, etc.) |
| `ground_truth_label` | string | One of: legitimate, confirmed_malicious, suspicious_unconfirmed, inactive_unregistered, unknown_insufficient_evidence |
| `ground_truth_source` | string | Source of the ground truth label |
| `collection_timestamp` | string | ISO 8601 timestamp when ground truth was collected |
| `expected_behavior` | string | Expected system behavior for this test case |
| `actual_result` | string | Actual system result (filled in during validation) |
| `supporting_evidence` | array | Supporting evidence strings |
| `validation_status` | string | pending, passed, failed, or blocked |

## Ground Truth Labels

| Label | Description |
|-------|-------------|
| `legitimate` | Domain is legitimately owned by the brand or unrelated |
| `confirmed_malicious` | Domain confirmed as malicious/lookalike abuse |
| `suspicious_unconfirmed` | Domain appears suspicious but not confirmed |
| `inactive_unregistered` | Domain is inactive or unregistered |
| `unknown_insufficient_evidence` | Insufficient evidence to classify |

## Usage

1. Each workstream member selects relevant test cases from this dataset
2. Run the system against each test case domain
3. Record the `actual_result` and `supporting_evidence`
4. Update `validation_status` to `passed`, `failed`, or `blocked`
5. Do not modify ground truth labels - they are independently verified

## DNS Fixtures

The `fixtures/dns/domains.json` file contains controlled DNS responses for test domains. These are NOT live DNS lookups - they are seeded fixture data for reproducible testing.

## HTML Fixtures

The `fixtures/html/` directory contains controlled HTML pages for testing website inspection extraction (forms, redirects, brand mentions, etc.) without visiting live websites.
