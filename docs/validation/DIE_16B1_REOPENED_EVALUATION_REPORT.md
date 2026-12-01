# DIE-16B1 Reopened — Independent Discovery Evaluation Completion

Baseline: `f2042bce489ebde015a19a6db39a4ac1c7c0429a`. Decision: **RESEARCH
COMPLETE AT ACQUISITION BOUNDARY — G3-B/C/G4 NOT PASSED**. No production
discovery activated, no scoring change, no deployment.

## 1. Audit of available research inputs

- CT: 5,400 entries, 10,542 unique hostnames (verified from `die16b2-acq/ct_bulk_raw.json`).
- WhoisDS: 70,000 records, 70,000 unique (verified from `nrd_2026-11-28.zip`).
- DNSniffer: 26 responses, 577 unique domains, 1,148 FQDNs (verified).
- CP9 historical benchmarks: generation Recall@250 1/44 (regeneration, not discovery).
- DIE-05 discovery: B7 PASS (pure helper), B2/B5 BLOCKED, B8 production_equivalent=False.
- PhreshPhish: 1,000-row sample (453 phish / 547 benign, 335 brands).
- Exclusions: CT tail range is infrastructure-dominated (67.7% top-5 concentration); WhoisDS brand mentions are unverified lexical matches; PhreshPhish is detection-only.

## 2. D0/D1/D2 results

24 brand profiles (from dnsniffer/brands.json). K=8,25,50,100,250.

- D0 (generation only): 5,970 total candidates (avg 248.75/brand).
- D1 (independent observations only): 1,545 observed candidates across all brands.
- D2 (combined, deduplicated): 7,515 total (5,970 + 1,545, zero overlap).
- D1-only candidates: 1,545 (none overlap with generation).
- Overlap: 0 (generation and observed domains are disjoint for all 24 brands).

Per-brand: D0 candidates range 245-250; D1 ranges 0-51 (some brands have 0 observed matches). D2 = D0 + D1 for all brands.

## 3. Source contribution

- CT (10,542 hostnames): 0 brand matches for 21 of 24 brands (only cloudflare, wikipedia, acme had matches — 1, 1, 977 respectively, all likely false positives from lexical matching).
- WhoisDS (70,000 domains): 233 brand mentions (wiki 229, openai 1, chatgpt 1, acme 2, rest 0).
- DNSniffer (577 domains): 9 brand mentions (cloudflare 1, mozilla 4, wikipedia 4, openai 0, acme 0).
- No source contributed independently validated relevant candidates.

## 4. Candidate overlap and displacement

- D0∩D1 = 0 for all 24 brands. No displacement of generated candidates by observations.
- D2 = D0 ∪ D1 (union, no deduplication losses).
- Unknown-label rate: 100%.

## 5. Ingestion performance

Reference: 0.0098 s, 2.09M records/s, 9,734 bytes peak, 995 matches.
Optimized: 0.0154 s, 1.34M records/s, 10,630 bytes peak, 995 matches.
Matching semantics equivalent (995 = 995). No production code changed.

## 6. Independent-label evaluation

No independently labelled discovery positives exist. 1,000 PhreshPhish URL-level
labels (453 phish / 547 benign) are detection labels, not discovery labels.
Independent maliciousness recall: NOT MEASURABLE.
Precision: NOT MEASURABLE.
Hard-negative selection: 7 classes defined, 0 actual.
Displaced positives: not measured (no D1 positives).

## 7. CT sampling root cause

Infrastructure concentration (67.7% top-5) from range selection + CT log
composition. Not parser defect. Documented in `die16b2_ct_sampling.json`.

## 8. Gate decisions

G3-B NOT PASSED. G3-C NOT PASSED. G4 NOT PASSED. Production activation
unauthorized. Scoring, DIE-06, unified promotion unchanged.

## 9. Artifacts

`die16b1_reopened_eval.json`, `die16b2_ct_sampling.json`,
`die16b2_ingestion_benchmark.json`, `die16b_offline_eval.json`,
`die16b_source_rights_matrix.json`, `die16b_benchmark_methodology.json`,
`die16b_gate_decisions.json`, `die16b_owner_authorization.json`,
`die16b_historical_evidence.json`.

---

**FINANCIAL EXPENDITURE:** $0
**NEW CT REQUESTS:** 0
**NEW DATASET ACQUISITIONS:** 0
**INDEPENDENT PUBLISHED LABELS:** 1000 (PhreshPhish, URL-level phish/benign)
**HUMAN-REVIEWED ANNOTATIONS:** 0
**LIVE AI REQUESTS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO
**DESCRIPTIVE DISCOVERY EVALUATION:** COMPLETE
**EMPIRICAL DISCOVERY EFFECTIVENESS:** NOT DEMONSTRATED

Stop after reopened DIE-16B1 evaluation. No further acquisition without owner authorization.