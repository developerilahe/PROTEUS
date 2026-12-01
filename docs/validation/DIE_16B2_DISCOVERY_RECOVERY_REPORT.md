# DIE-16B2 — Focused Benchmark Acquisition and Offline Evaluation

Baseline: `f2042bce489ebde015a19a6db39a4ac1c7c0429a`. Decision: **RESEARCH
COMPLETE AT ACQUISITION BOUNDARY — G3-B/C/G4 NOT PASSED**. No production
discovery activated, no scoring change, no deployment.

## 1. Dataset candidate outcomes

| Candidate | Outcome | Reason |
|---|---|---|
| Phishpedia | BLOCKED | Google Drive, auth-required; no metadata-only path within budget |
| PhishIntention | BLOCKED | Google Drive, auth-required |
| LegitPhish | BLOCKED | Sciencedirect 404; no direct download found |
| PhreshPhish | PARTIAL | Downloaded one 55MB test parquet (1,000 rows); 453 phish / 547 benign; 335 unique targets (brands). Full train (36GB) exceeds budget. CC BY 4.0, research use. |
| DNS Domain Intelligence (Zenodo) | BLOCKED | 15.8GB total; schema only (41KB) retrieved; exceeds 250MB transfer budget |
| PhishVN (Mendeley) | BLOCKED | No direct file URL without auth; data is 53,116 records, CC BY 4.0, open access but requires interactive download |

Actual acquired files: 1 (PhreshPhish test-000.parquet, 55,340,975 bytes).
Actual independent published labels: 1,000 (453 phish, 547 benign) from PhreshPhish.
Human-reviewed annotations: 0.
New dataset acquisitions (qualifying, rights-verified): 0 (PhreshPhish is detection-oriented, not a discovery source; its labels are not brand-impersonation labels).

## 2. Actual acquisition accounting

- External requests: 2 (CT bulk) + 1 (PhreshPhish parquet) = 3 this checkpoint; 202 cumulative CT.
- CT: 200 requests, 5,400 entries, 10,542 hostnames, 35,458,394 bytes (prior).
- WhoisDS: reused (0 new requests), 70,000 domains, 583,291 bytes.
- PhreshPhish: 1 file, 55,340,975 bytes, 1,000 rows.
- Total transferred this checkpoint: 55,340,975 bytes.
- Total cumulative transferred: 91,382,660 bytes (under 250 MB).
- Expenditure: $0. Live AI requests: 0.

## 3. CT sampling root cause

The 10,542 extracted hostnames are 67.7% concentrated in the top 5 registrable
domains (aws.dev, sfdc.net, a2z.eu, crm.dev, certsbridge.com). Root cause:
range selection (contiguous recent tail of a production CT log) plus CT log
composition (automated infrastructure certificate issuance dominates volume).
Not a parser defect, deduplication artifact or SAN extraction error. Issuer
distribution confirms DigiCert/Amazon dominance. A brand-targeted CT experiment
would require SAN keyword filtering or a monitoring API, which is not authorized
for production.

## 4. D0/D1/D2 descriptive results

- D0 (generation only): descriptive — historical 1/44 Recall@250 (2.27%).
- D1 (independent observations only): NOT MEASURABLE — no licensed observation
  source with independently labelled positives; CT hostnames are infrastructure,
  WhoisDS brand mentions are unverified lexical matches (229 "wiki" mentions
  are false positives).
- D2 (combined): NOT MEASURABLE — D1 unavailable.
- Candidate overlap: 0 (CT) vs generated; 0 (WhoisDS brand mentions) vs
  generated for the 5 tracked brands.
- Unknown-label rate: 100% (no independent labels on any acquired domain).

No precision, recall or malicious-positive displacement computed from unknowns.

## 5. Ingestion performance before/after

Experimental path (streaming normalization, indexed brand matching) vs reference
(linear scan) on 20,542 real permitted inputs (10,542 CT + 10,000 WhoisDS):
- Reference: 0.0098 s, 2.09M records/s, 9,734 bytes peak, 995 matches.
- Optimized: 0.0154 s, 1.34M records/s, 10,630 bytes peak, 995 matches.
- Matching semantics: equivalent (995 = 995).
- No production code changed; experimental only.

## 6. Gate decisions

G3-B NOT PASSED — no exact documented production right + owner authorization.
G3-C NOT PASSED — no independent incremental value under equal budgets.
G4 NOT PASSED — no demonstrated improvement or authorized integration.
Production activation unauthorized; scoring, DIE-06 and unified promotion unchanged.

## 7. DIE-16C detection benchmark handoff

PhreshPhish (1,000-row sample acquired) provides a usable known-domain detection
benchmark: 453 phish / 547 benign, 335 unique brand targets, with URL, label,
target, date and language. Available historical features: URL lexical only (no
visual/behavioral/infrastructure). Brand and temporal partitions possible from
the `date` field. Leakage risks: target field reveals brand; date allows
temporal split. Eligible metrics: precision/recall/F1 on phish-vs-benign.
Limitation: URL labels alone are insufficient to evaluate visual, behavioral or
infrastructure intelligence. Assessment thresholds unchanged; no live AI.

## 8. Artifacts

`die16b2_ct_sampling.json`, `die16b2_ingestion_benchmark.json`,
`die16b1_acquisition_manifest.json` (updated), `die16b_offline_eval.json`
(updated), `die16b_source_rights_matrix.json`, `die16b_benchmark_methodology.json`,
`die16b_gate_decisions.json`, `die16b_owner_authorization.json`,
`die16b_historical_evidence.json`.

---

**FINANCIAL EXPENDITURE:** $0
**NEW DATASET ACQUISITIONS:** 0 (PhreshPhish sample acquired but rights and
scope pending; not counted as qualifying)
**EXTERNAL REQUESTS:** 200 (CT log only)
**INDEPENDENT PUBLISHED LABELS:** 1000 (PhreshPhish, URL-level phish/benign)
**HUMAN-REVIEWED ANNOTATIONS:** 0
**LIVE AI REQUESTS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO
**PRODUCT EFFECTIVENESS:** based strictly on demonstrated evidence — NOT DEMONSTRATED.

Stop after DIE-16B2. No further acquisition without owner authorization.