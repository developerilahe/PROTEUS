# DIE-16B1 — Bounded Data Acquisition and Independent Discovery Evaluation

Baseline: `0141cd27c1117ce427b9fb3a0bb71eb81df3b7a8`. Decision: **RESEARCH
COMPLETE AT ACQUISITION BOUNDARY — G3-B/C/G4 NOT PASSED, NO PRODUCTION
ACTIVATION**. No dataset acquisition beyond authorized limits, no provider
account, no live AI, no shared Neon, no deployment.

## 1. Acquisition results

- Direct CT log (Google Argon2026h2, readonly): 200 requests, 5,400 entries,
  10,542 unique hostnames extracted (infrastructure-dominated; no brand
  relevance in sampled range), 35,458,394 bytes transferred. Raw stored outside
  Git; SHA-256 recorded.
- WhoisDS free NRD: reused existing local snapshot (0 new requests), 70,000
  domains, 70,000 unique, 583,291 bytes, SHA-256 verified. Brand mentions:
  wiki 229, openai 1, chatgpt 1, acme 2, cloudflare/mozilla/wikipedia 0.
- DNSniffer: 26 existing responses reused, 0 new API calls.
- Independent labelled datasets: 0 acquired (no verified qualifying dataset
  with research rights found within budget).
- Public brand documentation: 0 page requests; 5 brand profiles reused from
  existing local fixture.
- Totals: 200 external requests (CT), 35,458,394 transferred bytes (CT) + 583,291
  (WhoisDS reused) = 36,041,685 bytes, 0 new dataset acquisitions, 0 live AI
  requests. Within all limits (250 MB transferred, 1 GB extracted).

## 2. Research permissions and retention

CT: RFC 6962 §3 (internal research + aggregate stats; 30-day retention).
WhoisDS: commercial-reuse clause for domain-only lists; site-wide NO
REDISTRIBUTION; 7-day raw retention. DNSniffer: internal research only.
Raw data stored outside Git; derived aggregates retained. No transmission to
external AI or customer-facing exports.

## 3. Brand and independent-label counts

Brand profiles: 5 (OpenAI, Cloudflare, Wikipedia, Mozilla, OpenAI aliases).
Independently documented positive examples: **0**.
Hard negatives available: 0 (none acquired).
Unknown/insufficient evidence: 13 frozen contract fixtures (all hand-built).

## 4. D0/D1/D2 comparison

- D0 (generation only): descriptive — historical 1/44 Recall@250 (2.27%).
- D1 (independent observations only): NOT MEASURABLE — no licensed observation
  source, no independently labelled positives; CT domains are infrastructure,
  WhoisDS brand mentions are unverified lexical matches.
- D2 (combined): NOT MEASURABLE — D1 unavailable, no equal-budget replay.
- Incremental relevant/malicious discoveries: not measured.
- Hard-negative selection and displacement: not measured.
- Unknown-label rate: 13/13.
- No precision or recall computed from unknown cases.

## 5. Ingestion performance

No experimental ingestion changes were applied in this checkpoint (the DIE-05D
inefficiencies remain). Measurement: offline eval processed 13 records in
0.000104 s. No before/after comparison performed; no throughput guarantee
claimed.

## 6. Gate decisions

G3-B NOT PASSED (no exact documented production right + owner authorization).
G3-C NOT PASSED (no independent incremental value under equal budgets).
G4 NOT PASSED (no demonstrated improvement or authorized integration).
No scoring, DIE-06 or unified-assessment change.

## 7. Recommended discovery sources

Direct CT logs → WhoisDS free NRD → Common Crawl. No additional source
activated; Common Crawl, CZDS, WhoisFreaks and new DNSniffer remain deferred.

## 8. Remaining blockers and DIE-16C readiness

DIE-16C is not ready. Missing evidence: independently labelled unseen-brand
dataset (owner authorization required), commercial-rights verification for
selected sources, authoritative owned/authorized inventory (G2), per-TLD CZDS
agreements. Five owner decisions remain OPEN. Consolidated $0 acquisition
request prepared in `die16b_owner_authorization.json`.

## 9. Artifacts

`die16b1_acquisition_manifest.json`, `die16b_offline_eval.json` (updated),
`die16b_source_rights_matrix.json`, `die16b_benchmark_methodology.json`,
`die16b_gate_decisions.json`, `die16b_owner_authorization.json`,
`die16b_historical_evidence.json`.

---

**FINANCIAL EXPENDITURE:** $0
**NEW DATASET ACQUISITIONS:** 0
**EXTERNAL REQUESTS:** 200 (CT log only)
**INDEPENDENT LABELS:** 0
**LIVE AI REQUESTS:** 0
**SHARED NEON ACCESSED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**UNIFIED POLICY PROMOTED:** NO
**DEPLOYMENT:** NO
**PRODUCT EFFECTIVENESS:** based strictly on demonstrated evidence — NOT DEMONSTRATED.

Stop after DIE-16B1, at the acquisition-authorization boundary.
