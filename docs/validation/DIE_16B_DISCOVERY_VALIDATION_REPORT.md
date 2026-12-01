# DIE-16B — Independent Discovery and Intelligence Validation

Baseline: `fa139297105970c6a40dfebfc16f8cea2fc12ebf`. Decision: **RESEARCH
COMPLETE AT ACQUISITION BOUNDARY — G3-B/C/G4 NOT PASSED**. No new dataset,
provider account, live intelligence request, shared Neon access, deployment or
major feature was added. No production discovery was promoted.

## 1. SHA reconciliation

DIE-16A regression executed at `167084f9`; final SHA `fa139297`. Intervening
commits (`5ac2128b`, `fa139297`) changed only
`die16a_regression_results.json` and `DIE_16A_ENGINEERING_CLOSURE_REPORT.md`
(documentation). No production code or test changed; no affected regression
re-run was required. Offline evaluation checks were re-run anyway: 30 passed in
an LF checkout (66.28 s); the primary checkout's single DIE-05D hash failure is
a pre-existing CRLF artifact issue, not a DIE-16B defect.

## 2. Consolidated previous discovery evidence

13 items reconciled in `die16b_historical_evidence.json`. Key findings:
- Generation Recall@250 **1/44 (2.27%)** is a *regeneration* metric, not
  independent discovery; strict production recall 0/22; final classified
  recall 0/44; maliciousness precision undefined (0 escalations).
- Independent labels: **0 completed**, 100 blinded rows unannotated.
- DNSniffer: 1,250 observed records → 1,248 canonical hostnames, **0 overlap**
  with 6,990 generated candidates; 113 = matcher relevance, not validated.
- WhoisDS: real 70,000-line 2026-11-28 NRD snapshot; 69,970 eligible,
  **0 M4-positive** brand matches.
- CT: one exact-domain SSLMate query (6 observations, all false brand
  association); exact lookup cannot discover misspellings.
- CZDS/Common Crawl qualified for internal research only; WhoisFreaks deferred
  (0 credits, 8 synthetic fixtures).
- WhoisJSON/IPinfo are **enrichment**, not discovery.
- Raw CP9.2A/2C CSVs, 26 DNSniffer responses, the WhoisDS ZIP and provider
  responses still exist locally outside Git with verified hashes; reuse is
  regression/research-only, not commercial redistribution.

Lexical matching results are explicitly **not** independently verified
malicious-domain detection.

## 3. Source qualification and rights

`die16b_source_rights_matrix.json` (6 sources, current authoritative URLs):
1. **Direct CT logs** — RFC 6962 §3 forbids retrieval/sharing conditions; free
   unauthenticated endpoints, global coverage, ≤4 h MMD; storage/derived/AI/
   display rights UNVERIFIED (protocol rule is not a copyright grant).
2. **WhoisDS free NRD** — explicit commercial-reuse clause, 70,000 names/file,
   1500+ TLDs; conflicts with site-wide NO REDISTRIBUTION; AI/derived/export
   rights UNVERIFIED; 7-day raw retention.
3. **Common Crawl** — free bulk, monthly, `url_host_registered_domain`; ToU
   grants only a limited license, third-party copyright duties, AI/ML indemnity
   (not a product/AI-training grant).
4. **ICANN CZDS** — gTLD only, per-TLD approval, daily zone, ≥3-month access;
   official T&C PDF unrenderable → UNVERIFIED.
5. **DNSniffer** — free bulk but weak/unfilled terms, scraping ban, UNVERIFIED.
6. **PhishTank** — reactive, not lookalike discovery; current terms delegate to
   an unretrievable Cisco EULA; no ground truth beyond optional `target`.

Public accessibility and API-key availability were **not** treated as permission.
No seventh source added; Rapid7 Sonar now requires commercial licensing.

**Top three for a next offline experiment:** direct CT logs → WhoisDS free NRD →
Common Crawl.

## 4. Benchmark and D0/D1/D2

Frozen methodology in `die16b_benchmark_methodology.json`: six label categories,
seven hard-negative classes, temporal/brand/group separation, D0/D1/D2 at
K=8/25/50/100/250, no label source used as discovery input.
**Actual completed label counts:** 0 for every category except UNKNOWN (13
frozen contract fixtures). No independent maliciousness labels exist.

`die16b_offline_eval.json`:
- **D0 (generation only):** descriptive only — historical 1/44 Recall@250.
- **D1 (independent observations only):** NOT MEASURABLE — no licensed source,
  B2 BLOCKED, fixtures are hand-built.
- **D2 (combined):** NOT MEASURABLE — D1 unavailable, no equal-budget replay.
- Incremental relevant/malicious discoveries: **not measured**.
- Hard-negative selection and displacement: **not measured**.
- Unlabelled rate: 13/13 contract fixtures.
- Processing: 13 records, 0.000104 s, no storage growth.

No precision or recall was computed from unknown cases.

## 5. Gate decisions

G3-B **NOT PASSED** (no exact documented right + owner authorization).
G3-C **NOT PASSED** (no independent incremental value under equal budgets).
G4 **NOT PASSED** (no demonstrated improvement or authorized integration).
Production activation remains unauthorized; scoring, DIE-06 and unified
promotion unchanged.

## 6. Owner decisions and acquisition request

All five decisions from `DIE_16B_HANDOFF.md` remain OPEN (accounts/purchases;
crt.sh rights; CZDS agreements; authoritative owned inventory; independent
unseen-brand dataset). One consolidated $0 request is prepared in
`die16b_owner_authorization.json`: exact sources/endpoints to be specified by
owner, zero requests/records/expenditure until approved, frozen manifest, raw
data never committed, retention policy to be approved.

## 7. Closure and DIE-16C readiness

DIE-16C is **not ready**; further progress requires owner authorization and
independent labels. No blocker was misclassified as an engineering defect.
Artifacts: `die16b_historical_evidence.json`, `die16b_source_rights_matrix.json`,
`die16b_benchmark_methodology.json`, `die16b_offline_eval.json`,
`die16b_gate_decisions.json`, `die16b_owner_authorization.json`.
