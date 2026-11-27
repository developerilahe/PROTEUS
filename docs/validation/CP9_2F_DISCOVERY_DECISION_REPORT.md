# CP9.2F — Discovery Decision and Ownership Safety Report

**Checkpoint:** CP9.2F — Discovery Provider Selection, Brand Ownership Safety, and Production Integration Decision
**Decision:** **PASS WITH LIMITATIONS** — the capability audit, ownership-safety implementation, zone-file experiment, cost model and concrete recommendation are complete; licensed discovery access and independent incremental coverage remain unresolved.

## 1. Repository baseline

Initial SHA `82010792e90fa87494f93e16aae3f131e5198e38`; clean tree, remote synchronized 0/0. No production file changed (`core/`, `app.py`, `frontend/src/`, `migrations/`). All code and results are under `tests/cp92f/` plus three documents.

## 2. Source capability audit

Discovery-capable (A) sources identified but **not integrated**: crt.sh `%brand%` (no account, licence UNKNOWN), ICANN CZDS zone files (gTLD only, per-TLD agreement), SSLMate Firehose (USD 1,000/month), SecurityTrails DSL keyword (USD 500/month), Farsight DNSDB Flex (price UNKNOWN, integration restricted), WhoisXMLAPI Brand Alert/NRD (MSA required, AI/ML prohibited).

Enrichment-only (B): SSLMate CT Search exact-domain endpoint — confirmed by official docs; the CP9.2E live query required `domain=example.com` and could not search arbitrary misspellings. Cert Spotter monitors known watchlist domains. CIRCL passive DNS requires exact FQDN/IP and partner access. Research datasets are ground truth only.

Full matrix, URLs, evidence dates and tested flags: `docs/research/CP9_2F_DISCOVERY_PROVIDER_SELECTION.md` and `tests/cp92f/capability.py`.

## 3. Ownership-safety implementation

`tests/cp92f/ownership.py` defines five ownership states, verified/unverified evidence types, 365-day staleness and reserved-name handling. `association.py` separates lexical association, ownership state, source observation, investigation eligibility and threat assessment. `zonefile.py` provides bounded synthetic zone ingestion. No production code was touched.

## 4–5. CP9.2E regression reproduction and before/after safety

Using nine explicit fixtures and the six CP9.2E live domain strings (without rewriting CP9.2E results):

| Measurement | Before (CP9.2E lexical only) | After (CP9.2F ownership-aware) |
|---|---:|---:|
| Strong lexical associations (general fixtures) | 6 | 6 (unchanged lexical layer) |
| Investigation-eligible | 6 | 1 |
| Unjustified automatic triggers removed | — | 5 |
| Reserved live names (`example.*`) eligible | 6 | 0 |
| Conflict flagged | 0 | 1 |
| Threat points from association/ownership | 0 | 0 |

Verified-owned and verified-authorized domains with STRONG lexical matches are not eligible. Unknown ownership is retained as an unverified candidate. Verified-not-owned with STRONG match is eligible for investigation only. Conflicts are flagged. One unknown-ownership candidate with independent behavior/abuse evidence remained eligible, confirming no false suppression.

## 6. Zone-file experiment

Synthetic zone fixture: 8 input lines; 4 accepted registrable domains (`acmecorp-login.com`, `acmecorp-secure.com`, `example.com`, `unrelated-domain.com`); rejected duplicate, invalid domain and owned registrable; 1 investigation-eligible (`acmecorp-login.com`, verified not owned + STRONG); 0 automatic threat points. This validates bounded parsing, normalization, provenance and ownership gating only. No CZDS file was downloaded; no real-world coverage is claimed.

## 7. Incremental discovery evidence

**REAL INCREMENTAL DISCOVERY COVERAGE — NOT MEASURABLE.** No approved independent passive observation set exists for the historical positives; synthesizing one from labels would be leakage. No discovery-capable provider was queried in CP9.2F.

## 8. Eight-request budget

Hybrid scheduling with 20 synthetic discovered candidates preserved the unchanged production `VerificationScheduler(max_requests=8)`: 8 requests, 8 selected, budget exhaustion recorded for the remainder. No live verification was performed.

## 9. Cost model

Assumptions: 5 protected brands per organization, weekly scans (4.3/month), one full-domain CT query per brand per scan, 30-day month.

| Scale | Organizations / brands | CT queries/month | Avg CT queries/hour | Verification requests/month | Provider fee |
|---|---:|---:|---:|---:|---|
| Small pilot | 5 / 25 | 107.5 | 0.15 | 860 | USD 0 (free tier, evaluation only) |
| Early MVP | 25 / 125 | 537.5 | 0.75 | 4,300 | USD 0 free average; paid tiers USD 50–500 if needed |
| Growing MVP | 100 / 500 | 2,150 | 2.99 | 17,200 | USD 0 free average; throttle/burst review required |

Average hourly rate does not prove burst compliance. Published alternatives: SSLMate Firehose USD 1,000/month; SecurityTrails Professional USD 500/month / Business USD 1,500/month; WhoisXMLAPI DRS from USD 129/month with 10 credits/request (300 with typos); ICANN CZDS no fee but agreement/processing cost UNKNOWN; Farsight DNSDB and CIRCL prices UNKNOWN. Storage/processing cost and maintenance effort are UNKNOWN — not invented.

## 10. Provider recommendation

**Option 2 — permutations + SSLMate CT enrichment for known candidates** is the MVP recommendation. It is the only currently approved provider path, adds evidence quality rather than unsupported discovery claims, and preserves the eight-request budget and evidence-first scoring. crt.sh `%BRAND%` is recommended only as a licence-gated discovery PoC. Firehose and SecurityTrails are future paid candidates after owner approval. WhoisXMLAPI, DNSDB and CIRCL are not recommended now.

## 11. Production readiness gaps

- No licensed unknown-domain discovery source approved or integrated.
- No independent incremental coverage evidence.
- No owner-provided verified domain inventory; lexical association alone is unsafe.
- crt.sh licence/rate terms UNKNOWN; CZDS per-TLD agreements and retention policy unresolved.
- Free evaluation tier not assumed suitable for production.

## 12–13. Tests and CI

- CP9.2F framework tests: **20 passed** (ownership transitions, verified/non-evidence, conflicts, staleness, reserved names, authorized/sibling domains, lexical separation, eligibility matrix, no escalation, CP9.2E regression, false-suppression control, provider failure, zone parsing/limits/IDNA/provenance, offline guard, leakage prevention, 8-request budget, determinism, capability matrix, cost model, no production changes).
- Targeted CP9.1/9.2A–F: **127 passed**.
- Full backend suite: **783 passed, 418 skipped, 8 subtests passed** (baseline 763; +20 CP9.2F).
- No prior test weakened; no frontend contract changed. CI status on the final SHA is recorded in the final response.

## 14. Recommended next checkpoint

CP9.2G — owner-approved enrichment-only integration plus a licensed discovery PoC, gated on an authoritative ownership inventory and an independent unseen-brand dataset. No CP10–CP14 work is started.

## 15. Owner approval requirements

Explicit sign-off required for: provider account creation/trial/purchase; licence and commercial-use verification for crt.sh or SecurityTrails; CZDS per-TLD agreements and retention policy; ownership/authorized-domain inventory; security review; cost approval; rollback plan. CP9.2F completion is **not** production authorization.

## 16. Final decision

**PASS WITH LIMITATIONS.** The ownership weakness demonstrated in CP9.2E is fixed experimentally with zero unjustified investigation triggers and zero threat points; a concrete enrichment-first MVP path is recommended. Discovery expansion remains blocked on licences, owner actions and independent evidence.
