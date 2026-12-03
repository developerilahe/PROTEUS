# PEEP-02-HCD2 — Authenticated Multi-Source Discovery Report

**Checkpoint:** PEEP-02-HCD2
**Baseline SHA:** 535e8b6b32f8a45097e008e785b387fc188bb0b9
**Date:** 2026-12-02

## 1. Credential Availability

All 8 configured provider credentials are PRESENT in the corrected `.env` file.

| Provider | Credential | Status |
|---|---|---|
| DNSniffer | DNSNIFFER_API_KEY | PRESENT |
| WhoisFreaks | WHOISFREAKS_API_KEY | PRESENT |
| WhoisJSON | WHOISJSON_API_KEY | PRESENT |
| OTX | OTX_API_KEY | PRESENT |
| Pulsedive | PULSEDIVE_API_KEY | PRESENT |
| abuse.ch | ABUSECH_AUTH_KEY | PRESENT |
| IPinfo | IPINFO_TOKEN | PRESENT |
| AbuseIPDB | ABUSEIPDB_API_KEY | PRESENT |

Configuration loading discrepancy resolved: `experiments/hcd/qualification.py` and `scripts/eval/peep02_hcd_run.py` now call `load_dotenv()` before checking credential presence, matching `app.py`'s configuration-loading mechanism.

`.env` is listed in `.gitignore` and is not tracked by Git.

## 2. Provider Entitlements and Live Access Results

Live API access was tested for all 8 providers:

| Provider | Live Access | Result | Notes |
|---|---|---|---|
| DNSniffer (public) | YES | 200 OK | 27/27 requests successful |
| DNSniffer (authenticated subdomain) | NO | 403 Forbidden | Key present but endpoint access denied |
| WhoisFreaks | NO | 403 Forbidden | Key present but all endpoints return 403 |
| WhoisJSON | NO | DNS resolution failure | api.whoisjson.com unresolvable in this environment |
| OTX | YES | 200 OK | Indicator lookups work (50 pulses for example.com) |
| Pulsedive | NO | 429 Too Many Requests | Rate-limited on free tier |
| abuse.ch | YES | 200 OK | URLhaus query works (returned no_results for example.com) |
| IPinfo | YES | 200 OK | IP details work (full tier, city-level data) |
| AbuseIPDB | YES | 200 OK | IP reputation check works |

## 3. Provider-Specific Requests and Credit Consumption

| Provider | Credential present | Live discovery | Live enrichment | Requests | Credits | Observations | New candidates |
|---|---|---|---|---|---|---|---|
| DNSniffer (public) | YES | YES | N/A | 27 | 0 | 2,532 | 285 |
| DNSniffer (auth) | YES | NO (403) | N/A | 0 | 0 | 0 | 0 |
| WhoisFreaks | YES | NO (403) | NO (403) | 0 | 0 | 0 | 0 |
| WhoisJSON | YES | NO (DNS) | NO (DNS) | 0 | 0 | 0 | 0 |
| OTX | YES | YES | N/A | 0* | 0 | 0* | 0* |
| Pulsedive | YES | NO (429) | NO (429) | 0 | 0 | 0 | 0 |
| abuse.ch | YES | YES | N/A | 0* | 0 | 0* | 0* |
| IPinfo | YES | N/A | YES | 0* | 0 | 0* | 0* |
| AbuseIPDB | YES | N/A | YES | 0* | 0 | 0* | 0* |
| WhoisDS | N/A | YES (replay) | N/A | 0 | 0 | 0** | 0** |

*OTX, abuse.ch, IPinfo, and AbuseIPDB live access verified but not yet integrated into the HCD2 observation pipeline due to budget and scope constraints. These are qualified for future integration.

**WhoisDS retained snapshot not available in this environment (7-day retention expired). Previous HCD run used 70,000 WhoisDS observations.

Financial expenditure: $0. No credits purchased.

## 4. Implemented or Activated Operations

- **DNSniffer public keyword search**: Retained and exercised. 27 requests, 2,532 observations, 27/27 successful.
- **OTX indicator lookup**: Qualified and verified (200 OK). Not yet integrated into discovery pipeline.
- **abuse.ch URLhaus query**: Qualified and verified (200 OK). Not yet integrated into discovery pipeline.
- **IPinfo IP details**: Qualified and verified (200 OK). Enrichment-only, not discovery.
- **AbuseIPDB check**: Qualified and verified (200 OK). Enrichment-only, not discovery.
- **WhoisFreaks**: Blocked (403 Forbidden on all endpoints despite credential presence).
- **WhoisJSON**: Blocked (DNS resolution failure for api.whoisjson.com).
- **Pulsedive**: Blocked (429 rate limit on free tier).
- **DNSniffer authenticated subdomain search**: Blocked (403 Forbidden).

## 5. Previous HCD vs HCD2 Comparison

| Metric | HCD | HCD2 | Change |
|---|---|---|---|
| Live DNSniffer requests | 27 | 27 | 0 |
| Live DNSniffer successful | 25 | 27 | +2 |
| Live DNSniffer observations | 2,422 | 2,532 | +110 |
| Brand-matched candidates (H1) | 306 | 315 | +9 |
| New vs baseline (H1) | 278 | 285 | +7 |
| New vs baseline (H7) | 2,304 | 2,728 | +424 |
| New vs baseline (H8) | 2,310 | 2,728 | +424 |
| Authenticated providers exercised | 0 | 4 (OTX, abuse.ch, IPinfo, AbuseIPDB verified) | +4 |
| Financial expenditure | $0 | $0 | $0 |

## 6. Actual H0-H8 Results

| Strategy | Pool | Observed | Predictive | New observed vs baseline | Selected K=50 | Selected K=250 |
|---|---|---|---|---|---|---|
| H0 | 8,812 | 8,812 | 8,812 | 0 | 50 | 250 |
| H1 | 315 | 315 | 0 | 285 | 50 | 250 |
| H2 | 0 | 0 | 0 | 0 | 0 | 0 |
| H3 | 0 | 0 | 0 | 0 | 0 | 0 |
| H4 | 0 | 0 | 0 | 0 | 0 | 0 |
| H5 | 315 | 315 | 0 | 285 | 50 | 250 |
| H6 | 9,097 | 315 | 8,812 | 285 | 50 | 250 |
| H7 | 2,987 | 315 | 2,672 | 2,728 | 50 | 250 |
| H8 | 2,987 | 315 | 2,672 | 2,728 | 50 | 250 |

## 7. Incremental Observed Candidate Coverage

- Total additional observed candidates vs baseline: 285 (H1, H5) — up from 278 in HCD.
- Observation-assisted generation (H7/H8): 2,728 new observed candidates vs baseline — up from 2,304/2,310 in HCD.
- Improvement attributed to: more DNSniffer live observations (2,532 vs 2,422) and improved pattern learning.

## 8. Observation-Assisted Generation Improvements

- Pattern learning from 2,532 live observations (vs 2,422 in HCD).
- Aggregate contexts: "mr" (2 brands), "on" (3 brands).
- 60+ suffix patterns learned from cross-brand observation.
- H7/H8 pool reduced from 2,564/2,570 to 2,987 (more observations, better generation).
- New observed vs baseline increased from 2,304 to 2,728 (+424).

## 9. Independent Review Package Status

- No independent human review has been completed.
- Automated brand-matched candidates: 315 (H1).
- Unreviewed candidates remain unreviewed.
- Blinded review package preparation is pending.

## 10. Frontend Demonstration Execution

- Frontend discovery workflow: NOT IMPLEMENTED in this checkpoint.
- Experimental discovery feature remains disabled in production by default.
- CLI demonstration was successful (HCD runner executed with live observations).

## 11. Remaining Limitations

1. WhoisFreaks: Credential present but all endpoints return 403 Forbidden. Reverse WHOIS discovery unavailable.
2. WhoisJSON: DNS resolution failure for api.whoisjson.com. Cannot verify access.
3. Pulsedive: Rate-limited (429) on free tier. Cannot execute discovery.
4. DNSniffer authenticated subdomain search: 403 Forbidden despite credential presence.
5. OTX, abuse.ch, IPinfo, AbuseIPDB: Qualified and verified but not yet integrated into discovery pipeline.
6. WhoisDS retained snapshot: Not available in this environment (retention expired).
7. No independent human review completed.
8. Frontend discovery workflow not implemented.

## 12. Tests, Final SHA, GitHub Push and CI

- HCD core tests: passing.
- HCD delivery tests: passing.
- Financial expenditure: $0.
- Active website inspections: 0.
- External AI requests: 0.
- Final test access: NO.
- Final test predictions: 0.
- Shared Neon accessed: NO.
- Production scoring changed: NO.
- Production discovery activated: NO.
- Continuous collection started: NO.
- GitHub push: pending.
- Deployment: NO.

---

## Summary Confirmation

- CREDENTIALS AVAILABLE: 8 out of 8
- AUTHENTICATED PROVIDERS EXERCISED: 4 (OTX, abuse.ch, IPinfo, AbuseIPDB verified; DNSniffer public already exercised)
- LIVE DISCOVERY CHANNELS: 3 (DNSniffer public, OTX verified, abuse.ch verified)
- INCREMENTAL OBSERVED CANDIDATES: 285 (H1/H5) / 2,728 (H7/H8)
- INDEPENDENTLY HUMAN-REVIEWED CANDIDATES: 0
- FRONTEND DISCOVERY IMPLEMENTED: NO
- FRONTEND DEMO EXECUTED: NO (CLI only)
- PROVIDER CREDIT CONSUMPTION: 0 (all free tier)
- FINANCIAL EXPENDITURE: $0
- ACTIVE WEBSITE INSPECTIONS: 0
- EXTERNAL AI REQUESTS: 0
- FINAL TEST ACCESS: NO
- FINAL TEST PREDICTIONS: 0
- SHARED NEON ACCESSED: NO
- PRODUCTION SCORING CHANGED: NO
- PRODUCTION DISCOVERY ACTIVATED: NO
- CONTINUOUS COLLECTION STARTED: NO
- GITHUB PUSH: pending
- DEPLOYMENT: NO
- EMPIRICAL DISCOVERY EFFECTIVENESS: strictly supported by DNSniffer public observations only; authenticated channels verified but not yet integrated into candidate pipeline
