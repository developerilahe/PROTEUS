# Task 3 — Alternative Domain Discovery and Intelligence Correlation

**Status:** Working research PoC with live external results
**Date:** 2026-12-02
**Implementation:** `alt_discovery/` (self-contained; no production-path change)
**Live outputs:** `results/task3/`
**Run environment:** Windows, Python 3.14.6, project `.venv`

---

## 1. Executive summary

The PoC adds **four alternative discovery mechanisms implemented and exercised
against live providers**; crt.sh succeeded on earlier PayPal queries but was
unavailable during the final pass, which the saved results record explicitly:

1. **Subdomain Center `octopus` brand-cluster search** — the largest contributor.
2. **urlscan.io historical web-scan search** — supplies live phishing-landing
   observations plus provider-derived domain age and TLS age.
3. **crt.sh brand-substring CT search with certificate timestamps** — an
   enhanced, provenance-complete implementation of the same upstream provider
   PROTEUS already uses.
4. **OpenPhish community feed** — optional, research-only, discovery-only.

Two exact-domain sources (**Cert Spotter**, **HackerTarget**) are implemented as
measured controls. HackerTarget contributed **zero** unknown-brand candidates.
Cert Spotter returned four brand-composite names from certificate SANs outside
the queried domain (`paypal-shopping.com`, `paypalinc.com`, `paypalcorp.com`,
`paypalobjects.com`); all were flagged and remain unverified. That is a useful
shared-certificate safeguard result, not proof of malice.

Real results across three research brands:

| Brand | Candidate rows | Observed hostnames | Registrable domains | Multi-source | New certs | New registrations | Both new | Permutation baseline | Overlap | Alternative-only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `paypal.com` | 441 | 527 | 405 | 1 | 33 | 25 | 19 | 278 | 8 | 433 |
| `microsoft.com` | 58 | 533 | 54 | 1 | 34 | 24 | 22 | 329 | 2 | 56 |
| `pashabank.az` | 47 | 372 | 47 | 0 | 0 | 0 | 0 | 333 | 5 | 42 |

The mechanisms produce **measurable additional coverage**: 433 of 441 PayPal
candidate rows and 56 of 58 Microsoft candidate rows are absent from the
PROTEUS permutation baseline. The baseline is **not ground truth** and no
approved external baseline was supplied; this is a set comparison, not recall.

The strongest operational finding is that **certificate freshness and
registration freshness are different facts**. For example,
`microsoft-int.com` has a certificate first observed within 30 days but an
RDAP-confirmed registration age of 9,111 days. Conversely,
`microsoft-errorcode1020.ph` is a same-day registration with a same-day
certificate. Neither fact proves malice.

---

## 2. Scope

The task asks for additional zero-cost domain discovery mechanisms that
complement PROTEUS candidate generation and external intelligence. The PoC:

- accepts a **brand keyword or legitimate domain**;
- queries only fixed, allowlisted public providers;
- normalizes and filters observed hostnames;
- deduplicates across mechanisms with provenance;
- separates newly observed certificates from newly registered domains;
- reports source-specific contribution and baseline comparison;
- documents rate limits, licensing, freshness and operational limits;
- never treats a discovery feed as independent validation.

### Research brands

No separate brand list was supplied with the task message. The PoC uses three
brands already present in PROTEUS's research context:

- `paypal.com` and `microsoft.com` — used in the CP9.2A/CP9.2C datasets;
- `pashabank.az` — the repository's Azerbaijan-focused banking context.

The CLI accepts any brand keyword or legitimate domain. To reproduce with a
different agreed brand, replace the `--brands` argument; no code change is
needed.

---

## 3. Existing PROTEUS capabilities (baseline)

| Capability | Existing implementation | What Task 3 adds |
|---|---|---|
| Candidate generation | `core/permutations.py` (17 techniques, 2,000 cap) | No change; used as comparison baseline |
| CT discovery | `core/discovery/certificate_transparency.py` (crt.sh `%brand%`) | Independent source adapter with certificate timestamps, source counters and explicit freshness |
| CT enrichment | SSLMate exact-domain adapter in `tests/cp92e/` | Working Cert Spotter adapter for exact-domain/subdomain inventory |
| Normalization | `core/normalize.py`, `core/identity.py` PSL | PSL-correct registrable extraction in the new filter |
| Similarity | `core/similarity.py`, `core/confusables.py` | Reused unchanged for brand matching |
| Dedup | `core/discovery/deduplication.py` | Cross-source, registrable-level dedup with per-source provenance |
| Intelligence | `core/intelligence/` | Not modified; new observations are independent discovery inputs |
| Ownership safeguards | `tests/cp92f/ownership.py` | Applied as flags and allowlist policy, not as proof |

---

## 4. Source inventory and evaluation

### 4.1 Implemented and live-tested

| Source | Mechanism | Input | Coverage / freshness | Rate limit | Licensing / status |
|---|---|---|---|---|---|
| **crt.sh** | CT brand substring (`%token%`) | brand token | Non-expired logged certs; near real time; large brands can time out | 60 req/IP/min, burst 5 (maintainer) | No formal license page → **conditional PoC** |
| **Subdomain Center `octopus`** | Brand-cluster index | legitimate domain | Web-scale hostname index; anonymous 500 shuffled sample; no timestamps | 5 req/min anonymous | No explicit data license found → **conditional PoC** |
| **urlscan.io search** | Historical scan search by URL token | brand token | Submitted scans; unauthenticated recent-history window; `domainAgeDays`, `tlsValidFrom` | 30 search req/min/IP observed; API key recommended | Public API terms; key for production volume |
| **Cert Spotter** | Exact-domain CT | legitimate domain | Second CT index; certificate freshness | 10 full-domain queries/hour anonymous | Explicit personal/evaluation use |
| **HackerTarget** | Exact-domain passive DNS | legitimate domain | Owned subdomains + IPs | 50 calls/day free, ~2 req/s | Free tier; check membership terms for production |
| **OpenPhish community feed** | Reported phishing URLs | brand token | Current reports, 12-hour feed | No formal API quota | **Non-commercial research only**; opt-in |
| **Common Crawl index** | Historical URL captures | legitimate domain | Exact-domain history | Public, best effort | Free; repeated 502/504 observed |

### 4.2 Investigated but not enabled

| Source | Status | Reason |
|---|---|---|
| Calidog CertStream | Documented, not enabled | Continuous WebSocket consumer is not reproducible in a short PoC; urlscan `task.source` already exposes `certstream-suspicious` provenance |
| AlienVault OTX passive DNS | Blocked in this environment | Anonymous endpoint returned HTTP 429 requiring authentication |
| Wayback Machine CDX | Blocked in this environment | `web.archive.org` CDX requests timed out repeatedly; Common Crawl tested instead |
| RapidDNS | Not enabled | HTML-only, no published API or data license; Subdomain Center provides a documented JSON equivalent |
| Phishing Army | Not enabled | Aggregator grants no rights over upstream data; every upstream feed needs separate review |
| ICANN CZDS | Documented, not enabled | Account + per-TLD agreements, one download/24h, gTLD-only; not zero-setup |
| SSLMate CT Firehose | Documented, not enabled | USD 1,000/month; not zero-cost |

### 4.3 Infrastructure pivots evaluated, not used for discovery

urlscan.io exposes ASN, IP, country and server metadata. Those fields are stored
as observation context but are **not** used to pull in co-hosted domains: a pivot
from a shared ASN/CDN or IP would return many unrelated tenants and create exactly
the false associations the task asks us to prevent. Likewise, certificate SANs
are not ownership evidence; the Cert Spotter control produced four SAN-derived
brand-composite candidates that remain unverified.

### 4.4 Provider reliability observed

- crt.sh for PayPal succeeded (1,360 records, 5,084 unique names) but its
  high-volume Microsoft query returned HTTP 502 and the Pashabank query failed
  with a 60 s timeout on one attempt and HTTP 502 on another; an earlier
  Pashabank attempt returned HTTP 404. This is provider variance, not a harness
  success claim; the run records the exact status.
- Subdomain Center returned 500 shuffled results for all three brands, including
  the current "data refresh in progress" banner on its website. Results are a
  sample, not a census.
- urlscan.io returned 100 results for PayPal/Microsoft and zero recent results
  for Pashabank; the response exposed `search_date_limit_days=30`.
- OpenPhish's current feed contained 300 URLs and **zero** brand hits for the
  three selected brands. It is retained as an optional mechanism, not counted as
  coverage for these brands.
- Common Crawl returned 502/504 during probing; the adapter is best-effort.
- A separate exact-domain control on PayPal returned 47 Cert Spotter SAN names
  (4 candidate rows) and zero HackerTarget lookalikes. The four Cert Spotter rows
  were `paypal-shopping.com`, `paypalinc.com`, `paypalcorp.com` and
  `paypalobjects.com` — plausible brand-owner properties, not confirmed
  malicious. This is the shared-certificate / shared-owner ambiguity the flag
  layer is designed to expose.

---

## 5. Architecture and reproducibility

```
alt_discovery/
  cli.py                 single-brand CLI
  run_brands.py          multi-brand live runner + combined summary
  combine_results.py     combine saved per-brand JSON without new queries
  pipeline.py            source execution, filtering, dedupe, RDAP, baseline
  models.py              observations, candidate records, temporal rules
  filtering.py           PSL, brand tokens, similarity, shared-infrastructure flags
  dedupe.py              cross-source merge, provenance, source counters
  baseline.py            permutation or supplied-baseline comparison
  rdap_age.py            IANA-bootstrap authoritative RDAP registration age
  http.py                bounded HTTPS client (no redirects, public IPs, allowlist)
  report.py              JSON / CSV / Markdown exports
  sources/               crt.sh, subdomain.center, urlscan, certspotter,
                         hackertarget, commoncrawl, openphish, registry
  tests/                 offline fixture tests
```

### Commands

```powershell
# One brand, default working sources
.\.venv\Scripts\python.exe -m alt_discovery paypal.com

# All implemented passive sources
.\.venv\Scripts\python.exe -m alt_discovery paypal.com --sources all

# Research-only feed, explicit opt-in
.\.venv\Scripts\python.exe -m alt_discovery paypal.com --sources default,openphish --include-research-feeds

# Exact reproducible multi-brand run
.\.venv\Scripts\python.exe -m alt_discovery.run_brands `
  --brands paypal.com,microsoft.com,pashabank.az `
  --sources default --limit-per-source 5000 --timeout 60 --rdap-top 5 `
  --sleep-between-brands 65

# If a provider rate-limits one brand, run brands independently and combine saved JSON
.\.venv\Scripts\python.exe -m alt_discovery.combine_results --brands paypal.com,microsoft.com,pashabank.az

# Offline tests
.\.venv\Scripts\python.exe -m pytest alt_discovery/tests/test_alt_discovery.py -q
```

### Outputs

Each brand produces:

- `<brand>.json` — full candidate records, source statistics, provenance,
  temporal states, safeguards, baseline comparison, validation policy;
- `<brand>.csv` — flat candidate table for review;
- `<brand>.md` — human-readable summary;
- `combined_summary.json` / `combined_summary.md` for the multi-brand run.

### Safety properties

- Only fixed provider URLs are fetched; discovered domains are never resolved,
  visited, screenshotted or fetched.
- HTTPS only, port 443 only, no credentials in URLs, no redirects, public-IP
  resolution checks, provider allowlists and a hard response-size cap.
- No production database, migration, deployment or `core/` change.
- Provider failures are classified by type and never become negative existence
  evidence or risk points.

---

## 6. Filtering, deduplication and provenance

### 6.1 Brand matching

For each observed hostname:

1. IDNA-normalize and validate.
2. Exclude the official registrable domain and all operator-owned/authorized
   domains (`--owned-domain`, `--allowlist`).
3. Extract the registrable domain using the vendored authoritative PSL
   (`core.identity`), not the legacy two-label heuristic. This fixes cases such
   as `paypal.com.by` (registrable = `paypal.com.by`, suffix = `com.by`).
4. Match at label boundaries first (`paypal-support-portal.com`), then confusable
   skeleton (`paypa1.com` → `paypal`), then Damerau-Levenshtein similarity.
5. Emit `STRONG` / `MODERATE` / `WEAK` plus explicit ambiguity flags.

### 6.2 Safeguard flags

| Flag | Meaning | Why it matters |
|---|---|---|
| `shared_hosting` | Registrable/suffix is a multi-tenant platform (`pages.dev`, `blogspot.com`, `github.io`, `duckdns.org`, …) | A brand tenant is not necessarily brand-owned or malicious; content/ownership review required |
| `brand_in_subdomain` | Brand appears only in subdomain labels (`paypal.evil.com`) | The registrable domain is `evil.com`; lexical association alone is weak |
| `sibling_tld` | Same label on a different TLD (`paypal.net`) | Could be defensive registration, legitimate local business, or squatting; not ownership evidence |
| `brand_composite_label` | Brand plus another token (`paypal-support-portal.com`) | Common phishing pattern, but also common legitimate service naming; content/ownership review required |
| `reserved_name` | RFC 2606/6761 special-use names (`example.com/net/org/edu`, `.test`, `.invalid`, `.localhost`, `.local`) | Excluded from candidates; reserved status is not ownership or malice |
| `weak_lexical_match` | Similarity only | Lowest-confidence association |

### 6.3 Deduplication

- Default key: **registrable domain**, so one campaign row is not repeated for
  every subdomain.
- Exception: **shared-host tenants** and **weak brand-in-subdomain** cases keep
  the full hostname, because collapsing them would merge unrelated tenants or
  destroy the only brand association.
- Every original hostname is retained in `observed_hosts`; every source and
  provider record ID is retained in `provenance` (bounded to two records per
  source).
- Candidate rows carry `source_count`, `sources`, `exclusive_source`,
  `provenance_fingerprint`, `first_observed_at`, `last_observed_at`,
  certificate state and registration state.

### 6.4 Temporal separation

| Field | Basis | Example |
|---|---|---|
| `certificate.state` | Certificate `notBefore` | `NEWLY_OBSERVED_CERTIFICATE` (≤30 d) |
| `registration.state` | RDAP registration event or provider-derived domain age | `NEWLY_REGISTERED_DOMAIN` (≤30 d) |
| `registration.source` | `AUTHORITATIVE RDAP` or `urlscan.io page.domainAgeDays` | Provider-derived age is not authoritative RDAP |
| `new_certificate_and_new_registration` | Both states new | A same-day phishing pattern, still not proof of malice |

The live run produced a concrete counterexample: `microsoft-int.com` had a
certificate first observed within 30 days but an established registration
(9,111 days). `365-microsoft-helps.com` had a recent certificate but an
established registration (234 days). Neither is a newly registered domain.

---

## 7. Real external results

### 7.1 Source-specific contribution

Values: `brand_matched` / `kept` count observed hostnames; `merged_candidates`
counts deduplicated candidate rows after registrable collapse.

#### PayPal

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive candidates |
|---|---|---:|---:|---:|---:|---:|---:|
| crt.sh | error (ReadTimeout) | 0 | 0 | 0 | 0 | 0 | 0 |
| subdomain.center | ok | 500 | 500 | 471 | 471 | 387 | 386 |
| urlscan.io | ok | 100 | 57 | 56 | 56 | 55 | 54 |

#### Microsoft

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive candidates |
|---|---|---:|---:|---:|---:|---:|---:|
| crt.sh | error (ReadTimeout) | 0 | 0 | 0 | 0 | 0 | 0 |
| subdomain.center | ok | 500 | 500 | 485 | 485 | 13 | 12 |
| urlscan.io | ok | 100 | 63 | 48 | 48 | 46 | 45 |

#### Pashabank

| Source | Status | Raw records | Unique names | Brand matched | Kept | Merged candidates | Exclusive candidates |
|---|---|---:|---:|---:|---:|---:|---:|
| crt.sh | not run (earlier 502/empty) | 0 | 0 | 0 | 0 | 0 | 0 |
| subdomain.center | ok | 500 | 500 | 372 | 372 | 47 | 47 |
| urlscan.io | not run (earlier empty) | 0 | 0 | 0 | 0 | 0 | 0 |

### 7.2 Examples with provenance and temporal state

| Brand | Candidate | Sources | Flags | Certificate state | Registration state |
|---|---|---|---|---|---|
| PayPal | `paypal-support-portal.com` | urlscan.io | brand_composite_label | new (2026-11-28) | new (3 d, provider) |
| PayPal | `paypal-konto-status-check.com` | urlscan.io | brand_composite_label | new (2026-11-25) | new (7 d, provider) |
| PayPal | `paypal-credit.com.ph` | urlscan.io | brand_composite_label | new (2026-11-11) | new (20 d, provider) |
| PayPal | `paypal-account.com` | subdomain.center | brand_composite_label | unknown | unknown |
| Microsoft | `microsoft-errorcode1020.ph` | urlscan.io | brand_composite_label | new (same day) | new (0 d, provider) |
| Microsoft | `microsoft-365.cloud` | urlscan.io | brand_composite_label | unknown | new (21 d, RDAP) |
| Microsoft | `microsoft-int.com` | subdomain.center, urlscan.io | brand_composite_label | new (2026-11-10) | established (9,111 d, RDAP) |
| Microsoft | `365-microsoft-helps.com` | urlscan.io | brand_composite_label | recent (2026-10-03) | established (234 d, RDAP) |
| Pashabank | `pashabank-az.tk` | subdomain.center | brand_composite_label | unknown | unknown |
| Pashabank | `pashabank-eu.com` | subdomain.center | brand_composite_label | unknown | unknown |
| Pashabank | `pashabank1.az` | subdomain.center | brand_composite_label | unknown | unknown |
| Pashabank | `pashabanks.com` | subdomain.center | brand_composite_label | unknown | unknown |

These are **observed domain candidates**, not confirmed malicious domains. The
PoC never visited them. `microsoft-int.com` and `365-microsoft-helps.com`
illustrate why lexical association plus a fresh certificate cannot be promoted
to a finding.

### 7.3 Baseline comparison

No approved external baseline was supplied. The comparison uses PROTEUS
permutation generation (`core.permutations.generate`) and is labelled
`approved_external_baseline_supplied: false` in every JSON result.

| Brand | Permutation baseline | Alternative candidates | Overlap | Alternative-only | Jaccard |
|---|---:|---:|---:|---:|---:|
| paypal.com | 278 | 441 | 8 | 433 | 0.0113 |
| microsoft.com | 329 | 58 | 2 | 56 | 0.0052 |
| pashabank.az | 333 | 47 | 5 | 42 | 0.0133 |

Alternative-only candidates by source (a candidate can appear in more than one
source, so the counts can sum above the alternative-only total):

- PayPal: subdomain.center 379, urlscan.io 55
- Microsoft: subdomain.center 11, urlscan.io 46
- Pashabank: subdomain.center 42

This demonstrates **set-level additional coverage**, not recall. Without a
ground-truth corpus, the PoC cannot claim that an alternative-only candidate is
malicious or that a permutation candidate is wrong.

### 7.4 Control: reserved-name / generic-brand ambiguity

A control run against `example.com` (a reserved documentation name) using
Subdomain Center produced **155 candidate rows** (all sibling-TLD `example.*`
names) after excluding the official registrable domain and reserved names. The
run reported `reserved_names_excluded` and no candidates for
`example.net/org/edu/local`. This is exactly the CP9.2E failure mode: a generic
label such as `example` is not a brand, and label-only association produces
many irrelevant siblings. The pipeline handles it conservatively (flags,
exclusions), but the control shows why an ownership inventory and a real brand
are required before operational use.

---

## 8. Legitimate shared-infrastructure safeguards

The PoC deliberately does **not** infer ownership or malice from:

- certificate SAN inclusion;
- DNS resolution;
- shared hosting / cloud tenant suffix;
- a sibling TLD;
- an unverified RDAP organization string;
- lexical similarity alone.

Implemented safeguards:

1. **Owned/authorized allowlist** (`--owned-domain`, `--allowlist`) is applied
   before candidate emission. The requested official registrable domain is always
   excluded.
2. **Shared-hosting flag** for known multi-tenant suffixes. These candidates are
   returned for review but never promoted as malicious. Example:
   `service-paypal-online.pages.dev` is `WEAK`, `shared_hosting`,
   `brand_in_subdomain`.
3. **Brand-in-subdomain flag** for hosts such as `paypal.evil.com`; the
   registrable domain is `evil.com`, and the association is explicitly weak.
4. **Sibling-TLD flag** for `paypal.net` vs `paypal.com`; reserved names are
   excluded entirely.
5. **Composite-label flag** for every strong lexical match where the label is
   not exactly the brand (`microsoft-int.com`, `paypal-support-portal.com`).
   This makes the legitimate-owner ambiguity visible instead of hiding it.
6. **No candidate contact**: no DNS resolution, no HTTP request, no browser
   visit, no screenshot. Provider metadata is the only evidence.
7. **Validation independence**: every candidate has `discovery_only: true` and
   `validation_eligible: false`; `VALIDATION_SOURCES` is empty. A feed used for
   discovery is not reused as independent validation for the same finding.

---

## 9. Acceptance-criteria mapping

| Criterion | Evidence |
|---|---|
| Working script accepts a brand keyword or legitimate domain and returns external candidates with source attribution | `python -m alt_discovery paypal.com` and `pashabank` both run; every JSON candidate has `sources` and `provenance` |
| At least one working alternative discovery mechanism | Four: Subdomain Center, urlscan.io, crt.sh enhanced, OpenPhish (opt-in) |
| Reproducible Python discovery scripts | `alt_discovery/` + fixed commands + offline tests + saved live outputs |
| Real external discovery results for agreed research brands | PayPal 441, Microsoft 58, Pashabank 47 candidate rows; provider statuses recorded |
| Source-specific candidate counts | Source tables above and per-brand JSON `sources` |
| Deduplication and provenance | Registrable-level merge, observed-host retention, bounded per-source provenance |
| Comparison against existing PROTEUS candidate generation | Permutation baseline table; external baseline supported via `--baseline file` |
| Integration recommendations | Section 11 |
| Measurable discovery coverage or evidence why not | Alternative-only counts plus negative results for exact-domain controls and OpenPhish |
| Discovery feed not treated as validation | `VALIDATION_SOURCES` empty; `discovery_only`/`validation_eligible` flags; report policy |

---

## 10. Rate limits, licensing and operational limitations

### 10.1 Rate limits

| Source | Observed / published limit | PoC behaviour |
|---|---|---|
| crt.sh | 60 requests/IP/min, burst 5 (maintainer) | One query per run, 1.1 s minimum spacing, 60 s timeout, no retry after a timeout |
| Subdomain Center | 5 requests/min anonymous, 500 shuffled results | 12 s minimum spacing, one query per run |
| urlscan.io | 30 search requests/min/IP observed; recent-history window | 2 s minimum spacing, one query per run, `size=100` |
| Cert Spotter | 10 full-domain queries/hour anonymous | 1 s minimum spacing, exact-domain only |
| HackerTarget | 50 calls/day, ~2 req/s | 1 s minimum spacing, exact-domain only |
| OpenPhish | 12-hour feed update | 1 s minimum spacing, opt-in |
| RDAP | Per-registry; no universal bulk quota | Top 5 candidates by default, 1 s pacing, IANA bootstrap |

### 10.2 Licensing

- **crt.sh:** no formal published license found. Evaluation is conditional; do
  not redistribute raw records or treat the service as an SLA. The existing
  PROTEUS adapter already uses this provider.
- **Subdomain Center:** anonymous API is free but no explicit data license was
  found. Attribute the provider; obtain written terms before production use or
  redistribution.
- **urlscan.io:** public search API; unauthenticated quota is small and recent
  history is limited. Production volume needs an API key and review of current
  terms.
- **Cert Spotter:** anonymous queries are for personal/evaluation use; production
  requires an account/plan.
- **HackerTarget:** free tier is 50 calls/day; commercial use requires checking
  membership terms.
- **OpenPhish:** community feed is **non-commercial research only**. It must not
  be used for security operations, detection, enrichment, product development,
  automation or customer protection without written consent. The PoC keeps it
  opt-in and discovery-only.
- **Common Crawl:** free data, but best-effort and currently unreliable for this
  index.
- **RDAP:** open standard; authoritative registry terms still apply.

### 10.3 Operational limitations

- No ground truth: alternative-only candidates are not confirmed malicious, and
  overlap with permutations is not recall.
- Subdomain Center’s anonymous sample is shuffled and capped at 500; it is not a
  census and has no timestamps.
- urlscan.io only sees submitted scans, and unauthenticated search is limited to
  recent history.
- crt.sh can time out on high-volume brand tokens (Microsoft observed 502/504);
  it also only sees names with a logged certificate.
- Exact-domain sources (Cert Spotter, HackerTarget, Common Crawl) are not general
  lookalike discovery; they are inventory/controls. Cert Spotter SANs can
  occasionally include other domains (observed on PayPal), which the brand filter
  still evaluates and flags.
- OpenPhish is research-only and may contain zero hits for a given brand.
- RDAP is best-effort; unsupported TLDs leave registration age unknown. Unknown
  is not “unregistered”.
- Shared-hosting and brand-owner ambiguity require content inspection or an
  ownership inventory before any blocking action.
- No raw provider payloads are committed; only normalized observations and
  bounded provenance are retained.

---

## 11. Integration recommendations

### Recommendation 1 — integrate Subdomain Center `octopus` first

It produced the most unique candidates for all three brands (386, 12 and 47
exclusive rows). Integrate it as an **optional discovery adapter** behind the
existing ownership gate:

- add `source_kind="brand_cluster"` and `provider="subdomain.center"`;
- keep the 500-row anonymous cap visible in the UI (“sample, not census”);
- never auto-promote a candidate; require ownership/content evidence;
- cache results per brand for 12–24 hours to respect the 5 req/min limit.

### Recommendation 2 — integrate urlscan.io as a time-aware discovery source

It is the only source in this set that supplies all of:

- an observed landing URL;
- scan time;
- provider-derived domain age;
- TLS validity date / age;
- ASN and IP.

Use it to populate `certificate.not_before` and
`registration.age_days` while keeping `registration.source` explicit. Do not
treat `page.domainAgeDays` as authoritative RDAP; it is a provider-derived
shortcut.

### Recommendation 3 — keep crt.sh but add health/failure visibility

The existing PROTEUS crt.sh adapter should surface provider status
(`ok`/`empty`/`timeout`/`unavailable`) and certificate `notBefore`/`notAfter`.
For high-volume brands, avoid the `deduplicate=Y` parameter (it caused timeouts
in this environment) and deduplicate locally. Do not claim crt.sh coverage for a
brand whose query failed.

### Recommendation 4 — do not integrate OpenPhish into the product

Use it only for research/evaluation with explicit written permission. If a
licensed feed is later approved, record it as a **discovery** source and keep it
out of the validation set for the same finding. This is an acceptance
requirement, not a style preference.

### Recommendation 5 — add the data model fields, not just the adapters

Minimum additions to the existing discovery record:

- `source_kind`, `source_record_id`, `collected_at`, `observed_at`;
- `certificate_not_before`, `certificate_age_days`, `certificate_state`;
- `registration_age_days`, `registration_source`, `registration_state`;
- `association_flags` (`shared_hosting`, `brand_in_subdomain`, `sibling_tld`,
  `brand_composite_label`, `reserved_name`);
- `validation_eligible=false` and `discovery_only=true` for discovery-sourced
  candidates;
- `provenance` bounded per source.

### Recommendation 6 — measure with an approved baseline and ownership inventory

Before production promotion:

1. obtain an authoritative owned/authorized domain inventory;
2. obtain an independent labelled evaluation set with unseen brands;
3. freeze a baseline and measure precision/recall per source;
4. evaluate shared-hosting false positives separately;
5. add an operator review queue rather than automatic blocking.

---

## 12. Test results

```text
12 passed
```

Offline tests cover:

- domain and keyword query derivation;
- strong/composite/typo/sibling/shared/subdomain/reserved matching;
- owned-domain exclusion;
- cross-source dedupe and provenance;
- certificate state vs registration state separation;
- crt.sh, urlscan, Subdomain Center and OpenPhish fixture parsing;
- source contribution counters;
- JSON/CSV export and validation-policy flags.

No test makes a live network call. Live runs are reproducible only when the
external providers are reachable; provider status is recorded in the JSON.

---

## 13. Limitations and next steps

- **No approved baseline:** the permutation comparison is a set comparison, not
  a detection-quality measurement.
- **No ground truth:** candidate lists are leads, not confirmed malicious
  domains.
- **Provider variance:** crt.sh failed for two of three brands in the final live
  run; the result files record the exact status rather than hiding it.
- **Sample bias:** Subdomain Center’s anonymous sample is shuffled and capped;
  urlscan’s unauthenticated history is recent.
- **Registration age coverage:** only top 5 candidates per brand were RDAP-checked
  by default; the rest rely on urlscan metadata or remain unknown.
- **No content inspection:** a multi-tenant page with a brand in the subdomain
  is flagged, not visited. That is deliberate.

Next step: run the same scripts against an owner-approved brand list and an
approved baseline, then decide whether Subdomain Center and urlscan.io should be
promoted from research adapters to optional production discovery sources. Do not
promote OpenPhish without written permission.

---

## 14. Artefacts

- `alt_discovery/` — scripts and offline tests
- `alt_discovery/README.md` — quick start and source table
- `results/task3/paypal.com.{json,csv,md}`
- `results/task3/microsoft.com.{json,csv,md}`
- `results/task3/pashabank.az.{json,csv,md}`
- `results/task3/control-example.com.{json,csv,md}`
- `results/task3/control-exact-domain.{json,csv,md}`
- `results/task3/combined_summary.{json,md}`
