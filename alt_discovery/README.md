# Task 3 — Alternative Domain Discovery

Self-contained research PoC that complements PROTEUS candidate generation with
additional zero-cost, externally observed domain sources. It reuses PROTEUS
normalization, confusable skeletons, lexical similarity and permutation
generation, but adds nothing to the production scan path.

**Core rule:** discovered domains are never resolved, visited, screenshotted or
fetched. Only fixed provider endpoints are queried. Every candidate is
discovery-only and unvalidated.

## Quick start

From the repository root (`C:\Users\Student\Documents\Hakaton_Project\PROTEUS`):

```powershell
# Default working sources: crt.sh + Subdomain Center + urlscan.io
.\.venv\Scripts\python.exe -m alt_discovery paypal.com

# A bare brand keyword also works
.\.venv\Scripts\python.exe -m alt_discovery pashabank

# Include exact-domain CT/passive-DNS controls
.\.venv\Scripts\python.exe -m alt_discovery paypal.com --sources all

# Explicit research-only phishing feed (non-commercial terms)
.\.venv\Scripts\python.exe -m alt_discovery paypal.com --sources default,openphish --include-research-feeds

# Multiple agreed research brands + combined summary
.\.venv\Scripts\python.exe -m alt_discovery.run_brands --brands paypal.com,microsoft.com,pashabank.az

# If providers rate-limit between brands, run each brand independently and combine saved JSON
.\.venv\Scripts\python.exe -m alt_discovery.combine_results --brands paypal.com,microsoft.com,pashabank.az

# Source terms, rate limits and capabilities
.\.venv\Scripts\python.exe -m alt_discovery --print-source-metadata
```

Outputs default to `results/task3/<brand>.json`, `.csv`, `.md`; the multi-brand
runner also writes `combined_summary.json` / `combined_summary.md`.

## What each source contributes

| Source | Kind | Lookalike discovery? | Input | Coverage / freshness | Rate / licensing |
|---|---|---|---|---|---|
| `crt.sh` | CT brand substring | Yes, names containing the token | brand token | Logged, non-expired certs; near real time | 60 req/IP/min (maintainer); no formal license |
| `subdomain.center` | Brand cluster (`octopus`) | Yes, domains sharing the brand | legitimate domain | Large web-scale index; anonymous 500 shuffled sample | 5 req/min anonymous; no explicit data license |
| `urlscan.io` | Historical web scans | Yes, pages whose URL contains the token | brand token | Submitted scans; unauthenticated recent history | 30 search req/min/IP observed; API key recommended |
| `certspotter` | Exact-domain CT | Mostly no; subdomains plus occasional SANs | legitimate domain | Second CT index; certificate freshness | 10 full-domain queries/hour anonymous; evaluation use |
| `hackertarget` | Exact-domain passive DNS | No; subdomains only | legitimate domain | Owned-infrastructure inventory | 50 calls/day free |
| `commoncrawl` | Historical URL index | No; exact-domain captures | legitimate domain | Historical; repeated 502/504 observed | Public index, best effort |
| `openphish` | Phishing feed | Yes, reported URLs | brand token | Current reports; 12-hour feed | Research-only, non-commercial terms |

Details and investigated-but-not-enabled sources are in
[`docs/TASK3_ALTERNATIVE_DOMAIN_DISCOVERY_REPORT.md`](../docs/TASK3_ALTERNATIVE_DOMAIN_DISCOVERY_REPORT.md).

## How filtering and deduplication work

1. Normalize a hostname to lower-case IDNA and validate it.
2. Exclude the requested official registrable domain and every operator-supplied
   owned/authorized domain (`--owned-domain`, `--allowlist`).
3. Compute the registrable domain with the vendored authoritative PSL (ICANN
   scope), not the older two-label heuristic.
4. Match brand tokens at label boundaries, then confusable skeleton, then
   Damerau-Levenshtein similarity; default threshold `0.72`.
5. Flag ambiguity instead of promoting it:
   - `shared_hosting` (`pages.dev`, `blogspot.com`, `github.io`, dynamic DNS, …)
   - `brand_in_subdomain` (`paypal.evil.com`)
   - `sibling_tld` (`paypal.net` vs `paypal.com`)
   - `brand_composite_label` (`paypal-support-portal.com`)
   - `reserved_name` (`example.com/net/org/edu`, `.test`, `.invalid`, `.localhost`, `.local`)
6. Deduplicate by registrable domain, except shared-host tenants and weak
   brand-in-subdomain cases where the full hostname is the meaningful candidate.
   All original hostnames, sources and provider record IDs remain in provenance.
7. Keep certificate age and registration age separate. A new certificate is not
   a new registration. RDAP is optional (`--rdap-top`, default 5).

## Validation independence

No source in this PoC is a validation source. `VALIDATION_SOURCES` is empty and
every candidate is emitted with `discovery_only: true` and
`validation_eligible: false`. OpenPhish/urlscan/CT observations cannot be reused
as independent validation for the same finding.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest alt_discovery/tests/test_alt_discovery.py -q
```

The tests are fully offline and inject provider fixtures. The live runs are
documented in the Task 3 report and saved under `results/task3/`.

## Dependencies

Python 3.11+, `requests` (already present in the project venv), `idna`, and the
PROTEUS `core` package. See `requirements.txt` in this directory.
