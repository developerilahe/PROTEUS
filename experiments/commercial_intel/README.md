# PROTEUS — Standalone Commercial Intelligence Proof-of-Concept Clients

This directory contains **standalone, modular Python 3 proof-of-concept (PoC) clients** for commercial domain discovery and infrastructure intelligence APIs validated under **Task 2 — Commercial Intelligence Access and Validation**.

All clients are completely decoupled from PROTEUS's production FastAPI backend (`app.py`, `core/`, `persistence/`) and introduce **zero third-party runtime dependencies** beyond the Python standard library (automatically using `certifi`'s Mozilla CA bundle when installed).

---

## Validated PoC Clients

| Script | Provider | Official Endpoint(s) | Supported PROTEUS Capabilities | Optional Env Var |
|---|---|---|---|---|
| [`urlscan_poc.py`](urlscan_poc.py) | **urlscan.io** (urlscan GmbH) | `GET https://urlscan.io/api/v1/search/` | Domain keyword discovery, Newly Registered Domain (NRD) discovery (`apexDomainAgeDays`), Related off-domain redirect discovery, Reverse IP web discovery | `URLSCAN_API_KEY` (`API-Key` header) |
| [`mnemonic_pdns_poc.py`](mnemonic_pdns_poc.py) | **Mnemonic PassiveDNS v3** (mnemonic AS) | `GET https://api.mnemonic.no/pdns/v3/{query}` | Historical DNS (14+ year passive A/AAAA/CNAME/MX/NS/PTR/TXT timelines), Reverse IP co-hosted domain discovery | `MNEMONIC_API_KEY` (`Argus-API-Key` header) |
| [`certspotter_poc.py`](certspotter_poc.py) | **SSLMate CertSpotter v1** (Opsmate, Inc.) | `GET https://api.certspotter.com/v1/issuances` | Multi-SAN related external domain discovery, Subdomain discovery, SHA-256 certificate & SPKI public-key fingerprinting (`cert_sha256`, `pubkey_sha256`) | `CERTSPOTTER_API_KEY` (`Authorization: Bearer` header) |
| [`shodan_internetdb_poc.py`](shodan_internetdb_poc.py) | **Shodan InternetDB** (Shodan) | `GET https://internetdb.shodan.io/{ip}` | Reverse DNS / co-hosted hostnames, Open ports, Software CPEs, Infrastructure tags, Known CVEs *(non-commercial research scope only)* | `SHODAN_API_KEY` *(reserved; InternetDB is keyless)* |

---

## Security & Quota Safeguards

Every PoC client enforces the shared controls in [`base.py`](base.py):

1. **Zero Hardcoded Secrets & Redaction**: Credentials are wrapped in `Secret` (`repr`/`str` render `***REDACTED***`) and stripped from all exceptions, headers, and terminal output via `redact_secrets()`.
2. **Header-Only Authentication**: API credentials are never placed in URL query strings.
3. **Allowlisted HTTPS & No Redirects**: Only `https://` requests to exact provider hosts and path prefixes are permitted; HTTP 3xx redirects are rejected so auth headers cannot leak cross-origin.
4. **Private-IP / SSRF Blocking**: Public IP enrichment methods reject loopback, RFC1918 private, link-local (`169.254.0.0/16`), multicast, and reserved IP ranges prior to network I/O.
5. **Bounded Request Budgets & Zero Retries**: Each client instance enforces a strict per-run request cap (default `5`, CLI capped at `2`) with single-attempt execution.
6. **Structured Error Classification**: Explicitly distinguishes `AuthenticationError` (`401`/`403`), `RateLimitError` (`429` and Mnemonic `402`), `QuotaExceededError`, `ProviderTimeoutError`, and `ProviderAPIError`.

---

## Secure API Key Configuration

All four verified PoC clients work out-of-the-box on their providers' documented public free tiers, and optionally read API keys from environment variables or an explicit `.env` file:

```powershell
# PowerShell (session-scoped, never written to disk)
$env:URLSCAN_API_KEY = "<your-urlscan-api-key>"
$env:MNEMONIC_API_KEY = "<your-mnemonic-api-key>"
$env:CERTSPOTTER_API_KEY = "<your-certspotter-api-key>"
```

```bash
# Bash / POSIX shell
export URLSCAN_API_KEY="<your-urlscan-api-key>"
export MNEMONIC_API_KEY="<your-mnemonic-api-key>"
export CERTSPOTTER_API_KEY="<your-certspotter-api-key>"
```

Or copy [`.env.example`](.env.example) to a local gitignored file (such as `.env` in the repository root) and pass `--env-file .env`. Only the single requested provider variable is read; unrelated variables (such as database URLs) are ignored.

---

## Quick Usage Examples

### 1. Reproducible Offline Validation & PROTEUS Overlap Evaluation (0 Network Requests)

```bash
python experiments/commercial_intel/evaluate_usps_validation.py
```

### 2. urlscan.io — Keyword, NRD (`<= 30` Days), and Related Redirect Discovery

```bash
# Newly registered domains matching keyword "usps" (excluding official usps.com)
python experiments/commercial_intel/urlscan_poc.py --mode nrd --query usps --max-age-days 30 --exclude-apex usps.com --limit 5

# External domains redirecting off-domain to usps.com
python experiments/commercial_intel/urlscan_poc.py --mode related --domain usps.com --limit 5 --format json
```

### 3. Mnemonic PassiveDNS — Historical DNS & Reverse IP Passive DNS

```bash
# Historical passive DNS resolutions for usps.com
python experiments/commercial_intel/mnemonic_pdns_poc.py --mode domain --target usps.com --limit 5

# Historical co-hosted domains resolving to 56.0.134.100
python experiments/commercial_intel/mnemonic_pdns_poc.py --mode ip --target 56.0.134.100 --limit 5
```

### 4. SSLMate CertSpotter — CT Fingerprints & Multi-SAN Related Domains

```bash
python experiments/commercial_intel/certspotter_poc.py --domain usps.com --limit 10
```

### 5. Shodan InternetDB — Reverse DNS Hostnames & Port/CPE/CVE Enrichment

```bash
python experiments/commercial_intel/shodan_internetdb_poc.py --ip 56.0.134.100
```

---

## Running Unit Tests (Hermetic Offline)

```bash
python -m pytest --noconftest -p no:cacheprovider -q tests/test_commercial_intel_poc.py
```
