# Verified Quota, Credit Consumption, and Licensing Reference

This document records **verified quotas, endpoint-specific credit consumption, rate-limit mechanics, and data licensing restrictions** across all investigated providers. It explicitly separates **empirically header-verified metrics**, **official documentation-verified terms**, and **unverified account-gated claims**.

---

## 1. Empirically Verified Quotas & Rate Limits (Live HTTP Evidence)

The following quotas and rate limits were confirmed directly from live HTTP responses on `2026-12-02` without purchasing any plan or consuming paid credits:

| Provider | Endpoint Probed | Auth Mode | HTTP Status | Empirically Verified Headers / Payload Fields | Verified Quota & Behavior |
|---|---|---|---|---|---|
| **urlscan.io** | `GET /api/v1/search/?q=...` | Keyless (IP-scoped) | `200 OK` | `x-rate-limit-scope: ip-address`<br>`x-rate-limit-action: search`<br>`x-rate-limit-window: minute`<br>`x-rate-limit-limit: 30`<br>`x-rate-limit-remaining: 29..27`<br>`x-rate-limit-concurrency-limit: 10`<br>`"search_date_limit_days": 30` | **30 search requests/minute** per IP address; max **10 concurrent** requests; anonymous window restricted to most recent **30 days** of public scans. Only `HTTP 200` responses deduct quota. |
| **urlscan.io** *(Syntax Guard)* | `GET /api/v1/search/?q=task.domain:*usps*` | Keyless (IP-scoped) | `403 Forbidden` | `{"status": 403, "message": "Regular Expressions and leading wildcard searches are not supported for anonymous users, please create a user-account."}` | Leading wildcards (`*kw*`) and regex (`/re/`) require a free `URLSCAN_API_KEY`; prefix wildcards (`kw*`) and range filters (`[0 TO 30]`) work anonymously. |
| **SSLMate CertSpotter** | `GET /v1/issuances?domain=usps.com&include_subdomains=false&expand=dns_names&expand=issuer` | Keyless Small ($0) Tier | `200 OK` | `x-ratelimit-limit: 100`<br>`x-ratelimit-remaining: 99` | **100 single-hostname queries/hour** (`include_subdomains=false`); documented **10 full-domain queries/hour** (`include_subdomains=true`), 75/min & 5/sec burst cap. |
| **Mnemonic PassiveDNS** | `GET /pdns/v3/{domain_or_ip}?limit=10` | Keyless `TLP:WHITE` Tier | `200 OK` | `responseCode: 200`, `tlp: "white"`, `count`, `size` *(no numeric rate-limit header emitted on 200)* | `0` credit cost; returns up to `limit=1000` `TLP:WHITE` records/query (default 25). Exceeding minute/daily fair-use velocity returns **HTTP `402` (`ResourceLimitExceeded`)**; requesting `limit > 1000` anonymously returns **HTTP `412`**. |
| **Shodan InternetDB** | `GET /{ip}` | Keyless | `200 OK` | JSON `{ip, hostnames, ports, cpes, tags, vulns}` *(no rate-limit headers)* | `$0` keyless lookups (weekly Wednesday 00:00 UTC dataset refresh); returns `HTTP 404` when an IP has no indexed services. |
| **GreyNoise Community** | `GET /v3/community/{ip}` | Keyless | `404 Not Found` | `x-ratelimit-limit: 25`<br>`x-ratelimit-remaining: 24..23`<br>`x-ratelimit-reset: 1796800127` | **25 unauthenticated lookups/day** per IP (higher than legacy 10/day blog claims). However, unauthenticated `/v3/community/8.8.8.8` returned `riot: false` (`404`), proving **RIOT benign-CDN enrichment requires a registered Community API key** (`50 searches/week`). |
| **DomainsDB** | `GET /v1/domains/search?domain=usps&limit=5` | Keyless | `401 Unauthorized` | `{"error": "API key required", "message": "Anonymous access is disabled... include it via 'Authorization: Bearer <key>' or the 'api-key' header."}` | **0 anonymous quota** — anonymous access has been disabled; portal API key required via `Authorization: Bearer` or `api-key` header. |

---

## 2. Official Documentation-Verified Endpoint Credit Tables (Key-Gated Providers)

Because no API keys for the following providers were present in the environment (and no paid plans or unauthorized personal/institutional accounts were created), the tables below reflect **official provider documentation** and note any items that must be re-verified inside an authenticated dashboard before live execution.

### 2.1 WhoisFreaks (`api.whoisfreaks.com`)
- **Introductory Free Allotment:** **500 one-time signup credits** (never expire, no credit card required). Excludes standalone bulk file uploads/downloads and raw database packages.
- **Documented v2.0 Credit Consumption:**
  - Live WHOIS (`/v1.0/whois?whois=live` / `/v2.0/whois/live`): **1 credit** per successful lookup
  - Historical WHOIS (`/v1.0/whois?whois=historical` / `/v2.0/whois/history`): **2 credits** per page (up to 100 records)
  - Reverse WHOIS (`/v1.0/whois?whois=reverse` / `/v2.0/whois/reverse`): **5 credits** per page (mini: 100 records/page; default: 50 records/page)
  - Live DNS (`/v2.0/dns/live`) & Reverse DNS (`/v2.0/dns/reverse`): **1 credit** per query
  - Historical DNS (`/v2.0/dns/history`): **2 credits** per page (up to 100 records)
  - IP WHOIS & ASN WHOIS: **1 credit** per query
- **Rate Limits & Billing Safeguard:**
  - Free keys enforce ~1 req/min on Reverse WHOIS and ~10 req/min on Live WHOIS.
  - Headers: `x-ratelimit-allowed-requests`, `x-ratelimit-remaining-requests`, `x-ratelimit-remaining-time` (**in nanoseconds**). Throttled (`HTTP 429`) calls do not deduct credits.
  - **Unverified / Mandatory Pre-Execution Check:** Confirm exact Reverse WHOIS credit deduction on a 1-page `mode=mini` call inside the WhoisFreaks dashboard before running multi-brand evaluations, and never attach a payment method (paid plans auto-surcharge overages). Note also that PROTEUS's earlier offline stub (`experiments/providers/whoisfreaks/client.py`) used placeholder `/v3.1/` paths; live integrations must target documented `/v1.0/` or `/v2.0/` paths.

### 2.2 WhoisXML API (`*.whoisxmlapi.com`)
- **Introductory Free Allotment:** **500 free credits** upon registration with a **verified corporate or institutional email** (accounts using consumer webmail providers receive ~50 credits or restricted access).
- **Documented Credit Consumption (`WXA.ONE` / Domain Research Suite):**
  - Domains & Subdomains Discovery (`domains-subdomains-discovery.whoisxmlapi.com/api/v1`): **1 credit** (`domains` only), **10 credits** (`subdomains` only), **11 credits** (both)
  - DNS Chronicle / Historical DNS (`dns-history.whoisxmlapi.com/api/v1`): **5 DRS credits** per call
  - Reverse IP / Reverse DNS / Reverse MX / Reverse NS: **5 DRS credits** per call
  - Registrant Alert API: **10 DRS credits** per call
  - WHOIS History API: **50 DRS credits** per call
  - Reverse WHOIS API v2 (`POST https://reverse-whois.whoisxmlapi.com/api/v2`): Supports `mode: "preview"` (low/zero-record count check) vs `mode: "purchase"` (full domain list); exact tier multiplier depends on DRS package.
  - Newly Registered Domains (NRD) Data Feeds: Priced separately as daily file subscriptions (not included in the 500 single-call API credit pool unless granted via academic partnership).

### 2.3 SecurityTrails (`api.securitytrails.com/v1`)
- **Free Evaluation Tier:** **50 API queries/month** (requires business/institutional email registration).
- **Endpoint Cost Model:** **Flat 1 query per call** across `/v1/domain/{hostname}`, `/v1/domain/{hostname}/subdomains`, `/v1/domain/{hostname}/associated`, `/v1/history/{hostname}/dns/{type}`, `/v1/history/{hostname}/whois`, and `POST /v1/domains/list`.
- **Rate Limits:** Hard monthly cap (`HTTP 429` upon exhaustion; no automatic credit-card overage on free tier) plus per-second burst limits (~1–2 req/sec on evaluation keys).

### 2.4 Validin (`app.validin.com/api`)
- **Community Edition ($0):** **10 queries/day**, **50 queries/month**, maximum **250 results per query**, 1 user.
- **Zero-Cost Quota Inspection:** `GET /api/profile/usage` and `GET /api/ping` consume **0 queries** and should always be called prior to automated batches.

### 2.5 DNSDB v2 (`api.dnsdb.info/dnsdb/v2`) & Spamhaus Passive DNS (`pdnsapi.deteque.com`)
- **DNSDB v2:** Paid commercial or **Academic Grant** access only (`0` public free tier). `GET /dnsdb/v2/rate_limit` consumes **0 quota** and returns `{reset, limit, remaining, results_max, offset_max, burst_size, burst_window}`. Enforces strict concurrent stream limits.
- **Spamhaus Passive DNS:** **30-day manual evaluation trial** (no credit card). Enforces `per_second`, `per_minute`, `per_hour`, `quota_daily`, and `quota_monthly` limits; `GET /api/query?queryType=CHECK_QUOTA` inspects remaining allowance.

---

## 3. Licensing, Retention, and Data Usage Restrictions

In accordance with Section 8 of Task 2, the table and notes below distinguish **verified licensing rules** from **items requiring legal/contractual confirmation** prior to commercial production deployment in PROTEUS.

### 3.1 Licensing & Data Governance Matrix

| Provider | Internal Research / Capstone Use | Commercial Production in PROTEUS | Data Retention & Caching | Redistribution / Raw Export | Attribution Requirement | Registrant PII / Verdict Restrictions | Verification Basis |
|---|---|---|---|---|---|---|---|
| **urlscan.io** | **PERMITTED** (within 30/min public or 1k/day free account search limits) | **REQUIRES PAID PLAN** (`urlscan Pro` required for commercial product automation) | Align with PROTEUS **30-day local research cap**; public scan links remain hosted on urlscan | Raw bulk scraping/mirroring prohibited; derived analytical metadata permitted internally | Attribute source (`urlscan.io` scan UUID) in analyst provenance | Redact submitter metadata & page-title emails; never submit private internal URLs to public scan API | **Verified** via official API/Pricing/Quota docs |
| **Mnemonic PassiveDNS** | **PERMITTED** (`TLP:WHITE` records) | **CONDITIONAL** — Permitted for internal security operations, **prohibited if PROTEUS is offered as a competing commercial passive DNS product** without written consent | `TLP:WHITE` allows sharing, but PROTEUS enforces **30-day raw cache expiry** | Bulk public index scraping prohibited; `TLP:AMBER`/`RED` (authenticated) strictly bound by TLP | Preserve `tlp` label and `mnemonic PassiveDNS` provenance | Passive DNS co-residency on shared CDNs/cloud IPs is **never** proof of shared threat-actor ownership | **Verified** via Mnemonic API ToS & Integration Guide |
| **SSLMate CertSpotter** | **PERMITTED** (Small $0 tier) | **PERMITTED ON PAID TIER** ($50/mo Medium+ recommended; Free tier has no SLA and may be altered/revoked without notice) | Underlying CT certificates are public RFC 6962 records; apply **30-day local cache policy** | Do not resell CertSpotter API access as a proxy; CT log entries themselves are public | Attribute `certspotter` issuance ID & `cert_sha256` | Certificate validity (`VERIFIED`) indicates cryptographic issuance only, **never** brand legitimacy | **Verified** via SSLMate Pricing & API Reference |
| **Shodan InternetDB** | **PERMITTED** (explicitly free for non-commercial research & education) | **PROHIBITED WITHOUT ENTERPRISE LICENSE** (Shodan explicitly requires an Enterprise License for any commercial/revenue-generating or internal corporate product use) | Weekly upstream snapshot; retain local research cache `<= 30 days` | Commercial redistribution prohibited without Enterprise License | Attribute `Shodan InternetDB` | Open ports/CVEs on a shared CDN/hosting IP must **never** be scored as maliciousness of a hosted domain | **Verified** via `internetdb.shodan.io` official terms |
| **WhoisFreaks** | **PERMITTED** (500 signup credits) | **PARTIALLY VERIFIED** — Marketing pages state credits work in commercial apps, but upstream ICANN/VeriSign registry WHOIS clauses restrict bulk harvesting/resale *(confirm ToS before customer-facing display)* | Strip/redact personal registrant fields immediately; `<= 30 days` local research cache | Raw WHOIS redistribution & marketing/spam use strictly prohibited | Attribute `WhoisFreaks` + registry source | **Mandatory GDPR safeguard:** Never store, log, commit, or display natural-person registrant names, phones, streets, or emails | **Verified** (pricing/redaction docs); commercial SaaS resale clause **requires legal check** |
| **WhoisXML API** | **PERMITTED** (intro credits / academic grant) | **REQUIRES COMMERCIAL / REDISTRIBUTION TIER** (standard ToS grants internal business use only; customer-facing SaaS display of raw/parsed WHOIS/pDNS may constitute restricted syndication) | Product-specific retention (up to 1 yr on certain paid bulk tiers; keep `<= 30 days` in PROTEUS research) | Strictly no reselling, public syndication, or open-access exposure without enterprise redistribution addendum | Required on academic grant publications | Same GDPR registrant PII redaction rule; Reverse WHOIS correlation on privacy-proxy emails (`Domains By Proxy`, `Withheld for Privacy`) must be blocked to prevent false clustering | **Verified** via ToS summary; SaaS display scope **unconfirmed without enterprise DPA/contract** |
| **SecurityTrails** | **PERMITTED** (50/mo Free & Researcher tiers are explicitly non-commercial) | **REQUIRES PAID COMMERCIAL TIER** ($500/mo Pro+ or Enterprise contract; Researcher/OSINT tiers forbid commercial product embedding) | Short-term caching only; no permanent mirroring of historical DNS archives | Prohibited | Recommended in research reports | Historical IP co-tenancy must distinguish dedicated IPs from parked/sinkholed/CDN infrastructure | **Verified** via SecurityTrails Pricing & OSINT Toolkit terms |
| **Validin** | **PERMITTED** (Community 10/day, 50/mo & Student/Academic tiers) | **REQUIRES PROFESSIONAL / ENTERPRISE PLAN** ($399/mo+ for automated SOAR/product API workflows) | Governed by Validin Terms of Use; `<= 30 days` local research cache | Prohibited outside Enterprise data-export agreements | Attribute `Validin` in research outputs | Preserve observation timestamps separately from domain registration dates | **Verified** via Validin Pricing & Terms of Use |
| **DNSDB (DomainTools)** | **PERMITTED ONLY WITH APPROVED GRANT** | **REQUIRES ENTERPRISE CONTRACT** (Academic Grant strictly forbids commercial product use) | Grant-specific retention window; raw `jsonl` outputs never committed to Git | Strictly prohibited | **Mandatory academic attribution** in papers/reports using DNSDB grant data | Passive DNS observations represent resolver cache misses, not authoritative zone ownership | **Verified** via DomainTools DNSDB Academic FAQ |
| **Spamhaus Passive DNS** | **PERMITTED DURING 30-DAY TRIAL** (evaluation scope only) | **REQUIRES ANNUAL COMMERCIAL SUBSCRIPTION** after 30-day evaluation expires | Trial data restricted to evaluation lifecycle (`<= 30 days`) | Strictly prohibited | Attribute `Spamhaus Technology` | Do not conflate passive DNS sighting with Spamhaus DBL blocklist listing | **Verified** via Spamhaus Trial & API docs |
| **HackerTarget** | **DISQUALIFIED** for third-party lookalike domains | **DISQUALIFIED** | N/A | N/A | N/A | **ToS requires explicit target ownership or written authorization** — incompatible with external brand-impersonation hunting | **Verified** via HackerTarget Terms of Service |

---

### 3.2 Mandatory PROTEUS Data-Incorporation Rules

When incorporating data from any commercial provider into PROTEUS experimental or future production pipelines:
1. **Separate Research vs. Commercial Entitlements (`BLK-G3B`):** Providers licensed solely for non-commercial research (`Shodan InternetDB`, `urlscan.io` free tier, `SecurityTrails` Free/OSINT tier, `DNSDB` Academic Grant) must remain gated behind experimental/research flags and **must never** be enabled in commercial multi-tenant production without upgrading to the corresponding commercial license.
2. **Zero Registrant PII Persistence:** Even when Reverse WHOIS or Historical WHOIS endpoints return unredacted pre-GDPR registrant fields, PROTEUS must strip natural-person names, street addresses, phone numbers, and personal email addresses at ingestion, retaining at most hashed pivot tokens or corporate registrar/nameserver identifiers.
3. **Shared-Infrastructure & Privacy-Proxy Abstention:** Reverse IP (`Mnemonic`, `Shodan`, `urlscan`) and Reverse WHOIS (`WhoisFreaks`, `WhoisXML`) must never cluster candidates solely on shared CDN/cloud anycast IPs (e.g., Cloudflare `AS13335`, Akamai `AS16625`/`AS20940`, Fastly, cPanel shared hosting) or WHOIS privacy services (`Withheld for Privacy`, `Domains By Proxy`, `Contact Privacy`).
4. **No Automated Maliciousness Verdicts (`NO_THREAT_VERDICT`):** Consistent with `experiments/hcd/registry.py`, commercial discovery hits are **investigation candidates** with source-attributed timestamps, never autonomous takedown or phishing verdicts.
