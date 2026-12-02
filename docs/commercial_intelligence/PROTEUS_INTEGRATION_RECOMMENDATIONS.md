# PROTEUS Commercial Intelligence Integration Recommendations

This document synthesizes the empirical validation results, credit economics, and licensing boundaries from Task 2 into a prioritized integration roadmap for PROTEUS.

---

## 1. Executive Summary & Priority Ranking

PROTEUS's existing discovery and enrichment stack (`core/permutations.py`, `core/enrichment/`, and `experiments/hcd/`) previously suffered from four structural blind spots documented in [`docs/peep/PEEP_BLOCKER_REGISTER.md`](../peep/PEEP_BLOCKER_REGISTER.md) and [`PEEP_02_HCD_IMPLEMENTATION_REPORT.md`](../peep/reports/PEEP_02_HCD_IMPLEMENTATION_REPORT.md):
1. **Combinatorial Ceiling on Predictive Permutations (`H0`):** Multi-token lures (`usps-verify-address-update.*.cpanel.site`) and multi-edit typos (`track.uspsssyg.com`) fall outside deterministic generation budgets.
2. **Zero Related-Domain Expansion (`H8`):** Neither `DNSniffer` nor `crt.sh` exposed multi-SAN sibling domains or off-domain redirect relationships.
3. **Missing Historical DNS (`BLK-HISTORICAL`):** Live DNS (`core/enrichment/dns.py`) cannot reconstruct historical A-record shifts or ephemeral DNS-pointing staging.
4. **Commercial CT Restrictions (`DIE-16B` Decision #2):** `crt.sh` is unauthorized for commercial production and provides no SHA-256 certificate/SPKI hashes in JSON mode.

Based on live testing, cost-effectiveness, data quality, and licensing clarity, we recommend a **three-tier adoption strategy**:

| Priority Tier | Provider(s) | Recommended Role in PROTEUS | Research / Capstone Cost | Commercial Production Path |
|---|---|---|---|---|
| **Tier 1 — Immediate Experimental Adoption (Validated Live)** | **1. SSLMate CertSpotter**<br>**2. Mnemonic PassiveDNS v3**<br>**3. urlscan.io Search API** | Replace/augment `crt.sh` CT lookups + power `H8` Multi-SAN & Redirect Related-Domain Discovery + close `BLK-HISTORICAL` passive DNS + add live 30-day NRD keyword hunting | **`$0.00`** (verified free tiers; optional free API keys increase quotas) | **CertSpotter Medium (`$50/mo`)** + **urlscan Pro** + internal-SOC **Mnemonic** agreement |
| **Tier 2 — High-Value Academic Grants & Free Signup Credits** | **4. DNSDB (Academic Grant)**<br>**5. Validin (Community + Student/Academic)**<br>**6. WhoisFreaks (500 Free Credits)** | Deep decade+ passive DNS validation (`DNSDB`), cross-pivot JARM/banner/DNS correlation (`Validin`), and targeted Reverse WHOIS (`H2`) validation (`WhoisFreaks`) | **`$0.00`** upon institutional grant approval (`REQ-001`, `REQ-002`) or human signup (`REQ-006`) | **Validin Personal/Pro (`$49–$399/mo`)** + **WhoisFreaks (`$10+/mo` credit packs)** |
| **Tier 3 — Specialized Research Only / Deferred Enterprise** | **7. Shodan InternetDB**<br>**8. Spamhaus Passive DNS (30d Trial)**<br>**9. WhoisXML / SecurityTrails / DomainTools** | Non-commercial host port/CPE/CVE enrichment (`InternetDB`); short-term 30-day pDNS benchmark (`Spamhaus`); enterprise Reverse WHOIS / NOD feeds only if funded | **`$0.00`** for non-commercial research (`InternetDB`) & 30d trial (`Spamhaus`) | Deferred unless enterprise budget (`$500/mo`–`$15k+/yr`) is approved |

---

## 2. Detailed Provider Value & Integration Analysis

### 2.1 SSLMate CertSpotter (`certspotter_poc.py`) — **Best Cost-to-Value Production Upgrade**
- **Potential Contribution:**
  - Directly resolves **`PEEP_DECISION_LOG.md` #2** (replacing unapproved `crt.sh` for commercial roadmap).
  - Unlocks **`H8` Related-Domain Expansion** via multi-SAN certificates (`31` external USPS-related domains discovered in 1 call, enabling automated **official brand-alias discovery** to suppress false positives on legitimate sister domains like `shippingapis.com` and `uspsinformeddelivery.com`).
  - Supplies `cert_sha256`, `tbs_sha256`, `pubkey_sha256`, and `revoked` status, allowing `core/analysis/clustering.py` to cluster phishing campaigns that reuse the same TLS private key (`pubkey_sha256`) across disposable domains!
- **Cost-Effectiveness:** `$0/month` Small tier (100 single-host/hr, 10 subdomain/hr) for research; `$50/month` Medium tier (1,000 single-host/hr, 100 subdomain/hr, 60s timeout) is by far the most affordable commercial SLA among all 17 providers investigated.

### 2.2 urlscan.io Passive Search (`urlscan_poc.py`) — **Highest-Yield Lookalike & NRD Discovery**
- **Potential Contribution:**
  - Highest immediate recall for **Newly Registered (`<= 30d`) Brand Abuse**: surfaced `track.uspsssyg.com`, `usps-verify-address-update.*.cpanel.site`, `uspsglobal.delivery` (behind anti-bot cloaking!), and `uspstrackingnumbers.com` in **1 single query** — `100%` net-new relative to `core/permutations.py`.
  - Captures **off-domain HTTP redirect lures** (`page.apexDomain:<brand> AND NOT task.apexDomain:<brand>`) passively without PROTEUS needing to launch headless Playwright Chromium (`core/inspection/`) against unvetted candidates first.
- **Cost-Effectiveness & Guardrails:**
  - `$0` for research (`30 req/min` anonymous prefix search; `~1,000/day` infix `*keyword*` search with a free registered `URLSCAN_API_KEY`).
  - **Integration Rule:** Keep strictly read-only (`GET /api/v1/search/` only — never auto-submit `POST /api/v1/scan/` on public visibility) and gate behind a research/Pro-license flag (`URLSCAN_COMMERCIAL_AUTHORIZED=true`) before multi-tenant commercial deployment.

### 2.3 Mnemonic Argus PassiveDNS v3 (`mnemonic_pdns_poc.py`) — **Immediate `BLK-HISTORICAL` Resolver**
- **Potential Contribution:**
  - Immediately unblocks **`BLK-HISTORICAL`** in experimental evaluations (`PEEP-03` / `PEEP-02-HCD`) with verified 14+ year passive DNS timelines (`first_seen_at`, `last_seen_at`, `times_observed`, `min_ttl`, `max_ttl`).
  - Reverse IP lookups (`/pdns/v3/{ip}`) detect **ephemeral A-record pointing** where threat actors briefly point newly registered `.cc`/`.buzz` domains at a target brand's authoritative IP prior to weaponization.
- **Cost-Effectiveness & Guardrails:**
  - `$0` for `TLP:WHITE` internal threat-research queries (cap at `<= 5 req/min` client-side to stay well below `HTTP 402 ResourceLimitExceeded` thresholds).
  - **Integration Rule:** Apply shared-hosting/CDN ASN filtering (never cluster candidates sharing Cloudflare/Akamai/Fastly anycast IPs) and verify non-compete clause compliance before any commercial SaaS offering.

### 2.4 DNSDB (`REQ-001`) & Validin (`REQ-002`) — **Top Institutional Academic Targets**
- Submitting `REQ-001` (DNSDB Academic Grant) and `REQ-002` (Validin Student/Academic Program) from [`ACADEMIC_ACCESS_TRACKING.md`](ACADEMIC_ACCESS_TRACKING.md) provides the gold-standard academic benchmark datasets for historical DNS and JARM/favicon/banner correlation at `$0` academic cost.

### 2.5 WhoisFreaks (`REQ-006`) vs. WhoisXML API (`REQ-004`) — **Best Budget Reverse WHOIS (`H2`)**
- Post-GDPR WHOIS redaction reduces Reverse WHOIS effectiveness to corporate registrants, unredacted ccTLDs, nameserver/registrar patterns, and pre-GDPR historical snapshots.
- If the owner completes human signup for **WhoisFreaks** (`500` non-expiring free credits; `$10/mo` entry plan; `5 credits/page` Reverse WHOIS), PROTEUS can exercise Strategy `H2` in `experiments/hcd/` at minimal cost — provided natural-person registrant PII is stripped at ingestion and privacy-proxy emails (`Withheld for Privacy`, `Domains By Proxy`) are excluded from clustering.

### 2.6 Shodan InternetDB (`shodan_internetdb_poc.py`) — **Research-Only Host Triage**
- Zero-latency, zero-cost enrichment of candidate IPs with open ports (`22, 80, 443, 2082/2083 cPanel, 3389`), software CPEs, and CVEs.
- **Strict Licensing Gate:** Because Shodan prohibits commercial use of InternetDB without an Enterprise License, keep InternetDB strictly confined to `experiments/` offline/capstone research workflows and do **not** wire it into commercial tenant scans (`app.py`).

---

## 3. Recommended Modular Integration Architecture (Future Phase — Post-Review)

When the repository owner authorizes promoting any validated PoC client into PROTEUS's experimental hybrid discovery runner (`experiments/hcd/`) or enrichment pipeline (`core/enrichment/`):

1. **Discovery Adapter Layer (`experiments/hcd/`):**
   - Map `UrlscanPoCClient` (`keyword_discovery`, `nrd_discovery`, `related_redirect_discovery`) and `CertSpotterPoCClient` (`related_external_domains`) into `experiments/hcd/registry.py` using existing `OBSERVED_DOMAIN`, `NRD_OBSERVATION`, and `RELATED_DOMAIN` categories while preserving `threat_verdict = "NO_THREAT_VERDICT"`.
   - Use `CertSpotter` multi-SAN issuances on the brand's official primary domain to populate a **verified brand-alias exclusion set**, preventing official sibling domains (e.g., `usps.gov`, `shippingapis.com`) from consuming top-`K` investigation slots.
2. **Enrichment Adapter Layer (`core/enrichment/`):**
   - Introduce `CERTSPOTTER_API_KEY` as a commercial-safe alternative to `crt.sh` inside `core/enrichment/certificates.py`, populating `CertificateEvidence.fingerprint_sha256` directly from `cert_sha256`.
   - Keep `MnemonicPassiveDnsPoCClient` as an opt-in historical enrichment collector recording `first_seen_at` and `last_seen_at` separately from current live DNS (`ACC_4_002` freshness boundary compliance).
3. **Provider Accounting & Entitlement Gate (`DIE-07B`):**
   - Enforce per-provider request budgets, entitlement flags (`RESEARCH_ONLY` vs `COMMERCIAL_AUTHORIZED`), and `Secret` redaction before any live request leaves the backend.
