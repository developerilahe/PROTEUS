# DIE-05B — WhoisFreaks Provider Evaluation (official-documentation research)

**Status:** documentation-only research. No account was created, no agreement accepted, no purchase or download made, and **no API request or credit was consumed** in producing this document. **Stage 2 remains BLOCKED pending owner authorization.** This prompt does **not** authorize credit use.

**Access date:** 2026-11-29. All findings below come from public official WhoisFreaks pages read with `webfetch` on that date. Anything not stated on those pages is marked `UNRESOLVED` or `QUOTE REQUIRED` and must not be treated as granted.

**Repository state:** `HEAD = 6526d1fb373019d99c71358bf6b5f86021573a35` (`fix: normalize generator source hash for cross-platform benchmarks`, 2026-11-29). No real provider request has been executed at any prior DIE-05B stage (`DIE_05B_REAL_OBSERVATION_RESULTS.md`; `DIE_05B_IMPLEMENTATION_REPORT.md`).

## 1. Official sources reviewed (2026-11-29)

| Source | Facts used |
|---|---|
| <https://whoisfreaks.com/products/whois-api> | 500 free credits / no card; live WHOIS `GET /v2.0/whois/live` with `apiKey`, `domainName`, `format`; four data sources (WHOIS port 43, RDAP, in-house scrapers, proprietary feeds); free tier scope 500 credits across live/history/reverse; 4xx FAQ answer; 99.9% SLA claim; embedded registry "TERMS OF USE" notice in sample raw WHOIS response |
| <https://whoisfreaks.com/pricing/api-plans> | "One paid credit pool powers every WhoisFreaks API and lookup tool"; 500 free credits coverage and exclusions; standard WHOIS lookup = 1 credit; plans/RPM; history, reverse, IP WHOIS, ASN WHOIS and bulk "use more than 1 credit" (table conflict noted below); NRD is a separately sold download |
| <https://whoisfreaks.com/documentation/credit-usage> | **API Credit Ledger**: exact per-service costs; `GET https://api.whoisfreaks.com/v1.0/whoisapi/usage?apiKey=<API_KEY>` balance/status API |
| <https://whoisfreaks.com/documentation/api-rate-limiting> | Free plan = 10 live, 5 bulk, 1 DB requests/minute; endpoint categories; rate-limit headers; 429 throttled requests do not consume a credit |
| <https://whoisfreaks.com/documentation/errors> | 200 / 206 partial / 210 cached; 4xx, 401, 413, 429, 5xx status codes |
| <https://whoisfreaks.com/terms> | Scope of licence, redistribution/derivative restrictions, account and prohibited-use terms, database licence, 500 free credits never expire |
| <https://whoisfreaks.com/privacy-policy> | Data collected (including lookup values), retention, WHOIS personal data, legitimate interests, redaction, GDPR claim; connectors covered by a separate policy (not reviewed) |
| <https://whoisfreaks.com/products/newly-registered-domains> and <https://whoisfreaks.com/pricing/newly-registered-domains> | Free daily 10,000-record gTLD NRD sample, `whois=false` / `whois=true`, no account/key; full-feed prices |
| <https://whoisfreaks.com/documentation/newly-registered-domains> | v3.1 download and v3.3 streaming sample endpoints; `whois=false` default for streaming; `offset`/`limit` semantics |

## 2. Free-tier credit balance and how to verify it

- **Published entitlement:** 500 free API credits on signup, no credit card; "never expire" (WHOIS API product page; Terms, *Payment and Billing*: "When you sign up at Whoisfreaks.com, you will be given 500 free API credits, which never expire. Once you have used them, your requests will not be served until you buy a subscription or a credit pack.").
- **Scope:** the free credits work "on every API, bulk API calls included, and on every single lookup tool," but **not** on "the website's bulk or utility tools, file uploads and downloads, monitoring or databases." Bulk dataset files (including full NRD feeds) are a separate product.
- **Balance verification method:** the official Credits Usage API, `GET https://api.whoisfreaks.com/v1.0/whoisapi/usage?apiKey=<API_KEY>`, described as providing "real-time visibility into your API key's subscription status, total credits, and request limits," including served requests and surcharge usage; the billing dashboard and low-credit notices are also documented.
- **Verified status here:** no key, no account, and no usage-API call exist in this session. The **starting balance is UNVERIFIED**. "500" is the published signup entitlement, not a measured balance for any account. A balance check itself is an owner-authorized activity, not part of this documentation task.

## 3. Supported endpoints, credit costs and limits (official credit ledger)

| Capability / endpoint class | Documented credit cost | Billing unit | Free-plan rate category |
|---|---|---|---|
| Live WHOIS — `GET /v2.0/whois/live` | **1 credit** | per successful domain query | Live — 10 rpm |
| Historical WHOIS | **2 credits** | per successful domain query (all records in one response) | DB — 1 rpm |
| Reverse WHOIS | **5 credits** | **per page** (default 50 records; mini 100 records) | DB — 1 rpm |
| Live DNS | **1 credit** | per successful domain query | Live — 10 rpm |
| Historical DNS | **2 credits** | **per page** (100 records/page) | DB — 1 rpm |
| Reverse DNS | **5 credits** | **per page** (max 100 records) | DB — 1 rpm |
| Subdomain discovery | **2 credits** | per successful domain query | DB — 1 rpm (category inferred: "Subdomains lookup" is listed under DB; `UNRESOLVED` for SSL) |
| SSL intelligence | **1 credit without chaining; 1 credit for chaining, +1 credit per 2 certificates** (verbatim table) | per successful lookup / per 2 certificates | Category not listed explicitly — `UNRESOLVED` |
| NRD domain-only sample (`whois=false`) | **No API credit cost published**; sample endpoints are open and "do not need" an API key | separate free daily sample / separate paid dataset product, not API credits | `UNRESOLVED` for sample-specific throttling |

Additional documented endpoints (outside the DIE-05B scope but part of the same pool): Bulk WHOIS 1/successful query; IP WHOIS 1; ASN WHOIS 1; Domain Availability 1 (plus 1 per 5 suggestions); Domain Typosquats 5/page (max 100); Domain Reputation 5/successful query; IP Geolocation 1/query; IP Reputation 1/query; Signup Fraud 5/check.
**Documentation conflict:** the pricing page says "WHOIS history, reverse WHOIS, IP WHOIS, ASN WHOIS and bulk requests use more than 1 credit," while the credit ledger lists IP WHOIS, ASN WHOIS and Bulk WHOIS at 1 credit. `QUOTE REQUIRED` from WhoisFreaks before budgeting those endpoints; they are not in the proposed DIE-05B query population.

**Rate limits:** separate from credits; free plan = **10 live / 5 bulk / 1 DB requests per minute**, reset each minute, enforced per endpoint category. Every response carries `x-ratelimit-allowed-requests`, `x-ratelimit-remaining-requests`, and `x-ratelimit-remaining-time` (**nanoseconds**; divide by 1e9 for seconds). On 429, wait the reported remaining time plus a 100–250 ms buffer rather than tight retry. A throttled request **does not consume a credit**.

**Pagination cost:** charged per page for Reverse WHOIS (5), Historical DNS (2), Reverse DNS (5). Subdomain discovery is a flat 2 per successful domain query with no pagination cost published. SSL chaining adds 1 credit per 2 certificates.

**Error / retry cost:** the WHOIS API FAQ states "Requests that return a 4xx status code do not consume credits on any WhoisFreaks WHOIS API endpoint," and the rate-limiting guide states 429-throttled requests do not consume credits. Status **206** (partial: registry succeeded, registrar failed) and **210** (cached record after both queries failed) are documented responses, but their credit treatment is `UNRESOLVED`/`QUOTE REQUIRED`. Costs for 408, 5xx and timeout retries are **not** addressed by the 4xx rule and must be treated as potentially billable until confirmed. `413` is the documented credit/surcharge-exhaustion error.

**Free-tier endpoint limitations:** no website bulk/utility tools, file uploads/downloads, monitoring or databases with free credits; 1 DB rpm is the binding constraint for historical/reverse/subdomain work; live WHOIS may return 210 cached data rather than live data; the 500-credit grant is one-time (not renewable); no SLA stated for the free NRD sample; the sample is a deterministic 10,000-record gTLD subset of the previous day, not full coverage, and NRD is not NOD/NOH or activation.

## 4. Commercial rights, retention, derived data and personal-data restrictions

**Terms of Service (official, 2026-11-29):** the grant is a "non-transferable, non-exclusive, revocable, and limited license ... strictly for the limited purposes" of the agreement. Data may be received, processed and displayed to end-users of **your application(s)** only if those end-users use it "strictly for their own personal use," and you do not permit them to "store, distribute, or otherwise exploit" it. Database buyers may use data "for their own business only and do not reproduce, disclose, modify or distribute the database to any third-party." It adds: "under no circumstances whatsoever may you transfer or permit the transfer of WhoisFreaks API & Database outside of your application(s)," and database licences prohibit redistribution "in any form, including derivative works, or making available to the public through any means." Violation may trigger liquidated damages. Prohibited uses include gambling, adult content, dating, alcohol and illegal activity; the ToS also says the company does not engage with defense or military organizations. Credentials may not be disclosed.

**Privacy Policy (official, 2026-11-29):** API usage processing includes the API key, the domains/IPs looked up, request times, response status, **credits used**, source IP and uploaded bulk files. Request logs are kept "as long as needed for security, billing and support, then deleted"; billing/tax records as long as law requires. WHOIS/DNS/IP registration data can contain registrant personal data, processed on legitimate interests including cybersecurity, fraud prevention, brand/IP protection and research; redaction removes details from WhoisFreaks within 24–72 h (CDN up to 7 days, search results 7–28 days) but not from the registry/registrar. Personal data is not sold. The site claims GDPR compliance. Connectors/plugins (including MCP clients and ChatGPT) are governed by a **separate Connectors Privacy Policy that was not reviewed** — `UNRESOLVED`.

**Registry-level restriction observed in the official live WHOIS sample response:** "You are not authorized to access or query our Whois database through the use of electronic processes that are high-volume and automated except as reasonably necessary to register domain names or modify existing registrations"; compilation, repackaging and dissemination are prohibited without prior written consent. Treat this as an upstream constraint, not a WhoisFreaks grant.

**Expected rights for DIE-05B:** **none are asserted.** The public pages establish availability and price, not a commercial-evaluation, benchmark-publication, ML-training, derived-dataset or redistribution right. All such rights remain `UNRESOLVED` / `REQUIRES AGREEMENT` pending owner/legal review and a written vendor quote. Do not treat 500 free credits or a free sample as permission for commercial use.

### NRD domain-only sample (`whois=false`) — separate from API terms

- Official free sample: `GET https://files.whoisfreaks.com/v3.1/download/domainer/sample/gtld?whois=false` — 10,000 gTLD domains registered the previous day, compressed CSV, **no signup and no API key**. The `whois=true` variant adds registrant fields; `whois=false` is the data-minimising variant and is an explicit owner choice.
- Streaming documentation adds `GET https://files.whoisfreaks.com/v3.3/stream/domainer/sample/gtld` (sample needs no key and no date; `whois=false` is the default, one domain per line, no header; `offset` is applied by reading forward, so larger offsets cost more processing time). No per-request credit price is published for sample streaming — `UNRESOLVED`.
- The full NRD feed is a **separately sold dataset** ($200/mo domains-only, $400/mo with WHOIS, $600/mo cleaned WHOIS, $600/mo DNS enrichment), not deductible from API credits, and subject to the ToS database-licence restrictions (no redistribution or derivative works; per-server licence; no external bundling).
- The free sample is published at $0, but its onward-use, commercial, benchmark-publication, ML and redistribution terms are **not** separately published. `UNRESOLVED` / `REQUIRES AGREEMENT` — it must not be treated as carrying commercial rights merely because it is free and requires no key. Data minimisation via `whois=false` reduces (but does not eliminate) personal-data exposure; no WHOIS contact fields are requested in that variant.

## 5. Endpoint classification (provisional; evidence-gated)

**Every row's current status is `INSUFFICIENT EVIDENCE`** because no real WhoisFreaks request, sample acquisition or measured observation has been executed. Classifications are provisional planning labels only, and each is gated on resolved licensing and on owner authorization. No endpoint is `RECOMMENDED FOR PRODUCTION` (no real evidence exists), `TOO EXPENSIVE` (documented unit costs are modest, but no measured value-in-context exists), or `REDUNDANT` (each listed capability exposes distinct data; overlap must be measured, not assumed).

| Endpoint | Provisional classification | Current status | Basis / gate |
|---|---|---|---|
| Live WHOIS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 1 credit/query, 10 rpm free, live/cached distinction; needs real-request evidence and rights review before any production label |
| Historical WHOIS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 2 credits/query, DB 1 rpm; records since 1986 per product page; historical ≠ first-seen |
| Reverse WHOIS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 5 credits/page, DB 1 rpm; relationship signal but registrant personal data and ToS personal-use restrictions unresolved |
| Live DNS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 1 credit/query, 10 rpm; enrichment/relationship evidence only, no maliciousness verdict |
| Historical DNS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 2 credits/page (100 records), DB 1 rpm; date semantics must be preserved |
| Reverse DNS | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 5 credits/page (max 100), DB 1 rpm; same paging and personal-data gates |
| Subdomain discovery | **FURTHER EXPERIMENTATION** | INSUFFICIENT EVIDENCE | 2 credits/query, DB category 1 rpm; discovery candidates only, never findings |
| SSL intelligence | **OPTIONAL FALLBACK** | INSUFFICIENT EVIDENCE | 1 credit (+1 per 2 certificates chained); useful as corroboration but not a primary discovery source; rate category unresolved |
| NRD domain-only sample (`whois=false`) | **BLOCKED BY LICENSING** | INSUFFICIENT EVIDENCE | $0/no key is publication, not a commercial/evaluation/derived-data right; ToS limits use to your application's end-users and forbids redistribution/derivative works; owner/legal + vendor confirmation required before any use |

## 6. UNRESOLVED / quote-required register

1. Current free-credit balance of any real account — no key, no authorised balance check performed.
2. WhoisFreaks commercial-evaluation, benchmark-publication, ML-training, derived-data and redistribution rights for API data and for the free NRD sample — written vendor confirmation required; public docs do not grant them.
3. Separate Connectors Privacy Policy (MCP / ChatGPT / AI clients) not reviewed.
4. Credit treatment of 206 partial and 210 cached WHOIS responses; cost of 408 / 5xx / timeout retries.
5. Pricing-page vs credit-ledger conflict on IP WHOIS / ASN WHOIS / Bulk WHOIS cost.
6. SSL rate-limit category and exact chaining cost interpretation.
7. Sample-specific throttling / credit behaviour for v3.3 sample streaming and `offset` handling.
8. Actual free-tier behaviour under load (429 headers, 1 DB rpm) — unmeasured.
9. Whether the `whois=false` sample retains any personal data in practice (must be verified on any authorised acquisition).

## 7. Conclusion

Official documentation establishes the published credit economy and restrictive licence terms, but provides **no** evidence of provider performance in PROTEUS and **no** commercial/evaluation rights grant. Stage 2 is **BLOCKED**. Nothing in this document authorizes account creation, a balance check, an API call, a sample download, credit consumption or use of any returned data.
