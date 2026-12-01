# DIE-05B — Credit Accounting Report (proposed ledger, no credits consumed)

**Status:** documentation-only. **No API call, account, key, purchase, download or credit consumption occurred.** The starting balance is **UNVERIFIED**. Proposed ceilings are **not authorization**: this prompt does not authorize any credit use or balance check until the owner approves the exact activity in writing.

**Access date:** 2026-11-29 (official WhoisFreaks pricing, credit-usage, rate-limiting, errors and terms pages). Repository `HEAD = 6526d1fb373019d99c71358bf6b5f86021573a35`.

## 1. Published facts vs verified state

| Item | Official statement (2026-11-29) | Verified state here |
|---|---|---|
| Signup grant | 500 free API credits, no card; "never expire" | Published entitlement only |
| Current account balance | Obtainable from `GET https://api.whoisfreaks.com/v1.0/whoisapi/usage?apiKey=<API_KEY>` (also dashboard / low-credit notices) | **UNVERIFIED** — no key, no account, no usage request |
| Credits consumed by this research | n/a | **0** — no request of any kind was made |
| Credit scope | One pool across APIs and lookup tools, including bulk API calls; excludes website bulk/utility tools, uploads/downloads, monitoring and databases | Verified from official pages only |
| NRD sample | Separate dataset product, not API credits; `whois=false` sample needs no key | No download performed |

## 2. Ledger design (to be implemented only if authorized)

Append-only, one row per planned or completed billable action. No row may be edited; corrections are new rows with a `supersedes` reference.

| Field | Purpose |
|---|---|
| `entry_id`, `timestamp_utc`, `actor` | Unique, ordered attribution |
| `experiment_id`, `owner_authorization_ref` | Ties each debit to an approved activity; rows without an authorization ref are `PROHIBITED` |
| `endpoint`, `method`, `query_fingerprint` | Identifies the billed service without storing raw personal lookup values where avoidable |
| `planned_credits`, `debited_credits`, `balance_before`, `balance_after` | Budget and reconciliation; `balance_after = balance_before - debited_credits` |
| `http_status`, `response_class` (success / 4xx / 429 / 206 / 210 / 5xx) | Separates documented free failures from potentially billable ones |
| `rate_limit_allowed`, `rate_limit_remaining`, `rate_limit_remaining_time_ns` | Recorded from response headers; nanoseconds converted to seconds |
| `page_index`, `page_size`, `certificate_count` | Determines page-based costs (reverse WHOIS, historical/reverse DNS) and SSL chaining |
| `usage_api_snapshot` | Periodic authoritative check via the Credits Usage API, with its own timestamp |
| `discrepancy_note`, `supersedes` | Reconciliation and audit trail |

**Reconciliation rule:** local ledger sum must equal (balance before first authorized action − current usage-API balance), allowing only documented 4xx/429 zero-cost rows. Any mismatch pauses the experiment and returns to the owner. Rate-limited (429) and 4xx requests are recorded at `debited_credits = 0`; 206/210/5xx/timeout rows are recorded as `debited_credits = UNVERIFIED` until vendor confirmation and must be treated as billable for ceiling purposes.

**Failure modes to be checked before any authorized run:** empty/invalid query populations (no debit without a query); boundary values (credit exhaustion → documented 413; 1 DB rpm → 429); concurrency (duplicate/retried requests double-debiting; single named operator only); state assumptions (cached 210 responses counted as live observations — prohibited by the integrity rules).

## 3. Official cost table used for budgeting

| Endpoint | Cost | Unit |
|---|---|---|
| Live WHOIS | 1 | successful query |
| Historical WHOIS | 2 | successful query (all records in one response) |
| Reverse WHOIS | 5 | page (default 50; mini 100 records) |
| Live DNS | 1 | successful query |
| Historical DNS | 2 | page (100 records/page) |
| Reverse DNS | 5 | page (max 100 records) |
| Subdomain discovery | 2 | successful query |
| SSL intelligence | 1 (+1 per 2 certificates when chaining) | lookup / certificate pair |
| NRD domain-only sample (`whois=false`) | No API-credit price published; not an API-credit product | separate free sample / paid dataset |

Free-plan rate limits: 10 live / 5 bulk / 1 DB rpm. 4xx and 429 responses do not consume credits; 206/210/5xx and retry costs are `UNRESOLVED`.

## 4. Proposed ceiling (NOT approved)

| Item | Proposed value | Status |
|---|---|---|
| Maximum credit consumption for the whole DIE-05B Stage 2 experiment | **500 credits** | **PENDING owner approval — NOT authorized** |
| Reserve never to be spent | **50 credits** | PENDING owner approval |
| Usable experiment envelope | **450 credits** (= 500 − 50) | PENDING owner approval |
| Stop rule | Any projected breach pauses the run and returns to the owner; reserve may not be borrowed | PENDING owner approval |
| Balance check | One owner-authorized usage-API/dashboard read to establish the real starting balance before any debit | **NOT performed** |

Illustrative **planning** envelope only (no activity approved): 100 live WHOIS (100) + 25 historical WHOIS (50) + 10 reverse-WHOIS pages (50) + 50 live DNS (50) + 25 historical-DNS pages (50) + 10 reverse-DNS pages (50) + 50 subdomain lookups (100) = **450 credits**. SSL lookups and paging beyond these caps require a separate decision. The NRD `whois=false` sample is outside the API-credit pool but is a separate data-acquisition decision with unresolved rights (`DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md §4`).

## 5. Approved query population — none approved

No domain, brand, registrant, IP, TLD or sample query population has been approved by the owner. Any future request must name the exact population, frozen before the first pull, consistent with `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md` (20–30 owner-supplied unseen brands, owner-signed inventory, independent labels, frozen hashes). No personal-data query (reverse WHOIS by registrant email/name, WHOIS contact fields) is authorized by default.

## 6. Record of this session

- Credits consumed: **0**.
- Balance checks performed: **0**.
- Accounts created / keys obtained / agreements accepted / purchases / downloads: **0**.
- Starting balance: **UNVERIFIED** until an owner-authorised check.
- Stage 2: **BLOCKED — OWNER AUTHORIZATION REQUIRED**.
