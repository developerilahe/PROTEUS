# DIE-05BR — Provider Permission & Governance Architecture

**Status:** proposed architecture documentation only. No code, test, CI, policy file, account or live request was changed by this document. Baseline SHA: `65ff68efbef339b845bab42714710fcd6005ab4a`. Source access date: **2026-11-29**.

This document describes how the permission matrix (`DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`) should be enforced if and when a provider is authorized. It is a design contract, **not** an implementation and **not** an authorization.

## 1. Design principle

Licence permission is a **pre-transport gate**, not a readme note. Every provider call must be reducible to the tuple:

`(provider, capability, activity, tenant_context, policy_version)`

If any element is missing, or the matrix cell is `UNRESOLVED`, `PROHIBITED` or blocked, the default is **deny**. Permission is never inferred from "the endpoint exists", "the key works", or "the data is public".

## 2. Layers

| Layer | Responsibility | Failure behaviour |
|---|---|---|
| L0 — Identity & source registry | Named provider + capability; no anonymous "external enrichment" bucket. Provider exact match, allowlisted relative HTTPS paths only. | Unknown source → deny before request. |
| L1 — Permission resolver | Looks up the exact matrix cell for the activity (`internal research` … `benchmark publication`) and policy version. | Missing/`UNRESOLVED` cell → deny with reason `LICENCE_UNRESOLVED`. |
| L2 — Owner authorization | Separate, explicit, recorded decision (OD-01…OD-08). Not satisfied by an API key. | Absent/expired decision → deny with `OWNER_AUTHORIZATION_REQUIRED`. |
| L3 — Budget & quota | Credits/quota/rate limits (`Remaining-Requests`, WhoisFreaks credit ledger pattern); reserve before call, reconcile after, record overruns. | Limit exceeded → deny before transport; never hide spend. |
| L4 — Transport | Offline by default; injected deterministic transport for tests; live transport requires explicit opt-in, TLS verification, allowlisted base URL, strict timeouts, response-size cap, one attempt/no retries, key-free metadata. | Any deviation → deny; no key-bearing URL in logs/errors. |
| L5 — Schema & minimization | Validate response shape, discard non-allowlisted fields (registrant email, `apiKey`, personal WHOIS), retain only required domain-level fields. | Invalid record → failed outcome with reason, no positive finding. |
| L6 — Provenance | `PROVIDER_REPORTED` source/entity/observation-time/collection-time/scope; explicit `failed`/`unavailable` outcomes; no threat verdict from enrichment alone. | Incomplete provenance → inadmissible, not silently promoted. |
| L7 — Storage & retention | Attribution carried with derived data; bounded cache TTL; no copy of provider database; delete on plan end per applicable terms; agreed raw retention; tenant-scoped access. | Retention/attribution missing → block display/export. |
| L8 — Presentation & egress | Customer display, export and external-AI forwarding are separate activities with separate cells; labels survive UI, reports and AI summaries. | Cell not granted → block that surface, not the whole source. |

The pattern already visible in the committed experimental WhoisFreaks client (`experiments/providers/whoisfreaks/`: endpoint allowlist with explicit costs, `NoNetworkTransport` default, `HttpTransport` explicit `enable_live`, fail-closed `CreditLedger`, bounded pagination, schema sanitization, provenance) is the **reference shape** for L0–L6. This document proposes no change to that client and no production wiring.

## 3. Activity separation rules

1. **Collection ≠ display ≠ export.** A source permitted for internal research is not thereby permitted for customer display, raw export, resale or benchmark publication.
2. **Attribution is data, not a footer.** For CC BY-SA 4.0 (IPinfo Lite) and WhoisJSON's "attribute where feasible" clause, attribution must travel with cached, derived and displayed records. Share-alike obligations must be reviewed before derived datasets are published.
3. **Scraping is never a fallback.** DNSniffer explicitly prohibits data scraping/harvesting; WhoisJSON prohibits bulk harvesting to build a competing service; IPinfo ToS prohibits site scraping. Only documented authenticated endpoints are admissible.
4. **Rate limits are licence terms.** DNSniffer: key securely + rate limits; WhoisJSON: 1,000/month + 20/min, `Remaining-Requests`, `_forceRefresh=1` = 2x; IPinfo Lite: unlimited but token required.
5. **External AI is its own decision.** No verified source grants AI-training or third-party model forwarding rights; all such cells are `UNRESOLVED` and blocked.
6. **Benchmark publication is its own decision.** No verified source grants publication of raw or derived provider data; all such cells are `UNRESOLVED` except IPinfo Lite's attributed CC BY-SA redistribution, which still needs OD-04/legal sign-off for a specific publication.
7. **Deferred sources stay off.** WhoisFreaks remains at credits 0 with no live transport; Google Web Risk is excluded.
8. **Existing integrations are preserved.** VirusTotal/URLhaus adapters and all OSINT links/fixtures remain in place; `UNRESOLVED` rights block new commercial activation, not removal.

## 4. Gate sequencing

```
permission cell resolved  →  owner decision recorded  →  bounded execution
        →  provenance + attribution + retention  →  separate display/export/AI/publication decision
```

G3-B (licensed source + permission) precedes any real pull. G3-C (measured incremental coverage with independent labels) precedes any discovery claim. G4 precedes production discovery. No layer is bypassed by a passing layer above it.

## 5. Enforcement checklist for the future implementing agent

- [ ] Matrix cell for provider/capability/activity is not `UNRESOLVED`/`PROHIBITED`/blocked.
- [ ] Owner decision ID and timestamp recorded; policy version pinned.
- [ ] Credential read from allowlisted key material only; key never in URL, metadata, log or error.
- [ ] Endpoint on allowlist with explicit cost; unknown cost blocks before transport.
- [ ] Offline default; live opt-in explicit; TLS on; timeouts bounded; one attempt.
- [ ] Quota/credit reserved before call, reconciled after; overrun recorded.
- [ ] Response validated; personal/non-allowlisted fields discarded.
- [ ] Provenance complete and `PROVIDER_REPORTED`; failures explicit; no threat verdict invented.
- [ ] Attribution attached; retention/delete rule applied; tenant scoping intact.
- [ ] Display, export, external AI and publication checked as separate cells.
- [ ] Result documented with exact command, SHA, counts and artifact path; no `UNKNOWN` reported as `0`.

## 6. Open decisions (all PENDING)

OD-01 DNSniffer commercial rights; OD-02 WhoisJSON ToS/quota/attribution; OD-03 WhoisJSON OEM written agreement; OD-04 IPinfo Lite attribution and SaaS scope; OD-05 reject city/VPN/proxy claims for Lite; OD-06 WhoisFreaks deferred; OD-07 official terms for existing providers; OD-08 G3-B authorization. All are listed in the licensing matrix §4 and remain **PENDING**.

## 7. Relationship to other tracks

- `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md` — the permission source of truth.
- `DIE_05BR_REAL_PROVIDER_EVALUATION.md` and `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md` — results, both PENDING.
- `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md` — how these rules constrain the later enrichment work.
- `docs/validation/DIE_05BR_IMPLEMENTATION_REPORT.md` — baseline/final SHA and verification status.
