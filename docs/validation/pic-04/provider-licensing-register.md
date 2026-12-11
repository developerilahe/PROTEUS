# PIC-04 — Provider Licensing Register

Verified 2026-12-11 against official provider documentation. $0 spent; no
subscriptions, trials, or activations. Credential *presence* was never
treated as usage rights.

## WhoisJSON (production adapter, default-off)

- Official terms: https://whoisjson.com/terms-of-service (last updated 2026-02-09)
- Free Basic plan: **1,000 requests/month, 20 req/min**, all endpoints
  (code defaults in `core/providers/whoisjson.py` QuotaConfig and
  `core/provider_accounting.py` match exactly).
- Permitted: integrating WHOIS/DNS/SSL data into own applications;
  **displaying API data within your products, provided attribution to
  WhoisJSON where feasible** (§4 Acceptable Use). One account per
  person/entity; duplicate accounts = permanent ban.
- Prohibited: reselling/sublicensing/**redistributing the API key or data**
  unless explicitly authorized under a commercial agreement (§3.2);
  bulk harvesting for competing services; circumventing quotas.
- Retention/redistribution: API responses cached 3h provider-side; raw data
  originates from public registries but the structured/presentation layer is
  WhoisJSON's IP (§6). Customer bears GDPR/CCPA/ICANN compliance for WHOIS data.
- Assessment: display-with-attribution path is documented for a product;
  raw-data redistribution is not permitted. **Commercial readiness:
  CONDITIONAL** (attribution surfacing + no raw redistribution + GDPR handling).

## IPinfo — Lite adapter only (production code uses Lite)

- Official Lite page: https://ipinfo.io/lite — Lite database **and API**
  released under **CC BY-SA 4.0**; commercial use permitted with attribution
  ("IP address data is powered by IPinfo" link). Unlimited Lite API requests.
- General IPinfo Terms (https://ipinfo.io/terms, updated 2026-11-23) govern
  non-Lite API data: self-service plans carry an End-User License; selling a
  product built on that data requires a separate Commercial/OEM written
  agreement. PROTEUS integrates **Lite only** (`core/providers/ipinfo.py`),
  whose records carry `ATTRIBUTION_NOTE` (CC BY-SA 4.0) into provenance.
- Attribution must remain visible wherever Lite labels are displayed
  (dossier provider labels, per DEMO-03C).
- Assessment: **commercial use of Lite data is permitted with attribution**;
  non-Lite IPinfo data would require a Commercial license (not held, not sought).

## WhoisFreaks / DNSniffer (experimental clients)

- Offline-contract validated only (`experiments/discovery/adapters/`).
- DEMO-03C classification preserved: WhoisFreaks blocked for production
  (deferred terms), DNSniffer customer rights unresolved; both denied at
  durable/customer sinks. No new rights established in PIC-04; not activated.

## AbuseIPDB / Pulsedive / AlienVault OTX (HCD operations only)

- No production adapters exist. Transport contract suites pass offline.
- OTX live functionality was not established in PDEI-01 (auth-only).
- No commercial-usage determination made; would require per-provider review
  before any production adapter work.

## abuse.ch / URLhaus

- **Restrictions preserved.** URLHAUS_AUTH_KEY blank; commercial use
  unresolved (DEMO-03C). No permitted usage path established in PIC-04;
  remains blocked.

## Summary

| Provider | Free tier | Commercial path | Redistribution | Attribution |
|---|---|---|---|---|
| WhoisJSON | 1,000/mo, 20/min | Display-with-attribution in own product (ToS §4) | Prohibited w/o commercial agreement | Required where feasible |
| IPinfo Lite | Unlimited (Lite API) | CC BY-SA 4.0 permits commercial use | Data may be redistributed under CC BY-SA terms; reselling *subscriptions* needs OEM | Required (link credit) |
| WhoisFreaks | — | Not established | — | — |
| DNSniffer | — | Not established | — | — |
| AbuseIPDB/Pulsedive/OTX | — | Not reviewed for production | — | — |
| URLhaus | — | **Blocked** | Prohibited | — |
