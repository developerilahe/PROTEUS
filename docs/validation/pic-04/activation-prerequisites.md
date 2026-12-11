# PIC-04 — Provider Activation Prerequisites (owner-gated; nothing activated)

PIC-04 kept all production providers **disabled** (existing default-off
gates unchanged, hosted environment untouched). Before any future activation
of WhoisJSON or IPinfo Lite, each item below must be confirmed by the owner:

## WhoisJSON
1. Account held under the entity that will operate PROTEUS (ToS: one account
   per person/entity; duplicate accounts = permanent ban).
2. Attribution "where feasible" surfaced wherever WhoisJSON-sourced fields
   are displayed (dossier/report), and **no raw-data redistribution/export**
   of WhoisJSON payloads to tenants beyond display.
3. GDPR/CCPA handling for WHOIS registrant data documented (lawful basis,
   minimisation — contacts are already discarded by the adapter's schema
   sanitizer), plus ICANN-policy compliance note.
4. Quota budget agreed: Basic free tier = 1,000 req/mo, 20/min (code ledger
   enforces these defaults; per-scan cap 20 in `core/provider_accounting.py`).
   Any paid tier is a separate owner spend decision ($0 in PIC-04).
5. Fresh bounded live contract check (single documented example domain,
   usage rights confirmed) — PIC-04 performed none; PDEI-01 evidence is
   historical (2026-12-09).

## IPinfo Lite
1. Attribution link/credit ("IP address data is powered by IPinfo") visible
   on website/app surfaces that display Lite-derived labels — code already
   carries `ATTRIBUTION_NOTE` (CC BY-SA 4.0) in provenance/labels; UI
   placement to be owner-verified before enabling.
2. Confirm only Lite endpoints/fields are used (adapter is Lite-specific;
   non-Lite IPinfo API data would need a Commercial license — not held).
3. Cache/retention: Lite terms permit caching for own use; no building a
   competing copy of the database; delete on plan end per general terms
   where applicable to API data (CC BY-SA data itself is redistributable
   under its terms with attribution/share-alike).
4. Fresh bounded live contract check under the same constraints as above.

## All providers
- Existing env gates stay off by default; activation is per-environment
  config reviewed outside this checkpoint series.
- No provider activation in the hosted environment without explicit owner
  instruction (PIC-04 constraint, preserved).
