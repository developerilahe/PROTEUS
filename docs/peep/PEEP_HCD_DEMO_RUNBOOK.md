# PEEP-02-HCD demo runbook (experimental only)

## HCD5 current workflow

Verification of the retained HCD4 population; no new broad acquisition. Use the
same disposable loopback PostgreSQL infrastructure with
`PROTEUS_HCD_CHECKPOINT=HCD5`, `PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY=1`,
`PROTEUS_ENV=development`, and `PROTEUS_HCD3_DATA` set to the external
`hcd5-research` directory. Provider research loads credentials with
`providers_only=True`.

Run serially (each takes the `.execution-lock`; never run two at once):
1. `peep02_hcd5_freeze.py --external ../hcd5-research` — freeze the 600-identity
   cohort and 261 blinded review items before any network request.
2. `peep02_hcd5_dns.py --external ../hcd5-research` — bounded Quad9 (9.9.9.9)
   UDP/53 verification (A/AAAA/CNAME/MX/SPF/DMARC), durable de-duplication,
   6,000-query ceiling. Google/Cloudflare/Quad9 DoH (TCP/443) is egress-blocked
   here, so the resolver is reached over standard UDP/53. Resumable: completed
   queries are served from the journal, not refetched.
3. `peep02_hcd5_enrich.py --external ../hcd5-research` — provider WHOIS
   registration (WhoisJSON first, WhoisFreaks fallback), registrable-domain dedup.
4. `peep02_hcd5_infra.py --external ../hcd5-research` — IP/infrastructure and
   existing threat-indicator enrichment within provider ceilings.
5. `peep02_hcd5_evaluate.py --external ../hcd5-research` — V0–V6, coverage,
   displacement, readiness; writes results/coverage/ledger manifests.

Authoritative bulk RDAP is intentionally NOT run (registry terms forbid high-volume
automated access). Registration evidence is provider WHOIS, never reported as RDAP.
A stale `.execution-lock` from a killed run must be removed before restarting; the
run is resumable and never silently refetches completed queries.

Sign in, select REPLAY and the Verification source, inspect the HCD5 verification
panel (DNS states, mail states, registration, investigation-ready, priority
reasons, maliciousness UNKNOWN). The blinded review workflow records real reviewer
decisions only. Real Firefox:
`python scripts/eval/peep02_hcd5_browser.py --external ../hcd5-research`.
Add `--check-rate-limit` to assert a sixth run returns HTTP 429. Evidence is
persisted incrementally (`browser-partial-<brand>.json`) and consolidated into
`browser-evidence-<first-brand>.json`; aggregate with
`peep02_hcd5_acceptance.py --external ../hcd5-research` (writes
`peep02_hcd5_acceptance.json`).

If the local demo discovery quota (5/hour, app-internal PostgreSQL counters) blocks
acceptance, reset it with the TEST-ONLY utility
`hcd5_local_quota_reset.py --receipt <external>/local-quota-reset.json`. It refuses
any non-loopback or non-`proteus-hcd3-local` target, deletes only active discovery
counters, and never changes limiter code/configuration or external provider quotas.
Owner authorization is required; this is for local acceptance testing only.

## HCD4 workflow (historical)

Use the same disposable loopback PostgreSQL infrastructure. Set
`PROTEUS_HCD_CHECKPOINT=HCD4`, `PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY=1`,
`PROTEUS_ENV=development`, and `PROTEUS_HCD3_DATA` to the external
`hcd4-research` directory. Supply a local-only database environment file;
provider research loads credentials with `providers_only=True`. Restart the
backend and Vite after implementation changes before browser acceptance.

Acquire serially with `peep02_hcd4_collect.py`, `peep02_hcd4_nrd.py`, then
`peep02_hcd4_enrich.py`; all are under `scripts/eval` and require `--external`.
Do not rerun merely to refresh data. Failed requests and deleted caches are not
automatically retried. Evaluate using `peep02_hcd4_evaluate.py --external
../hcd4-research --hcd3 ../hcd3-research`.

Before replay or after retention expiry:
`python scripts/eval/peep02_hcd4_purge.py --external ../hcd3-research ../hcd4-research`.
This is a one-shot inventory purge, not continuous acquisition. Unrelated files
are preserved; tombstoned artifacts cannot be restored through cache replay.

Sign in, select REPLAY and qualified sources, inspect observed/predictive lists,
source counts, evidence priority, ten independent states, passive mail and
provenance. Missing evidence is UNKNOWN/unavailable. `/cases` navigation creates
no case automatically. Live lookups require admin and existing observed identity.

Real Firefox: `python scripts/eval/peep02_hcd4_browser.py --external
../hcd4-research`. `--brands` selects a subset; `--check-rate-limit` asserts the
next request is blocked only after the user's five-request allowance is consumed.
Keep the existing five/hour limits. If a failed acceptance attempt consumes a
slot, continue after the natural window expires; never clear quota rows.
Screenshots and per-session evidence stay external. Acceptance manifest carries
implementation hashes and aggregate checks.

HCD4 closure exception: the owner subsequently authorized one local demo-user
quota reset. The reset removed only that user's discovery counter in disposable
PostgreSQL; the prior blocked-request test remains recorded. This is not a
provider-budget reset or a change to application rate-limit enforcement.

Historical workflows below retain their original checkpoint context.

## HCD3 current application workflow

Status: **PARTIAL**. Use the disposable local PostgreSQL database on
`127.0.0.1:55439`, never shared Neon. Apply migrations and create a local verified
user using the existing auth service. Start one backend worker on loopback port
8000 and frontend on 3000. Set `PROTEUS_ENV=development`,
`PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY=1`,
`PROTEUS_HCD3_DATA=C:\Users\hm\AppData\Local\Temp\opencode\hcd3-research`.
Provider keys may be loaded from `PROTEUS_ENV_FILE`; never place raw responses in Git.

Sign in and visit `/experimental-discovery`. Select sources and REPLAY first.
Suggested five-brand walkthrough: PayPal, USPS, Netflix, Amazon, IBM. These are
demo choices, not five completed browser acceptances. IBM demonstrates ambiguous
alias exclusion and preservation of predictions when discovery is unavailable.

Inspect relevance/provenance, observed versus predictive lists, cumulative quota
counts and retained selective evidence. Admins can request LIVE discovery or
bounded existing-data WhoisJSON/OTX lookups on observed candidates. Cached results
are explicitly labelled CACHE. Navigation to `/cases` opens the authorized case
workspace; it does not automatically create a case or inspect a target website.

Limits are five discovery runs and five live evidence requests per user per hour.
Do not bypass limits for demonstrations. Do not run acquisition scripts alongside
the app; the durable ledger is one checkpoint budget. A stale `.execution-lock`
after an interrupted worker requires verifying no worker is running before removal.

`scripts/eval/peep02_hcd3_browser.py --external ../hcd3-research` runs real Firefox
WebDriver against these services with `PROTEUS_HCD3_DEMO_EMAIL` and
`PROTEUS_HCD3_DEMO_PASSWORD` supplied externally. It requires geckodriver on 4447.
Screenshots and detailed evidence stay outside Git. Thirteen checks passed before
the final hardening edits; rerun final-code acceptance before claiming completion.

The original CLI workflow below is historical.

This workflow is isolated from production scoring, `/api/scan`, deployment and
shared Neon. It uses a disposable local working directory and writes raw
provider responses only outside Git.

## 1. Preconditions

- Working tree: `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`
- Python: `C:\Users\hm\AppData\Local\Temp\opencode\cp5-audit-reports\ci2-clean-venv\Scripts\python.exe`
- Frozen profiles: `docs/peep/manifests/peep02_cgo3_brand_profiles.json`
- External research directory: `C:\Users\hm\AppData\Local\Temp\opencode\cgo2-research-v1`

The eight provider keys are read only by presence check. If a key is absent,
that provider is reported UNAVAILABLE and no request is made. DNSniffer public
keyword search needs no key.

## 2. Single-brand live demo

```
python scripts/eval/peep02_hcd_demo.py \
  --profiles docs/peep/manifests/peep02_cgo3_brand_profiles.json \
  --brand usps \
  --external ../cgo2-research-v1 \
  --mode live \
  --capacity 50 \
  --k 10
```

Output: predictive candidates, retrieved observed candidates, source
contributions, a deduplicated ranked pool, match explanations, evidence
references, quota ledger, unavailable providers and explicit UNKNOWN
enrichment. Full evidence payload: `<external>/hcd-demo-payload.json`.

Other brands can be selected by changing `--brand`; valid names are the `id`
values in the frozen profile manifest.

## 3. Replay demo (no network)

```
python scripts/eval/peep02_hcd_demo.py ... --mode replay --brand usps
```

Replay reads lawfully retained DNSniffer responses from
`../die05br/dnsniffer/responses` and sets `replay_not_live: true`. Never present
these as newly fetched results.

## 4. Full bounded experiment

```
python scripts/eval/peep02_hcd_run.py \
  --external ../cgo2-research-v1 \
  --profiles docs/peep/manifests/peep02_cgo3_brand_profiles.json \
  --qualification docs/peep/manifests/peep02_hcd_provider_qualification.json \
  --acquisition docs/peep/manifests/peep02_hcd_acquisition.json \
  --full-results ../cgo3-research/hcd-full-results.json \
  --results docs/peep/manifests/peep02_hcd_results.json \
  --mode live
```

Ceilings enforced in code: 80 DNSniffer attempts, 150 MB transfer, 250,000
observations, 500 MB extracted data, $0. One attempt per request, no retry.
Raw responses and candidate identities stay in the external directory; only
aggregate manifests are committed.

## 5. Interpretation rules

- Brand relevance is a transparent M4 matcher score, not ownership or maliciousness.
- Provider-reported threat association is not an independent verdict; all discovery candidates carry `NO_THREAT_VERDICT`.
- No phishing recall/precision claim is made against historical labels.
- Multiple source attributions are not independent corroboration.
- Missing enrichment fields remain UNKNOWN; no silent fallback.

## 6. Frontend/backend boundary

No production route, API schema, scoring weight, deployment flag or shared
database is modified. The frontend `/demo` page remains a separate presentation
concern; do not connect this experimental runner to `/api/scan` without a new
owner authorization and a dedicated acceptance protocol.
