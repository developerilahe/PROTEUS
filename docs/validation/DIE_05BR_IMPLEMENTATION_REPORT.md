# DIE-05BR — Implementation Report (documentation only)

**Status:** documentation only. No code, test, CI, provider, account, purchase, credential, network, download, scan or Neon change was made by this report. It records documentation authored on **2026-11-29** in `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. Official sources were read on 2026-11-29. No gate is passed or bypassed.

## 1. SHA / state

| Item | Verified value / status |
|---|---|
| Baseline SHA | `65ff68efbef339b845bab42714710fcd6005ab4a` — "feat: add bounded WhoisFreaks evaluation and Stage 2 preparation" (2026-11-29 10:49:07 +0400), verified with `git rev-parse HEAD` and `git show -s --format=fuller`. |
| Working tree at baseline | Clean for tracked files (`git status --short --untracked-files=no` returned no entries). |
| Prior Stage 1 final SHA | `6526d1fb373019d99c71358bf6b5f86021573a35` (`docs/validation/DIE_05B_IMPLEMENTATION_REPORT.md`). |
| Final SHA | **PENDING** — no new commit was made by this documentation-only report. |
| Tests / CI outcome for DIE-05BR | **PENDING** — no DIE-05BR code or test was added; full suite and CI not executed by this report. |
| G3-B / G3-C / G4 decisions | **PENDING** — no licensed source, no independent labels, no measured incremental coverage, no production wiring. |

## 2. Documentation owned by this report

New files (all documentation only):

1. `docs/intelligence/DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md` — per-provider/capability permission matrix (11 activities, six statuses, blocked-activity notes, 8 owner decisions, official URLs).
2. `docs/intelligence/DIE_05BR_REAL_PROVIDER_EVALUATION.md` — real-provider execution ledger, every result **PENDING**.
3. `docs/intelligence/DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md` — incremental-coverage contract, all metrics **PENDING / UNKNOWN**.
4. `docs/intelligence/DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md` — proposed fail-closed permission architecture (no implementation).
5. `docs/intelligence/DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md` — constraints and non-goals for the later DIE-07 track.
6. This file.

Status updates only (no substantive rewrite): `docs/intelligence/DIE_01_GAP_REGISTER.md`, `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`.

Correction only: `docs/validation/DIE_05B_STAGE_2_IMPLEMENTATION_REPORT.md` — now describes the committed final WhoisFreaks experimental client and the 20 executed provider tests. No other file was touched.

## 3. Engineering decisions recorded

| ID | Decision | Rationale |
|---|---|---|
| ED-01 | Use the exact statuses `PERMITTED`, `PERMITTED WITH CONDITIONS`, `PROHIBITED`, `REQUIRES AGREEMENT`, `UNRESOLVED`, `NOT APPLICABLE`. | No silent upgrade of an unstated right. |
| ED-02 | Treat `UNRESOLVED` as blocked for the named activity; record what is blocked. | Required by the task; prevents "no answer" being read as "yes". |
| ED-03 | Separate collection, caching, storage, derived use, display, export, external AI and benchmark publication into distinct cells. | A licence for one activity does not grant another. |
| ED-04 | Report all real-provider and incremental results as **PENDING**, and missing metrics as `UNKNOWN`, never `0`. | No fabrication; 0 would imply a measured absence. |
| ED-05 | State the IPinfo repo fact precisely: `core/intel.py:230` is only an external link; there is no API integration. | Avoid implying data collection that does not exist. |
| ED-06 | Keep WhoisFreaks deferred at credits 0; Google Web Risk excluded; all existing integrations retained. | No account/purchase/activation; no removal of user work. |
| ED-07 | Make permission a pre-transport, fail-closed policy gate in the architecture proposal; offline transport default. | Mirrors the committed experimental client's safety properties. |
| ED-08 | No code, test, CI, account, purchase, live request, download or dataset change. | Strict scope of this assignment. |

## 4. Verified facts carried into the docs

- DNSniffer: terms permit security research, threat intelligence, cybersecurity investigations, academic research and legitimate business purposes; API key used securely and rate limits required; data scraping/harvesting prohibited. OpenAPI 3.1 at `/api/v1/openapi.json` documents `/domains`, `/subdomains`, `/subdomains/search` (CT ClickHouse trigram, `q` ≥ 3), `/dns/{domain}` and `/dns/{domain}/history` (A/AAAA/NS/MX/TXT, intervals), `/datasets`, `/monitors`. Commercial display/redistribution/derived rights **UNRESOLVED** beyond "legitimate business purposes". <https://dnsniffer.com/terms>, <https://dnsniffer.com/api/v1/openapi.json>.
- WhoisJSON: Basic $0, 1,000 requests/month shared, 20 req/min; all plans including free allow commercial use in SaaS/internal/client dashboards subject to ToS; `Authorization: TOKEN=...`; endpoints `/whois`, `/nslookup`, `/ssl-cert-check`, `/subdomains`, `/domain-availability`, `/domain/email-intelligence`, `/reverseWhois`; 3-hour cache, `_forceRefresh=1` costs 2x; `Remaining-Requests` header; OEM/resale requires written agreement; GDPR/ICANN compliance is the user's responsibility. <https://whoisjson.com/pricing>, <https://whoisjson.com/documentation>, <https://whoisjson.com/terms-of-service>.
- IPinfo: at baseline SHA, no API integration in repo (`core/intel.py:230` external link only); Lite API `https://api.ipinfo.io/lite/{ip}?token=...`, unlimited, country/continent/ASN/`as_name`/`as_domain`; CC BY-SA 4.0 commercial use permitted with attribution; redistribution permitted with attribution; resale/OEM requires written consent; no city/VPN/proxy data in Lite. <https://ipinfo.io/developers/lite-api>, <https://community.ipinfo.io/t/ipinfo-lite-faq/6768>, <https://ipinfo.io/terms-of-service>.
- Existing providers: VirusTotal/URLhaus adapters, OTX links/fixtures, SSLMate experimental CT spike, native DNS/RDAP/TLS; ThreatFox and AbuseIPDB have no adapter. Research-only/restricted rights marked `UNRESOLVED` where not verified. No integration removed.

## 5. Verification performed

- Git SHA/commit metadata: `git rev-parse HEAD`, `git show -s --format=fuller 65ff68ef…`, `git status --short --untracked-files=no` — results recorded in §1.
- Official pages fetched read-only on 2026-11-29: DNSniffer terms, DNSniffer `/api/v1/openapi.json`, WhoisJSON pricing/documentation/terms-of-service, IPinfo Lite API docs, IPinfo Lite FAQ, IPinfo Terms of Service. All quoted rights in §4 trace to those pages.
- Repo reads: `core/intel.py:215-244`, `core/enrichment/reputation.py`, `experiments/providers/whoisfreaks/{__init__,client}.py`, `tests/providers/test_whoisfreaks_client.py`, plus the DIE-05A/B/DIE-05C documents listed as sources.
- Targeted provider tests (for the Stage 2 report correction only): `py -m pytest tests/providers/test_whoisfreaks_client.py -q --confcutdir=tests/providers -p no:cacheprovider` → **20 passed**. A plain `py -m pytest` invocation failed during `tests/conftest.py` import because `alembic` is not installed in this environment; `--confcutdir` isolated the offline provider test file. This is a read-only verification, **not** a DIE-05BR code/test change and **not** a full-suite or CI result.

## 6. Limitations / not verified

- No real account balance, quota, endpoint behaviour, rate-limit response or credit consumption was observed.
- No real provider request, sample download, purchase, agreement or live scan was executed.
- No incremental coverage, precision, recall, cost or latency was measured; all such values are `UNKNOWN`.
- No legal opinion is given; vendor rights that are not explicitly stated stay `UNRESOLVED`.
- No full test suite, no CI run, no production deployment and no schema change was performed by this report.
- Nothing here passes G3-B/G3-C/G4 or closes `DIE-GAP-006/237/402/406/416`.


## Final validation and decisions

Final local/remote SHA recorded in the owner-facing response. Backend offline suite 1,423 passed, 441 skipped, 8 subtests; provider/discovery suites 252 passed, 1 skipped; evaluation and frontend verified in final CI. Provider policy registry enforces capability-level permissions with fail-closed unknowns and a narrow production safeguard. DNSniffer = REAL EVALUATION COMPLETED / brand-conditioned, further experimentation only. WhoisJSON = REAL EVALUATION COMPLETED / conditional commercial, fallback/on-demand, no production promotion from this sample. IPinfo = REAL EVALUATION COMPLETED / attribution required, projection defects block production wiring. WhoisFreaks = BLOCKED/DEFERRED, 0 credits. Google Web Risk = excluded. G3-B engineering readiness PASS WITH LIMITATIONS; empirical discovery effectiveness NOT DEMONSTRATED.

