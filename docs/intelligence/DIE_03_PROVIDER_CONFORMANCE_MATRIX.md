# DIE-03 — Provider Conformance Matrix

**Status:** conformance inventory against the unified evidence contract. Documentation only; no code/test/CI changes, no Neon, no live scans.

**Evidence convention:** every cell was read from the cited file/line at HEAD `3ca4ecc4`. `app.py`, `app.py` route lines and provider modules were stable, but `core/resolver.py`, `core/intel.py`, `core/intelligence/evidence.py` and `evaluation/*` were edited **concurrently** during authoring: line numbers for those files are a verified snapshot, not a frozen final commit. Re-verify before patching. "Wired" means a production call path exists in `app.py`/`core/`, **not** that a live provider was contacted successfully. Historical test counts are report claims, not results re-executed here (`DIE_01_CAPABILITY_MATRIX.md:7`). Value classes follow `DIE_01_INFORMATION_GATHERING_MATRIX.md:8-11`: **O** observed, **D** derived, **I** inferred, **SYN** synthetic, **U** unavailable/not collected/failed.

---

## 1. Summary matrix

| Provider | Current input → output | Outcome mapping | Entity scope | Production status |
|---|---|---|---|---|
| DNS (A/AAAA/MX/NS/TXT→SPF/DMARC) | hostname → `DnsEnrichment` (`dns.py:91-102`) | FOUND/NO_RECORDS/LOOKUP_FAILED/SOURCE_UNAVAILABLE (`dns.py:47-77`) | exact hostname + `_dmarc.<host>`; no policy inheritance (`:94`) | **WIRED** fixture + live (`resolver.py:199-208`) |
| RDAP domain | registrable A-label → `Registration` (`rdap.py:138-146`) | registry 404→NO_RECORDS, bootstrap 404→SOURCE_UNAVAILABLE (`:120-135`) | registrable domain, response name validated (`:50-55`) | **WIRED** |
| CT / certificates | hostname → `Certificate` rows (`certificates.py:23-67`) | FOUND/NO_RECORDS/SOURCE_UNAVAILABLE; historical freshness (`freshness.py:99`) | exact hostname, strict match (`certificates.py:35`) | **WIRED (exact-hostname enrichment only)**; brand-wide CT discovery NOT wired (`DIE_01_CAPABILITY_MATRIX.md:125`) |
| IP infrastructure | DNS addresses → `IpInfrastructure` (`resolver.py:210-368`, `infrastructure.py:13-25`) | FOUND/NO_RECORDS/LOOKUP_FAILED/SOURCE_UNAVAILABLE/NOT_COLLECTED | public-unicast IP only (`infrastructure.py:17-19`) | **PARTIAL: collected, discarded from `DnsFacts`** (`resolver.py:403-463`; DIE-GAP-001) |
| Reverse DNS (PTR) | IP reverse name → tuple (`dns.py:105-111`) | same as DNS | IP entity, not domain | **PARTIAL** — same discard; evidence observation exists (`adapters.py:192-206`) |
| Reputation (VT / URLhaus) | domain/host → `Reputation` (`reputation.py:26-97`) | 404/no_results→NO_RECORDS; no key→SOURCE_UNAVAILABLE (`:100-121`) | domain/host only; no URL scope | **OPT-IN / PARTIAL**; only one provider selected, URLhaus count discarded (`app.py:423-456`) |
| Browser inspection | `http://{domain}` → `InspectionResultSchema` (`orchestrator.py:89-96`) | observed / not_found / failed; errors are evidence (`orchestrator.py:97-117`) | inspected host only | **OPTIONAL + AFTER GATE** (`app.py:675-677,745-756`; DIE-GAP-002) |
| Ownership evidence | org-scoped domain + HMAC TXT challenge → `OwnershipEvidence` | VERIFIED_OWNED / VERIFIED_AUTHORIZED / UNKNOWN, expiry on read (`service.py:138-149`) | apex and descendants only (`service.py:132-135`) | **NOT WIRED into scans** (DIE-GAP-005); B7 baseline FAIL (`DIE_02_BASELINE_RESULTS.md:43`) |

---

## 2. DNS (system resolver)

- **Input/output:** `lookup_dns(domain, timeout)` queries A/AAAA/MX/NS/TXT on the exact host and TXT on `_dmarc.<host>` (`dns.py:91-102`); SPF/DMARC are regex-derived (`dns.py:23-24,80-88`). Output `DnsEnrichment` holds seven `LookupResult` fields (`core/enrichment/models.py:65-73`).
- **Outcome mapping:** NXDOMAIN → `NO_RECORDS` with detail `NXDOMAIN` (`:57-60`); empty answer → `NO_RECORDS` (`:73-74`); DNSException/OSError → `LOOKUP_FAILED` with **exception class name only** (`:61-65`); no resolver configured → `SOURCE_UNAVAILABLE` without `checked_at` (`:19-21,50-51`). Adapter maps to `OBSERVED`/`NO_RECORD`/`TIMEOUT`/`ERROR`/`NOT_COLLECTED` (`adapters.py:53-64`). TARGET outcome: `EXPLICIT_NEGATIVE` only for NXDOMAIN/NODATA of the queried name; SERVFAIL/timeout → `UNAVAILABLE`.
- **Entity scope / provenance / timestamps:** source `System DNS` or `DNS resolver <nameserver>` (`:18,67`); `checked_at` set before the query (`:52`); cache keeps the original `checked_at` (`adapters.py:82-88`). Entity = queried hostname (`DomainIdentity.HOST`), not the registrable domain.
- **Value types:** tuple of text records, deduplicated in order (`:69-77`); no TTL, preference, CNAME, SOA or RCODE retained — all are **U/absent** (`DIE_01_INFORMATION_GATHERING_MATRIX.md:28`). Null MX `0 .` is filtered later at `resolver.py:377-378`.
- **Lineage:** `DNS_A/AAAA/MX/NS` observations at `adapters.py:151-164`; SPF/DMARC have **no observation** (`:151-156`; matrix `:26-27`). Derived `dns_status` at `resolver.py:335-361` is not itself an observation.
- **Limitations / test evidence:** SERVFAIL/REFUSED collapse to `lookup_failed` (matrix `:29`); fixture values are SYN (`resolver.py:465+`). Local offline probes and `tests/test_enrichment_collectors.py`, `tests/test_enrichment_reliability.py`, `tests/test_enrichment_sources.py` exist; no live DNS was run for this document (`DIE_01_CAPABILITY_MATRIX.md:205`).
- **Integration:** live DNS is a real call path (`resolver.py:210-368`, snapshot), but only 8 live domains per scan (`resolver.py:180,210+`). Concurrent DIE-03 edits added `is_synthetic_facts()` so a live resolver never returns fixture-synthesized facts as observed (`:116-119,199-208`).

## 3. RDAP (domain registration)

- **Input/output:** `lookup_rdap(registrable)` → `Registration` with registrar, registration/expiration dates, statuses and nameservers (`rdap.py:50-80,138-146`). IP variant → `NetworkRegistration` (`:83-101,149-159`).
- **Outcome mapping:** response name mismatch → parse error (`:53-55`); bootstrap 404 (`source == rdap.org`) → `SOURCE_UNAVAILABLE` "No authoritative RDAP service found"; registry 404 → `NO_RECORDS` (`:120-131`); other HTTP errors via `lookup_error` (`enrichment/http.py:74-90`). TARGET: registry `NO_RECORDS` is `EXPLICIT_NEGATIVE` about registration only; bootstrap failure is `UNAVAILABLE`.
- **Entity scope / provenance / timestamps:** subject = registrable domain (`:141-145`); `source` = final hostname (`:118,121`); `checked_at` UTC (`enrichment/http.py`, `models.py:47-50`); TTL override 86 400 s (`app.py:599-601`, `cache.py`).
- **Value types:** typed strings/tuples; `created_days_ago` is derived from registration_date (`resolver.py:366-376`); last_changed/transfer, registrant/abuse entities and redaction are **not collected** (matrix `:40-43`).
- **Lineage:** `RDAP_REGISTRATION` observation with value = registrar or "recorded" (`adapters.py:166-176`); feeds `RegistrationState` (`verification.py:89-98`) and confidence (`confidence.py:105-108`).
- **Limitations / test evidence:** no authority binding beyond response-name validation; no expiry-based age recheck. `LIVE_ENRICHMENT_VALIDATION_REPORT.md:106-119` reports a value-level match (historical); `tests/test_enrichment_collectors.py` covers parsing.
- **Integration:** wired; hidden fields remain hidden from evidence (DIE-GAP-212/213).

## 4. Certificate Transparency / certificates

- **Input/output:** `lookup_certificates(hostname)` queries crt.sh `?q={domain}&output=json` and strict-matches names (`certificates.py:13,35,49-67`); output `tuple[Certificate, ...]` (`models.py:102-108`).
- **Outcome mapping:** HTTP 401/403/429/5xx → `SOURCE_UNAVAILABLE`; oversized body >2 MiB → `LOOKUP_FAILED` (`enrichment/http.py:44-46,74-90`); FOUND rows are **historical** by policy (`freshness.py:99`, `verification.py:230,274-276`). A failed CT lookup must never be labelled historical (`adapters.py:106-109`).
- **Entity scope / provenance / timestamps:** exact hostname only; `source="crt.sh"`; `checked_at` is collection time; `logged_at`/`not_before`/`not_after` are metadata and never observation times (`resolver.py:386-397`). Cache TTL 604 800 s (`app.py:599-601`).
- **Value types:** names/issuer/dates/logged_at; **no fingerprint, chain, serial or log id** in the live model (`models.py:102-108`); live `DnsFacts.tls_fingerprint` unset (`resolver.py:403-463`).
- **Lineage:** `CERTIFICATE_OBSERVATION` (`adapters.py:178-190`); `certificate_observed` makes a finding eligible as `HISTORICAL_OBSERVATION` (`verification.py:218-222,230,242`) but adds no direct risk points (`assessment.py:10-11,260-262`).
- **Limitations / test evidence:** expired certificates are not downgraded; live issuer is CT metadata, not a handshake (`DIE_01_CAPABILITY_MATRIX.md:113,192`; DIE-GAP-215/216/217). `tests/test_certificate_transparency.py`; historical live probe reported all 41 keys present and `logged_at` null faithfully propagated (`DIE_01_INFORMATION_GATHERING_MATRIX.md:51`).
- **Integration:** exact-hostname enrichment wired; brand-wide CT/SSLMate/CZDS discovery **present but not wired** (`core/discovery/pipeline.py:40-220`, `tests/cp92e/`, `DIE_01_CAPABILITY_MATRIX.md:125`).

## 5. IP infrastructure and reverse DNS

- **Input/output:** `DynamicResolver.lookup_enrichment()` takes A/AAAA addresses (max 4) and calls `lookup_ip()` (snapshot `resolver.py:210-368`; `infrastructure.py:13-25`), which returns registration (`rdap.org/ip/{ip}`) and PTR (`dns.py:105-111`).
- **Outcome mapping:** non-global/multicast/reserved/scope-id → `NOT_COLLECTED` "Address is not public unicast" (`infrastructure.py:17-19`); timed-out futures → `TIMEOUT` fallbacks (`resolver.py:283-291`); budget skips → `NOT_COLLECTED` (`:240-242,301-305`); exceptions → `LOOKUP_FAILED` (`:267-280`).
- **Entity scope / provenance / timestamps:** entity is the canonical `IPIdentity`, not the domain; `source` from final RDAP host or DNS nameserver; `checked_at` per lookup; IP_CAP=4, DNS timeout 2 s, IP timeout 5 s (`resolver.py:149-150,197,252`; `infrastructure.py:14`).
- **Value types:** `NetworkRegistration{name,handle,start_address,end_address,country_code}` and PTR tuple (`models.py:76-89`). ASN/org/region/netblock/role/abuse/past_ips in `DnsFacts` are **SYN** hash-derived (`resolver.py:465+`; matrix `:74-76`).
- **Lineage:** both results are normalized into `IP_INFRASTRUCTURE` observations (`adapters.py:192-206`), but the **facts projection discards them** (`resolver.py:403-463`, snapshot): live geo map skips findings (`intel.py:368-371`), clustering loses ASN/org pivots (`intel.py:466-490`), infra scoring blind. The URL path already promotes them (`url_risk.py:210-265`) — the concrete inconsistency behind DIE-GAP-001. Concurrent DIE-03 work added explicit fixture-field provenance (`resolver.py:90-119`) but did **not** wire promotion.
- **Limitations / test evidence:** no GeoIP library; country is IP-registration derived (architecture report `:71`); no historical IP data in live scans. `tests/test_enrichment_sources.py`, `tests/test_enrichment_reliability.py`; historical APNIC value match (`LIVE_ENRICHMENT_VALIDATION_REPORT.md:162-175`). DIE-04 must promote observed values **without** promoting hash-synthesized ones.

## 6. Reputation (VirusTotal / URLhaus)

- **Input/output:** `lookup_reputation(domain)` → `Reputation` with malicious/suspicious/harmless/undetected, `matched_url_count`, `last_analysis_at` (`reputation.py:26-49,71-97,100-121`).
- **Outcome mapping:** VT 404 → `NO_RECORDS` (`:62-64`); URLhaus `no_results` → `NO_RECORDS` (`:80-82`); invalid key → `SOURCE_UNAVAILABLE` (`:83-87`); no key → `SOURCE_UNAVAILABLE` with no `checked_at` (`:117-121`); adapter maps found→OBSERVED/POSITIVE, no-record→NO_RECORD/NEGATIVE, failures→ERROR/INCONCLUSIVE (`adapters.py:53-64,208-254`). TARGET: no-record = `EXPLICIT_NEGATIVE` ("no known report"), outage = `UNAVAILABLE`.
- **Entity scope / provenance / timestamps:** VT `domains/{domain}` and URLhaus `host` form — domain/host scoped, **not URL scoped** (`:56,75-79`); source is provider name; `checked_at` plus provider `last_analysis_at` (`:41-49`, `app.py:436`); adapter prefers the provider time (`adapters.py:226-229`); stale >7 d flagged (`app.py:439-448`).
- **Value types:** integer counts; URLhaus `matched_url_count` is produced but discarded by `_threat_intel_from_enrichment` (`app.py:429-456`; `models.py:93-99`).
- **Lineage:** `THREAT_REPORT` observation (`adapters.py:208-254`) → `IntelligenceState` (`verification.py:123-147`) → risk/confidence (`assessment.py:294-304`; `confidence.py:135-144`). Only **one provider** is selected (VT preferred, URLhaus fallback) (`reputation.py:103-116`).
- **Limitations / test evidence:** no API key in this environment; no live reputation validation (`LIVE_ENRICHMENT_VALIDATION_REPORT.md:136-160`). No-match currently raises confidence +5 (DIE-GAP-219; INV-03 violation in the evidence contract). URL evaluator ignores reputation (`url_risk.py:518`; DIE-GAP-221).
- **Integration:** opt-in; absent credentials are reported as unavailable, never as clean (`PHASE_4_PREFLIGHT_AUDIT.md:109`).

## 7. Browser inspection

- **Input/output:** `InspectionOrchestrator.inspect_findings()` navigates `http://{domain}` for eligible findings (A/AAAA present, cap 20), returning `InspectionResultSchema` keyed by domain (`orchestrator.py:47-96`); browser extracts final URL/redirects, title/text/metadata, forms, images and screenshots (`browser.py:457-557,600-741,743-894,987-1053`).
- **Outcome mapping:** success → observed fields; exceptions → an error-evidence schema with `errors=[f"Inspection failed: {exc}"]` (`orchestrator.py:97-117`), never a clean result; blocked destinations recorded as `ssrf_blocked` (`browser.py:192-204,1033-1049`). TARGET: navigation failure = `UNAVAILABLE`/`FAILED`, not `INACTIVE` (`verification.py:119-120`).
- **Entity scope / provenance / timestamps:** inspected host only; provider `browser`, `upstream_source="local-inspection"` in evidence (`adapters.py:256-273`); epoch/ISO timestamps from navigation (`browser.py:1162-1177`).
- **Value types:** typed schemas (`core/schemas.py:430-479`); HTTP main status is **not retained** (`DIE_01_INFORMATION_GATHERING_MATRIX.md:83`); `errors` is schema-only and never populated on successful navigation (`:90`). Logo/visual `dna` values are hash-derived SYN and excluded from scoring (`:93`).
- **Lineage:** a `WEBSITE_INSPECTION` observation is emitted only when `final_url` or `title` exists (`adapters.py:256-273`); `assess_verification(inspection=...)` maps it to `WebsiteState` (`verification.py:112-120`). **Today `app.py:675-677` omits `inspection`**, so this state is always `NOT_CHECKED` at the emission gate, and inspection runs later at `app.py:745-756` — DIE-GAP-002.
- **Limitations / test evidence:** HTTPS-only sites under-detected; 20-finding cap; SSRF policy in `core/inspection/network.py:63-114,153-207`; screenshot references from scan findings resolve against a private service instance (`app.py:1171-1176` vs `orchestrator.py:131`; DIE-GAP-003). `tests/test_inspection_evidence.py`, `tests/test_inspection_network.py`, `STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md:100-149` (historical).
- **Integration:** optional via `inspect_websites`; no live browser was run for this document.

## 8. Ownership evidence

- **Input/output:** org-scoped CRUD under `/api/organizations/{organization_id}/domains…` (`domain_ownership/routes.py:70-260`); `normalize_domain()` → (ASCII name, apex/subdomain scope) (`service.py:102-135`); HMAC-SHA256 TXT challenge, 24 h TTL, 3 attempts, row-lock recheck (`service.py:198-393`; `dns.py:24-90`); persisted in `OrganizationDomain`, `DomainVerificationChallenge`, `OwnershipEvidence`, `DomainVerificationAudit`.
- **Outcome mapping:** effective status `VERIFIED_OWNED` / `VERIFIED_AUTHORIZED` / other, with expiry enforced on reads (`service.py:138-149`); expired evidence → `UNKNOWN` (B7 `STALE_EVIDENCE`, `evaluation/runners/ownership.py:25`); conflicts via `public.domain_conflict_exists` (`:152-158`).
- **Entity scope / provenance / timestamps:** apex and descendants only; public suffixes, IPs, localhost, wildcards and reserved names rejected (`service.py:104-135`; security closure `:37`); proof is DNS control at observation time, not legal ownership; delegated subdomains need separate proof (`CP9_2G_DOMAIN_VERIFICATION_THREAT_MODEL.md:15`).
- **Value types / lineage:** reason codes (`WILDCARD`, `PUBLIC_SUFFIX_ONLY`, `IDNA_INVALID`, `RESERVED_NAME`, …) are safe strings; audit detail contains no token (`CP9_2G_PHASE_B_SECURITY_REVIEW.md:60`). Evidence is tenant-scoped by RLS; no cross-tenant claim.
- **Limitations / test evidence:** **no production scan reads `OrganizationDomain`** (`DIE_01_CAPABILITY_MATRIX.md:47,127,184`); only client-supplied allowlist is applied (`app.py:612,639-641`). B7 ownership safety baseline is 0.667 (4/6) and classified FAIL (`DIE_02_BASELINE_RESULTS.md:43,55`). DB/RLS/concurrency and controlled browser E2E were historically validated in CP9.2I Gate A-R but not re-run here (`CP9_2I_AR_POST_RECOVERY_REVALIDATION_REPORT.md`).
- **Integration:** **UNWIRED** — DIE-GAP-005; DIE-04 must integrate without treating ownership as a suppression of independent compromise evidence (`evaluation/runners/ownership.py:31-48`).

---

## 9. Cross-provider conformance gaps to close

| Gap | Conformance requirement | Current state |
|---|---|---|
| Outcome vocabulary | B4 states (`EXPLICIT_NEGATIVE`, `UNAVAILABLE`, `FAILED`, `NOT_ATTEMPTED`, `HISTORICAL_OBSERVATION`) on every observation | Not in `CollectionStatus` (`evidence.py:47-56`); mapping defined in `DIE_03_UNIFIED_EVIDENCE_CONTRACT.md` §3.1 |
| Skipped lookups | An explicit `NOT_ATTEMPTED` record with reason | Skipped results return `None` (`adapters.py:79-80`) and are only visible as counters (`app.py:695-701`) |
| Live infrastructure | Observed ASN/country/PTR promoted; synthetic values stay synthetic | Collected then discarded (`resolver.py:403-463`); SYN hash values in fixture path (`resolver.py:465+`) |
| Inspection at gate | `inspection` passed to `assess_verification` before emission | Omitted (`app.py:675-677`); runs after gate (`app.py:745-756`) |
| Ownership inventory | Tenant-scoped, non-expired, non-conflicting state consulted | Not consulted (DIE-GAP-005) |
| Negative-as-benign | No-match never raises benign confidence | Current +5 (`confidence.py:141-144`; INV-03) |
| Raw lineage | `cached_from` / `derived_from` on deduplicated records | Only `duplicates_collapsed` (`evidence.py:267-279,347-355`) |
| Temporal fields | CNAME/SOA/RCODE/TTL captured as explicit U where absent | Not queried or stored (`DIE_01_INFORMATION_GATHERING_MATRIX.md:28`) |

No provider row above is evidence of detection effectiveness. Product effectiveness remains **NOT DEMONSTRATED** (`DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:5,52-56`).
