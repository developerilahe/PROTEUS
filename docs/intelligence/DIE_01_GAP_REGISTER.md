# DIE-01 — Prioritized Gap Register

Unique IDs are preserved from the specialized audit tracks. Severity is taken from the source track where present; where a source omitted severity, it was assigned during consolidation from the stated impact (IDs 104/106/111/112/118 and 400-426). Evidence, impact and remediation detail remain in the cited track documents.

Top weaknesses are marked by track ranking; see `DIE_01_CORE_INTELLIGENCE_AUDIT.md` for the ten highest-value priorities and `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` for promotion gates.

| ID | Severity | Gap (short title) | Source |
|---|---|---|---|
| DIE-GAP-001 | CRITICAL | Live IP infrastructure (ASN/org/country/netblock/role/rDNS/abuse/past IPs) is collected into `DomainEnrichment.infrastructure` but never copied into `DnsFacts` by `_live_facts`. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-002 | CRITICAL | Website inspection runs after the finding-emission gate and `assess_verification` is called without `inspection`. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-003 | HIGH | Scan inspections use a private `BrowserService`; `/api/screenshot` uses the global one. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-004 | HIGH | Threat intel disabled by default (no API keys) and URLhaus hit counts are never converted to reputation signals; URL evaluator ignores reputation. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-005 | CRITICAL | Ownership verification is not consulted by the scan funnel; only client-supplied `allowlist` is used. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-006 | HIGH | Passive brand-wide CT / SSLMate / CZDS discovery is not wired into production. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-007 | HIGH | Offline fixture resolver synthesize rich infrastructure/TLS/past-IP data and only 18 `acmecorp*` domains exist; default `online_enrich=False`. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-008 | MEDIUM | Scoring cap semantics inconsistent: `core.scoring._cap` drops overflow signals while `risk._cap_category_signals` truncates points; `extract_registration_signals` (RDAP age/TLD/lure) is not in the active path; `enrichmen | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-009 | HIGH | Hard 8-request budget verifies only the top 8 ranked candidates; remainder become INCONCLUSIVE discovery candidates and only the first 250 are retained. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-010 | HIGH | No visual intelligence: no brand-logo/screenshot comparison; `logo_match`/`visual_match` are hash-generated display values. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-011 | HIGH | No continuous monitoring, scheduled alerting, recurring scans or automated takedown. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-012 | MEDIUM | PSL is a partial hardcoded list; `.az`/`.ru` multi-label suffixes removed; `load_psl` unwired. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-013 | MEDIUM | Live TLS is CT-log metadata only; no fingerprint; staleness threshold 7 d; stale intel excluded from scoring but retained as historical observation. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-014 | MEDIUM | Reputation provider selection is mutually exclusive (VirusTotal preferred; URLhaus only fallback) and URLhaus `matched_url_count` is discarded. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-015 | MEDIUM | Inspection navigates `http://{domain}` only; failures suppress all form/redirect signals. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-016 | MEDIUM | Domain ownership live verification is blocked pending authorized domain and TXT permission; DB-backed/E2E guarantees not re-executed locally. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-017 | LOW | Demo scan id `demo-example-com` bypasses API and renders bundled sample data. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-018 | LOW | `bootstrap.py` duplicates an obsolete engine and writes `findings.csv`/`findings.json` at repo root; `demo.py` does the same. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-019 | MEDIUM | `build_osint_matrix` hard-codes `OFFLINE FIXTURE` tags and modeled conclusions even when `online=True`; `get_osint_intel` returns modeled "news" only offline. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-020 | MEDIUM | Scan creation accepts arbitrary `brand` with no length/charset validation; normalization happens only during generation. | DIE_01_CAPABILITY_MATRIX.md |
| DIE-GAP-100 | HIGH | Benchmark reproduction blocked: raw datasets absent | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-101 | HIGH | Generated domains presented as detection recall | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-102 | HIGH | Small, historical, brand-poor benchmark used as effectiveness evidence | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-103 | HIGH | CP9.2A/B cohort used for diagnosis then reported as benchmark | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-104 | HIGH | CP9.2C eligibility/brand map authored after dataset discovery; strict cohort one brand | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-105 | MEDIUM | Benign hard negatives selected by lexical similarity | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-106 | HIGH | Incomplete PSL / private-suffix handling | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-107 | MEDIUM | Lenient `to_ascii` vs strict `is_valid_domain`; no URL parsing in domain path | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-108 | MEDIUM | UTS#39 only partial; mixed-script IDNs generated and top-ranked | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-109 | MEDIUM | Skeleton aggressiveness differs between ranking and scoring | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-110 | LOW | Multiple trailing root dots silently accepted | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-111 | HIGH | Benchmark budget (2000) and verification budget (8) not modeled end-to-end | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-112 | MEDIUM | Benign-overlap metric definition drift across harnesses | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-113 | LOW | Documentation drift: CP9.1A report describes stale technique count and fixed defects | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-114 | MEDIUM | `bootstrap.py` embeds divergent older copies of normalization/confusables/permutations | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-115 | MEDIUM | No per-candidate funnel instrumentation beyond coarse 3-stage attribution | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-116 | LOW | Synthetic demo outputs at repo root can be mistaken for labeled data | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-117 | LOW | Dedup keeps one canonical technique label although provenance merges several | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-118 | MEDIUM | Independent broader cohort denominator differs between harnesses | DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md |
| DIE-GAP-200 | MEDIUM | CNAME and SOA records are never queried or stored; alias chains/authoritative metadata invisible | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-201 | MEDIUM | DNS TTL is never captured; cache TTL (300s/60s) is unrelated to record TTL | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-202 | MEDIUM | Raw RCODE not preserved; only a string derived from exception class names/detail | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-203 | HIGH | SERVFAIL/REFUSED collapse to generic `lookup_failed` with real dnspython (`NoNameservers`, `NoAnswer`); partial render of authoritative-vs-transport failure | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-204 | MEDIUM | `no TXT` and `TXT without SPF/DMARC` both become `no_records` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-205 | HIGH | NXDOMAIN plus any found record collapses to `dns_status="resolved"` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-206 | HIGH | `dns_status="resolved"` from NS/TXT only while `is_live=False`; verification says RESOLVING but inspection is skipped | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-207 | HIGH | Live DNS facts do not block private/reserved/loopback addresses; they can be persisted/plotted/correlated | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-208 | MEDIUM | IPv4-mapped IPv6 normalized only in SSRF policy, not in DNS facts | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-209 | MEDIUM | DNS rebinding TOCTOU remains; relies on deployment egress controls not evidenced in repo | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-210 | MEDIUM | No first-seen/last-seen timestamps for DNS answers; single `checked_at` only | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-211 | LOW | Multiple IPs deduplicated but not ranked; no distinction primary/secondary/alias | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-212 | HIGH | RDAP ignores `last changed`/transfer events, registrant/abuse entities and redaction; only registrar/creation/expiry/status/NS parsed | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-213 | MEDIUM | RDAP expiration date is collected but has no effect on risk/confidence or ownership expiry in the main scan | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-214 | MEDIUM | Unsupported TLDs/bootstrap failures become `source_unavailable`, which yields no registration signal and cannot be distinguished from outage in the UI | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-215 | HIGH | Live CT has no fingerprint/serial/chain/log ID; shared-certificate clustering is effectively fixture-only | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-216 | HIGH | Expired/self-signed certificates are not interpreted; a 235-day-expired cert produced a valid TLS observation in the probe | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-217 | HIGH | Historical CT observations receive the "current observation available" confidence bonus despite `freshness=HISTORICAL` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-218 | HIGH | SSLMate can only enrich known domains; no unknown-domain discovery; experiment query limited to `example.com` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-219 | MEDIUM | A reputation no-match increases legacy confidence (+5) relative to no provider at all | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-220 | MEDIUM | Reputation outage/no-key is `None` in the API payload, so a consumer cannot distinguish "not queried" from "no report" without `verification`/evidence fields | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-221 | MEDIUM | External TI is domain/host-scoped only; URL-level reputation is not integrated into scan findings | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-222 | LOW | Geo map silently drops countries outside a hardcoded 19-country table | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-223 | HIGH | JS/console/page errors are never collected (`navigation_errors` never appended; no event handlers); schema `errors` is misleading on successful pages | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-224 | MEDIUM | Main HTTP status is not collected; only 3xx hop codes are stored | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-225 | MEDIUM | Screenshots are process-local (`_screenshot_refs`) and not persisted; references break after restart/replica | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-226 | MEDIUM | Partial renders at DOMContentLoaded miss delayed JS content; no full-load wait or stability heuristic | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-227 | HIGH | No perceptual hash, favicon hash, OCR, logo/OCR/layout/DOM/HTML fuzzy hash or brand reference data; `dna` fields are hash-generated display-only | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-228 | MEDIUM | Brand mentions are case-insensitive substring matches; form classification and logo heuristics produce known misclassifications/false positives | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-229 | HIGH | Live drift/history cannot work: `past_ips` is fixture-only, so `get_drift_status` always returns false for live findings; no cross-scan first/last-seen | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-230 | MEDIUM | No analyst disposition/annotation history on findings; `disposition` is only a discovery-candidate discriminator | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-231 | LOW | No cross-scan join by observation fingerprint; history requires manual JSONB diffing | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-232 | MEDIUM | No independent flag to disable DNS/RDAP/CT; only whole-scan `online_enrich` and API-key presence gate providers | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-233 | MEDIUM | `build_correlation_index`/`cluster_campaigns`/`compare_history`/`verify_registration`/`search_ct_domains` exist but are not wired into `app.py` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-234 | LOW | Global enrichment cache is process-wide and can serve stale observations across scans with original `checked_at` | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-235 | HIGH | Fixture synthesis can fabricate a complete-looking intelligence profile (ASN, org, country, role, rDNS, TLS issuer/fingerprint/SANs) from an empty fixture entry | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-236 | MEDIUM | `osint_matrix` conclusions are hard-coded fixture strings even when live enrichment was used; users may read them as current checks | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-237 | MEDIUM | CP9.2E/CP9.2F CT pipeline remains experimental/unmeasured; no production integration or coverage evidence exists | DIE_01_INFORMATION_GATHERING_MATRIX.md |
| DIE-GAP-300 | HIGH | Legacy heuristic score (0–100, thresholds 75/55/35) is persisted and rendered alongside the evidence-aware tier; no single unambiguous analyst-facing number. | scoring_clustering_ai_findings.md |
| DIE-GAP-301 | HIGH | All scoring weights/thresholds are uncalibrated policy values; no labeled dataset, precision/recall, or confidence intervals. | scoring_clustering_ai_findings.md |
| DIE-GAP-302 | HIGH | Evidence-free candidate can reach WATCH/HIGH; `technique_baseline` and lexical signals require no observation. | scoring_clustering_ai_findings.md |
| DIE-GAP-303 | HIGH | Ranking-before-enrichment: lexical top-2000 → 8 live checks; rest never enriched and capped at 250 stored. | scoring_clustering_ai_findings.md |
| DIE-GAP-304 | HIGH | Conflicting `missing=absent` treatment in infra signals; SPF/DMARC "absent" when enrichment absent. | scoring_clustering_ai_findings.md |
| DIE-GAP-305 | MEDIUM | Two divergent capping algorithms (`_cap` drops; `_cap_category_signals` partially fills) and two divergent signal vocabularies (active vs standalone extractors). | scoring_clustering_ai_findings.md |
| DIE-GAP-306 | MEDIUM | Score saturation at 100 destroys ranking resolution; ties fall back to alphabetical registrable. | scoring_clustering_ai_findings.md |
| DIE-GAP-307 | MEDIUM | Infrastructure presence (A/MX) adds legacy risk points despite being pure existence evidence. | scoring_clustering_ai_findings.md |
| DIE-GAP-308 | MEDIUM | `subdomain_impersonation` lowers CRITICAL threshold to 60 regardless of evidence. | scoring_clustering_ai_findings.md |
| DIE-GAP-309 | MEDIUM | Cluster size (`related_domains_count ≥3`) from co-location escalates impact/takedown advice. | scoring_clustering_ai_findings.md |
| DIE-GAP-310 | MEDIUM | Business-impact dollar/triage-hour figures are invented formulas displayed as exposure estimates. | scoring_clustering_ai_findings.md |
| DIE-GAP-311 | MEDIUM | Verified/authorized organization domains are not auto-allowlisted in scans. | scoring_clustering_ai_findings.md |
| DIE-GAP-312 | MEDIUM | UI status labels mislead: "Active Site" = A/AAAA/MX present; "Sudden Change" = any IP change. | scoring_clustering_ai_findings.md |
| DIE-GAP-313 | MEDIUM | Raw `relationship_level="strong_evidence_of_common_control"` shown from infrastructure-only edges. | scoring_clustering_ai_findings.md |
| DIE-GAP-314 | MEDIUM | Parallel unused clusterer with hard-coded weights 40/25/35/10 may confuse future maintainers/tests. | scoring_clustering_ai_findings.md |
| DIE-GAP-315 | MEDIUM | Cluster identity is a SHA of mutable payload; no stable cross-scan cluster entity. | scoring_clustering_ai_findings.md |
| DIE-GAP-316 | HIGH | AI accepts caller-supplied `finding` with unverified provenance when `scan_id` omitted; snapshot fields are not cross-checked. | scoring_clustering_ai_findings.md |
| DIE-GAP-317 | HIGH | Untrusted website text (title, errors, brand mentions, form destination, signal evidence) reaches prompts; injection regex covers only question/message, not history or telemetry; no delimiter escaping. | scoring_clustering_ai_findings.md |
| DIE-GAP-318 | MEDIUM | No post-generation fact validation; hallucinated IPs/registrars can be emitted as prose, constrained only by system prompt + UI disclaimer. | scoring_clustering_ai_findings.md |
| DIE-GAP-319 | MEDIUM | User question/history sent to provider without secret redaction. | scoring_clustering_ai_findings.md |
| DIE-GAP-320 | MEDIUM | Three inconsistent freshness policies (TTL per type, 7-day confidence/intel, 7-day cluster) with no shared clock/policy object. | scoring_clustering_ai_findings.md |
| DIE-GAP-321 | MEDIUM | Observation detail beyond 20 per finding and evidence correlation temporal chains are lost on persistence. | scoring_clustering_ai_findings.md |
| DIE-GAP-322 | LOW | `geoThreatLevel` fallback (`threats>3 → CRITICAL`) is an undocumented heuristic using legacy tier counts. | scoring_clustering_ai_findings.md |
| DIE-GAP-323 | LOW | `DnsFacts.is_live` ignores NS-only presence; status `UNRESOLVED` can coexist with a registered domain. | scoring_clustering_ai_findings.md |
| DIE-GAP-324 | MEDIUM | Parked domains have no explicit status; only an `infra_role`/cluster marker, so they can appear as generic findings. | scoring_clustering_ai_findings.md |
| DIE-GAP-325 | MEDIUM | Evidence graph not modeled: no normalized nodes/edges/evidence-item tables; no stable temporal relationship identity. | scoring_clustering_ai_findings.md |
| DIE-GAP-326 | LOW | `high_priority_technique` (+5) and standalone registration/DNS extractor signals are dead in the authoritative path, leaving documentation drift. | scoring_clustering_ai_findings.md |
| DIE-GAP-400 | HIGH | No defensible precision/recall on representative real-world data; 2.27% recall on 44 scoped lookalikes. | product_market_findings.md |
| DIE-GAP-401 | HIGH | No continuous monitoring: no watchlist, scheduler, alerts, dedup, ack or alert history. | product_market_findings.md |
| DIE-GAP-402 | HIGH | CT/registration/history discovery modules are backend-only; main API uses `generate()` only. | product_market_findings.md |
| DIE-GAP-403 | MEDIUM | Marketing copy overstates capability (SSO/API/SIEM, STIX, 17 vectors, "88% noise dropped", daily pulse, takedown dossier). | product_market_findings.md |
| DIE-GAP-404 | HIGH | Brand association alone is unsafe (reserved sibling TLDs labelled STRONG). | product_market_findings.md |
| DIE-GAP-405 | HIGH | No authoritative owned/authorized domain inventory. | product_market_findings.md |
| DIE-GAP-406 | HIGH | No licensed unknown-domain discovery source; incremental discovery coverage "NOT MEASURABLE". | product_market_findings.md |
| DIE-GAP-407 | MEDIUM | OSINT/news fixture-derived; Brand DNA synthetic; CT evidence offline. | product_market_findings.md |
| DIE-GAP-408 | MEDIUM | Screenshots ephemeral; evidence links can break after restart. | product_market_findings.md |
| DIE-GAP-409 | HIGH | No decision lifecycle, notes, assignment, FP flag, resolution, reopen or audit log. | product_market_findings.md |
| DIE-GAP-410 | MEDIUM | No scan/domain diff endpoint; "Check for Changes" triggers a rescan, not a stored diff. | product_market_findings.md |
| DIE-GAP-411 | HIGH | No versioned evidence store, lineage or checkpoint/replay for pipeline state. | product_market_findings.md |
| DIE-GAP-412 | MEDIUM | No pipeline-wide idempotency; refresh could create duplicate scans. | product_market_findings.md |
| DIE-GAP-413 | MEDIUM | Freshness/staleness boundaries not operationalized across sources. | product_market_findings.md |
| DIE-GAP-414 | HIGH | Benchmark lacks negative population and ground-truth timestamps. | product_market_findings.md |
| DIE-GAP-415 | HIGH | No true held-out set: strict cohort 1 brand/22 samples; eligibility authored after dataset discovery. | product_market_findings.md |
| DIE-GAP-416 | HIGH | Live-provider licensing/cost for commercial use unresolved (Google Safe Browsing public, VT public, OpenPhish, crt.sh licence UNKNOWN). | product_market_findings.md |
| DIE-GAP-417 | LOW | AI analysis not reproducible/saved; no structured "recommended next action" artifact. | product_market_findings.md |
| DIE-GAP-418 | MEDIUM | Exports limited to CSV/JSON/MISP/takedown text; no PDF/executive report or report library. | product_market_findings.md |
| DIE-GAP-419 | LOW | No SIEM/SOAR/ticket/email/webhook integrations. | product_market_findings.md |
| DIE-GAP-420 | MEDIUM | Multi-tenancy validated for org roles only; MSSP/tenant relevance and PMF unvalidated. | product_market_findings.md |
| DIE-GAP-421 | MEDIUM | No full unit-cost model (storage/processing UNKNOWN); cost predictability unproven. | product_market_findings.md |
| DIE-GAP-422 | MEDIUM | Single-process scheduler limits monitoring scale; silent multi-worker risk. | product_market_findings.md |
| DIE-GAP-423 | LOW | Hosted Playwright/sandbox on Fly.io not verified. | product_market_findings.md |
| DIE-GAP-424 | MEDIUM | Provenance labels must survive report export and AI summarization; not yet tested end-to-end. | product_market_findings.md |
| DIE-GAP-425 | MEDIUM | Permutation transformation coverage gaps (letter-to-letter, multi-edit, affixes, TLDs). | product_market_findings.md |
| DIE-GAP-426 | MEDIUM | No scan deletion/retention policy and no documented AI data-handling policy for deployments. | product_market_findings.md |

## DIE-03 status annotations

Statuses apply to DIE-03 scope only; an infrastructure prerequisite does not close a downstream production gap.

| Status | Gap IDs | Rationale |
|---|---|---|
| REMEDIATED — VERIFIED | 012, 106, 108, 110, 217, 235 | Authoritative identity module with complete pinned PSL (ICANN/private/wildcard/exception), strict IDNA/UTS46, full UTS#39 confusables, single-root-dot policy; historical CT freshness correction; fixture/synthetic containment with live-mode drop. |
| PARTIALLY REMEDIATED | 007, 019, 107, 208, 220, 236, 304 | Evidence contract now carries explicit provenance, outcome, freshness and scope dimensions; fixture fields labelled; live resolver drops synthetic facts; `to_ascii` delegates to identity with legacy fallback. Production risk/confidence and API presentation changes remain scoped to DIE-03 honesty fixes, not full remediation. |
| DEFERRED — DIE-04 | 001, 002, 003, 005, 009, 015, 303, 303-related ranking budget | Infrastructure defects requiring scan orchestration, inspection ordering, ownership integration and screenshot routing; handoff in `DIE_04_IMPLEMENTATION_HANDOFF.md`. |
| DEFERRED — DIE-07 | 013, 014, 200–216, 218, 221, 223–226, 229 | Broad DNS/RDAP/TLS/reputation/website collection expansion is explicitly out of DIE-03 scope. |
| DEFERRED — DIE-08 | 010, 227, 228 | Visual intelligence requires collection and reference data; DIE-03 only removes fabricated display values. |
| DEFERRED — DIE-09 | 225, 230, 231, 234, 411 | Durable temporal evidence store and history belong to DIE-09. |
| OPEN / NOT ADDRESSED | 004, 006, 008, 011, 017, 018, 020, 101–105, 111–117, 219, 232, 233, 237, 300–302, 400–426 | No production provider activation, scoring calibration, benchmark-data acquisition or product workflow changes were authorized in DIE-03. |
| SUPERSEDED | 100, 118 | Reconciled in DIE-02; retained for historical traceability. |

## DIE-04 status annotations

| Gap | Status | Evidence |
|---|---|---|
| DIE-GAP-001 | REMEDIATED — VERIFIED | Real IP registration/PTR projection in `core/enrichment/infrastructure.py`, used by resolver and URL paths; multi-IP retention, no fabricated ASN/geo, lineage preserved; `tests/test_infrastructure_projection.py` and production-path E2E. |
| DIE-GAP-002 | REMEDIATED — VERIFIED | `inspect_candidates` runs before final finding emission in `_run_scan_job`; eligibility separate, caps unchanged, single authoritative final assessment; `tests/test_inspection_scheduling.py`, `tests/test_inspection_pipeline.py`, controlled browser E2E. |
| DIE-GAP-003 | PARTIALLY REMEDIATED | Shared lifespan BrowserService makes scan screenshots retrievable with tenant authorization (200 PNG in E2E); cross-restart durable storage remains DIE-09. |
| DIE-GAP-005 | REMEDIATED — VERIFIED | Tenant-scoped ownership snapshot via `domain_ownership.integration`; scoped relationship semantics, expired/revoked/conflict handling, independent compromise preserved; B7 6/6 original + 13/13 expanded. |
| DIE-GAP-219 | REMEDIATED — VERIFIED | Reputation no-match no longer raises confidence or creates corroboration; explicit missing-evidence statement; regression tests updated. |
| DIE-GAP-007, 235 | REMEDIATED — VERIFIED (scope) | DIE-03 containment plus DIE-04 live-mode drop; no synthetic values in live facts. |
| DIE-GAP-016 | OPEN | Live public DNS validation still requires owner-authorized domain/TXT permission; not attempted. |

## DIE-05A status annotations

Experimental discovery infrastructure does not close production discovery gaps.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-006, 237, 402, 406 | DEFERRED — G3-B/C | Offline adapters and D0/D1/D2 experiments implemented in DIE-05A; no production source integration and no empirical real-data coverage claim. |
| DIE-GAP-101, 102, 103, 104, 115, 415 | PARTIALLY REMEDIATED | B2 provenance semantics, mutation detection and controlled incremental-coverage measurement improved; held-out labelled data still unavailable. |
| DIE-GAP-219, 001, 002, 003, 005 | PRESERVED | DIE-04 remediations retained; no DIE-05A regression. |

Total registered gaps: 131

## DIE-05B status annotations (Stage 1 engineering readiness PASS WITH LIMITATIONS — G3-A not passed; Stage 2 blocked; Stage 3 not started)

Status updates only. Experimental identity/eligibility, performance and streaming work **does not close any production discovery gap**; no row above is reclassified as REMEDIATED by DIE-05B.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-006, 237, 402, 406 | **OPEN / DEFERRED — G3-B/C** | Offline engine and frozen NRD-sample adapter are experimental; no licensed source is authorized, no real coverage measured, no production integration. |
| DIE-GAP-101, 102, 103, 104, 115, 414, 415 | **PARTIALLY REMEDIATED (synthetic only)** | Observation-level eligibility, identity conflict rejection, mutation rejection and controlled incremental-coverage denominators improved; no real held-out labelled data. |
| DIE-GAP-400, 416 | **OPEN — BLOCKED** | No defensible real-world precision/recall and no licensed source terms resolved; pilot blocked on owner acquisition authorization. |
| DIE-GAP-016, 405 | **OPEN** | Owner-signed authoritative inventory / Gate G2 safety sign-off still outstanding. |
| DIE-GAP-001, 002, 003, 005, 219 | **PRESERVED** | DIE-04 remediations retained; final suites recorded at SHA `6526d1fb373019d99c71358bf6b5f86021573a35` (implementation report, final results); no regression claimed beyond those suites. |
| Stage 2 follow-up (acquisition) | **BLOCKED** | Free NRD sample pilot first ($0, one ≤10k snapshot); CZDS secondary only after scalability review; separate Go/No-Go required. |
| Stage 3 follow-up (comparative real-data evaluation) | **NOT STARTED** | Requires G3-B source/licence approval, independent labels and G3-C measured incremental coverage. |

Evidence: `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md`, `DIE_05B_DISCOVERY_PERFORMANCE_REPORT.md`, `DIE_05B_REAL_OBSERVATION_RESULTS.md`, `docs/validation/DIE_05B_IMPLEMENTATION_REPORT.md`.

## DIE-05BR status annotations (documentation-only licensing/governance review)

Status updates only. This review verified official licence facts; bounded real-provider experiments were subsequently executed by other agents and reported in `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5` and `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`. No row above is reclassified as REMEDIATED: there is no independent labeling, no resolved commercial display/derived/retention right, no production integration and no gate pass.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-406, DIE-GAP-416 | **OPEN — rights UNRESOLVED / REQUIRES AGREEMENT** | DNSniffer display/redistribution/derived rights unresolved beyond "legitimate business purposes"; WhoisJSON OEM/resale requires written agreement (basic commercial use permitted with conditions); IPinfo Lite CC BY-SA 4.0 commercial use permitted with attribution, resale/OEM written consent; no licensed broad discovery source authorized. Full matrix: `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`. |
| DIE-GAP-006, 237, 402 | **OPEN / DEFERRED — G3-B/C** | Provider permission architecture and DIE-07 handoff are documentation only; bounded DNSniffer/WhoisJSON/IPinfo experiments are complete but there is no production discovery integration, no independent labels and no gate pass. Matcher relevance (113) is not validated relevance; D0/D1/D2 used different schedulers. `DIE_05BR_REAL_PROVIDER_EVALUATION.md` and `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md` are corrected in §5/§6. |
| DIE-GAP-016, 405 | **OPEN** | Owner-signed inventory and G2 safety sign-off still outstanding; no provider authorization granted by this review. |
| DIE-GAP-001, 002, 003, 005, 219 | **PRESERVED** | DIE-04 remediations retained; no regression claimed (no code change). |
| Stage 2 acquisition / G3-B | **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED** | WhoisFreaks remains deferred at credits 0; Google Web Risk excluded; all owner decisions OD-01…OD-08 PENDING. |

Evidence: `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `DIE_05BR_REAL_PROVIDER_EVALUATION.md`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md`, `DIE_05BR_PROVIDER_POLICY_ARCHITECTURE.md`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md`, `docs/validation/DIE_05BR_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die05br_report_corrections.json`.


## DIE-07A status annotations (implementation, not gate pass)

Production-capable enrichment foundation implemented; no new provider activated and no live provider quota consumed.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-006, 237, 402, 406, 416 | **OPEN - rights UNRESOLVED** | DNSniffer/WhoisFreaks/Web Rights unchanged; provider adapters exist but are default-disabled and policy-gated. No production independent discovery. |
| DIE-GAP-101, 102, 103, 104, 115, 414, 415 | **PARTIALLY REMEDIATED - implementation** | Native DNS/RDAP/TLS semantics and infrastructure field separation corrected; no independent labels, so empirical precision/recall remain UNKNOWN. |
| New: restart-safe provider quota | **BLOCKED PENDING MIGRATION** | WhoisJSON live transport blocked until durable accounting migration is separately approved. |
| New: IPinfo projection/attribution | **IMPLEMENTED - READY FOR AUTHORIZED VALIDATION** | Default-off adapter, upstream header and projection defects corrected; commercial activation awaits owner approval. |
| DIE-GAP-016, 405 | **OPEN** | Owner inventory/G2 sign-off still outstanding. |

Evidence: `DIE_07A_ENRICHMENT_ARCHITECTURE.md`, `DIE_07A_NATIVE_INTELLIGENCE_IMPROVEMENTS.md`, `DIE_07A_PROVIDER_INTEGRATION_REPORT.md`, `DIE_07A_EVIDENCE_PROJECTION_MATRIX.md`, `docs/security/DIE_07A_PROVIDER_POLICY_ENFORCEMENT_REPORT.md`, `docs/validation/DIE_07A_IMPLEMENTATION_REPORT.md`.

## DIE-07B status annotations (status updates only; baseline snapshot 2026-11-29)

Statuses use only: OPEN, PARTIALLY REMEDIATED, IMPLEMENTED — DEFAULT DISABLED, VERIFIED — CONTROLLED PRODUCTION PATH, VERIFIED — LIVE, BLOCKED, DEFERRED. These reflect the final re-read of the working tree; no row is promoted beyond its evidence, and no gate is passed.

| Area / gap IDs | Status | Note |
|---|---|---|
| DNS (DIE-GAP-200–211) | **PARTIALLY REMEDIATED** | DIE-07A semantics retained; DIE-07B adds opt-in progressive escalation, 24-query/request `BudgetLedger`, bounded native merge with CNAME/IP ceilings and contained failure reasons; default six-query scan unchanged. No measured effectiveness. |
| RDAP (DIE-GAP-212–214) | **PARTIALLY REMEDIATED** | Typed outcomes, redaction/missing-field handling and precision-preserving date comparison retained; DIE-07B adds 2-request/request budget and improved-RDAP escalation with explicit outcomes. No independent labels. |
| TLS (DIE-GAP-013, 215–217, 218) | **PARTIALLY REMEDIATED** | Fingerprint/serial/chain and verification outcomes when actually supplied; DIE-07B opt-in native-TLS step requires authorization, permission and a 1-connection/request budget; failed handshake stays a failed observation. SSLMate production discovery remains DEFERRED. |
| Infrastructure (DIE-GAP-001, 222, 235, 304, 307) | **PARTIALLY REMEDIATED** | Field separation and provenance projection corrected; legacy `asn`/`asn_org`/`country` retained and marked semantically unverified; DIE-07B per-request PTR/IP budgets (4) and dedup retain existing rows; no historical evidence rewritten. |
| Provider governance / policy enforcement | **IMPLEMENTED — DEFAULT DISABLED** | Typed policy registry plus eleven downstream cells; DIE-07B adds `enforce_sink`/`require_sink`, `INCOMPLETE_LINEAGE`/`TENANT_MISMATCH` denials, export/serialization/display/report/AI call sites and a nine-condition activation gate; all provider flags default-off. |
| Provider persistence (durable ledger) | **IMPLEMENTED — DEFAULT DISABLED; VERIFIED ON DISPOSABLE PG** | Migration `0012_provider_accounting` (four RLS/FORCE-RLS tables, three SECURITY DEFINER functions, NOLOGIN owner, app EXECUTE only) and `core/provider_accounting.py` present; downgrade to 0011 then upgrade head succeeded, 9/9 DB tests and 46 combined DB tests passed; replica behaviour NOT MEASURED; no live request. Stale NOT VERIFIED wording corrected by DIE-07C. |
| Provider quota / live transport | **BLOCKED** | Durable reservation precedes transport, but no owner authorization for an exact population was supplied; **0 live requests**, pending one consolidated approval request. No provider is active. |
| Empirical detection effectiveness (DIE-GAP-400, 414, 415) | **OPEN** | No independent labels; precision/recall UNKNOWN, never 0. Not closed by DIE-07B. |
| Independent discovery licensing (DIE-GAP-006, 237, 402, 406, 416) | **OPEN** | Rights UNRESOLVED; G3-B/C/G4 not passed; no production discovery integration. Not closed by DIE-07B. |
| Evaluation gaps (DIE-GAP-101–105, 111–118, 414, 415) | **PARTIALLY REMEDIATED** | Measurement hygiene improved offline; no held-out labelled data; no gate pass. |
| Owner inventory / G2 sign-off (DIE-GAP-016, 405) | **OPEN** | Owner-signed inventory still outstanding. |
| DIE-06 lineage / versioned evidence (DIE-GAP-411) | **DEFERRED** | Versioned store prerequisite remains deferred. |

Evidence: `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md`, `docs/intelligence/DIE_07B_OPERATIONAL_ENRICHMENT_REPORT.md`, `docs/intelligence/DIE_07B_COLLECTION_PERFORMANCE_REPORT.md`, `docs/security/DIE_07B_PROVIDER_SECURITY_VALIDATION.md`, `docs/validation/DIE_07B_IMPLEMENTATION_REPORT.md`.

## DIE-07C status annotations (status-only corrections; no gate pass)

Authoritative order: DIE-07C → DIE-05C → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.

| Area / gap IDs | Status | Note |
|---|---|---|
| DIE-07B migration 0012 (durable ledger) | **VERIFIED — CONTROLLED PRODUCTION PATH** on disposable PostgreSQL | Supersedes the stale NOT VERIFIED row above and the DIE-07A “BLOCKED PENDING MIGRATION” note (historical text preserved). Replica behaviour NOT MEASURED. |
| Benchmark/timing/hash discrepancies | **CORRECTED — JSON AUTHORITATIVE** | `die07b_performance.json` has 10 scenarios × 2 profiles; current artifact SHA-256 `9C0D0FFF…`; markdown timings and earlier hashes are stale. |
| Live provider validation | **BLOCKED — 0 REQUESTS** | One consolidated owner approval pending (exact population, provider, purpose, retention, display/export rights). No blocked provider is active. |
| Empirical effectiveness / independent discovery (DIE-GAP-400, 414–416, 006, 237, 402, 406) | **OPEN** | Precision/recall UNKNOWN; G3-B/C/G4 not passed; not closed by DIE-07B/07C. DIE-06 promotion gated on licensing, independent labels and measured incremental value. |

Evidence: `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`, `docs/security/DIE_07C_ACCOUNTING_AND_PROVIDER_SECURITY_REPORT.md`, `docs/intelligence/DIE_05C_RESUMPTION_HANDOFF.md`.

## DIE-05C status annotations (status-only; no gate pass)

Status-only update following documentary closure of DIE-07C. **No row above is reclassified as REMEDIATED by DIE-05C**; no empirical discovery gap, detection-effectiveness gap or promotion gate is closed. Historical gate meanings in `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§2–3` and `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3` are preserved; G4 production promotion is owned by DIE-06 and is not passed by DIE-05C. Documentation baseline `379eaacf…`; final SHA / tests / CI pending from parent.

| Area / gap IDs | Status | Note |
|---|---|---|
| Independent discovery integration (DIE-GAP-006, 237, 402) | **OPEN** | No production discovery integration; only conditional research sources and experimental adapters. 0 live requests for a labelled comparison. `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md §5` reports NO SELECTION. |
| Discovery licensing (DIE-GAP-406, 416) | **OPEN — rights UNRESOLVED / DEFERRED** | 0 of 15 qualified sources have exact-use rights resolved for the target use; OD-01…OD-08, OD-D1…OD-D7 and B-01…B-15 PENDING; DNSniffer display/derived/retention, WhoisJSON OEM/resale and WhoisFreaks rights unresolved. G3-B NOT PASSED. |
| Empirical detection effectiveness (DIE-GAP-400, 414, 415) | **OPEN** | 0 independent labels / 20–30 held-out brands; precision/recall UNKNOWN (denominator 0 independent threat labels), never 0. `NO_THREAT_VERDICT` is not a benign label. G3-C NOT PASSED. |
| Equal-budget production improvement / lineage (DIE-GAP-411, 412, 422) | **DEFERRED — G4 OWNED BY DIE-06** | 0 of 3 D0/D1/D2 strategy arms share a scheduler; no clean equal-budget source-only ablation; no production wiring. G4 NOT PASSED by DIE-05C. |
| Evaluation hygiene (DIE-GAP-101–105, 111–118) | **PARTIALLY REMEDIATED — bounded/synthetic only** | 1,250 records → 1,248 unique canonical hostnames, 0 overlap / 1,248, 113 matcher-relevant candidates / 1,248 (M1–M4, **not** independently validated); no held-out labelled data. |
| DNS (DIE-GAP-200–211) / RDAP (212–214) / TLS (013, 215–218) / infrastructure (001, 222, 235, 304, 307) | **PARTIALLY REMEDIATED — preserved from DIE-07B/07C** | Semantics, typed outcomes and opt-in bounded collection retained, all opt-ins default-off; no measured effectiveness. No historical evidence rewritten by DIE-05C. |
| Provider governance / policy enforcement | **IMPLEMENTED — DEFAULT DISABLED — preserved** | Eleven downstream cells, `enforce_sink`/`require_sink`, nine-condition activation gate; external AI denied; no provider active. |
| Durable provider quota (migration 0012) | **VERIFIED — CONTROLLED PRODUCTION PATH — preserved; replica NOT MEASURED** | Downgrade/upgrade on disposable PostgreSQL, 9/9 accounting DB tests, 46 combined DB tests, 10/10 clean accounting tests; replica/multi-worker **NOT MEASURED — 0 replica runs**; no live request, no deployment. |
| Owner inventory / G2 sign-off (DIE-GAP-016, 405) | **OPEN** | Owner-signed authoritative inventory still outstanding; zero false suppression and zero auto-flagging remain hard invariants. |
| Live provider validation | **BLOCKED — 0 REQUESTS** | One consolidated owner approval pending (exact population, provider, purpose, retention, display/export rights). No blocked provider active. |
| Source qualification / benchmark & label integrity | **RE-READ — NO SELECTION / BLOCKED** | Qualification assessed 15 sources / 17 dimensions with 0 qualified for the target use (OD-D1…OD-D7 PENDING); benchmark population BLOCKED / NOT ESTABLISHED, partitions not instantiated, leakage checks NOT_RUN with 0 records / 0 partitions / 0 datasets. No gate pass. |
| Comparative experiment artifacts | **SYNTHETIC-CONTROLLED — NOT GATED, NOT PRODUCTION** | Frozen config SHA `b64b247e6…`; D0 2,001 entities, D1 1,557, overlap 18/3,540 (Jaccard 0.00508), D2−D0 / D2−D1 matched 1,032 / 802, displacement at K=8 6/8; all label-dependent metrics UNKNOWN (`independent_labels_blocked`); performance local-only; `die05c_source_selection.json` NO_SELECTION, G3-B/C/G4 NOT_PASSED. No empirical gap closed; real labelled equivalence still required. |

Evidence: `docs/intelligence/DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `docs/intelligence/DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md`, `docs/validation/DIE_05C_IMPLEMENTATION_REPORT.md`, `docs/intelligence/DIE_05C_RESUMPTION_HANDOFF.md`, `docs/intelligence/DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`, `docs/intelligence/DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `docs/intelligence/benchmarks/artifacts/die05c_source_manifest.json`, `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json`, `experiments/discovery/die05c_config.py`, `die05c_scheduler.py`, `die05c_metrics.py`, `die05c_runner.py`, `die05c_experiment.py`, `tests/evaluation/test_die05c.py`, `docs/intelligence/benchmarks/artifacts/die05c_frozen_config.json`, `die05c_candidate_funnel.json`, `die05c_per_brand_metrics.json`, `die05c_source_ablations.json`, `die05c_scheduler_ablations.json`, `die05c_performance.json`, `die05c_source_selection.json`, `die05c_correction_record.json`, `docs/intelligence/DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `docs/validation/DIE_07C_OPERATIONAL_CLOSURE_REPORT.md`.

## DIE-05D status annotations (status-only; no gate pass)

Status-only update following documentary closure of DIE-05C. **No empirical gap is closed by DIE-05D and no row above is reclassified as REMEDIATED.** Historical gate meanings and all earlier annotations are preserved; G4 production promotion remains owned by DIE-06 and not passed. Authoritative order after DIE-05D: DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.

| Area / gap IDs | Status | Note |
|---|---|---|
| L1 discovery coverage (DIE-GAP-006, 237, 402) | **MEASURABLE FROM REAL OBSERVATIONS — AWAITING ARTIFACT RE-READ** | Bounded WhoisDS free domain-only NRD research (1 snapshot, ≤100,000 records, 5 frozen real brands). L1 counts require a real observation artifact with explicit denominators; no synthetic count substituted. Canonical hostname counts are source-layer, not ranking-depth results; production verification budget is **8 per brand scan**, not a global 8-slot budget. No production discovery integration. |
| L2 brand association (DIE-GAP-404, 415) | **PACKAGED — AWAITING_HUMAN_ANNOTATION** | Blinded three-dimension instrument `BENCHMARK_ANNOTATION_INSTRUCTIONS.md` packaged, no completed CSV re-read; annotation protocol defines required fields and 20–30-brand holdout. 0 completed annotations / 5 frozen brand profiles (`eef81057…`). Matcher relevance is not a label. No accuracy claim. |
| L3 threat detection / empirical effectiveness (DIE-GAP-400, 414, 415) | **BLOCKED — NO INDEPENDENT LABELS** | 0 / 0 independent threat labels; precision, recall, cost per labelled true positive, novel-brand count and false-positive burden `UNKNOWN`, never 0. `NO_THREAT_VERDICT` is not benign. G3-C likely NOT PASSED. |
| L4 customer protection (DIE-GAP-405) | **BLOCKED — NO OWNERSHIP INVENTORY; DISPLAY RIGHTS UNRESOLVED** | Owner-signed authoritative inventory 0 / 1; customer display, customer-facing reports and persistent derived findings `UNRESOLVED_BLOCKED`; raw redistribution `PROHIBITED` under WhoisDS ToS despite explicit commercial-reuse clause. |
| Discovery licensing (DIE-GAP-406, 416) | **OPEN — INTERNAL RESEARCH MAY QUALIFY; COMMERCIAL ACTIVATION BLOCKED** | WhoisDS free domain-only list may qualify for bounded internal research; customer-facing and persistent-derived use unresolved; OD-D1…OD-D7 and B-01…B-15 not granted. G3-B NOT PASSED. Source selection is FURTHER RESEARCH ONLY. |
| Equal-budget production improvement / lineage (DIE-GAP-411, 412, 422) | **DEFERRED — G4 OWNED BY DIE-06** | DIE-05C source-neutral M4 ranking is an offline control, not the production scheduler; no production-path equal-budget ablation or lineage/idempotency evidence. G4 NOT PASSED by DIE-05D. |
| Evaluation hygiene (DIE-GAP-101–105, 111–118) | **PRESERVED — synthetic-controlled only** | DIE-05C frozen config has 6 synthetic profiles (`b64b247e6…`), not 3; label-dependent metrics `UNKNOWN` (`independent_labels_blocked`). Browser E2E execution evidence exists (`PASSED` artifact with JS-error classifier), subject to preserved DIE05C-C6 qualification. |
| Provider governance / durable quota / DIE-04 remediations | **PRESERVED — DEFAULT DISABLED; replica NOT MEASURED** | No code, provider call, test or deployment change by DIE-05D; 0 live requests by this delivery. |
| Live provider validation | **BLOCKED — 0 REQUESTS BY THIS DELIVERY** | One consolidated owner decision still required for any broader use; no blocked provider active. |

Evidence: `docs/intelligence/DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md`, `docs/intelligence/DIE_05D_ANNOTATION_PROTOCOL.md`, `docs/intelligence/BENCHMARK_ANNOTATION_INSTRUCTIONS.md` (packaged instrument; no completed labels), `docs/validation/DIE_05D_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die05d_acquisition_manifest.json`, `die05d_brand_profiles.json`, `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §3g`.

## DIE-08 status annotations (status-only; controlled implementation, no gate pass)

Status-only update following DIE-08 visual/behavioural work. Earlier rows, gate meanings and historical annotations are preserved verbatim. **No empirical, discovery or detection-effectiveness gap is reclassified as REMEDIATED by DIE-08**; G3-B, G3-C and G4 remain not passed, DIE-06 production promotion remains DEFERRED, and no new acquisition, provider activation or completed human annotation is created. Authoritative immediate order after DIE-08: **DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16**.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-010, 227 | **PARTIALLY REMEDIATED — CONTROLLED / DEFAULT-OFF** | Local opt-in visual engine with Pillow-only dhash/ahash/phash and exact SHA-256/DOM-signature comparison; per-method algorithm labels, explicit `UNAVAILABLE`/`BLOCKED`/`FAILED` states and no scoring credit. Logo crop, remote favicon fetch and native OCR remain unavailable by design; no real phishing ground truth. See `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md`. |
| DIE-GAP-228 | **PARTIALLY REMEDIATED — CONTROLLED** | Form semantics and form/redirect destinations are classified from passive DOM and inspection evidence with explicit `AMBIGUOUS`/`UNKNOWN` outcomes; recognised identity/payment providers are names only, never legitimacy or maliciousness verdicts. Not calibrated on human labels. |
| DIE-GAP-015 | **PARTIALLY REMEDIATED — CONTROLLED** | Navigation failures now preserve bounded event/render/navigation-outcome evidence instead of silently suppressing signals; default target construction remains `http://{host}`, so HTTPS-only lookalikes are still under-detected. |
| DIE-GAP-223, 224, 226 | **PARTIALLY REMEDIATED — CONTROLLED** | Bounded passive page/console error capture, main-document HTTP status and a time-bounded render-stability observation are recorded as source-attributed evidence; no field/live validation and no benignness inference. |
| DIE-GAP-003, 225, 408 | **PARTIALLY REMEDIATED (availability) / DURABILITY OPEN — DIE-09** | Shared lifespan browser and tenant-authorised screenshot retrieval are preserved; screenshots remain process-local/disk-backed references. Durable content-addressed storage, cross-restart/replica availability and retention are explicitly deferred to DIE-09; replica behaviour NOT MEASURED. |
| DIE-GAP-407 | **PARTIALLY REMEDIATED (Brand-DNA scope only)** | Hash-generated visual booleans and fabricated matched phrases are removed from the live Brand-DNA envelope; retained legacy fields are null and labelled `NOT COLLECTED`, and `similarity_pct` is explicitly lexical. OSINT/news fixture derivation and offline CT evidence are unchanged. |
| DIE-GAP-400, 401, 414, 415, 006, 237, 402, 406, 416 | **OPEN — UNCHANGED** | Controlled synthetic transformations and similarity are not empirical phishing detection, licensed discovery, independent labels or customer protection. Precision/recall `UNKNOWN` with 0 independent threat labels; `NO_THREAT_VERDICT` is not benign. See `DIE_08_CONTROLLED_VISUAL_BENCHMARK.md`. |

Evidence: `docs/intelligence/DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md`, `docs/intelligence/DIE_08_CONTROLLED_VISUAL_BENCHMARK.md`, `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md`, `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`.

## DIE-09 status annotations (status-only; controlled implementation, no gate pass)

Status-only update following DIE-09 durable-evidence/temporal work. Earlier rows, gate meanings and historical annotations (including the DIE-08 "DURABILITY OPEN — DIE-09" row) are preserved verbatim. **No empirical, discovery, detection-effectiveness or deployment gap is reclassified as REMEDIATED by DIE-09**; G3-B/C/G4 remain not passed, DIE-06 production promotion remains DEFERRED, and no acquisition, provider activation, live request or completed human annotation is created. Authoritative immediate order after DIE-09: **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-003, 225, 408 | **PARTIALLY REMEDIATED — STORE CAPABILITY ONLY; APP SCREENSHOT PATH STILL PROCESS-LOCAL** | Tenant-scoped exact-SHA artifact bytes and metadata are implemented behind a storage abstraction with opaque references and digest validation (`0013_durable_evidence`, `core/artifacts/storage.py`, `persistence/durable_store.py`). `app.py` still supplies scan screenshots as `PROCESS_LOCAL_ONLY` metadata with no durable bytes, so end-to-end durable screenshot resolution is an **incomplete capability** reported in `DIE_09_IMPLEMENTATION_REPORT.md §5`; container replacement, ephemeral-volume loss, host replacement and multi-replica behaviour are NOT MEASURED. |
| DIE-GAP-210, 229 | **PARTIALLY REMEDIATED — OBSERVATION-LEVEL ONLY** | Stored observations carry `source_observed_at`, `collected_at`, `ingested_at` and separate PROTEUS first/last-seen vs source-reported times; the service layer exposes bounded, ordered entity history and stored change outcomes. DNS **answer-level** first/last-seen and legacy `get_drift_status` live-boolean semantics are not newly claimed. `NO_THREAT_VERDICT` is not benign. |
| DIE-GAP-231 | **PARTIALLY REMEDIATED** | Tenant-scoped `(organization_id, identity_digest)` uniqueness plus stable ordered history enables cross-scan joins by observation identity; not a universal evidence graph. |
| DIE-GAP-234 | **OPEN — UNCHANGED** | No change to the global process-wide enrichment cache or its original `checked_at`; DIE-09 stores new observations without rewriting cached live facts. |
| DIE-GAP-320, 413 | **PARTIALLY REMEDIATED — RECORDED, NOT UNIFIED** | Freshness JSONB, `STALE`/`EXPIRED` outcomes and retention timestamps are persisted and displayed; no shared clock/policy object and no cross-source operational staleness policy is introduced. |
| DIE-GAP-321 | **PARTIALLY REMEDIATED — DURABLE STORE, BOUNDED PROJECTION** | Full observation `payload` and ordered temporal timelines are durably stored; analyst-facing projection remains bounded (`MAX_DURABLE_ITEMS = 20`), so "beyond 20" is retained but not all at once in a single view. |
| DIE-GAP-325 | **PARTIALLY REMEDIATED — TEMPORAL IDENTITY ONLY** | Observation identity digests, `artifact_refs` and `conflicts` are recorded with provenance; no normalized evidence-node/edge graph or stable relationship-identity table is introduced. |
| DIE-GAP-410 | **PARTIALLY REMEDIATED — STORED DIFF ROUTES + BOUNDED FINDING PROJECTION** | Tenant-authenticated, bounded `/api/durable/observations`, `/api/durable/observations/latest`, `/api/durable/investigations` and `/api/durable/investigations/compare` routes implement on-demand stored comparison; `app.py` projects a bounded current-outcome `historical_intelligence` summary onto findings. No automatic rescan-on-refresh, external write or continuous-monitoring claim; full multi-investigation finding history is not populated (see `DIE_09_IMPLEMENTATION_REPORT.md §5`). |
| DIE-GAP-411 | **PARTIALLY REMEDIATED — STORE IMPLEMENTED; G4 NOT PASSED** | Migration `0013_durable_evidence` adds versioned, append-only observation metadata, immutable reference versions and retention events; upgrade/downgrade/reupgrade on a disposable loopback DB is recorded in `die09_migration_rls.json`. G4 ("lineage/idempotency verified"/equal-budget improvement) remains owned by DIE-06 and NOT PASSED. |
| DIE-GAP-412 | **PARTIALLY REMEDIATED — INGEST IDEMPOTENCY ONLY** | Deterministic observation identity, tenant-scoped unique constraints and replay/idempotency tests prevent duplicate ingest; no pipeline-wide scheduler idempotency or duplicate-scan-on-refresh production claim. |
| DIE-GAP-426 | **PARTIALLY REMEDIATED — CONTROLLED RETENTION** | Artifact/observation lifecycle states, 180-day default DRY_RUN/APPLY sweeps, active-reference guard and audited retention events are implemented. Owner-approved deployment policy and DIE-05D source-retention/display obligations (OD-D1, `NO REDISTRIBUTION`, unresolved customer display rights) remain OPEN. |
| DIE-GAP-006, 237, 402, 406, 416, 400, 414, 415 | **OPEN — UNCHANGED** | Durable storage and deterministic change descriptions are not licensed discovery, independent threat labels, real-world detection effectiveness, customer protection or a scoring/calibration change. Precision/recall `UNKNOWN` with 0 independent threat labels; no new scoring weights. |

Evidence: `docs/architecture/DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md`, `docs/intelligence/DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md`, `docs/security/DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md`, `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die09_*.json`.

## DIE-09C status annotations (status-only; controlled closure, no gate pass)

Status-only update following DIE-09C durability/temporal closure work. All earlier rows, gate meanings and historical annotations (including the DIE-09 rows above and the DIE-08 "DURABILITY OPEN — DIE-09" row) are preserved verbatim. **No empirical, discovery, detection-effectiveness, deployment or end-to-end browser/restart gap is reclassified as REMEDIATED by DIE-09C**; G3-B/C/G4 remain NOT PASSED, DIE-06 production promotion remains DEFERRED, and no acquisition, provider activation, live request or completed human annotation is created. Authoritative immediate order after DIE-09C: **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-003, 225, 408 | **PARTIALLY REMEDIATED — STORE/API CAPABILITY; END-TO-END RESTART AND BROWSER UNAVAILABLE** | Bounded tenant-authenticated reference-management and durable screenshot seams are added to the API/service/store; store-level cross-process byte retrieval and digest validation remain `MEASURED`. The current restart and browser artifacts are `SKIPPED` (blocker: no db_safety-verified disposable PostgreSQL; 0 steps/checks), while the earlier preserved runs are `PARTIAL` with screenshot/reference/timeline steps `UNAVAILABLE`. Container replacement, ephemeral-volume loss, host replacement and multi-replica behaviour remain NOT MEASURED. |
| DIE-GAP-210, 229 | **PARTIALLY REMEDIATED — RECONCILED AT OBSERVATION-LEVEL ONLY** | Frozen 19-case comparison is preserved (`preserved: true`); `die09c_temporal_benchmark.json` reports 14 AGREE / 0 DISAGREE / 0 NOT_COMPARABLE / 5 UNSUPPORTED with zero unexplained disagreements. Four defects corrected: plain absence no longer implies removal, context-only fields no longer manufacture `INCOMPARABLE`, scalar certificate `not_after` accepted. DNS answer-level first/last-seen and legacy `get_drift_status` live-boolean semantics are not newly claimed. `NO_THREAT_VERDICT` is not benign. |
| DIE-GAP-231 | **PARTIALLY REMEDIATED — UNCHANGED FROM DIE-09** | Tenant-scoped `(organization_id, identity_digest)` uniqueness plus ordered history still enable cross-scan joins; not a universal evidence graph. |
| DIE-GAP-234 | **OPEN — UNCHANGED** | No change to the global process-wide enrichment cache or its original `checked_at`. |
| DIE-GAP-320, 413 | **PARTIALLY REMEDIATED — RECORDED, NOT UNIFIED** | Freshness JSONB, `STALE`/`EXPIRED`/`UNAVAILABLE` outcomes and retention timestamps persist; no shared clock/policy object and no cross-source operational staleness policy is introduced. |
| DIE-GAP-321 | **PARTIALLY REMEDIATED — DURABLE STORE, BOUNDED PROJECTION** | Full observation payload and ordered timelines are durably stored; analyst-facing projection remains bounded, so "beyond 20" is retained but not all at once in one view. |
| DIE-GAP-325 | **PARTIALLY REMEDIATED — TEMPORAL IDENTITY ONLY** | Observation identity digests, `artifact_refs` and `conflicts` carry provenance; no normalized evidence-node/edge graph or stable relationship-identity table. |
| DIE-GAP-410 | **PARTIALLY REMEDIATED — STORED DIFF/REFERENCE ROUTES; BROWSER VIEWS UNAVAILABLE** | Tenant-authenticated `/api/durable/*` observation/history/compare/artifact/reference routes and bounded finding projection remain; reference-management registration seams are added. Browser timeline/comparison/unavailable-state verification is `UNAVAILABLE` in both the earlier `PARTIAL` and current `SKIPPED` runs. No automatic rescan-on-refresh, external write or continuous-monitoring claim. |
| DIE-GAP-411 | **PARTIALLY REMEDIATED — STORE IMPLEMENTED; G4 NOT PASSED** | Migration `0013_durable_evidence` upgrade/downgrade/reupgrade measured on disposable loopback PostgreSQL in `die09_migration_rls.json`; G4 remains owned by DIE-06 and NOT PASSED. |
| DIE-GAP-412 | **PARTIALLY REMEDIATED — INGEST IDEMPOTENCY ONLY** | Deterministic identity, tenant-scoped uniqueness and replay/idempotency measurements (`die09_replay_idempotency.json`, retention second-apply 0 deletions) prevent duplicate ingest; no pipeline-wide scheduler idempotency or duplicate-scan-on-refresh production claim. |
| DIE-GAP-426 | **PARTIALLY REMEDIATED — CONTROLLED RETENTION** | Lifecycle states, audited DRY_RUN/APPLY sweeps, active-reference guard and replay idempotency measured; `recurring_cleanup_enabled=false`. Owner-approved deployment policy and DIE-05D source-retention/display obligations (OD-D1, `NO REDISTRIBUTION`, unresolved customer display rights) remain OPEN. |
| DIE-GAP-006, 237, 402, 406, 416, 400, 414, 415 | **OPEN — UNCHANGED** | Controlled reconciliation and durable storage are not licensed discovery, independent threat labels, real-world detection effectiveness, customer protection or a scoring/calibration change. Precision/recall `UNKNOWN` with 0 independent threat labels; no new scoring weights, thresholds or threat probabilities. |

Evidence: `docs/validation/DIE_09C_DURABILITY_AND_TEMPORAL_CLOSURE.md`, `docs/security/DIE_09C_ARTIFACT_RECOVERY_AND_RETENTION_VALIDATION.md`, `docs/intelligence/DIE_10_RISK_ASSESSMENT_HANDOFF.md`, `docs/intelligence/benchmarks/artifacts/die09c_temporal_benchmark.json`, `docs/intelligence/benchmarks/artifacts/die09_*.json`.

## DIE-10 status annotations (status-only; controlled shadow implementation, no gate pass)

Status-only update following DIE-10 unified shadow assessment work. All earlier rows, gate meanings and historical annotations (including DIE-09 and DIE-09C) are preserved verbatim. **No empirical, discovery, detection-effectiveness, calibration or deployment gap is reclassified as REMEDIATED by DIE-10**; G3-B, G3-C and G4 remain NOT PASSED, DIE-06 production promotion remains DEFERRED, and no acquisition, provider activation, live request, completed human annotation, campaign or new weight/threshold/probability is created. Authoritative order after DIE-10: **DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. Final SHA / tests / CI are recorded by the parent session.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-300 | **PARTIALLY REMEDIATED — SHADOW / CONTROLLED ONLY** | Unified assessment is a separate, additive dimension envelope (`SHADOW_EXPERIMENTAL`); no competing authoritative number is introduced and legacy score/tier remain authoritative. Real-browser comparison display verified. Not a promotion or a replacement of the dual-model gap. |
| DIE-GAP-301 | **OPEN — UNCHANGED** | Calibration status `UNCALIBRATED_POLICY`; 0 independent threat labels / 20–30 held-out brands. Precision/recall UNKNOWN (never 0); PR curve, Brier and ECE undefined; no new weight/threshold/probability. |
| DIE-GAP-302, 309, 313 | **OPEN — SHADOW MITIGATION ONLY** | Controlled unified arms abstain on generated-only evidence (74/96) and escalate 0/64 hard negatives; legacy production gates and infrastructure/common-control presentation are unchanged. DIE-11 handoff forbids common-control conclusions from infrastructure-only edges; no campaign implementation. |
| DIE-GAP-424 | **PARTIALLY REMEDIATED — CONTROLLED EXPORT/AI READ-BACK; EXPORT E2E UNAVAILABLE** | Shadow envelope is projected additively into export/AI/report/read-back with provenance and calibration fields; real-browser authorized export step recorded `UNAVAILABLE` (20 s read timeout on all export routes), so end-to-end export survival is not claimed. |
| DIE-GAP-400, 414, 415 | **OPEN — UNCHANGED** | Controlled policy compliance (96 cases, 14/14 mutations, deterministic replay) is not empirical detection accuracy. `NO_THREAT_VERDICT` is not a benign label. |
| DIE-GAP-006, 237, 402, 406, 416, 405, 016 | **OPEN — UNCHANGED** | No licensed discovery source, owner inventory, provider activation, live request or customer protection claim. |
| DIE-GAP-411, 412, 422 | **OPEN — UNCHANGED** | No new migration, scheduler, idempotency or multi-worker work; replica/host-loss behaviour remains NOT MEASURED. |

Evidence: `docs/architecture/DIE_10_UNIFIED_ASSESSMENT_ARCHITECTURE.md`, `docs/intelligence/DIE_10_CONTROLLED_ASSESSMENT_BENCHMARK.md`, `docs/intelligence/DIE_10_CALIBRATION_AND_PROMOTION_REQUIREMENTS.md`, `docs/validation/DIE_10_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die10_*.json`.

## DIE-11 status annotations (status-only; controlled implementation, no gate pass)

Status-only update following DIE-11 relationship/campaign-intelligence work. All earlier rows, gate meanings and historical annotations (including DIE-09/09C and DIE-10) are preserved verbatim. **No empirical, discovery, detection-effectiveness, calibration, monitoring or deployment gap is reclassified as REMEDIATED by DIE-11**; G3-B/C/G4 remain NOT PASSED, DIE-06 production promotion remains DEFERRED, and no acquisition, provider activation, live request, completed human annotation, continuous monitoring, attacker attribution or campaign detection rate is created. Authoritative order after DIE-11: **DIE-12 → DIE-13–16**. Final SHA, full suite and CI are verified by the parent session on the final integrated SHA.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-313 | **PARTIALLY REMEDIATED — CONTROLLED / SHADOW ONLY** | Infrastructure-only edges are forced to `CONTEXTUAL_ASSOCIATION` with `SHARED_RESOURCE_NO_COMMON_CONTROL` and hub/weak-bridge safeguards; `strong_evidence_of_common_control` is never produced by the DIE-11 engine. Legacy production presentation and gates are changed by no row here. |
| DIE-GAP-315 | **PARTIALLY REMEDIATED — CONTROLLED / NEW PATH ONLY** | Stable tenant+kind+value entity keys, stable edge digests and versioned cluster IDs with `MERGED`/`SPLIT_FROM`/`MEMBERSHIP_CHANGED` lineage in `core/relationships/`; legacy `CAMP-###` mutable-payload clusterer remains unwired and unpromoted. |
| DIE-GAP-325 | **PARTIALLY REMEDIATED — TYPED RELATIONSHIP TABLES, NOT A UNIVERSAL GRAPH** | Migration `0014_relationship_intelligence` adds typed edges, evidence references, cluster versions and members with stable identity; end-to-end population from a real scan is not demonstrated (browser `relationship_envelopes = 0`, 8 steps `UNAVAILABLE`). |
| DIE-GAP-233 | **PARTIALLY REMEDIATED — READ SEAMS ONLY** | Eight tenant-authenticated `/api/relationships/*` read routes and service seams exist; the legacy unwired `core/analysis` functions are unchanged, and no scheduler, alert or connector is added. |
| DIE-GAP-424 | **PARTIALLY REMEDIATED — CONTROLLED EXPORT VALIDATION; DIE-10 REPORT PRESERVED** | `die11_export_validation.json` reproduces the DIE-10 export timeout (nested datetime serialization amplified by an undrained uvicorn pipe) and fixes it with JSON-mode projection plus a narrow fail-closed JSON default; controlled probe JSON/CSV/takedown/health all 200, DIE-10 export step recorded PASS at HTTP level with provenance and shadow markers. The committed DIE-10 artifacts retain their historical UNAVAILABLE report. No DIE-10 weight, threshold, tier or gate changed. |
| DIE-GAP-309, 302 | **OPEN — SHADOW MITIGATION ONLY** | Cluster size is never impact in the new engine; legacy impact/takedown advice and production gates are unchanged. Controlled precision rises by suppressing unsupported pairs, not by a new weight or threshold. |
| DIE-GAP-411, 412, 422 | **PARTIALLY REMEDIATED — STORE/IDEMPOTENCY LIMITS ONLY** | Upgrade/downgrade/reupgrade and RLS measured on disposable PostgreSQL, idempotent edge/cluster writes, bounded graph traversal and capped cluster size; pipeline-wide scheduler idempotency, multi-worker and host-loss behaviour remain NOT MEASURED. |
| DIE-GAP-401 | **OPEN — UNCHANGED** | No watchlist, scheduler, alert, dedup, ack, notification history or workflow connector. DIE-12 handoff only. |
| DIE-GAP-300, 301 | **PRESERVED FROM DIE-10** | Additive shadow/experimental envelope; `UNCALIBRATED_POLICY` remains blocked on 0 independent threat labels; no new weight, threshold or probability. |
| DIE-GAP-006, 237, 402, 406, 416, 400, 414, 415, 405, 016 | **OPEN — UNCHANGED** | Controlled relationship correctness is not licensed discovery, independent threat labels, real-world campaign attribution or customer protection. Precision/recall `UNKNOWN` with 0 independent threat labels; `NO_THREAT_VERDICT` is not benign. |

Evidence: `docs/architecture/DIE_11_CAMPAIGN_INTELLIGENCE_ARCHITECTURE.md`, `docs/intelligence/DIE_11_CONTROLLED_RELATIONSHIP_BENCHMARK.md`, `docs/security/DIE_11_RELATIONSHIP_SECURITY_AND_ATTRIBUTION_BOUNDARIES.md`, `docs/validation/DIE_11_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die11_*.json`.

## DIE-12 status annotations (status-only; controlled monitoring implementation, no gate pass)

Status-only update following DIE-12 continuous-monitoring work. All earlier rows, gate meanings and historical annotations (DIE-09/09C, DIE-10, DIE-11) are preserved verbatim. **No empirical, discovery, detection-effectiveness, calibration, monitoring-effectiveness or deployment gap is reclassified as REMEDIATED by DIE-12**; G3-B/C/G4 remain NOT PASSED, DIE-06 production promotion remains DEFERRED, and no acquisition, provider activation, live request, completed human annotation, AI feature, effectiveness result or deployment is created. Authoritative order after DIE-12: **DIE-12 → DIE-13–16**. Baseline `48fcbbb2…`; final SHA, full suite and CI are verified by the parent on the final integrated SHA.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-401 | **PARTIALLY REMEDIATED — CONTROLLED SEAMS / LIVE ALERT PATH BLOCKED** | Watchlist, schedule, fenced claim, retry, quota, qualitative alert policy, dedup identity and ack lifecycle exist and are verified offline (23/23 frozen outcomes, 20/20 invariants, 10/10 real-policy agreements). No notification connector, no durable alert rows in the live path (`AlertLifecycle`/`MonitoringStore` seam mismatch), no continuous-protection claim; browser/restart artifacts are PARTIAL with explicit UNAVAILABLE steps. |
| DIE-GAP-411, 412, 422 | **PARTIALLY REMEDIATED — SCHEDULER LIMITS ONLY** | Bounded catch-up (3), fenced leases, stale-token rejection, bounded retry (3), tenant-scoped quota windows and migration `0015_monitoring` PASS on disposable PostgreSQL. Pipeline-wide multi-worker, replica/host-loss and live recovery behaviour remain NOT MEASURED. |
| DIE-GAP-301, 300, 309, 302 | **PRESERVED FROM DIE-10/DIE-11** | `UNCALIBRATED_POLICY`, 0 independent threat labels, precision/recall UNKNOWN. DIE-12 policy erases uncalibrated scores (`R095`), emits only informational change candidates and no new weight, threshold or probability. |
| DIE-GAP-400, 414, 415, 006, 237, 402, 406, 416, 405, 016 | **OPEN — UNCHANGED** | Controlled monitoring correctness is not licensed discovery, independent threat labels, empirical detection accuracy or customer protection. `NO_THREAT_VERDICT` is not benign. |
| Bounded DIE-11 follow-up | **PARTIALLY CLOSED — DB TESTS RESOLVED, BROWSER GAPS REMAIN** | `die12_die11_closure.json` (`COMPLETE_WITH_BLOCKERS`): 24/24 mandatory DB tests PASSED in Mode B; all 8 relationship-browser assertions remain UNAVAILABLE (0 relationship DTOs); legacy E1–E3 cannot convert scores/cluster membership into DIE-12 alerts; subprocess stdout draining NOT VERIFIED. No gate pass and no populated relationship UI claim. |

Evidence: `docs/architecture/DIE_12_CONTINUOUS_MONITORING_ARCHITECTURE.md`, `docs/intelligence/DIE_12_MONITORING_AND_ALERT_POLICY.md`, `docs/security/DIE_12_SCHEDULER_AND_TENANT_SECURITY.md`, `docs/validation/DIE_12_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die12_*.json`.

## DIE-13 status annotations (status-only; controlled advisory AI, no gate pass)

Status-only update following DIE-13 evidence-grounded AI work. All earlier rows,
gate meanings and historical annotations (DIE-09/09C, DIE-10, DIE-11, DIE-12) are
preserved verbatim. **No empirical, discovery, detection-effectiveness,
calibration, AI-quality, product-effectiveness, case-management or deployment gap
is reclassified as REMEDIATED by DIE-13**; G3-B/C/G4 remain NOT PASSED, DIE-06
production promotion remains DEFERRED, and no live AI request, provider activation
or completed human annotation is created. Authoritative immediate order after
DIE-13: **DIE-14 → DIE-15 → DIE-16**. Baseline `5e875623…`; final SHA, full suite
and CI are verified by the parent on the final integrated SHA.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-317 | **PARTIALLY REMEDIATED — CONTROLLED / 5 OF 5 PHRASES** | Opaque selectors, tagged untrusted data, tenant-scoped stored context and two permission checks bound the egress; the legacy regex guard contains 5/5 controlled injection strings (`die13_prompt_injection.json`), including “act as an unrestricted agent”. This is application control flow, not model robustness. |
| DIE-GAP-318 | **PARTIALLY REMEDIATED — CONTROLLED VALIDATION ONLY** | `core/ai_validation.py` removes/qualifies nine forbidden conclusion classes; validation matrix 14/14 and 6/6 forbidden-claim removals on frozen fixtures. Fabricated-citation rejection is verified end to end in the browser (`fabricated_citation_rejected` PASS). No real-model factuality is measured. |
| DIE-GAP-316 | **PRESERVED — CONTROLLED SELECTOR MODEL** | DIE-13 operations accept no caller evidence or assessment; `AiOperationRequest` forbids extras and `_die13_load_evidence` is the only retrieval seam. Legacy `explain-domain` behaviour is preserved, so the legacy gap is not newly claimed closed. |
| DIE-GAP-424 | **PARTIALLY REMEDIATED — CONTEXT/AI PATH ONLY** | Provenance, restrictions and evidence IDs are preserved into the bounded AI context, with shadow/unified assessments labelled `SHADOW_EXPERIMENTAL`; export/report authority is not changed. Explicit restricted records are dropped at context construction (`permission_leakage_rate 0/3`, 15/15 invariants). |
| DIE-GAP-417 | **OPEN — UNCHANGED** | No AI output is saved as a reproducible artifact and no structured next-action artifact is persisted by DIE-13; report drafts are local editable text with no submission or distribution. |
| DIE-GAP-409 | **OPEN — DIE-14 HANDOFF ONLY** | Analyst cases, assignments, comments, investigation actions and evidence-linked decisions are handed off, not implemented. No case-management schema, route or UI was added. |
| DIE-GAP-301, 400, 414, 415 | **OPEN — UNCHANGED** | 0 independent threat labels; precision/recall UNKNOWN (never 0); calibration BLOCKED; controlled fixtures validate control flow only, not empirical AI quality or detection effectiveness. |
| DIE-GAP-006, 237, 402, 406, 416, 405, 016 | **OPEN — UNCHANGED** | No licensed source, owner inventory, provider activation, live request or customer-protection claim. |
| Bounded DIE-11/12 closure | **PARTIAL — NOT A GATE PASS** | `die13_closure.json`: provenance 12/12 PASS; DIE-11 relationship 5 PASS / 3 UNAVAILABLE (HTTP readback still shows 0 graph nodes and no versioned cluster); DIE-12 monitoring 9 PASS / 1 UNAVAILABLE (`investigation_execution`). Browser E2E `PARTIAL` 24 PASS / 2 UNAVAILABLE / 0 FAIL (`relationship_explanation`, `report_draft_ui`); the earlier 422 no-evidence defect was fixed by reapplying authorized tenant RLS context after the ledger commit. |

Evidence: `docs/validation/DIE_13_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die13_*.json`.

## DIE-14 status annotations (status-only; controlled analyst case lifecycle, no gate pass)

Status-only update following DIE-14 analyst case lifecycle/case-management work. All earlier rows, gate meanings and historical annotations (including the DIE-13 "DIE-14 HANDOFF ONLY" row) are preserved verbatim. **No empirical, discovery, detection-effectiveness, calibration, AI-quality, product-effectiveness, notification/delivery, new-scoring or deployment gap is reclassified as REMEDIATED by DIE-14**; G3-B/C/G4 remain NOT PASSED, DIE-06 production promotion remains DEFERRED, and no live AI/provider request, Neon, external response action, unified promotion or completed human annotation is created. Authoritative immediate order after DIE-14: **DIE-15 → DIE-16**. Baseline `73c46d48…`; final SHA, full suite and CI are verified by the parent on the final integrated SHA.

| Gap(s) | Status | Note |
|---|---|---|
| DIE-GAP-409 | **PARTIALLY REMEDIATED — CONTROLLED CASE LIFECYCLE** | Additive migration `0016_analyst_cases` (down revision `0015_monitoring`; head) creates five tenant-scoped FORCE-RLS tables with restricted grants and append-only activity (no application DELETE). Explicit owner/admin/member/viewer role action grants are re-read on every call, so revocation immediately denies; lifecycle status, security disposition, alert acknowledgement, condition resolution and authoritative assessment are strictly separate; no case activity writes an assessment. `tests/test_die14_cases.py` 9 passed; real browser E2E 12/12 steps, 21 checks PASS, 0 FAIL, 0 UNAVAILABLE. Not a real-world analyst-productivity claim. |
| DIE-GAP-230 | **PARTIALLY REMEDIATED — CASE-LEVEL ONLY** | Cases carry justified disposition with required evidence IDs, assignment, bounded comments/tasks and append-oriented activity history (actor, old→new state, linkage, decisions, reopen/resolve reasons). Findings-level disposition/annotation history elsewhere is unchanged. |
| DIE-GAP-417 | **PARTIALLY REMEDIATED — LOCAL DRAFT ONLY** | Five advisory case AI operations (`case_summary`, `case_progress`, `case_missing_information`, `case_tasks`, `case_report_draft`) reuse the DIE-13 contract; drafts are editable with `submitted=false`, `distributed=false`. No reproducible AI artifact or structured next-action artifact is persisted; distribution/report delivery is DIE-15. |
| DIE-GAP-316, 317, 318, 424, 405, 016 | **PRESERVED / CONTROLLED** | Authorized `case_id` context only; comments/notes tagged untrusted and excluded from the citation pool; no AI output mutates case state. Controlled eval: schema 16/16, citations 9/9, mechanical 3/3, unsupported rejection 6/6, permission leakage 0/3 (0 leaked of 3 seeded), accounting 16/16, invariants 16/16, injection 5/5, validation matrix 14/14, case seam 9/9. No licensed discovery source, owner inventory or provider activation. |
| DIE-GAP-411, 412, 422 | **PARTIALLY REMEDIATED — CASE IDEMPOTENCY ONLY** | Idempotent alert-to-case creation and optimistic `WHERE version = :expected` updates prevent duplicate cases and stale overwrites; migration upgrade → downgrade → re-upgrade verified on disposable PostgreSQL. Pipeline-wide multi-worker, replica/host-loss and deployment behaviour remain NOT MEASURED. |
| Bounded DIE-11/12/13 closure | **CLOSED — CONTROLLED / NO GATE PASS** | `die14_closure.json` `COMPLETE`: DIE-11 relationship 8/8 PASS (related-entity display, historical cluster update, stable identity version); DIE-12 monitoring 10/10 PASS including `investigation_execution` (real internal scheduler claimed a durable job, reserved quota, executed the investigation engine, persisted evidence/alerts with fencing and idempotency); no public scheduler-execution endpoint; provenance 12/12. Two DIE-13 browser gaps (`relationship_explanation`, `report_draft_ui`) closed. Five Mode B failures reconciled (die07c, die08, orphan-process check, two order-dependent visual_presentation cases) with no test deleted/skipped and no history rewritten; CI Mode A passed because browser/DB paths are skipped there. |
| DIE-GAP-400, 414, 415, 301, 401, 006, 237, 402, 406, 416 | **OPEN / UNCHANGED** | Controlled fixtures prove application behavior only; 0 independent threat labels, precision/recall `UNKNOWN` (never 0), calibration BLOCKED, no real-world analyst productivity or continuous-protection effectiveness claim. `NO_THREAT_VERDICT` is not benign. |

Evidence: `docs/validation/DIE_14_IMPLEMENTATION_REPORT.md`, `docs/intelligence/benchmarks/artifacts/die14_*.json` (`die14_closure.json`, `die14_controlled_evaluation.json`, `die14_modeb_reconciliation.json`, `die14_browser_e2e.json`, `die14_performance.json`, `die14_prompt_injection.json`, `die14_context_validation.json`).\n\n## DIE-15 annotation (status-only; reporting, notifications and SOC integration)\n\nDIE-15 adds evidence-backed reporting formats, versioned security events, tenant-scoped integrations, signed HTTPS webhooks, durable PostgreSQL outbox delivery with fencing/retry/deduplication, constrained SMTP and controlled browser delivery evidence. Focused checks passed: contract 25, reporting 9, disposable outbox 3, local TLS delivery PASS. Full Mode A/B reruns and migration `0018` downgrade/re-upgrade on the final integrated SHA remain outstanding. G3-B/C/G4 remain NOT PASSED, DIE-06 promotion remains DEFERRED, DIE-14B limitations remain, and no live provider, deployment, external delivery, unified promotion or real-world effectiveness is claimed.

## DIE-14B annotation (status-only; organization AI control, no gate pass)

DIE-14B closes the controlled relationship response-type mismatch and adds
default-disabled organization-level `MANAGED`/`BYOK` settings, tenant-bound
authenticated credential encryption, rotation/revocation, and a write-only UI.
Managed access additionally needs an explicit server opt-in; BYOK does not
fall back to a managed key. CP5 quotas/accounting, evidence restrictions and
advisory-only outputs remain in force. Verification and its remaining gates
are recorded in `docs/validation/DIE_14B_IMPLEMENTATION_REPORT.md`.
Earlier annotations and gap statuses are preserved: G3-B/C/G4 remain
**NOT PASSED**, DIE-06 promotion **DEFERRED**, and real-model quality,
real-world analyst outcomes, notification delivery and independent threat
labels remain **NOT MEASURED / OPEN**. Next work remains DIE-15 → DIE-16;
no live provider request, shared Neon migration or deployment is authorized.

## DIE-16A annotation (status-only; engineering closure audit, no gate pass)

DIE-16A closed all five carried-forward outstanding issues: eight unshimmed
relationship assertions PASS, migration `0018` lifecycle verified on disposable
PostgreSQL, Windows subprocess warnings explained as a CPython/Windows GC
artifact with no orphan processes, remote Google Fonts removed, and report /
MISP / STIX / SMTP validated through real parsers and a controlled local TLS
receiver. A 16-capability inventory was classified from actual code and
evidence. No critical or high engineering/security defect remained. G3-B/C/G4
remain NOT PASSED, DIE-06 promotion DEFERRED, unified assessment
SHADOW/UNCALIBRATED, and empirical AI quality and product effectiveness NOT
DEMONSTRATED. DIE-16B research/acquisition requires separate owner authorization.

## DIE-16B annotation (status-only; research at acquisition boundary, no gate pass)

DIE-16B reconciled 13 historical discovery items, qualified six sources against
current authoritative documentation, and completed offline evaluation using only
frozen contract fixtures (13 records, 0 independent labels). Generation Recall@250
1/44 remains regeneration, not independent discovery; D1/D2 are NOT MEASURABLE.
Direct CT logs, WhoisDS free NRD and Common Crawl are the top three candidate
sources, but commercial, derived-data, AI-processing and display rights are
largely UNVERIFIED. G3-B/C/G4 remain NOT PASSED; five owner decisions remain OPEN;
DIE-16C is not ready. No dataset acquisition, provider account, live request,
scoring change, unified promotion or production activation was performed.
