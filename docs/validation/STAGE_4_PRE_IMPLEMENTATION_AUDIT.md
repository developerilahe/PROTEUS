# PROTEUS — Phase 4 Stage 4 Pre-Implementation Audit

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`
**Scope:** risk scoring, confidence, business impact, infrastructure correlation, campaign clustering, evidence integrity, and their tests.
**Mode:** audit only. No production code, tests, weights, thresholds, or APIs were modified. One document was created.

---

## 1. Executive summary

PROTEUS has a working, deterministic scoring pipeline with explainable per-signal points, but the current assessments do **not** meet the Stage 4 acceptance criteria. The most consequential findings are:

1. **Confidence is computed and then silently discarded.** `assess_domain()` produces `confidence_score` and `confidence_breakdown`, but `FindingSchema` has no such field, so the API, exports, and frontend never receive it. Pydantic ignores the extra keyword; the loss is silent.
2. **Per-finding business impact is computed and discarded.** The dossier's "Business Impact (Modeled)" section displays the **scan-level aggregate** (volume/liveness/tier formula) for every finding, not the per-finding impact that `assess_business_impact()` calculated.
3. **Campaign clustering is IP-only and overconfident.** The production clusterer groups findings by the **first A record** only; one shared CDN IP is enough to form a "Campaign Cluster" with confidence `min(97, 55 + 12·members + 4·live)` (2 members → 87, 3+ → 97). TLS, nameservers, ASN, and redirects are ignored in the production path; clusters are computed **before** inspection/reassessment and never updated.
4. **Two divergent scoring engines.** Initial scoring (`core/scoring.py`) and reassessment (`core/analysis/risk.py`) use different weights, signal sets, caps, and thresholds. Only findings that were successfully inspected are reassessed, so a scan mixes both engines. Across 261 fixture findings, engine B scored **179 lower**, **72 higher**, and changed severity for **13** compared with engine A.
5. **Missing evidence becomes negative evidence.** A failed DNS lookup with a successful RDAP lookup is converted to facts with `is_live=False`; confidence then adds 15 points and states "DNS query confirmed domain has no active routing (NXDOMAIN/inactive)" — identical to a real NXDOMAIN.
6. **Threat-intelligence scoring is unreachable in production.** The risk engine supports blocklists/vendor votes (20-point category) and confidence supports threat-intel corroboration, but `app.run_scan_job()` always passes `threat_intel=None`.
7. **Synthetic evidence affects status and values.** `get_drift_status`, `get_precrime_risk`, and `get_brand_dna` are deterministic hash functions. They produce `DRIFT DETECTED` / `PRECRIME` statuses and "Brand DNA" values; the drift view shows fabricated before/after IPs and dates.

**Defects:** 7 HIGH, 12 MEDIUM, 4 LOW (23 total; §13).
**Verdict:** **NOT ACCEPTABLE AS-IS.** Stage 4 is ready to enter remediation, but not ready for acceptance, and the product is not production-ready. No real-world accuracy is claimed.

---

## 2. Repository state

| Property | Value |
|---|---|
| Branch / HEAD | `main` / `697a78dc44da926f0da387710a63c25b67767d9c` |
| Tracking | `main...origin/main [ahead 8]`; no push performed |
| Working tree | clean at audit start (only this document was added) |
| Stage 3 | closed PASS WITH LIMITATIONS; reports preserved |
| Tests (relevant) | `test_analysis` 6, `test_engine` 16, `test_inspection_pipeline` 23, `test_api` 23 — **68 passed** (16.87 s) |
| Tests (full) | **245 passed, 1 skipped (opt-in live DNS), 8 subtests** at audit time (126.66 s) |

No live external website validation was performed for this audit. All examples use the offline fixture resolver or controlled synthetic inspection data, and are labelled as such.

---

## 3. Architecture and execution path

```
generate(brand)                                  core/permutations.py
      │  dedupe by ascii_form; first technique wins
      ▼
DynamicResolver.lookup(registrable)              core/resolver.py
      │  offline: fixtures + deterministic _enrich()
      │  online: DNS/RDAP/reputation/CT (facts only)
      ▼
analyze_candidate(...)  = ENGINE A              core/scoring.py
      │  technique + similarity + lures + infra signals
      ▼
sort_findings(initial score/tier)                core/triage.py
      ▼
build_geo_data / build_campaign_clusters         core/intel.py  (BEFORE inspection)
      ▼
InspectionOrchestrator (optional, inspect_websites)  core/inspection/orchestrator.py
      ▼
assess_domain(...) = ENGINE B (inspected findings only)  core/analysis/__init__.py
      │  risk + confidence + business impact (per finding)
      ▼
re-sort by final severity/score
      ▼
calculate_aggregate_impact(final tiers)          core/intel.py
      ▼
_to_finding_schema(...)                          app.py
      │  confidence_score passed to FindingSchema → silently ignored
      │  business_impact never passed
      ▼
ScanResults → API / CSV / JSON / frontend
```

Two analysis worlds coexist:

- **`core.scoring`** (engine A) is the only scorer for uninspected findings and for the initial score of every finding.
- **`core.analysis`** (engine B: `risk.py`, `confidence.py`, `impact.py`, `correlation.py`, `clustering.py`) is used only for the final reassessment, and only for findings that were inspected.
- **`core.intel`** supplies the production geo data, production campaign clusters, aggregate impact, DNA, drift, PreCrime, timeline, and OSINT.

`core.analysis.correlation` / `cluster_campaigns` are **not used by the application**; they are exercised only by tests. The production clusterer is `core.intel.build_campaign_clusters`.

---

## 4. Risk scoring audit

### 4.1 Engine A — initial scoring (`core/scoring.py::analyze_candidate`)

Caps: technique 50, similarity 25, lure 10, infra 15; total capped at 100. Tier: live + ≥75 CRITICAL; live + ≥55 HIGH; ≥35 WATCH; else LOW (non-live can never be HIGH/CRITICAL).

| Signal | Source | Trigger | Weight | Cap / deps | Provenance | Timing | Reliability |
|---|---|---|---|---|---|---|---|
| technique_baseline | scoring.py:79 | any candidate | `weight // 2` (max 50) | technique cap 50 | heuristic (technique weight) | initial | candidate generator order selects the technique; weight not evidence |
| brand_in_subdomain_only | :97 | brand only in subdomain | 15 | similarity cap 25 | lexical | initial | typo of an owned subdomain can match |
| homoglyph_clone | :100 | skeleton equal | 15 | same | lexical | initial | confusables heuristic; similarity is not maliciousness |
| tld_swap_same_label | :103 | same label, different TLD | 12 | same | lexical | initial | legitimate defensive registrations |
| typosquat_distance_1 / _2 | :107–111 | Damerau-Levenshtein 1 / 2 | 12 / 7 | same | lexical | initial | dictionary words can be distance 1–2 |
| brand_in_registrable | :112 | brand substring | 12 | same | lexical | initial | brand names are common substrings |
| mixed_script | :116 | Cyrillic/Greek + Latin | 3 | same | lexical | initial | legitimate multilingual labels |
| punycode_label | :118 | `xn--` | 2 | same | lexical | initial | legitimate IDNs |
| lure_present | :127 | lure token list | 6 | lure cap 10 | heuristic word list | initial | benign marketing words ("secure", "login") |
| technique_combo | :129 | rule/technique combo | 4 | same | heuristic | initial | overlaps lure_present |
| a_record | :139 | A/AAAA present | 5 | infra cap 15 | fixture or live | initial | liveness ≠ maliciousness |
| mx_present | :142 | MX present | 4 | same | fixture or live | initial | legitimate mail |
| spf_absent | :145 | no SPF (only when `enrichment is None`) | 2 | same | DNS observation / fixture | initial | penalizes domains that do not send mail |
| dmarc_absent | :147 | no DMARC (same condition) | 2 | same | DNS observation / fixture | initial | same |
| fresh_domain | :149 | age < 30 d | 2 | same | RDAP / fixture | initial | no 7/90 gradations; missing age is silent |
| risky_tld / typo_tld | :156 | TLD lists | 2 | same | static list | initial | legitimate use of cheap TLDs |

### 4.2 Engine B — reassessment (`core/analysis/risk.py::calculate_risk`)

Caps: technique 50, similarity 20, registration 15, dns_infra 15, threat_intel 20, branding 15, credential_form 25, redirect 10; score capped 100. Severity thresholds 80/60/35, with a "live harvesting" boost (forms + live facts: ≥70 CRITICAL, ≥50 HIGH). B does not require liveness for HIGH/CRITICAL.

Additional/overlapping signals:

| Signal | Source | Trigger | Weight | Notes |
|---|---|---|---|---|
| high_priority_technique | risk.py:115 | importance "Very High" | +5 | stacks on technique baseline (weight//2) |
| subdomain_spoof | :136 | brand in subdomain | 14 | same evidence as A's 15 |
| homoglyph_visual_clone | :145 | skeleton equal | 15 | same evidence as A |
| exact_brand_tld_swap | :154 | same label, new TLD | 12 | same |
| typosquat_edit_1/2 | :164–180 | distance 1/2 | 10 / 6 | different weights from A (12/7) |
| brand_embedding | :183 | brand substring | 10 | different from A (12) |
| mixed_script_label / punycode_encoded | :193–210 | script / `xn--` | 4 / 3 | same evidence double-counted within similarity |
| ultrafresh/fresh/recent_domain | :221–249 | <7 / <30 / <90 d | 10 / 7 / 4 | registration cap 15 |
| risky_tld / typo_tld | :251–270 | TLD lists | 5 / 4 | different from A (2) |
| brand_lure_token | :273 | lure token | 6 | registration category |
| live_dns_resolution / mail_enabled_mx | :295–315 | A/MX | 5 / 4 | same as A |
| spf_absent / dmarc_absent | :318–336 | `facts.is_live` and absent | 2 / 2 | penalizes non-mail domains |
| bulletproof_hosting | :339 | `infra_role` contains "Bulletproof" | 6 | fixture `_enrich` can generate this role |
| blocklist_confirmed_hit / threat_intel_flagged / phishing_threat_tag | :363–394 | threat_intel mapping | 18 / 16 or 10 / 6 | **never supplied by the app** |
| brand_in_page_title / brand_content_mentions | :414–435 | inspection title / mentions | 6 / 4 | mutually exclusive; only inspection evidence |
| payment_form / credential_form | :474–491 | inspection forms | 18 / 14 | presence of a form is not proof of phishing |
| external_form_action | :493 | form posts elsewhere | 6 | benign SSO/payment processors |
| multi_hop_redirect / cross_domain_redirect | :515–538 | redirect list | 5 / 5 | CDN/SSO redirects |

### 4.3 Findings

**Two engines, inconsistent results.** For the 261 fixture findings, engine B (no inspection) scored **179 lower**, **72 higher**, and **10 identical** versus engine A; max +15/−6; **13 severity changes** (e.g., `αcmecorp.com` WATCH 65 → HIGH 70; `acmecorp-auth.com` WATCH 59 → HIGH 60). Only successfully inspected findings are reassessed; uninspected findings keep engine A. The final scan therefore mixes both engines and cannot be compared across findings or scans.

**Score ≠ displayed signal sum after reassessment.** Engine B caps `risk_score` at 100 but returns all category-capped signals. Example (`аcmecorp.com` with a controlled login-form inspection): final score **100**, final signals sum **126** (technique 45 + priority 5 + homoglyph 15 + mixed 4 + punycode 1 + ultrafresh 10 + DNS 5 + MX 4 + SPF 2 + DMARC 2 + bulletproof 2 + title 6 + credential 14 + external action 6 + redirect 5). The UI shows 100 and every +point with no cap note.

**Similarity is a major score driver.** A homoglyph candidate with **no malicious observation** reaches **80 CRITICAL** in engine A (technique 45 + homoglyph 15 + mixed 3 + punycode 2 + fixture liveness 5 + MX 4 + SPF/DMARC 4 + age 2). The same candidate reaches **95 CRITICAL** in engine B without inspection. These are triage signals, not proof; the CRITICAL label is driven by lexical similarity plus fixture liveness.

**Absence of SPF/DMARC is scored on non-mail domains.** Engine A penalizes SPF/DMARC absence whenever facts exist; engine B does so whenever `facts.is_live` (A/AAAA or MX). A web-only domain without email records loses 4 points for missing email controls it does not need.

**Fixture data reaches scores.** The default `DynamicResolver(online=False)` resolves from `data/fixtures/dns_fixture.json` and `_enrich()` fabricates ASN/org/country/role/TLS/past IPs deterministically (`resolver.py:218-295`, `source="OFFLINE FIXTURE"`). Scoring never checks `facts.source`. In the fixture scan, 16 findings carry facts, **8** have role `Bulletproof/High-Risk Hosting` from the deterministic role pool; engine B adds `bulletproof_hosting` +6 (capped/truncated) for them. The API exposes `facts.source`, but signals do not.

**Threat intelligence cannot affect scores.** `app.run_scan_job` calls `analyze_candidate` without enrichment and `assess_domain(..., threat_intel=None)` (app.py:284, 334). A synthetic blocklist hit on `arp.com` raises engine B risk 22 → 40 and confidence 20 → 35; that path is never exercised in production. The frontend's live reputation rows are separate from scoring.

**Hash-derived “evidence” affects status.** `get_drift_status` (intel.py:58) returns `DRIFT DETECTED` for 1/261 fixture findings (`acmecorp.co`, fabricated before/after IPs and dates); `get_precrime_risk` (:44) returns a "PreCrime" value for 25/261; `get_brand_dna` (:25) fabricates logo/login/visual matches. These are deterministic SHA-256 heuristics, not observations. The dossier shows them as Brand DNA / Drift; the only provenance hint is a generic "FIXTURE MODEL" badge when no inspection exists.

---

## 5. Confidence assessment audit

Implementation: `core/analysis/confidence.py::calculate_confidence` (0–100):

| Component | Max | Rule |
|---|---|---|
| Technique baseline | 20 | any non-unknown technique = 20; unknown = 10 |
| DNS | 35 | facts present + live = 25; not live = **15** ("NXDOMAIN/inactive"); registrar +5; ASN +5 |
| Inspection | 25 | successful inspection +15; forms +10; errors −5 |
| Threat intel | 20 | blocklists/votes present +15; queried with no reports +5; absent = missing |
| Convergence | 10 | 3 sources +10; 2 sources +5 |

**Verified behavior:**

- **High suspicion, low confidence is representable.** Homoglyph candidate, no facts: risk **70 HIGH**, confidence **20 LOW**.
- **Low suspicion, high confidence is representable.** Unrelated live domain with benign facts, a login form, and a clean intel query: risk **28 LOW**, confidence **80 HIGH**.
- **Confidence is dropped before the analyst sees it.** `FindingSchema` has no `confidence_score`; `app._to_finding_schema` passes it and Pydantic ignores it. API finding keys and JSON/CSV exports contain no confidence. The frontend never displays it. `triage_high_confidence_threats` is unused.
- **Semantics are mixed.** Technique classification (+20), live DNS (+25), and forms (+10) measure "evidence observed", but they are also suspicion-bearing facts; NXDOMAIN (+15) and "intel queried, no reports" (+5) reward absence/clean results. There is no definition of whether confidence means observation correctness, suspicion, or overall assessment.
- **Missing evidence becomes positive confidence.** With RDAP success and DNS lookup failure (`LOOKUP_FAILED`), `_live_facts` produces `is_live=False` and no status; confidence adds **15** and reports "DNS query confirmed domain has no active routing (NXDOMAIN/inactive)" — identical to a confirmed NXDOMAIN (verified: both scored 40 with identical factors).
- **Correlated sources count as independent.** DNS, a page served from that DNS, and "intel queried clean" are counted as multi-source convergence; the +10 bonus does not test independence.
- **Fixture contamination.** Confidence is computed from fixture facts (source ignored); a fixture-backed candidate can reach HIGH confidence with no live observation.
- **Contradictory evidence** cannot lower confidence except a −5 inspection-error penalty; there is no exculpatory mechanism.

**Assessment:** the code computes a corroboration-style score, but the product exposes none of it; the conceptual distinction between "evidence was observed correctly" and "the domain is suspicious" is not defined or enforced.

---

## 6. Business impact audit

Implementation: `core/analysis/impact.py::assess_business_impact` and `core/intel.py::calculate_aggregate_impact`.

- **Inputs:** `risk_score`, risk `signals`, `similarity_pct`, inspection forms, `threat_intel`, `related_domains_count`. `risk_score` and signals come from engine B (or A for uninspected). Impact is therefore **not independent** of technical risk: impact level falls back to `risk_score >= 60` and its summary embeds the risk score.
- **Per-finding impact is computed then discarded.** `assess_domain()` returns `business_impact`; `app.run_scan_job` uses only risk/severity/signals/confidence. `FindingSchema` has no impact field. The frontend instead reads `currentData.impact` (the scan aggregate) inside `renderDossier` (app.js:371), so **every finding's dossier shows the same scan-level impact**, including dollar exposure and "Harm Category: Credential phishing & brand impersonation".
- **Potential vs observed:** the aggregate is labelled "Modeled" and its note says it is not a verified loss, but the values are formulaic: `low = 8,000 + 4,500·live + 6,000·critical`, `high = 3·low + 25,000`, `defensive_cost = low/3`, `triage_hours = 0.35·total + 1.5·live + 2·critical`. The per-finding summary says "Domain presents X business impact" (present tense "presents"), though it is potential.
- **Aggregate uses final tiers** (validated by tests), but the per-finding impact (if it were exposed) uses final signals; the two are not reconciled.
- **Campaign footprint inflates impact:** `related_domains_count` comes from production cluster size; ≥3 adds "Distributed Attack Campaign (N coordinated nodes)" and "campaign-wide takedown targeting the hosting provider netblock". A weak shared-IP cluster therefore changes the impact narrative.
- **Verified example:** `arp.com` (unresolved, confidence 20/45) with a controlled login-form inspection yields business impact **HIGH** with "Credential Harvesting…" despite LOW risk (53 WATCH) and no live facts.

---

## 7. Infrastructure correlation audit

Two implementations exist; the application uses only the second for clusters.

### 7.1 `core/analysis/correlation.py` (tests only)

| Indicator | Collection | Comparison | Weight | Time sensitivity | Reliability / false positives |
|---|---|---|---|---|---|
| Shared IP (A/AAAA) | `dns.a/aaaa` | set intersection | 40 | none | CDN/cloud shared IPs are ubiquitous |
| Shared nameserver | `dns.ns` | lowercased intersection | 25 | none | public DNS providers (Cloudflare, registrar defaults) |
| Shared TLS fingerprint | `tls.fingerprint` | equality | 35 | none | shared hosting certificates / templated deployments |
| Shared ASN | `dns.asn` | equality | 10 | none | large providers host unrelated tenants |
| Shared redirect host | redirects | index only | **0** (not pairwise) | none | collected but never compared |
| Page/DOM similarity | documented | **not implemented** | — | — | — |

`confidence_weight` sums the weights (min 100), with no diminishing returns. `cluster_campaigns` unions on **IP or TLS only**; the docstring/comment says IP, nameserver, or TLS, but shared nameservers alone produce no cluster (verified: pairwise `SHARED_NAMESERVER` → no clusters). Redirects/ASN never create clusters.

### 7.2 `core/intel.py::build_campaign_clusters` (production)

- Nodes are findings; edges are **the first A record only** (`f.facts.a_records[0]`). AAAA, other A records, NS, TLS, ASN, redirects, and DOM are ignored.
- Two or more findings sharing that IP form a cluster; label `Campaign Cluster (IP: …)`; UI heading "Campaign Clusters".
- Confidence = `min(97, 55 + 12·members + 4·live)` — a count-based formula, not an evidence-strength formula. 2 members → 87+; 3 + live → 95–97.
- If **no** IP cluster exists at all, it falls back to ASN grouping (≥3 members, confidence `min(88, 40 + 8·members)`); if any IP cluster exists, ASN-only groups are omitted entirely.
- Clusters are built from `ordered` **before** inspection/reassessment (app.py:293–294) and never updated; member tiers/scores are initial.
- A `caveat` string notes shared hosting/CDN co-location is not ownership, but the UI presents a "% confidence" and a campaign label.

**Verified example:** three findings on `104.20.23.154` (Cloudflare CDN), two branded and one `unrelated-shop.example`, produced one cluster with **confidence 97**, `threats: 3`, caveat attached. A single shared CDN IP is sufficient.

The implementation does not distinguish: (1) infrastructure co-occurrence, (2) potential operational relationship, (3) common control, (4) confirmed campaign membership. It presents all shared-IP groups as campaign clusters with high confidence.

---

## 8. Campaign clustering audit

- **Nodes:** findings (not domains to infrastructure).
- **Edges:** first A record only; transitive union is possible via chained shared IPs, but no edge weight threshold.
- **Weights:** none for edges; cluster confidence is member-count based.
- **Determinism:** deterministic for identical inputs (verified: two runs produced identical JSON). Hash-based signals are also deterministic.
- **Weak edges merge unrelated findings:** yes (shared CDN); a single indicator creates a campaign.
- **Campaign confidence independent:** no; it is a formula over size/liveness.
- **Split/reassessment:** none; clusters are computed once before reassessment.
- **Missing indicators → misleading isolation:** AAAA-only, NS-shared, TLS-shared, ASN-only (when IP clusters exist), and redirect-shared domains are not clustered; two domains sharing a certificate or nameserver appear unrelated.
- **Traceability:** cluster members show domain/tier/score; the shared IP is shown; no registrar/certificate/timing evidence; caveat text exists.
- **Production vs analysis engine:** different algorithms, different labels, and the analysis engine is not used by the app; documentation in `analysis/__init__.py` and `correlation.py` describes capabilities the product does not use.

---

## 9. Evidence provenance and integrity audit

| Artifact | Status / source | Timestamp | Contribution | Preserved to API/export/UI? |
|---|---|---|---|---|
| Original DNS/RDAP observation | `DnsFacts` carries `source` but no per-record status/timestamp | Only age/TLS dates | via signals | facts.source in API/JSON; **CSV drops it** |
| Enrichment lookup status (`LookupStatus`) | available in `DomainEnrichment` | `checked_at` | **not used** for scoring/confidence | not exposed in findings |
| Derived signal | `Signal(key,label,points,evidence)` | **none** | score | API/JSON/CSV yes (points/evidence) |
| Heuristic/fixture signal | indistinguishable from observed in Signal | none | score | same |
| Inspection observation | `NavigationResult` EvidenceItem status/source/timestamp | yes | reassessment | **flattened** into `InspectionResultSchema` (statuses/timestamps lost per item) |
| Confidence | computed | no | none | **dropped** |
| Business impact (per finding) | computed | no | none | **dropped** |
| Aggregate impact | modeled | no | KPI/dossier | API/UI (labelled Modeled) |
| Correlation edge | shared IP | no | cluster | only IP/asn/org + members |
| Initial vs final | initial fields | no | audit trace | API keeps initial_score/tier/signals; JSON keeps score/tier only; CSV neither; UI neither |
| Hash-derived DNA/drift/PreCrime | SHA-256 of domain | drift dates use `now` | status/values | API/UI as if observed; generic "FIXTURE MODEL" badge only |

**Verified examples:** API finding keys contain no `confidence_score` or `business_impact`; JSON export contains no confidence/impact/initial_signals; CSV header contains no `source`, `insp_addr`, `inspection`, or initial fields and drops ASN/country/TLS (verified row for `acmecorp.login-portal.xyz`). The `inspection` object is null for offline scans; for live inspections it keeps values but not the per-evidence statuses.

**Unavailable evidence:** in the scoring path, provider failure and NXDOMAIN are collapsed (§5); the frontend can show "None recorded" for past IPs, which is ambiguous between "not observed" and "not collected".

---

## 10. Existing test coverage

| Suite | Tests | What it covers |
|---|---|---|
| `test_analysis.py` | 6 | engine B category caps, payment impact, confidence monotonicity, analysis correlation (IP+NS pairwise), analysis clustering (IP pivot) |
| `test_engine.py` | 16 | skeleton, normalization, permutations, engine A signal-sum score, allowlist, fixture resolver, end-to-end tiers, deterministic CSV/JSON |
| `test_inspection_pipeline.py` | 23 | inspection → reassessment increase, login form alone not critical, brand mention ≤6, failed inspection, initial/final tiers, aggregate final impact, hash DNA not a live signal |
| `test_api.py` | 23 | scan contract, flags accepted, `impact` key present, finding score in 0–100 |

**Result:** 68 passed (16.87 s); full suite **245 passed / 1 skipped / 8 subtests (126.66 s)** at audit time. Tests verify individual functions and selected integrated reassessment paths; they do **not** verify the production clusterer (`intel.build_campaign_clusters`), geo data, aggregate formula values, confidence exposure, engine consistency, fixture gating, provider-failure semantics, or CDN/nameserver false positives.

---

## 11. Missing validation scenarios (severity and why)

| # | Scenario | Status | Gap severity | Why it matters |
|---|---|---|---|---|
| 1 | High similarity, no malicious evidence | Missing | HIGH | Current engine can produce CRITICAL from lexical + fixture liveness; needs calibration test |
| 2 | Low similarity, strong malicious infrastructure | Missing | HIGH | Verify infrastructure alone cannot silently elevate or be ignored |
| 3 | Shared CDN across unrelated domains | Missing | HIGH | Production clusterer demonstrably merges them at 97% |
| 4 | Shared nameservers across unrelated domains | Missing | MEDIUM | Analysis engine indexes NS but never clusters; production ignores it |
| 5 | Multiple weak signals should not become strong | Missing | MEDIUM | Additive scoring can cross thresholds without independent evidence |
| 6 | Independent provider corroboration | Partial | MEDIUM | Confidence counts sources, not independence |
| 7 | Provider failures / missing evidence | Missing | HIGH | Failure is scored as NXDOMAIN confidence |
| 8 | Contradictory observations | Missing | MEDIUM | No exculpatory mechanism; only absence |
| 9 | Stale DNS / certificate observations | Missing | MEDIUM | No freshness in scoring |
| 10 | Initial vs post-inspection reassessment | Covered | — | Pipeline tests assert increase and failed-inspection preservation |
| 11 | Risk reduction after exculpatory evidence | Missing | MEDIUM | Engine differences can reduce scores (59→58) but no exculpatory test |
| 12 | Campaign separation with weak relationships | Missing | HIGH | Single shared IP forms a campaign |
| 13 | Deterministic clustering across runs | Missing | MEDIUM | We verified manually; no regression test |
| 14 | Fixture excluded from live scoring | Missing | HIGH | Default scan scores fixtures; source ignored by scorer |
| 15 | Confidence and risk produce different outcomes | Missing (unit partial) | HIGH | Product cannot show confidence at all |

---

## 12. End-to-end traces (fixture-based; synthetic inspection labelled)

All are offline fixture examples, not live evidence.

### Trace 1 — `аcmecorp.com` (Cyrillic homoglyph; fixture facts)

- Candidate: `аcmecorp.com` → `xn--cmecorp-1fg.com`; technique homoglyph, rule single_char_swap, weight 90, similarity 96.
- Enrichment (fixture): A `185.220.101.5`, MX `10 mx.acmecorp-crime.xyz`, age 6 d, registrar privacy-protect, ASN AS208091 HostSlick, NL, role Bulletproof/High-Risk, TLS Let's Encrypt, source OFFLINE FIXTURE.
- Signals (A): technique 45, homoglyph 15, mixed 3, punycode 2, A 5, MX 4, SPF 2, DMARC 2, fresh 2 → **80 CRITICAL**.
- Reassessment without inspection (B): **95 CRITICAL**, confidence **55 MEDIUM**.
- Reassessment with controlled synthetic login-form inspection: **100 CRITICAL**; signals sum **126**; confidence **85 HIGH**; impact **HIGH** ("Credential Harvesting", "Distributed Attack Campaign (6 coordinated nodes)" via cluster size).
- Correlation: shares `185.220.101.5` with 5 other fixture findings; cluster confidence **97**, caveat present.
- API/export: initial 80/CRITICAL preserved; final 100? (API scan without inspection shows 80); confidence and per-finding impact absent.
- Status: LIVE INFRA (from facts); not DRIFT/PRECRIME.

### Trace 2 — `acmecorp.login-portal.xyz` (subdomain impersonation; fixture facts)

- Candidate: `acmecorp.login-portal.xyz`; registrable `login-portal.xyz`; technique subdomain_impersonation, weight 65, similarity 17.
- Fixture: A `185.220.101.5`, MX, age 4 d, registrar cheapregistrar, ASN AS208091 HostSlick, NL, Bulletproof, OFFLINE FIXTURE.
- Signals (A): technique 32, brand_in_subdomain 15, lure 6, A 5, MX 4, SPF 2, DMARC 2, fresh 2 → **68 CRITICAL**.
- Reassessment without inspection (B): **76 HIGH** (severity decreases from CRITICAL to HIGH under the other engine).
- With controlled login-form inspection: **100 CRITICAL**, confidence 85 HIGH, impact HIGH with campaign nodes.
- Cluster: same `185.220.101.5`, confidence 97.
- API: initial 68/CRITICAL, final 68/CRITICAL (no inspection); confidence absent.

### Trace 3 — `arp.com` (low similarity; no facts)

- Candidate: `arp.com`; technique brand_abbreviation (first+last two), weight 45, similarity 38.
- Facts: none (fixture miss) → no DNS/registration signals.
- Signals (A): technique 22 → **22 LOW**; status UNRESOLVED; no cluster.
- Reassessment without inspection (B): 22 LOW, confidence 20 LOW.
- With controlled synthetic login-form inspection: **53 WATCH**, confidence 45 LOW, impact **HIGH** ("Credential Harvesting") despite unresolved facts and LOW confidence.
- API/export: initial/final 22; confidence/impact absent.

These traces show explainable points but also the engine mismatch, confidence/impact loss, and impact/campaign inflation.

---

## 13. Defect register

### HIGH

**DEFECT-4-001 — Confidence computed but silently dropped**
- Severity: HIGH. Component: `app._to_finding_schema` (app.py:188–255), `core/schemas.py` FindingSchema (108–129), `core/exporters.py`, `static/app.js`.
- Evidence: `FindingSchema.model_fields` has no confidence; runtime `FindingSchema(..., confidence_score=77)` has no attribute; API/JSON/CSV outputs contain none; frontend never reads it.
- Reproduction: `assess_domain(...)` returns 85; pass to `_to_finding_schema`; inspect API/export (audit scripts). Tests assert the dict, not the product.
- Consequence: analysts cannot see confidence; high-suspicion/low-confidence and low-suspicion/high-confidence cannot be distinguished in the product.
- Remediation: define confidence semantics, add it to FindingSchema/API/export/UI, preserve breakdown; add tests.
- Blocks Stage 4 acceptance: **Yes**.

**DEFECT-4-002 — Per-finding business impact discarded; dossier shows scan aggregate**
- Severity: HIGH. Component: `app.run_scan_job` (311–340/375–425), `app.js:371,489–498`, `core/analysis/impact.py`.
- Evidence: `assessment["business_impact"]` never used; `FindingSchema` lacks it; dossier uses `currentData.impact` for every finding. Example: `arp.com` impact HIGH vs aggregate displayed.
- Reproduction: offline scan → open any finding's "Business Impact (Modeled)" → same scan aggregate; API finding has no impact.
- Consequence: materially misleading impact attribution; per-finding impact untraceable; impact is coupled to risk/cluster size.
- Remediation: expose per-finding impact, keep scan aggregate separate/labelled, decouple from risk.
- Blocks: **Yes**.

**DEFECT-4-003 — Shared-IP campaign clustering with size-based confidence**
- Severity: HIGH. Component: `core/intel.py::build_campaign_clusters` (408–466); UI `app.js:736–767`.
- Evidence: first A record only; 3 unrelated findings on a Cloudflare IP → confidence 97; clusters pre-reassessment; no edge evidence beyond IP.
- Reproduction: `build_campaign_clusters` with three findings sharing `104.20.23.154` → one cluster, 97%.
- Consequence: false campaign attribution; CDN/cloud users merged; confidence misrepresents certainty.
- Remediation: evidence-weighted edges, provider/ownership awareness, separate co-occurrence from campaign, recompute after reassessment, lower/omit confidence.
- Blocks: **Yes**.

**DEFECT-4-004 — Two divergent scoring engines and mixed reassessment**
- Severity: HIGH. Component: `core/scoring.py` vs `core/analysis/risk.py`; `app.run_scan_job:311–340`.
- Evidence: 179 lower / 72 higher / 13 severity changes across 261 findings; only inspected findings are reassessed; uninspected keep engine A; `acmecorp.login-portal.xyz` 68 CRITICAL (A) → 76 HIGH (B without inspection).
- Reproduction: compare `analyze_candidate` to `assess_domain(inspection=None)` (audit script).
- Consequence: scores/severities depend on whether inspection ran, not just evidence; comparisons across findings/scans invalid.
- Remediation: one scoring model for initial and final, with inspection as additive evidence and a documented reassessment delta.
- Blocks: **Yes**.

**DEFECT-4-005 — Provider failure indistinguishable from NXDOMAIN**
- Severity: HIGH. Component: `core/resolver.py::_live_facts` (187–215), `core/analysis/confidence.py:48–60`.
- Evidence: failed DNS + successful RDAP → `is_live=False`; confidence +15 and "NXDOMAIN/inactive", identical to real NXDOMAIN (both 40 in audit).
- Reproduction: construct `DomainEnrichment` with `LOOKUP_FAILED` DNS and found RDAP; call `_live_facts` and `calculate_confidence`.
- Consequence: missing evidence becomes positive/negative evidence; violates "unavailable ≠ negative".
- Remediation: carry lookup statuses into facts/confidence; distinct labels; no confidence credit for failed lookups.
- Blocks: **Yes**.

**DEFECT-4-006 — Threat-intelligence scoring unreachable**
- Severity: HIGH. Component: `app.run_scan_job:284,334`; `core/analysis/risk.py:352–396`.
- Evidence: app always passes `threat_intel=None`; blocklist/vote signals and intel confidence never run; synthetic blocklist on `arp.com` changes 22→40 and confidence 20→35.
- Reproduction: audit script; grep app.
- Consequence: known-malicious domains can receive LOW/WATCH scores; independent vendor corroboration impossible.
- Remediation: wire enrichment reputation into scoring/confidence (with status/provenance), or remove the dead category from claims.
- Blocks: **Yes**.

**DEFECT-4-007 — Hash-derived drift/PreCrime/DNA presented as evidence**
- Severity: HIGH. Component: `core/intel.py:25–79`; `app._to_finding_schema` status.
- Evidence: `get_drift_status` true for 1 finding (fabricated before/after IPs and dates); `get_precrime_risk` for 25; DNA logo/login/visual from hashes; status DRIFT DETECTED/PRECRIME.
- Reproduction: scan; inspect `acmecorp.co` drift and PreCrime findings; values reproduce deterministically from domain hash.
- Consequence: synthetic observations enter analyst-facing status/values; false evidence.
- Remediation: label as synthetic/demo, exclude from live status, or remove from assessment.
- Blocks: **Yes**.

### MEDIUM

**DEFECT-4-008 — Website inspection cannot be enabled in the UI.** `app.js:45` reads `#inspect-toggle`, which does not exist in `index.html`; `inspect_websites` is always false from the dashboard, so evidence-aware reassessment is unreachable. API works. Blocks full acceptance: Yes (workflow gap).

**DEFECT-4-009 — Fixture facts can influence scores.** Default resolver is offline fixtures; `analyze_candidate`/`calculate_risk` ignore `facts.source`; 16/261 findings carry fixture facts, 8 with fixture "Bulletproof" role. Source is exposed in facts but not signals. Blocks: Yes (criterion 14).

**DEFECT-4-010 — Score ≠ displayed final signal sum.** Engine B caps score at 100 while signals can sum to 126; no cap note. Blocks: Yes (explainability).

**DEFECT-4-011 — SPF/DMARC absence penalized on non-mail domains.** Engine A always, engine B when `is_live` (A or MX); duplicated absence signals across engines. Blocks: No (calibration).

**DEFECT-4-012 — Lexical similarity + liveness can yield HIGH/CRITICAL without malicious observation.** Homoglyph 80/95; similarity is not proof. Blocks: Yes (criterion 2 partially).

**DEFECT-4-013 — Provenance/traceability loss.** Signals lack source/timestamp/status; inspection EvidenceItem statuses flattened in `InspectionResultSchema`; CSV drops facts.source/ASN/country/TLS/inspection; JSON drops initial signals; API drops confidence/impact. Blocks: Yes (criterion 1/9).

**DEFECT-4-014 — Confidence semantics conflated; correlated sources counted as independent.** §5; NXDOMAIN/clean-intel bonuses; no definition. Blocks: Yes (criterion 3).

**DEFECT-4-015 — Impact not independent of risk; arbitrary aggregate; related-node inflation.** §6. Blocks: Yes (criterion 4).

**DEFECT-4-016 — "Live Threats"/geo threats conflate liveness with threat; synthetic status labels.** KPI counts LIVE INFRA/DRIFT; `build_geo_data` threats = live. Blocks: No (presentation).

**DEFECT-4-017 — Unused analysis correlation/clustering vs production; documentation mismatch.** `analysis.*` is test-only; production is IP-first; NS/TLS/redirects/ASN not used for clusters. Blocks: Yes (criterion 6/7).

**DEFECT-4-018 — No freshness/timestamps in scoring.** `DnsFacts` has no observation time; cache TTL only; stale DNS/certs can influence indefinitely. Blocks: No (quality).

**DEFECT-4-019 — Test coverage gaps.** Production clusterer, geo, aggregate formula, confidence exposure, engine consistency, fixture gating, provider failure, CDN/NS separation untested. Blocks: Yes (criterion 11).

### LOW

**DEFECT-4-020 — Signal point truncation.** `_cap_category_signals` reduces a signal's points (bulletproof 6→2 in the trace) without indicating truncation; displayed points may not match the signal's meaning.
**DEFECT-4-021 — UI omits initial/final and confidence; cluster "% confidence" unqualified.** Dossier shows only final score; `c.caveat` exists but confidence label is unqualified.
**DEFECT-4-022 — Time-dependent output.** Timeline/drift dates use `now`, so API output changes between runs even for identical inputs (scores/clusters deterministic).
**DEFECT-4-023 — Minor code/doc drift.** `core/analysis/impact.py` annotates `Sequence` without importing it (safe only because annotations are postponed); `analysis` docs describe unused capabilities.

---

## 14. Recommended remediation priorities

1. **P0 — Make confidence and impact real or remove the claims.** Add confidence (definition, breakdown, grade) to `FindingSchema`/API/export/UI; expose per-finding impact or clearly retain only the aggregate.
2. **P0 — Unify scoring.** One model for initial and final; define inspection deltas; reconcile caps and severity thresholds; make `score` equal the displayed contribution sum or label the cap.
3. **P0 — Campaign correctness.** Evidence-weighted edges; separate co-occurrence from campaign; provider/CDN awareness; lower or remove size-based "confidence"; recompute after reassessment; use all IPs/AAAA and optional TLS/NS with explicit limits.
4. **P1 — Evidence semantics.** Carry lookup statuses into scoring/confidence; distinguish unavailable/NXDOMAIN; exclude fixture/hash data from live status or label it; wire threat intelligence or remove it from claims.
5. **P1 — Traceability.** Add source/timestamp/status to signals or references; preserve inspection evidence statuses; fix CSV/JSON export gaps; preserve initial/final in all outputs.
6. **P2 — Calibration.** SPF/DMARC only for mail-enabled; reduce lexical weight; add exculpatory/freshness rules.
7. **P2 — UI/validation.** Add inspect toggle, initial/final and confidence display, cluster evidence; write the missing tests in §11.

---

## 15. Stage 4 acceptance criteria assessment

| Criterion | Status | Evidence |
|---|---|---|
| Every important risk contribution traceable to evidence | **Not met** | Signals lack source/time/status; confidence/impact dropped; CSV loses provenance |
| Similarity alone does not establish maliciousness | **Partially met** | Similarity is only one signal, but lexical + liveness reaches CRITICAL; calibration unvalidated |
| Risk and confidence have distinct meanings and behavior | **Not met at product level** | Computed separately but confidence dropped; semantics conflated |
| Impact represents potential consequences, not suspicion | **Partially met** | Labelled Modeled, but per-finding impact dropped; dossier shows aggregate; risk-coupled |
| Missing provider data is not a negative result | **Not met** | Failed DNS → "NXDOMAIN/inactive" confidence |
| Shared infrastructure does not establish common control | **Not met** | One shared IP → campaign cluster at 87–97% |
| Campaign relationships explainable with strength | **Not met** | IP-only; size-based confidence; no edge evidence |
| Reassessment preserves initial and final | **Partially met** | API yes; exports/UI partial |
| Exports/API preserve assessment provenance | **Partially met** | facts.source yes; confidence/impact/initial signals/CSV fields no |
| Results deterministic for identical inputs | **Partially met** | scores/clusters deterministic; timeline/drift dates use `now` |
| Validation covers meaningful FP/FN scenarios | **Not met** | §11 gaps |

---

## 16. Final verdict and uncertainties

**Verdict: NOT ACCEPTABLE AS-IS — Stage 4 is ready to enter remediation, not acceptance.** The core pipeline is deterministic and explainable at the signal level, but confidence and business impact are not delivered, campaign attribution overstates shared hosting, two engines produce inconsistent scores, missing evidence becomes negative evidence, and fixture/hash data can influence analyst-facing status. No production or detection-accuracy claim is made.

**Uncertainties / unverified assumptions:**
- No live external validation was performed; all examples are fixture-based or use controlled synthetic inspection data.
- The online threat-intel/blocklist path was exercised only synthetically (app never supplies it); its production behavior is untested.
- The UI inspection toggle is absent, so full dashboard reassessment was not exercised end-to-end (API reassessment path was tested with a test-only orchestrator injection).
- The fixture resolver's generated roles/IPs are deterministic; their resemblance to real hosting is not evidence of live behavior.
- Test pass counts reflect the current tree; no code changed during this audit.
