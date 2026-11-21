# PROTEUS — Stage 4 Targeted Final Independent Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Reviewed target:** `docs/validation/STAGE_4_TARGETED_REMEDIATION_REPORT.md` (SHA-256 `683E6E08…D06119FD`)
**Mode:** review only. No production code, tests, commits, pushes, or prior reports were modified. One review document was created.

---

## 1. Executive verdict

**PASS WITH LIMITATIONS**

Both targeted HIGH defects are corrected at the data-model, API, and UI levels and are independently reproducible:

- **REVIEW-4-012 (TLS observation timestamp): PASS.** Certificate validity dates are metadata; the timeline uses the certificate lookup's collection time. Fresh, cached, and expired-cache lookups preserve the original collection timestamp. A certificate with validity but no collection time produces no TLS timeline event. Fixture certificates produce no timeline.
- **REVIEW-4-013 (weak cluster member): PASS for the reported defect.** A domain connected only through private-NS (15) + ASN (3) is `peripheral` at 21%, cannot inherit the strong core's confidence, and the cluster is labelled `strong_core_with_peripheral_members` with `confidence=21` and `core_confidence=48`. The chain A–B strong / B–C weak / C–D weak leaves D peripheral; traversal does not promote it.
- **MEDIUM unavailable-DNS badge: PASS.** All twelve badge states tested render the correct text, and only successful live observations receive the positive live style.

All seven original HIGH defects now pass, with two documented assessment limitations (H-003 cluster coherence for weakly bridged strong pairs; H-005 DNS/MX per-record timestamp flattening) and several output/coverage limitations. None reintroduces the original misleading certificate-metadata-as-observation or weak-member-inherits-strong-confidence semantics.

The principal residual limitation is **REVIEW-4-020**: two strong pairs joined only by a weak private-NS edge are still aggregated into one `strong_evidence_of_common_control` cluster with `confidence=48` and all members `CORE 48%`. The weak bridge is fully exposed in `edges`/UI and the caveat disclaims confirmed control, so this is a MEDIUM cluster-coherence limitation rather than a recurrence of the original silent inheritance defect. A separate MEDIUM export bug was found (REVIEW-4-021: JSON `past_ips` shape corruption).

No real-world detection-accuracy or production-readiness claim is made.

---

## 2. Repository integrity

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | 16 modified tracked files + 8 untracked (6 Stage 4 reports, 2 Stage 4 test files); no unrelated changes |
| Code changed after targeted remediation report | **No** — code mtimes 09:34–09:39; report 09:41 |
| Original Stage 4 audit | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Prior remediation report | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` (unchanged) |
| Final remediation report | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` (unchanged) |
| Final independent review | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` (unchanged) |
| Targeted remediation report | `683E6E08198F84A3A126081606C8BC296B625F8EA5C7699F355F2BAFD06119FD` (unchanged by this review) |
| Stage 3 closure / follow-up | present, untouched |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

No previous report was modified. The Stage 3 closure and follow-up register were read; the open Stage 3 items (blocked-redirect reason, browser recovery, sandbox limitations, SSRF DNS, service-worker interception, in-memory screenshots, TLS certificate errors, screenshot privacy, frontend evidence, stale local server) are unrelated and remain open.

---

## 3. Files and code paths inspected

- **Timestamps / certificates:** `core/models.py` (`DnsFacts`, `from_dict`), `core/schemas.py` (`DnsFactsSchema`), `core/enrichment/cache.py`, `core/enrichment/certificates.py`, `core/enrichment/http.py` (`checked_now`), `core/enrichment/dns.py`, `core/enrichment/models.py` (`LookupResult.checked_at`), `core/resolver.py` (`_dns_status`, `_live_facts`, `_enrich`, `DynamicResolver`), `core/intel.py` (`get_historical_timeline`).
- **Clusters:** `core/intel.py` (`_record_view`, `_pair_edges`, `build_campaign_clusters`), `core/schemas.py` (`ClusterSchema`), `app.py` (`run_scan_job`, final-cluster rebuild), `static/app.js` (`renderClusters`).
- **Badges / UI:** `static/app.js` (`renderDossier` provenance block, timeline, certificate panel), `static/index.html` (History & Drift labels).
- **Confidence / scoring / impact / intel:** `core/analysis/confidence.py`, `core/analysis/risk.py`, `core/analysis/impact.py`, `core/analysis/__init__.py`, `core/scoring.py`, `app.py` (`_threat_intel_from_enrichment`, `_to_finding_schema`).
- **Exports:** `core/exporters.py` (`CSV_COLUMNS`, `_row`, `_facts_dict`, `_finding_to_dict`), `app.py` (`/api/export/json`, `/api/export/csv`).
- **Tests:** `tests/test_stage4_remediation.py`, `tests/test_frontend_dossier.py`, `tests/test_enrichment_cache.py`, `tests/test_enrichment_collectors.py`, `tests/test_enrichment_sources.py`, `tests/test_enrichment_models.py`, `tests/test_api.py`, `tests/test_analysis.py`, `tests/test_engine.py`, `tests/test_inspection_pipeline.py`.

---

## 4. Methodology

- Direct code inspection of the paths above.
- Independent execution of timeline, cache, resolver, cluster, confidence, scoring, impact, API, and export paths with controlled doubles (no public network).
- A cache experiment that patches `crt.sh` collection and clock to distinguish fresh, cached, and expired-cache behavior.
- Controlled graph cases A–E plus the mandatory chain and additional bridge/mixed-link/repeated-indicator topologies.
- A Playwright browser matrix for all twelve DNS badge states, timeline rendering, and cluster UI output.
- A real Uvicorn/Temp dashboard scan (offline fixtures) to verify the end-to-end dashboard.
- Independent test-suite execution and `node --check`.
- No success was inferred from the remediation report; every claim below is reproduced from the current implementation.

---

## 5. REVIEW-4-012 — TLS observation timestamp

### Result: PASS

**Cache timestamp experiment** (patched certificate collector and cache clock):

| Step | Observation |
|---|---|
| Fresh lookup | `checked_at = 2026-11-21T05:00:00+00:00` |
| Cache hit at clock 100 s | same result object, same `checked_at`, no refetch |
| Cache expiry at clock 301 s | refetch, new `checked_at = 2026-11-21T06:00:00+00:00`, new object |
| Resolver mapping | `facts.tls_observed_at = 05:00:00`, `facts.tls_not_before = 2020-01-01`, `facts.tls_not_after = 2021-01-01` |
| Timeline | TLS event `time = 05:00:00`, `observed_at = 05:00:00`, `valid_from = 2020-01-01`, `valid_to = 2021-01-01` |
| Validity only (no `tls_observed_at`) | no TLS event; DNS/scan events remain |
| Fixture certificate (even with an observation time) | timeline `[]` |

**Semantics verified:**

1. `tls_observed_at` is the certificate lookup's `LookupResult.checked_at`, set by `checked_now()` at collection time.
2. Cache retrieval returns the stored `LookupResult` unchanged; it does not overwrite `checked_at` with the retrieval time.
3. A cache hit preserves the original timestamp and provenance; an expiry triggers a fresh lookup with a new timestamp.
4. `not_before`/`not_after` are only validity metadata, exposed as `valid_from`/`valid_to` and in the certificate panel's **Valid From/Valid Until** rows.
5. No validity date is used as a timeline `time`.
6. Missing collection time → no timestamped TLS event.
7. Fixture data (`source != "LIVE PUBLIC"`) → no timeline.
8. DNS/MX events use a genuine `checked_at`-derived `observed_at` (see the flattening limitation in §12/REVIEW-4-024).
9. API/JSON/CSV/UI preserve the observation-versus-validity distinction: `facts.tls_observed_at` and `facts.observed_at` are exported; the UI shows **Observed At** separately from **Valid From/Valid Until**; the timeline prints the observation time and source `certificate lookup`.

**Verdict: corrected at the data-model, API, and UI levels.**

---

## 6. REVIEW-4-013 — Pairwise edges, membership, and cluster coherence

### Result: PASS for the reported defect; MEDIUM limitation for weakly bridged strong cores

The three concepts are present and distinct in code and output:

1. **Pairwise edges** — `_pair_edges()` emits one edge per indicator type per pair: IP 20 (5 for shared CDN/hosting), TLS 25, private NS 15, public NS 8, ASN 3. All edges are exposed in `cluster["edges"]` with `from`, `to`, `indicator`, `value`, `weight`, `strength`.
2. **Per-member membership** — `_membership()` computes each member's **best pairwise link**, not the component aggregate:
   - `strong`/`core`: total ≥ 40, ≥ 2 indicator types, at least one non-weak indicator.
   - `moderate`/`connected`: total ≥ 20.
   - `weak`/`peripheral`: below 20.
   - `membership_confidence = min(90, int(total*0.9) + 5 if ≥2 types)`.
   Each member exposes `membership_level`, `membership_class`, `membership_confidence`, `membership_strength`, `connected_to`, and `membership_evidence`.
3. **Cluster coherence** — `confidence = min(member confidence)`, `core_confidence = max(strong-member confidence)`, and `relationship_level` from the member levels.

**Mandatory and additional graph results** (independently executed):

| Case | Result |
|---|---|
| **A — strong pair** (IP 20 + TLS 25 + ASN 3) | one cluster; both `core 48%`; `confidence=48`; `core_confidence=48`; `strong_evidence_of_common_control` |
| **B — weak third member** (private NS 15 + ASN 3 to B only) | A/B `core 48%`; C `peripheral 21%`; cluster `confidence=21`; `core_confidence=48`; `strong_core_with_peripheral_members`; C's edge weights ≤15; C's `membership_evidence` = nameserver+asn |
| **C — shared CDN only** | no cluster |
| **D — independent pairs** (cross-link ASN only) | two separate clusters, no merge |
| **E — missing/unavailable** | no cluster; no positive evidence from absent/timeout data |
| **E — NS-only** | one cluster; both `peripheral 13%`; `infrastructure_cooccurrence`; `core_confidence=null` |
| **Mandatory chain** A–B strong, B–C weak, C–D weak, no A–C/A–D/B–D | D `peripheral 21%` via C; cluster `confidence=21`; `core_confidence=48`; traversal does **not** promote D |
| **Repeated shared A records** (3 IPs) | one `ip` edge only; total 23 → `connected 25%`, not core (no double counting) |
| **Mixed links** (C weak to both A and B) | A/B `core 61%`; C `peripheral 21%`; cluster `confidence=21`; `core_confidence=61`; all edges visible |
| **Bridge** A–B strong, C–D strong, B–C private NS 15 + ASN 3 | one cluster; all four `core 48%`; `confidence=48`; `core_confidence=48`; `strong_evidence_of_common_control`; B–C edge exposed at 15 |

**Determinism:** repeated calls produce byte-identical JSON.

**Final reassessment:** `app.py` builds `final_clusters = build_campaign_clusters(finding_schemas)` after reassessment (line 506-507), so cluster members reflect final tiers/scores. The existing API test also verifies member scores equal final scores.

**What is fixed:** the reported weak-member inheritance is gone. A member with only a weak private-NS/ASN link is peripheral, carries its own 21% confidence, and cannot receive the core's 48/61%. The UI shows `PERIPHERAL 21%`, `weakest member`, and `Core confidence: 48%` distinctly, plus every edge.

**Residual limitation (REVIEW-4-020, MEDIUM):** the bridge topology shows that `min(member confidence)` does not capture the strength of the link **between two strong cores**. Because A/B and C/D each have a strong partner, all four members are core, and the cluster is labelled `strong_evidence_of_common_control` at 48% even though the only cross-pair link is a private NS (15). The UI does print the bridge edge and the caveat denies confirmed control, so the weak link is not silent, but the headline/aggregate overstates whole-component coherence. A cohesion/bridge metric (e.g., bottleneck edge on the maximum-spanning tree) or splitting components at weak bridges would close this. It is a MEDIUM limitation, not a recurrence of the original weak-member defect.

---

## 7. MEDIUM — DNS provenance badges

### Result: PASS

Independent Playwright matrix against the current `static/app.js`:

| Status / source / inspection | Rendered badge | Green live style |
|---|---|---|
| `resolved` / LIVE / no inspection | `LIVE DNS (NO INSPECTION)` | yes |
| `resolved` / LIVE / inspection | `LIVE DNS + LIVE INSPECTION` | yes |
| `nxdomain` / LIVE | `LIVE DNS: NXDOMAIN` | yes (successful negative observation) |
| `nodata` / LIVE | `LIVE DNS: NO RECORD` | yes (successful negative observation) |
| `source_unavailable` / LIVE | `LIVE LOOKUP UNAVAILABLE` | no |
| `timeout` / LIVE | `LIVE DNS INCONCLUSIVE (TIMEOUT)` | no |
| `servfail` / LIVE | `LIVE DNS INCONCLUSIVE (SERVFAIL)` | no |
| `refused` / LIVE | `LIVE DNS INCONCLUSIVE (REFUSED)` | no |
| `not_collected` / LIVE | `NO DNS COLLECTION` | no |
| `fixture` / OFFLINE FIXTURE | `FIXTURE MODEL` | no |
| `fixture` / OFFLINE FIXTURE / inspection | `FIXTURE DNS + LIVE INSPECTION` | no |
| no facts | `NO ENRICHMENT` | no |

The badge logic reads `facts.source`, `facts.dns_status`, and the presence of A/AAAA/MX/NS records; it does not infer live DNS from `source` alone. Fixture data is muted and carries no live style. A live inspection without DNS evidence is labelled as such.

---

## 8. Seven original HIGH defects — current status

| Defect | Status | Independent evidence |
|---|---|---|
| **H-001** confidence delivery/semantics | **PASS (documented independence limits)** | Risk 62 vs confidence 40/LOW for the same finding; API/JSON/CSV carry score/level/factors/missing; UI shows score/level/factors/missing; fixture/failed/stale earn no live credit; only external provider corroboration adds +5 with "single provider; not multi-vendor independence". |
| **H-002** per-finding impact | **PASS** | Dossier renders `impact_level`, `harm_categories`, `financial_exposure_level`, `reputation_damage_potential`, stakeholders, summary, remediation; two-finding headless run shows MODERATE vs LOW with no N/A and no aggregate dollars; aggregate remains in KPI. |
| **H-003** campaign correlation | **PASS with MEDIUM bridge limitation** | CDN-only → no cluster; weak member → peripheral 21%; chain D peripheral; final clusters use final findings; deterministic. Weakly bridged strong cores remain a whole-cluster coherence limitation (REVIEW-4-020). |
| **H-004** one scoring engine | **PASS** | `analyze_candidate`, `assess_domain`, and `calculate_risk` all produced 62 with identical signal keys/points for identical facts. Inspection/threat-intel are additive categories. |
| **H-005** DNS semantics | **PASS (LOW per-record timestamp limitation)** | resolved/nxdomain/nodata/timeout/servfail/refused/lookup_failed/source_unavailable/not_collected/fixture distinct; timeout earns no NXDOMAIN credit; API/JSON/CSV expose `dns_status`; badge matrix distinguishes all states. A/MX share one `observed_at` (REVIEW-4-024). |
| **H-006** threat intelligence | **PASS (controlled path)** | Hit → `threat_intel_flagged` 16 pts with provider + timestamp, confidence 60; no-hit → confidence 50 "queried (no reports observed)"; unavailable → missing evidence, confidence 40; stale → missing evidence, no score change. No fixture fallback online. Live credentials not exercised. |
| **H-007** synthetic history | **PASS** | PreCrime absent from production code and UI; hash/`now` timeline events removed; TLS uses observation time; fixture timeline empty; drift requires genuine `past_ips`; DNA labelled heuristic/display-only. OSINT modeled advisories remain hash-dated but are labelled `modeled`/`advisory`/`offline` (LOW). |

---

## 9. Cache timestamp semantics

The enrichment cache stores the complete `LookupResult`, including `checked_at`. On a hit it returns the stored object (`assertIs` behavior in the existing tests; independently confirmed for certificates). On expiry it deletes the entry and refetches, producing a new `checked_at`. Rate-limit skips return `SOURCE_UNAVAILABLE` with `checked_at=None`, so they cannot become observations. No cache path rewrites `checked_at`.

The certificate collector sets `checked_at = checked_now()` before requesting crt.sh. This is the *start-of-collection* time, not the CT log's `entry_timestamp`; it is a genuine PROTEUS collection time. The CT log's `entry_timestamp` is retained as `logged_at` metadata and is not used as the timeline observation time.

**Test-coverage note:** the existing cache suite asserts result identity on hits but does not specifically assert that a certificate cache hit preserves `checked_at`; the independent experiment in §5 covers it. This is a LOW coverage gap (REVIEW-4-026).

---

## 10. Controlled traces and API/UI reproduction

- **Weak-member API scan** (fake resolver, real `run_scan_job`): cluster `strong_core_with_peripheral_members`, `confidence=21`, `core_confidence=48`, A/B `core`, C `peripheral 21%`, C's membership evidence nameserver+ASN, all pairwise edges present.
- **Timeline API:** A event 05:30, scan 05:30, TLS 05:31 with `valid_from/valid_to`; `facts.tls_observed_at` and `tls_not_before/not_after` separate; CSV and JSON carry the same observation timestamps.
- **Dashboard (offline fixture, current code):** 262 findings; FIXTURE MODEL; empty genuine-timeline message; impact MODERATE/LOW per selection with no N/A; no aggregate dollars in dossier; confidence factors/missing; FIXTURE DATA clusters with `CONNECTED 25%` and per-edge evidence; no PRECRIME; no console/page errors.
- **Badge matrix:** all twelve states as in §7.

---

## 11. API / export / UI consistency

**Consistent for assessment-bearing fields:**

- Per-finding impact, confidence, initial/final score/tier, signal provenance, DNS status, observation timestamps, fixture source, cluster edges, cluster membership, and `core_confidence` are present in the API and UI.
- CSV includes `dns_status`, `observed_at`, `tls_observed_at`, confidence factors/missing, impact fields, initial/final, and signal provenance.
- JSON includes facts (including `tls.observed_at` and `facts.observed_at`), signals with provenance, confidence factors/missing, per-finding impact, initial signals, and score cap.

**JSON timeline omission (REVIEW-4-025, LOW — documented, acceptable):** `export_json` does not include the `timeline` array (nor `status`, `drift`, `osint`, `dna`). The underlying observation timestamps and evidence are exported in `facts`/`signals`, and the API/UI carry the timeline. The targeted remediation report documents the timeline omission. This does not cause disagreement on shared fields or remove the evidence needed to understand the assessment; it is a transport/presentation gap, not a HIGH defect. `status` omission is mitigated by `facts.source` provenance. Classified **LOW**, acceptable limitation.

**JSON `past_ips` corruption (REVIEW-4-021, MEDIUM — defect):** the JSON export of API findings loses past-IP values. API:
```json
"past_ips": [{"ip": "45.144.248.249", "seen": "2026-11-19T05:45:10+00:00"}]
```
JSON export:
```json
"past_ips": [["ip", "seen"]]
```
Cause: `core/exporters.py::_facts_dict` does `[list(p) for p in facts.past_ips]`, which works for core tuple pairs but iterates the keys of the `dict` objects in `DnsFactsSchema`. The endpoint passes `job.results.findings` (FindingSchema) to `export_json`. This affects 6 of 262 fixture findings and any externally supplied facts with `past_ips`; live scans currently have no `past_ips`. It is a real export data-loss bug, but it does not affect the dashboard, API, assessment fields, or the two targeted semantics. MEDIUM; follow-up fix.

---

## 12. Remaining defects and limitations

| ID | Severity | Component | Evidence | Consequence / recommended action |
|---|---|---|---|---|
| **REVIEW-4-020** | **MEDIUM** | `core/intel.py::build_campaign_clusters`; cluster UI | Two strong pairs joined only by private NS 15 + ASN 3 yield `strong_evidence_of_common_control`, `confidence=48`, all four `CORE 48%`; bridge edge is exposed at 15. | Whole-cluster coherence is not bounded by the weakest bridge. Add a cohesion/bottleneck metric or split components at weak bridges; the per-edge list and caveat currently mitigate but do not eliminate the headline overstatement. |
| **REVIEW-4-021** | **MEDIUM** | `core/exporters.py::_facts_dict`; `/api/export/json` | API `past_ips` list-of-dicts becomes `[["ip","seen"]]` in JSON. | Historical IP values are lost in JSON export. Handle dict and tuple shapes (or serialize the schema) explicitly. |
| **REVIEW-4-022** | **MEDIUM** (limitation) | `core/resolver.py::_live_facts`; `core/enrichment/certificates.py` | Live `tls_fingerprint` is always `None` (crt.sh `Certificate` has no fingerprint); max live-only pair is IP20+NS15+ASN3=38 → `connected 39%`, never `core`. The strong tier in tests uses fixture/synthetic TLS fingerprints. | Real-world live scans can never reach the strong campaign tier. Under-claims rather than misleads. Add a stable certificate identifier (e.g., serial+issuer+validity hash) or another strong indicator; document that the strong tier is fixture-validated only. |
| **REVIEW-4-023** | **MEDIUM** (limitation) | `core/resolver.py::_live_facts`; `core/intel.py::get_drift_status` | Live facts never populate `past_ips`; drift for a live finding is always `false`. | The genuine drift path has no live history source; "OBSERVED DRIFT 0" is honest but the feature is inert with real data. Persist observed history across scans or state the limitation. |
| **REVIEW-4-024** | **LOW/MEDIUM** (limitation) | `core/resolver.py::_dns_status`; `core/intel.py::get_historical_timeline` | `DnsFacts` has one `observed_at`; A/MX/NS share it. Experiment: A collected 05:00, MX 06:00; both timeline events show 05:00. | Per-record collection times are flattened; a cached record type can lend its time to a fresher one. Times remain genuine collection times, not validity dates. Add per-record timestamps or pick the timestamp of the record that produced the status. |
| **REVIEW-4-025** | **LOW** | JSON export | JSON omits timeline/status/drift/osint/dna; timeline omission is documented. | Acceptable transport limitation; facts/signals preserve the assessment and observation timestamps. Add timeline/status if a full dossier export is required. |
| **REVIEW-4-026** | **LOW** | Tests | No dedicated certificate cache-hit timestamp test; badge test omits servfail/refused; no bridge-topology regression test. | Coverage gaps, not weakened assertions. Add cases. |
| **REVIEW-4-027** | **LOW** | `core/analysis/risk.py` | Unused `extract_registration_signals`/`extract_dns_infra_signals` reference nonexistent `CATEGORY_CAPS["registration"]`/`["dns_infra"]`; not called by the authoritative path. | Dead code; remove or fix if revived. |
| **REVIEW-4-028** | **LOW** | `core/intel.py::_news_items` | OSINT modeled advisories use hash-derived dates. | Labelled `modeled`/`advisory`/`offline`; not observation history. Keep the labels. |

**No HIGH defect remains.** The two targeted HIGH defects are fixed; the original seven HIGH defects pass; the MEDIUM residuals are output/coherence/data-source limitations that do not reintroduce certificate-metadata-as-observation or weak-member inheritance.

---

## 13. Tests executed

| Command | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py tests/test_enrichment_cache.py tests/test_enrichment_collectors.py tests/test_enrichment_sources.py tests/test_enrichment_models.py -q` | **89 passed, 8 subtests** (2.52 s) |
| `pytest tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **68 passed** (6.99 s) |
| `pytest tests/ -q` | **303 passed, 1 skipped, 8 subtests** (34.53 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (Uvicorn, current code) | 262 findings; FIXTURE badge; impact MODERATE/LOW; no N/A; no aggregate dollars in dossier; confidence factors/missing; empty genuine timeline; FIXTURE DATA clusters with classes/edges; no PRECRIME; no console/page errors |

The only skip is the opt-in `tests/test_live_dns.py` (public DNS). The full-suite result matches the targeted remediation report's baseline (303/1/8); no test was weakened, skipped, or added by this review.

**Test-integrity observations:**

- New Stage 4 tests assert behavior (timeline observation times, membership classes, cluster confidence, badge text, CSV/API fields), not just implementation details.
- `test_stage4_remediation.py` cluster Case A/B use synthetic `LIVE PUBLIC` facts with a TLS fingerprint that the live resolver never produces; this exercises the clustering logic but is not a realistic live-data fixture (see REVIEW-4-022). No product fixture is mislabeled; the case is clearly a controlled test double.
- `tests/test_analysis.py` marks synthetic facts `LIVE PUBLIC` for confidence tests; test-only doubles, no product contamination found.
- The online-enrich API test uses a deterministic fake resolver; no hidden public DNS in the default suite.
- Pipeline tests restore `app.generate`, `inspection_orchestrator`, and `browser_service`; no order-dependent leakage observed.
- Cache tests assert object identity on hits but not certificate `checked_at` preservation; the independent cache experiment covers the behavior.

---

## 14. Implementation validation vs real-world validation

- **Implementation validation:** complete for the changed behavior. Both targeted HIGH defects are reproducible; the seven original HIGH paths are verified; 303 tests pass; the dashboard and badge matrix render correctly.
- **Real-world validation:** **not performed.** Live DNS, crt.sh, reputation providers, and browser inspection credentials were not exercised. The strong cluster tier and drift rely on data the live resolver does not currently supply (TLS fingerprint, `past_ips`), so their live behavior is unvalidated and, for the strong tier, unreachable without a data-source change. No detection-accuracy, coverage, or production-readiness claim is made.

---

## 15. Final verdict

**PASS WITH LIMITATIONS**

The central question can now be answered **yes, with documented limitations**:

- **Genuine observations vs certificate metadata:** yes. Certificate validity is never used as an observation time; `tls_observed_at` is the collection time; cache hits preserve it; fixtures produce no history; the timeline and UI separate observation time from validity.
- **Strong pairwise relationships vs weak campaign membership:** yes for members. A domain with only weak NS/ASN evidence is peripheral at 21%, cannot inherit the core's confidence, and the chain does not promote a reachable weak domain. A weak bridge between two strong cores is still summarized as a strong cluster at 48% (MEDIUM limitation), although the bridge edge and caveat are visible.
- **Without misleading an investigator:** mostly. The targeted misleading behaviors are gone. The residual bridge-headline issue, the live TLS/drift data gaps, and the JSON `past_ips` corruption should be scheduled as follow-up work.

Stage 4 meets its acceptance criteria with the documented MEDIUM/LOW limitations above. If the acceptance bar requires every exported field to be byte-correct or every cluster topology to have an explicit cohesion metric, REVIEW-4-020 and REVIEW-4-021 should be fixed first. No commit or push was performed; all previous reports remain byte-identical; no production-readiness or detection-accuracy claim is made.
