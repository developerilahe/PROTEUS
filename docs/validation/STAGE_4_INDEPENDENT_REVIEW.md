# PROTEUS — Stage 4 Remediation: Independent Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Reviewed:** working-tree Stage 4 remediation vs `docs/validation/STAGE_4_REMEDIATION_REPORT.md`
**Original audit:** `docs/validation/STAGE_4_PRE_IMPLEMENTATION_AUDIT.md` — unchanged (SHA-256 `400A705B…D1B18C0`)
**Mode:** audit only. No production code, tests, audits, or remediation reports were modified. One document was created.

## 1. Executive verdict

**NOT READY**

Most HIGH defects are genuinely fixed and independently verified: one authoritative scoring path, DNS failure semantics, threat-intelligence wiring, confidence delivery (API/exports), per-finding impact **data**, evidence-weighted clustering, and removal of hash-driven PreCrime/status. Two material HIGH issues remain:

1. **Per-finding business impact is not actually rendered in the dossier.** The API, JSON, and CSV carry the correct per-finding `business_impact`, but `static/app.js` still reads aggregate-only keys (`harm_category`, `triage_hours`, `exposure_low/high`, `defensive_cost`). The dashboard shows **N/A / 0 hrs / N/A - N/A / N/A** for the section titled “Business Impact (per finding)”. H-002 is not delivered to the analyst-facing UI.
2. **Synthetic historical timeline remains displayed as observed history.** `core/intel.py::get_historical_timeline` still derives DNS/MX/registration dates from `now` and a SHA-256 hash, and the dossier renders them under “Historical Timeline” with no synthetic/fixture label. This directly violates H-007’s acceptance (“no synthetic before/after history is presented as real observation”). The PreCrime OSINT advisory also remains (offline-labelled).

Because these are HIGH assessment-integrity failures, Stage 4 cannot be accepted.

---

## 2. Repository state

| Property | Actual |
|---|---|
| Branch / HEAD | `main` / `697a78dc44da926f0da387710a63c25b67767d9c` |
| Ahead of origin | 8 (no push) |
| Working tree | 14 modified tracked files + 3 untracked (audit, remediation report, new test file) — attributable to Stage 4 |
| Stage 3 docs | present and untouched (`STAGE_3_*` timestamps 08:01–08:24) |
| Stage 4 audit | SHA-256 `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Secrets/artifacts | no `.env`, keys, certs, or screenshots tracked |
| Commit/push | none |

Diff is consistent with the remediation report: scoring/confidence/impact/resolver/intel/schema/exporter/app/UI plus tests. No unexplained changes.

---

## 3. Files and functions inspected

- `core/analysis/confidence.py` (whole), `risk.py` (calculate_risk and extractors), `impact.py`, `correlation.py`, `clustering.py`, `analysis/__init__.py`.
- `core/scoring.py` (`analyze_candidate`, `_infra_signals`, `_tier`), `core/resolver.py` (`_dns_status`, `_live_facts`, `_enrich`).
- `core/models.py`, `core/schemas.py`, `core/exporters.py`, `core/intel.py` (drift/PreCrime/DNA/timeline/clusters/geo/aggregate).
- `app.py` (`run_scan_job`, `_threat_intel_from_enrichment`, `_to_finding_schema`, exports, screenshot).
- `static/app.js`, `static/index.html`.
- Tests: `tests/test_stage4_remediation.py`, `tests/test_analysis.py`, `tests/test_engine.py`, `tests/test_inspection_pipeline.py`, `tests/test_api.py`.

---

## 4. Seven HIGH defect assessments

### H-001 Confidence delivery and semantics — **PASS (with minor gaps)**
- Confidence score/level/factors/missing survive API and JSON; CSV carries score/level (not factors/missing).
- Runtime check: API `15/LOW`, JSON `15/LOW`, CSV `15/LOW` for the same finding; Pydantic retains the fields.
- Fixture/failed/stale/missing providers earn no live credit (verified: fixture confidence 15 vs live 45+; timeout 15 vs NXDOMAIN 25; missing intel no bonus).
- Divergence exists: high-risk no-evidence candidate 70/HIGH with confidence 20/LOW; low-risk live page with login form + clean intel query reached confidence ≥75 at risk <55 (unit test).
- **Gap:** the UI displays score/level and the definition, but not factors/missing (available in API). **Semantics gap:** “Three independent live sources converge” counts DNS + page inspection + one intel provider for the same domain; DNS and the page are correlated channels, and only one reputation provider is selected. This is an overstatement of independence, though not a probability-of-malice claim.

### H-002 Per-finding business impact — **FAIL at the frontend**
- API/JSON/CSV correctly carry distinct per-finding impacts. Controlled scan: `acmecorp-login.com` impact **CRITICAL**, `acmecorp-verify.com` **LOW**, `acmecorp-timeout.com` **LOW**; aggregate remains separate (`triage_hours 6.0`, modelled dollars).
- **However**, the dossier renders the section with **N/A / 0 hrs / N/A - N/A / N/A**. Cause: `renderDossier` assigns `const impact = f.business_impact` but the template still reads aggregate keys (`harm_category`, `triage_hours`, `exposure_low`, `exposure_high`, `defensive_cost`), which do not exist on `BusinessImpact`. The per-finding object has `impact_level`, `harm_categories`, `financial_exposure_level`, `reputation_damage_potential`, `affected_stakeholders`, `recommended_remediation`, `summary`.
- Reproduction: offline scan → open any dossier → “Business Impact (per finding)” shows N/A. Headless run confirms.
- Consequence: the analyst-facing impact claim is unmet; the API contains data the UI does not display.

### H-003 Campaign attribution — **PASS with material limitations**
- Production builder now considers all A/AAAA, NS, TLS fingerprint, and ASN; CDN/shared-hosting IPs are weak (5) and cannot pass the 15-point edge threshold; public NS weak (8), private NS 15, TLS 25, non-CDN IP 20, ASN 3.
- Verified: three unrelated Cloudflare-IP domains → **no cluster**; multi-indicator (IP+TLS) → `strong_evidence_of_common_control` at 48%; NS-only public → weak co-occurrence; no infra → none; deterministic JSON; final clusters carry final tiers/scores (API test).
- **Limitation 1:** evidence is aggregated per indicator, not per edge. A third domain can join a strong pair through one private-NS link (15) and still appear in a cluster labelled `strong_evidence_of_common_control` at 61%; the API does not expose which pair shares what. This weakens “every edge has a traceable explanation.”
- **Limitation 2:** cluster metadata (`asn/org/country/role`) is sampled from the first member; with heterogeneous members this can misdescribe the group.
- **Limitation 3:** “strong evidence of common control” is still a strong label for shared hosting/TLS/NS evidence; the caveat is present, and “confirmed campaign” is never inferred.

### H-004 Authoritative scoring engine — **PASS**
- `analyze_candidate` delegates to `calculate_risk`; `assess_domain` uses the same model. Identical facts produce identical score/severity/signals in both paths (74/HIGH vs 74/HIGH, same signal list).
- Inspection is additive evidence; changed facts can reduce risk (age/tld compensation can mask a specific signal, but the model reacts to evidence changes).
- Initial and final are preserved in API/JSON/CSV; severity thresholds are unified.
- No second scoring implementation remains in the initial path.

### H-005 DNS semantics — **PASS (API/JSON) / minor CSV gap**
- `dns_status` distinguishes resolved, nxdomain, nodata, timeout, servfail, refused, lookup_failed, source_unavailable, not_collected, fixture.
- Runtime: timeout confidence 15 with missing “DNS lookup inconclusive”; NXDOMAIN 25 with explicit confirmed-absence factor; SERVFAIL/unavailable 15; no failure is labelled NXDOMAIN.
- API/JSON expose `dns_status`/`observed_at`; UI does not display `dns_status` directly; CSV has `facts_source` but **not** `dns_status`.

### H-006 Threat intelligence — **PASS (controlled path)**
- Normal `run_scan_job` now calls `DynamicResolver.resolve`, maps reputation FOUND/NO_RECORDS/failure/stale, and passes it to initial scoring and reassessment.
- Controlled API scan: `acmecorp-login.com` signals include `threat_intel_flagged` (16, provenance `threat_intel`), confidence factors name VirusTotal and the timestamp; `acmecorp-verify.com` has explicit no-match; timeout domain has no intel (unavailable). Hit raises risk 27→43 and confidence 45→65 on the low-similarity case.
- No fixture substitution when online (`_fixture=None`); no credentials → `None`, no fake clean result.
- **Limitation:** the test/independent run uses a test resolver; real provider collection/credentials could not be exercised, and only one provider is selected.

### H-007 Synthetic drift, PreCrime, DNA — **FAIL (partial)**
- **Fixed:** `get_precrime_risk` returns `None`; `PRECRIME` status no longer generated; drift requires live source + recorded past IP + current discrepancy (`basis="observed DNS history"`); fixture/hash history produces no drift; DNA is labelled `basis="deterministic heuristic (display only; not observed)"`, `synthetic=True`; dossier labels DNA heuristic.
- **Not fixed:** `get_historical_timeline` still produces hash/`now`-derived dates and events such as “A record observed at …”, “MX configured …”, “Domain registered …” for offline/fixture data (and computed dates for live facts). The dossier renders them as **Historical Timeline** with no synthetic/fixture label. This is exactly the synthetic-history presentation H-007 required removing.
- **Not fixed:** `get_osint_intel` still inserts a “PROTEUS PreCrime” advisory (“Live infrastructure … raises pre-weaponization risk”) for live facts with score ≥60; it is tagged `kind: "offline"` and the UI shows an “OFFLINE FIXTURE” badge, but the PreCrime concept and a “live infrastructure” claim remain. Status/filter `PRECRIME` also remains in the enum/UI, unreachable.

---

## 5. MEDIUM / LOW review

| Item | Finding |
|---|---|
| Inspection toggle | Fixed (`#inspect-toggle` rendered, scan sends the flag). |
| Fixture influence | **Partially fixed.** Scores/tiers/clusters still consume fixture facts; signals are tagged `fixture`, facts expose `source`, confidence gives no live credit, and exports include source. But `status` remains `LIVE INFRA` for fixture facts, and the top badge is wrong in mixed modes: it is `LIVE INSPECTION` whenever inspection exists (even with fixture DNS) and `FIXTURE MODEL` whenever inspection is absent (even for a live online scan). Users can mistake fixture-driven scores for live assessments. |
| Score cap | API `signal_total=68`, sum=68, score=68, `score_capped=false`; for inspected cap cases the fields are present and the UI prints a cap note. Mathematically consistent. |
| SPF/DMARC | Now requires MX in both engines; verified signals absent for non-mail domains. |
| Provenance/exports | API/JSON include confidence/impact/provenance/initial; CSV adds confidence/impact/source/initial but lacks `dns_status`, confidence factors/missing, and per-observation status. |
| Freshness | `observed_at`/`dns_status` added; confidence rejects stale observations; scoring does not apply a freshness weight. |
| Frontend | Confidence/definition and cluster evidence/level render; initial→final appears when different; **per-finding impact fields are N/A**; timeline has no synthetic label; badge provenance is coarse. |
| Unused correlation/clustering | `analysis.correlation/clustering` remain test-only; production uses the intel builder. Documented deferral. |
| Lexical calibration | Not recalibrated; provenance labels added. Deferred as agreed. |
| Time-dependent timeline | Still non-deterministic across runs; part of the H-007 failure. |

---

## 6. Fixture isolation analysis

- **Can fixtures influence scoring?** Yes — offline `DynamicResolver` uses `data/fixtures/dns_fixture.json` and `_enrich` fabricated ASN/org/role/TLS/age. The default offline scan scores 262 findings from these values.
- **Can they influence confidence/clustering?** Confidence gives fixture facts only 5 points and no live convergence; clusters still group on fixture IP/ASN/TLS values.
- **Are they visibly identified?** API/JSON/CSV expose `source`/`dns_status`; signals carry `[fixture]`; the dossier shows “Data Source” and the badge says FIXTURE MODEL **only when inspection is absent**.
- **Can a user mistake fixture scores for live?** Yes in mixed modes (fixture DNS + inspection → LIVE INSPECTION badge; live DNS + no inspection → FIXTURE MODEL), and `status` says `LIVE INFRA` for fixture facts.
- **Explicit isolation?** Online mode sets `_fixture=None` (no fallback). Offline mode is an explicit operator choice (`online_enrich`), but the scoring path does not refuse fixture facts. Classification: **MEDIUM presentation/isolation gap**, not silent contamination of an online scan.

---

## 7. Tests executed

| Command | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **98 passed** (17.03 s) |
| `pytest tests/ -q` | **275 passed, 1 skipped, 8 subtests** (128.68 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (current code, port 8001) | scan completed; 262 findings; confidence rendered; **per-finding impact N/A**; timeline rendered; cluster evidence/level rendered; no page/console errors; 0 leftover browsers |

Test integrity: 30 new tests; no existing assertions deleted/weakened. `tests/test_analysis.py` marks constructed `DnsFacts` as `LIVE PUBLIC` to test live corroboration — these are synthetic test inputs, not product fixture data. API tests inject a fake resolver/orchestrator; they exercise `run_scan_job` but not real provider/network collection. The pre-existing `test_scan_with_online_enrich_flag` can attempt public DNS; it passed but is not hermetic.

---

## 8. End-to-end traces

### Trace 1 — high similarity, no malicious evidence (`аcmecorp.com`, fixture)
- Signals: technique 45, homoglyph 15, mixed 3, punycode 2, A 5, MX 4, SPF/DMARC 2+2, fresh 2 → **80 CRITICAL**.
- Final (no inspection): 80/CRITICAL; confidence **15/LOW**; per-finding impact API **MODERATE** (campaign harm +6 nodes), but UI shows N/A.
- Cluster: 6 members at `185.220.101.5`, confidence **25%**, level `potential_operational_relationship`; status `LIVE INFRA`; facts source OFFLINE FIXTURE.
- Assessment: explainable and provenance-labelled, but CRITICAL/LIVE INFRA from fixture facts can be mistaken for a live conclusion; UI impact is broken.

### Trace 2 — low similarity, strong threat intelligence (`arp.com`, synthetic live)
- No intel: risk 27 LOW, confidence 45 LOW, impact LOW.
- With a VirusTotal hit (5 malicious): risk **43 WATCH**, confidence **65 MEDIUM**, impact **MODERATE**; signal `threat_intel_flagged` 16 with provider provenance; no cluster.
- Assessment: defensible; a single provider hit does not create CRITICAL, and no-hit was not treated as safety.

### Trace 3 — shared CDN (`104.20.23.154`, Cloudflare, 3 unrelated domains)
- No cluster; the shared CDN IP is weak (5) and fails the 15-point edge threshold.
- Assessment: correct; co-location is not campaign evidence.

### Trace 4 — DNS timeout/unavailable (`acmecorp-timeout.com`, synthetic)
- Facts: `dns_status="timeout"`; risk 51 WATCH (lexical only); confidence **15 LOW** with missing “DNS lookup inconclusive or unavailable (timeout)”; no `NXDOMAIN` factor; impact LOW; no cluster; API exposes `dns_status`.
- Assessment: correct; failed collection is not treated as absence or safety.

---

## 9. Remaining defect register

| ID | Severity | Component | Evidence | Consequence / action | Blocks acceptance |
|---|---|---|---|---|---|
| REVIEW-4-001 | **HIGH** | `static/app.js` `renderDossier` impact section | Dossier shows HARM CATEGORY N/A, TRIAGE 0, EXPOSURE N/A, DEFENSIVE COST N/A for a finding whose API impact is MODERATE with harm_categories/financial level. Template reads aggregate keys absent from `BusinessImpact`. | Per-finding impact is not delivered to users; H-002 acceptance fails. Map `impact_level`, `harm_categories`, `financial_exposure_level`, `reputation_damage_potential`, `summary`; remove/relabel aggregate dollar fields. | **Yes** |
| REVIEW-4-002 | **HIGH** | `core/intel.py::get_historical_timeline`; `static/app.js` timeline | Timeline dates/events are hash/`now`-derived (`A record observed`, `MX configured`, registration) and rendered with no synthetic label. | Synthetic history presented as observed. Remove from assessment/UI or mark `synthetic: true` / use only genuine timestamps. | **Yes** |
| REVIEW-4-003 | MEDIUM | `core/intel.py::get_osint_intel` | “PROTEUS PreCrime” advisory (“Live infrastructure … raises pre-weaponization risk”) still generated for live facts with score ≥60; labelled offline fixture in UI. | PreCrime concept remains; H-007 partially unresolved. Remove or relabel as modelled advisory. | No |
| REVIEW-4-004 | MEDIUM | `app._to_finding_schema` status; `app.js` badge | Fixture facts yield `LIVE INFRA`; badge is `LIVE INSPECTION` iff inspection exists, else `FIXTURE MODEL` regardless of facts source. | Mixed-mode provenance can be misread. Base badge/status on `facts.source` + inspection; use a combined provenance label. | No |
| REVIEW-4-005 | MEDIUM | `core/intel.py::build_campaign_clusters` | Evidence is aggregated per indicator, not per edge; a third domain joins via one private-NS link and appears under `strong_evidence_of_common_control`; no pairwise edge list in API. | Campaign attribution can overstate membership. Expose pairwise edges and per-member evidence; cap level by the weakest connecting edge. | No |
| REVIEW-4-006 | MEDIUM | `core/analysis/confidence.py` | “Three independent live sources converge” counts DNS + inspection + one intel provider for the same domain; DNS/page are correlated channels. | Confidence overstates independence. Use source-independence categories and explicit wording. | No |
| REVIEW-4-007 | LOW | `core/exporters.py` CSV | CSV lacks `dns_status`, confidence factors/missing, and per-observation evidence status. | Provenance partially lost in CSV. Add columns/fields. | No |
| REVIEW-4-008 | LOW | `core/intel.py` cluster metadata | `asn/org/country/role` sampled from first member; `ip` may show a member A record when pivot is NS/TLS. | Metadata can misdescribe heterogeneous clusters. Derive shared metadata or mark “mixed”. | No |
| REVIEW-4-009 | LOW | `static/app.js` confidence display | Only score/level shown; factors/missing available in API. | Analysts cannot see why confidence is low/high. Add expandable factors/missing. | No |
| REVIEW-4-010 | LOW | `core/schemas.py` status, `app.js` filters | `PRECRIME` enum/filter/section remains though unreachable. | Stale naming; empty PreCrime view. Remove or relabel. | No |
| REVIEW-4-011 | LOW | `tests/test_api.py` | `test_scan_with_online_enrich_flag` can attempt public DNS. | Not hermetic; may be slow/flaky. Isolate with a resolver mock. | No |

---

## 10. Acceptance criteria evaluation

| Criterion | Status |
|---|---|
| All seven HIGH defects fixed | **NO** — H-002 frontend impact and H-007 timeline remain |
| Initial and final scoring consistent | Yes |
| Missing evidence not treated as negative | Yes |
| Confidence distinct from risk and delivered | Yes (API/JSON/CSV score/level; UI displays score/level; factors only API) |
| Per-finding impact preserved | **API/export yes; UI no (N/A)** |
| Aggregate impact separate | Yes |
| Shared infrastructure does not imply common control | Mostly — caveats, levels, CDN weak; strong label/transitive edge limitations |
| Campaign relationships explainable/qualified | Partially — cluster evidence, but not per edge |
| Threat intel reaches normal assessment | Yes (controlled path) |
| Synthetic history cannot create real-looking observations | **NO** — timeline and PreCrime advisory |
| Fixture data cannot silently contaminate live assessments | Partially — online path has no fixtures; presentation/status mislabels mixed modes |
| API, exports, frontend represent the same assessment | **NO** — impact UI N/A; CSV partial |
| Relevant tests demonstrate behavior | Mostly; UI/timeline not covered |
| No material regression | Tests pass; UI impact regression is material |

---

## 11. Final Stage 4 decision

**NOT READY**

The remediation substantially improved the analytical model and is test-clean, but two HIGH assessment-integrity issues remain: the per-finding impact is not rendered correctly in the dashboard (despite correct API/export data), and synthetic historical timelines are still presented as observed history. These are not deferred niceties; they are part of H-002 and H-007 acceptance. Stage 4 must not be accepted until they are fixed and re-verified. Medium limitations (edge-level campaign evidence, confidence independence wording, fixture badge/status, CSV provenance) should be scheduled with them.

No commit or push was performed; the original audit and remediation report are unchanged.
