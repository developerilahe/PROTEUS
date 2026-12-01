# PROTEUS — Stage 4 Final Independent Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Reviewed against:** `STAGE_4_FINAL_REMEDIATION_REPORT.md` (SHA-256 `B8075E56…9669889A`)
**Mode:** review only. No production code, tests, or prior reports were modified. One document was created.

## 1. Executive verdict

**NOT READY**

The final remediation fixed the per-finding impact UI and removed the synthetic timeline/PreCrime paths, and the core scoring, DNS, threat-intel, confidence and fixture-status fixes are independently verified. Two material assessment defects remain:

1. **Weak cluster relationship inherits strong confidence (REVIEW-4-013).** A third domain connected to a strong pair only by a private nameserver (15) is included in a cluster labelled `strong_evidence_of_common_control` with a shared 61% confidence. The pairwise `edges` are exposed in the API, but the cluster-level confidence/level is shared by every member and the UI shows only aggregated evidence; the weak member silently inherits the strong pair’s confidence.
2. **TLS timeline timestamp semantics (REVIEW-4-012).** `get_historical_timeline` emits a TLS event with `time = certificate.not_before` and text “TLS certificate issued by …”, under a section titled “Observed Timeline (timestamped)”, with no observation timestamp. `not_before` is the start of certificate validity; it is neither PROTEUS’s observation time nor necessarily the issuance time. The review instructions explicitly classify this as a defect.

Also found: a live scan with unavailable enrichment is badged `LIVE DNS` (no DNS data exists), and cluster UI does not expose per-edge evidence. These are MEDIUM/LOW but reinforce that the campaign/timeline acceptance criteria are not fully met.

---

## 2. Repository integrity and methodology

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | Stage 4 tracked changes + untracked Stage 4 reports/tests; no unrelated changes |
| Code changed after final remediation report | **No** — code mtimes 09:15–09:21, report 09:24 |
| Stage 4 audit | `400A705B…D1B18C0` (unchanged) |
| Prior remediation report | `C419E8A6…2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C5…7AEC0AB` (unchanged) |
| Stage 3 closure/follow-up | present, untouched |
| Secrets/artifacts | no `.env`, keys, certs, screenshots tracked |

Method: direct code inspection, execution of the real API/export paths with controlled resolver/orchestrator fakes, direct calls to timeline/cluster functions, a headless Chromium dashboard run on the current code, and independent test execution. No fixtures were represented as live evidence.

---

## 3. Seven original HIGH defects

| Defect | Verdict | Evidence |
|---|---|---|
| H-001 confidence delivery/semantics | **PASS (with documented independence limits)** | API/JSON/CSV carry score/level; factors/missing in API/JSON and now UI; fixture/failed/stale earn no live credit; divergence cases work (risk 70/HIGH vs confidence 20/LOW; risk 43/WATCH vs confidence 80/HIGH). |
| H-002 per-finding impact | **PASS** | Dossier reads `impact_level`, `harm_categories`, `financial_exposure_level`, `reputation_damage_potential`, stakeholders, summary; two-finding UI test shows MODERATE vs LOW; aggregate dollars absent; null impact says “not calculated”. |
| H-003 campaign correlation | **FAIL (high)** | CDN-only shared IP yields no cluster; multi-indicator and final-cluster behavior are correct. But a weak NS-only member inherits the cluster’s strong level/confidence; see REVIEW-4-013. |
| H-004 one scoring engine | **PASS** | `analyze_candidate`/`assess_domain` produce identical scores/signals for identical facts; inspection is additive; changed facts can lower risk; initial/final preserved. |
| H-005 DNS semantics | **PASS (API/JSON/CSV)** | resolved/nxdomain/nodata/timeout/servfail/refused/lookup_failed/source_unavailable/not_collected/fixture distinct; timeout earns no NXDOMAIN credit; API/JSON/CSV expose `dns_status`; UI shows missing evidence rather than a false absence claim. |
| H-006 threat intelligence | **PASS (controlled path)** | `run_scan_job` resolves enrichment; hit/no-match/unavailable/stale distinct; provider + timestamp in evidence; controlled API scan shows `threat_intel_flagged` and provider factor; no fixtures when online. Live credentials not exercised. |
| H-007 synthetic history | **FAIL (partial)** | PreCrime risk/status/enum/filter/OSINT advisory removed; drift requires genuine live history; DNA labelled heuristic; fixture timeline is empty. But the TLS event uses `not_before` as the timeline time under “Observed Timeline” with no observation time; see REVIEW-4-012. |

---

## 4. REVIEW-4-001 (impact) — verified fixed

- `BusinessImpact` fields consumed correctly; no aggregate keys remain in the dossier.
- Headless two-finding reproduction: `аcmecorp.com` → MODERATE/Financial LOW/Reputation HIGH/harm categories; `acmecorp.login-portal.xyz` → LOW/LOW/LOW with different harm; selection changes the section.
- `$83,000/$274,000/$27,666` aggregate values do not appear in the dossier; KPI retains aggregate.
- Missing impact renders “Impact assessment not calculated for this finding.”
- API/JSON/CSV per-finding impact values are consistent; CSV includes impact level/harm/financial/reputation. Playwright test `tests/test_frontend_dossier.py` covers rendering, selection, aggregate separation, missing impact, provenance badge.

**Verdict: PASS.**

## 5. REVIEW-4-002 (timeline/PreCrime) — partially fixed; timestamp defect

- Synthetic timeline events (hash/`now`) are gone; fixture facts return `[]`.
- Empty history is represented clearly in the UI.
- PreCrime is absent from status/scoring/schema/filter/UI/OSINT; repository search finds only negative test assertions.
- Live timeline contains:
  - DNS/MX events at `facts.observed_at` (provider lookup `checked_at`) — collection-time semantics correct;
  - a scan event at `observed_at`;
  - **TLS event at `facts.tls_not_before`**, text “TLS certificate issued by …”, `source="TLS certificate"`, **no observation timestamp**.

The TLS event uses certificate validity start as the timeline time. `not_before` is not the time PROTEUS observed the certificate and is not guaranteed to be the issuance timestamp. The section is titled “Observed Timeline”, so this mixes event/validity time with observation semantics. This is a material timestamp defect, not merely a labeling nicety.

**Verdict: partial — HIGH defect REVIEW-4-012.**

---

## 6. Fixture/live isolation

Verified:

- `DynamicResolver(online=True)` sets `_fixture=None`; no silent fixture fallback.
- Fixture facts carry `source="OFFLINE FIXTURE"`, `dns_status="fixture"`, signals `[fixture]`, status `FIXTURE`.
- Offline scan: `FIXTURE MODEL`, KPI `LIVE DOMAINS 0`, clusters `FIXTURE DATA · potential operational · 25%`.
- Live facts without inspection (frontend reproduction): `LIVE DNS (NO INSPECTION)`, status `LIVE INFRA`.
- Fixture DNS + live inspection: `FIXTURE DNS + LIVE INSPECTION`, status `FIXTURE`; cluster `data_source="fixture"` (the mixed scan is visibly mixed).
- No facts: `NO ENRICHMENT`.

**Defect found:** a live scan with unavailable DNS (`source="LIVE PUBLIC"`, `dns_status="source_unavailable"`, no A/MX) is badged **`LIVE DNS (NO INSPECTION)`** because the badge uses only `facts.source`, not `dns_status`/resolved data. That implies live DNS evidence that does not exist. Severity MEDIUM (REVIEW-4-014).

**Fixture boundary:** offline fixtures still contribute to scores/clusters in the explicit offline demo mode; they are status/label/provenance-tagged, excluded from live-confidence credit, and clusters are labelled fixture. This is a documented boundary, not silent live contamination. Fixture DNS + live inspection remains a mixed assessment (status FIXTURE, cluster fixture) — labelled, but not a pure live assessment.

---

## 7. Timestamp semantics

| Event | Time used | Observation time | Assessment |
|---|---|---|---|
| DNS A/MX | `facts.observed_at` (from lookup `checked_at`) | same | Correct if `checked_at` is the collection time (verified in `_dns_status`/`_live_facts`). |
| Scan/“Last checked” | `facts.observed_at` | same | Approximate; it is a provider lookup time, not necessarily the scan wall-clock (LOW note). |
| TLS | `facts.tls_not_before` | **not provided** | **Defect (REVIEW-4-012): validity start presented as “issued” under “Observed Timeline”.** |
| Fixture/timeline | none | none | Correct: empty timeline. |

No hash/`now`-derived event remains, but the TLS event still conflates certificate validity with observation semantics. The review instruction explicitly says not to accept the timeline merely because the certificate is genuine.

---

## 8. Confidence independence

- DNS + page inspection are direct observation channels of the same subject; they are no longer counted as external independent corroboration.
- The previous “three independent live sources” bonus is gone; a +5 factor only appears for an external provider, explicitly “single provider; not multi-vendor independence”.
- Fixtures/failed/unavailable/stale observations earn no live credit; missing evidence is listed separately.
- Controlled scan: DNS + inspection (no provider) → no external-corroboration factor; with VirusTotal no-match → “queried (no reports observed)”; with hit → provider/timestamp factor.
- Divergence verified: high-risk/20 LOW confidence; low-risk (43 WATCH) with hit/provider → 80 HIGH confidence.
- UI shows score/level, factors, and missing evidence.

**Verdict: PASS** (one provider only; documented, not overstated).

---

## 9. Campaign correlation

Verified positive:

- CDN-only shared IP → **no cluster** (weak IP weight 5 < 15 threshold).
- Multi-indicator relationships are weighted (TLS 25, non-CDN IP 20, private NS 15, public NS 8, ASN 3), deterministic, and expose `edges`, `pivot`, `evidence`, `data_source`.
- Final clusters are rebuilt from final finding schemas; API members match final tiers/scores.
- Mixed metadata reports `Mixed` for org/role/country when members differ.

**Defect (HIGH, REVIEW-4-013):** a third domain `i.example` joined a strong pair `g/h` only through a private-NS + ASN relationship (`h↔i` NS15+ASN3). The resulting cluster contains all three, is labelled `strong_evidence_of_common_control`, and carries one **61%** confidence. `i` has no shared IP or TLS with `g`; it nevertheless inherits the strong cluster confidence. Edges are exposed in the API (correct), but the cluster-level confidence/level is shared and the UI shows only aggregated evidence (`Evidence: tls=TT · ip=… · nameserver=… · asn=…`). This violates “a weak relationship cannot silently inherit a strong relationship’s confidence” and makes the UI campaign narrative stronger than the evidence for `i`.

**Verdict: partial/fail — HIGH defect REVIEW-4-013.**

---

## 10. API / export / UI consistency

- Per-finding impact, confidence, initial/final, signal provenance, DNS status, cluster edges and fixture `data_source` are present in API/JSON/CSV.
- CSV includes `dns_status`, confidence factors/missing, impact harm/financial/reputation; values match API in tests.
- Dossier: per-finding impact correct; confidence factors/missing visible; initial→final shown when different; score cap note; cluster `FIXTURE DATA`/level/evidence; no PRECRIME.
- **Gaps:** cluster `edges` are API-only (UI aggregates them); TLS timeline semantics as above; live-unavailable badge; JSON/CSV omit the timeline (API/UI only, LOW).

---

## 11. Tests executed (independent)

| Command | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **106 passed** (8.56 s) |
| `pytest tests/ -q` | **283 passed, 1 skipped, 8 subtests** (34.25 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (current code) | 262 findings; impact values correct; aggregate dollars absent; empty genuine timeline message; confidence factors/missing; FIXTURE badge; FIXTURE DATA clusters; no PRECRIME; no console/page errors |

Test integrity:
- New tests verify behavior, not only mocks: frontend Playwright renders two findings/missing impact/provenance; API tests use controlled resolver/orchestrator through `run_scan_job`.
- `tests/test_analysis.py` marks synthetic `DnsFacts` as `LIVE PUBLIC` to test live-corrobation confidence. These are test doubles, not product fixture data; no product fixture is mislabeled.
- Pipeline tests now restore `app.generate`/orchestrator/browser globals; order-dependent leakage is fixed.
- The online-enrich test uses a deterministic fake resolver; no public DNS in the default suite.
- Only skip is the opt-in live-DNS test.

---

## 12. Controlled traces (current behavior)

1. **High similarity, no malicious evidence (`аcmecorp.com`, fixture):** 80 CRITICAL; status **FIXTURE**; timeline **[]**; confidence 15 LOW; per-finding impact MODERATE with fields rendered; cluster 25% `potential_operational_relationship` labelled **FIXTURE DATA**. Defensible as a labelled demo, not live.
2. **Low similarity + VirusTotal hit (`arp.com`, synthetic live):** 27 LOW/confidence 45 → 43 WATCH/confidence 65 MEDIUM; impact MODERATE; `threat_intel_flagged` with provider/time; no cluster.
3. **Three unrelated domains on one Cloudflare IP:** no cluster.
4. **DNS timeout:** 51 WATCH; confidence 15 LOW; missing “DNS lookup inconclusive or unavailable (timeout)”; no NXDOMAIN/absence claim; impact LOW; API/CSV `dns_status=timeout`.
5. **Two findings, different impact:** dossier shows MODERATE and LOW respectively; aggregate dollars absent; selection changes values.
6. **Fixture vs live without inspection:** fixture → FIXTURE MODEL/FIXTURE status/cluster FIXTURE DATA; live resolved → LIVE DNS (NO INSPECTION)/LIVE INFRA. **Live unavailable → incorrectly LIVE DNS** (REVIEW-4-014).
7. **Timeline:** fixture → empty; live → DNS/MX at `observed_at` (collection), scan at observed_at, TLS at `not_before` with no observation time (REVIEW-4-012).

---

## 13. Remaining defect register

| ID | Severity | Component | Evidence | Consequence / action | Blocks acceptance |
|---|---|---|---|---|---|
| REVIEW-4-012 | **HIGH** | `core/intel.py::get_historical_timeline`; dossier timeline | TLS event `time=not_before` (“issued”), source TLS certificate, no observation time, under “Observed Timeline”. | Certificate validity start conflated with observation/issuance history. Add a separate observation time (`observed_at`) and label the event “certificate validity start”, or omit TLS from the observed timeline. | **Yes** |
| REVIEW-4-013 | **HIGH** | `core/intel.py::build_campaign_clusters`; cluster UI | Third domain joins strong pair via one private-NS edge (15) but shares cluster confidence 61 and `strong_evidence_of_common_control`; UI shows only aggregated evidence. | Weak relationship inherits strong confidence; campaign narrative overstates membership. Compute per-member/max-path confidence, cap level by the weakest edge, and show per-edge evidence in UI. | **Yes** |
| REVIEW-4-014 | MEDIUM | `static/app.js` provenance badge | `source=LIVE PUBLIC`, `dns_status=source_unavailable`, no A/MX → badge `LIVE DNS (NO INSPECTION)`. | Implies live DNS evidence that does not exist. Derive badge from `dns_status`/records, not source alone (e.g., “LIVE LOOKUP UNAVAILABLE”). | No |
| REVIEW-4-015 | MEDIUM | Cluster UI | API exposes `edges`, UI shows only aggregated evidence; weak member not distinguishable. | Users cannot see which pair supports a cluster. Render per-edge evidence/strength (part of REVIEW-4-013). | No |
| REVIEW-4-016 | LOW | Exports | JSON/CSV omit timeline; CSV lacks `observed_at`, per-observation status. | Historical/collection provenance not fully portable. Add fields where supported. | No |
| REVIEW-4-017 | LOW | Mixed mode | Fixture DNS + live inspection yields mixed score with status FIXTURE, cluster fixture, badge mixed. | Labelled boundary; not silent contamination. Document. | No |
| REVIEW-4-018 | LOW | `get_historical_timeline` scan event | Scan event uses provider `observed_at` as “Last checked”, not scan wall-clock. | Slightly stale timestamp if cached. Use scan time or label “provider observation time”. | No |
| REVIEW-4-019 | LOW | Tests | `test_analysis` marks synthetic facts `LIVE PUBLIC`; frontend test uses synthetic findings. | Test-only doubles, not product fixtures; no hidden live contamination found. Keep as documented test design. | No |

---

## 14. Acceptance criteria evaluation

| Criterion | Status |
|---|---|
| All seven HIGH defects independently verified | **NO** — H-003 weak-edge inheritance and H-007 TLS timestamp semantics |
| Initial/final scoring consistent | Yes |
| Missing evidence not treated as negative | Yes |
| Confidence distinct and delivered | Yes (score/level/factors/missing; semantics honest) |
| Per-finding impact preserved/displayed | Yes |
| Aggregate impact separate | Yes |
| Shared infrastructure does not imply common control | Partially — caveats and levels, but strong cluster label inherited by a weak member |
| Campaign relationships explainable/qualified | Partially — edges exposed; UI aggregated, confidence shared |
| Threat intelligence reaches normal assessment | Yes (controlled path) |
| Synthetic history cannot create real-looking observations | **NO** — TLS validity start presented in “Observed Timeline” |
| Fixture data cannot silently contaminate live assessments | Mostly — no fixture fallback online, status/badges/cluster sources; live-unavailable badge defect |
| API/exports/frontend consistent | Mostly — impact fixed; cluster edges UI and timeline/export gaps |
| Relevant tests demonstrate behavior | Yes for fixed paths; UI edge/timeline timestamp not covered |
| No material regression | Tests pass, but two HIGH defects remain |

---

## 15. Final decision

**NOT READY**

Implementation validation is strong (106 focused, 283 full, uniform suite, headless dashboard), and the prior HIGH defects H-001, H-002, H-004, H-005, H-006 are independently verified. Stage 4 cannot be accepted because H-003’s weak-relationship confidence inheritance and H-007’s TLS timestamp semantics remain material. No real-world accuracy claim is made; no commit or push occurred; prior reports are unchanged.

**Acceptance requires fixing REVIEW-4-012 and REVIEW-4-013 and a subsequent independent review.**
