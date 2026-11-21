# Stage 4 Final Remediation Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Mode:** targeted remediation. No commit or push. No prior report modified.

---

## 1. Preflight repository state

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 |
| Working tree before this task | 14 modified + 3 untracked (audit, remediation report, Stage 4 tests) |
| Original audit | `STAGE_4_PRE_IMPLEMENTATION_AUDIT.md` — SHA-256 `400A705B…D1B18C0` (unchanged) |
| Prior remediation report | `STAGE_4_REMEDIATION_REPORT.md` — SHA-256 `C419E8A6…2DEC6C9` (unchanged) |
| Prior independent review | `STAGE_4_INDEPENDENT_REVIEW.md` — SHA-256 `2A9741C5…7AEC0AB` (unchanged) |
| Stage 3 closure/follow-up | present and untouched |
| Secrets/artifacts | no `.env`, keys, certificates, or screenshots tracked |

No unexplained changes were found. All Stage 4 changes were attributable to the audit/remediation work.

---

## 2. REVIEW-4-001 — Per-finding impact in the dossier

**Root cause.** `renderDossier()` assigned `const impact = f.business_impact`, but the template still read aggregate-scan keys (`harm_category`, `triage_hours`, `exposure_low`, `exposure_high`, `defensive_cost`). `BusinessImpact` exposes `impact_level`, `harm_categories`, `financial_exposure_level`, `reputation_damage_potential`, `affected_stakeholders`, `recommended_remediation`, `summary`. Result: valid per-finding data rendered as N/A/0.

**Fix (frontend only; impact model unchanged).**
- Dossier now renders: Impact Level, Financial Exposure, Reputation Damage, Harm Categories, Stakeholders, Summary, Recommended actions.
- Aggregate impact remains solely in the KPI/overview; no aggregate dollar values appear in the dossier.
- `business_impact: null` renders “Impact assessment not calculated for this finding.” (not fake N/A).
- Changing the selected finding re-renders the impact; verified with two findings of deliberately different impact.

**Tests.**
- New `tests/test_frontend_dossier.py` (Playwright, local static server): finding A (CRITICAL/Payment Card Fraud/“A-specific summary”), finding B (LOW/Lookalike Traffic/“B-specific summary”), missing impact, aggregate values absent, confidence factors/missing visible, and provenance badges for live vs fixture facts.
- API test `test_api_preserves_confidence_impact_and_final_clusters` verifies distinct per-finding impacts and aggregate separation.
- Headless run on current code: Impact fields present, no N/A, values change with selection, aggregate dollars absent.

---

## 3. REVIEW-4-002 — Synthetic timeline and PreCrime residue

**Root cause.** `get_historical_timeline()` built dates from `now` + SHA-256 and emitted “A record observed”, “MX configured”, registration events, including for fixture facts. The dossier rendered them as “Historical Timeline”. `get_osint_intel()` also inserted a “PROTEUS PreCrime” advisory, and `PRECRIME` status/filter/UI remained.

**Fix.**
- `get_historical_timeline()` now returns **only** genuine timestamped observations:
  - requires `facts.source == "LIVE PUBLIC"` and `facts.observed_at`;
  - DNS/MX events use `observed_at` (actual collection time) and `source="DNS lookup"`;
  - TLS uses the certificate’s `not_before` and `source="TLS certificate"`;
  - scan event uses `observed_at`; every event carries `synthetic: False`;
  - fixture/offline facts return **no timeline**.
- Dossier shows “Observed Timeline (timestamped)” only when events exist; otherwise “No genuine timestamped historical observations recorded.”
- Removed the PreCrime OSINT advisory from `get_osint_intel`.
- Removed `get_precrime_risk`, `Status.PRECRIME`, `FindingSchema.precrime`, the PRECRIME filter/UI, and the PreCrime history cards; “History & PreCrime” is now “History & Drift”. A repository-wide search finds no active PreCrime path (only negative test assertions).

**Tests.** `test_fixture_and_live_timeline_semantics`, `test_timeline_and_osint_have_no_precrime_or_fixture_history`, `test_hash_outputs_are_not_observations_or_status_inputs`; headless check confirms the empty-timeline message and absence of PRECRIME.

---

## 4. Fixture / live assessment separation

**Findings.**
- `DynamicResolver(online=True)` sets `_fixture=None`; there is no fixture fallback in a live scan. `_live_facts` marks its output `source="LIVE PUBLIC"` with a real `dns_status`.
- Offline mode (`online_enrich=false`) uses fixture facts by design; those facts still contribute scores/clusters, so isolation relies on provenance labelling and status.
- Previously, status was `LIVE INFRA` for fixture facts and the badge was `LIVE INSPECTION` iff inspection existed — wrong in mixed modes.

**Fix.**
- `Status.FIXTURE` added; `_to_finding_schema` sets `FIXTURE` for facts whose `source != "LIVE PUBLIC"` (drift check first). Fixture facts no longer display as `LIVE INFRA`.
- Dossier badge derives from `facts.source` + inspection:
  - `LIVE DNS + LIVE INSPECTION`, `LIVE DNS (NO INSPECTION)`,
  - `FIXTURE DNS + LIVE INSPECTION`, `FIXTURE MODEL`,
  - `NO ENRICHMENT [+ LIVE INSPECTION]`.
- Campaign clusters carry `data_source` (`fixture` / `live` / `mixed`); the UI prints “FIXTURE DATA” / “MIXED DATA” on the cluster. Offline clusters are visibly fixture-derived.
- The KPI “Live Domains” counts only `LIVE INFRA`/`DRIFT DETECTED`; fixture findings are no longer counted.

**Tests.** `test_online_resolver_has_no_fixture_fallback`, `test_status_fixture_versus_live`, cluster `data_source` assertions, frontend live-vs-fixture badge test, headless offline scan (`LIVE DOMAINS 0`, `FIXTURE MODEL`, “FIXTURE DATA” clusters).

**Boundary:** fixture scoring is still the offline demo path; it is not removed. It is now status-labelled, provenance-tagged, excluded from live-confidence credit, and never labelled live. A separate “demo mode” flag was not introduced to avoid a broader API redesign.

---

## 5. Confidence source independence

**Rules now documented and implemented:**
- DNS resolution and page inspection are **different observation channels of the same subject**, not independent providers.
- Only the external reputation provider adds independent corroboration; the product selects exactly one provider (VirusTotal or URLhaus).
- The previous `+10` “three independent live sources” bonus is removed. A `+5` bonus applies only when a direct observation (DNS or inspection) is corroborated by an external provider, with the text “single provider; not multi-vendor independence”.
- Fixture DNS, failed/unavailable lookups, and missing providers earn no live credit; stale observations are rejected.

**Tests.** `test_confidence_independence_wording`, `test_missing_threat_intel_does_not_increase_confidence`, `test_fixture_facts_do_not_earn_live_confidence`, `test_stale_dns_observation_loses_live_credit`, `test_risk_and_confidence_can_diverge`.

---

## 6. Remaining output and reliability fixes

- **CSV:** added `dns_status`, `confidence_factors`, `confidence_missing`, `impact_harm_categories`, `impact_financial`, `impact_reputation` (plus existing source/initial/cap fields). Values match API/JSON in tests.
- **Dossier:** confidence factors and missing evidence are displayed under the definition.
- **Clusters:** each cluster now exposes an `edges` list (`from`, `to`, indicator, value, weight, strength) in API/schema; cluster metadata (`asn/org/country/role`) is `Mixed` when members differ, instead of first-member values.
- **PreCrime:** removed enum/filter/UI/advisory (see §3).
- **Online DNS test:** `test_scan_with_online_enrich_flag` now injects a deterministic fake resolver; the default suite no longer attempts public DNS.
- **Test hygiene:** `test_inspection_pipeline` restores `app_module.generate`, `inspection_orchestrator`, and `browser_service` after each mocked scan, eliminating order-dependent failures.

---

## 7. Files changed

`app.py`; `core/models.py`, `core/schemas.py`, `core/scoring.py`, `core/resolver.py`, `core/intel.py`, `core/exporters.py`; `core/analysis/{risk,confidence,impact,__init__}.py`; `static/app.js`, `static/index.html`; `tests/test_analysis.py`, `tests/test_api.py`, `tests/test_inspection_pipeline.py`; new `tests/test_stage4_remediation.py` and `tests/test_frontend_dossier.py`.

No prior audit/review/closure document was modified.

---

## 8. Tests executed

| Run | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **106 passed** (8.55 s) |
| `pytest tests/ -q` | **283 passed, 1 skipped, 8 subtests** (34.59 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (current code, port 8001) | 262 findings; confidence + factors/missing; per-finding impact values (not N/A); no aggregate dollars in dossier; empty genuine timeline message; FIXTURE badge; “FIXTURE DATA” clusters; no PRECRIME; no console/page errors; 0 leftover browsers |

The skipped test is the opt-in `tests/test_live_dns.py`.

---

## 9. Controlled traces (before → after)

1. **High similarity, no malicious evidence (`аcmecorp.com`, fixture)**
   - Before: 80 CRITICAL, status `LIVE INFRA`, timeline with 5 synthetic events, dossier impact N/A.
   - After: 80 CRITICAL (lexical + fixture), status **FIXTURE**, timeline **empty**, confidence 15 LOW, per-finding impact **MODERATE** with harm/financial/reputation/stakeholders/summary rendered, cluster **FIXTURE DATA · potential operational · 25%**. Defensible as a fixture demo, not a live conclusion.
2. **Low similarity + VirusTotal hit (`arp.com`, synthetic live)**
   - 27 LOW / confidence 45 LOW / impact LOW → 43 WATCH / confidence 65 MEDIUM / impact MODERATE; `threat_intel_flagged` (16) with provider/time. No cluster. No-hit remains a non-match, not a safety claim.
3. **Three unrelated domains on one Cloudflare IP**
   - No cluster (weak CDN IP weight 5 < threshold 15). Verified after the final changes.
4. **DNS timeout**
   - 51 WATCH, confidence 15 LOW, missing “DNS lookup inconclusive or unavailable (timeout)”; no NXDOMAIN language; impact LOW; no cluster; API/CSV expose `dns_status=timeout`.
5. **Two findings with different impact**
   - UI selection renders MODERATE for `аcmecorp.com` and LOW for `acmecorp.login-portal.xyz`; aggregate dollar values never appear in the dossier.
6. **Fixture vs live without inspection**
   - Fixture: status FIXTURE, badge `FIXTURE MODEL`, cluster `FIXTURE DATA`, confidence no live credit.
   - Live facts: status LIVE INFRA, badge `LIVE DNS (NO INSPECTION)`; no fixture label.
7. **Timeline**
   - Fixture facts → `[]`; live facts with `observed_at`/TLS → events with genuine timestamps, `synthetic:false`, and explicit source; no hash/now-derived event.

---

## 10. Remaining limitations (classified)

| Limitation | Severity |
|---|---|
| No real-world/live external validation; provider credentials not exercised end-to-end (controlled fake resolver only) | Limitation (not a defect) |
| Offline fixtures still score as a demo mode (distinct from live; labelled status/provenance) | MEDIUM — explicit boundary, not silent |
| Campaign edges remain circumstantial; “strong evidence of common control” is still a strong label for shared TLS/IP/NS; no external ownership corroboration | MEDIUM |
| Confidence’s direct DNS + page inspection are different channels but the same subject; only one reputation provider is used | MEDIUM — documented semantics |
| Inspection evidence per-observation status/timestamp is flattened in `InspectionResultSchema` | MEDIUM — deferred |
| Aggregate monetary impact remains a model with constants, not observed loss | LOW |
| Per-finding impact is qualitative (levels/categories), not monetary | LOW |
| Cluster `ip` field may show a member address when the pivot is TLS/NS; evidence/edges clarify | LOW |

## 11. Implementation validation vs real-world validation

- **Implementation validation:** complete for the changed behavior; 106 focused + 283 full tests, frontend rendering test, headless dashboard, controlled traces.
- **Real-world validation:** **not performed**. Threat-intel providers were exercised through controlled fake responses; live DNS/browser/provider credentials were not used. No detection-accuracy claim is made and Stage 4 is **not accepted** here.

## 12. Are prior HIGH defects independently verifiable now?

- H-001, H-003, H-004, H-005, H-006: yes, with execution evidence and tests (H-003 still carries the stated MEDIUM edge/qualification limits).
- H-002: yes at API/export **and frontend**; dossier now renders the selected finding’s impact, and a Playwright regression test covers two different findings, missing impact, and aggregate separation.
- H-007: yes for the implemented scope — synthetic timeline removed from evidence/UI, PreCrime advisory/enum/filter removed, drift requires genuine observed history, DNA labelled heuristic. Fixture facts produce no timeline.

**Stage 4 acceptance remains pending an independent re-review; this report does not declare it accepted.** No commit or push was performed.
