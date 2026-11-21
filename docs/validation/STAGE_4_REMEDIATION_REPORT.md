# PROTEUS — Phase 4 Stage 4 Remediation Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c` (no new commits)
**Original audit:** `docs/validation/STAGE_4_PRE_IMPLEMENTATION_AUDIT.md` — **unchanged** (SHA-256 `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0`)
**Mode:** controlled remediation. No commit or push. `.env`, screenshots, keys, and certificates remain untracked/ignored.

---

## 1. Executive summary

All **seven HIGH defects** from the pre-implementation audit are remediated and regression-tested. Initial and final assessments now use **one authoritative scoring path**, DNS failures are no longer converted into NXDOMAIN, campaign clusters are evidence-weighted and no longer driven by the first IP, confidence and per-finding impact survive to the schema/API/exports/dashboard, threat intelligence is wired into assessment, and hash-derived drift/PreCrime no longer affect status. Twelve MEDIUM and four LOW items were triaged: several fixed, several partially fixed with explicit deferrals.

**Test result:** **275 passed, 1 skipped (opt-in live DNS), 8 subtests passed** in 129.13 s; focused remediation suite **30 passed**; analysis/engine/pipeline/API group **98 passed**.

Remaining limitations are listed in §6; deferrals are explicit in §7.

---

## 2. HIGH defects — fixed

### H-001 / DEFECT-4-001 — Confidence dropped — **FIXED**
- **Root cause:** `FindingSchema` had no confidence field; `app._to_finding_schema` passed `confidence_score` and Pydantic silently ignored it.
- **Changes:** `core/schemas.py` FindingSchema adds `confidence_score`, `confidence_level`, `confidence_factors`, `confidence_missing`; `app._to_finding_schema` passes them; `core/exporters.py` includes them in JSON/CSV; `static/app.js` displays confidence with the definition "Evidence corroboration, not likelihood of abuse".
- **Semantics:** `core/analysis/confidence.py` rewritten: fixture data, failed/unavailable DNS, and missing providers earn no live credit; only independent live DNS/inspection/intel count toward convergence; stale intel is excluded.
- **Tests:** `test_fixture_facts_do_not_earn_live_confidence`, `test_failed_dns_is_not_treated_as_nxdomain`, `test_missing_threat_intel_does_not_increase_confidence`, `test_stale_dns_observation_loses_live_credit`, `test_risk_and_confidence_can_diverge`; API test asserts confidence fields and exports.

### H-002 / DEFECT-4-002 — Per-finding impact discarded; dossier showed scan aggregate — **FIXED**
- **Root cause:** `assess_domain()['business_impact']` never consumed; `app.js` used `currentData.impact` inside the finding dossier.
- **Changes:** `app.run_scan_job` builds `impact_by_domain` (assessment impact for inspected findings, `assess_business_impact` for the rest) and passes it to `_to_finding_schema`; FindingSchema adds `business_impact`; JSON/CSV export it; dossier uses `f.business_impact` with a "potential, modeled" disclaimer; aggregate impact remains separate in the KPI/overview.
- **Decoupling:** impact level no longer falls back to `risk_score >= 60`; it derives from observed forms/intel/similarity (`core/analysis/impact.py`).
- **Tests:** API test asserts a non-null per-finding impact, distinct from aggregate; `test_analysis` impact tests still pass.

### H-003 / DEFECT-4-003 — Campaign clusters from first A record — **FIXED**
- **Root cause:** `core/intel.build_campaign_clusters` grouped only by `facts.a_records[0]`; confidence = `55 + 12·members + 4·live`; clusters built before reassessment.
- **Changes:** `build_campaign_clusters` rewritten to evaluate **all A/AAAA, nameservers, TLS fingerprint, ASN** relationships with weights; weak shared hosting/CDN IPs weigh 5 and cannot pass the minimum edge threshold (15); public nameservers weigh 8; non-public NS 15; TLS 25; non-CDN shared IP 20; ASN 3. Evidence levels: `infrastructure_cooccurrence` → `potential_operational_relationship` → `strong_evidence_of_common_control`; “confirmed campaign” is never inferred. Cluster confidence derives from evidence weight/independence, not member count or risk; each cluster carries `pivot` and `evidence`. Clusters are **rebuilt from final finding schemas after reassessment**.
- **Tests:** CDN-only shared IP → no cluster; non-CDN IP + TLS → strong level, confidence <90; NS-only → low confidence; deterministic JSON; API test verifies cluster members equal final scores.
- **Residual:** ASN-only relationships remain intentionally weak; no external ownership corroboration exists, so no confirmed attribution is produced.

### H-004 / DEFECT-4-004 — Two divergent scoring engines — **FIXED**
- **Root cause:** initial `core/scoring.analyze_candidate` and reassessment `core/analysis.risk.calculate_risk` had different weights, caps, signal sets, and severity thresholds; only inspected findings used engine B.
- **Changes:** `calculate_risk` is now the single authoritative model. It uses the initial engine’s base dimensions (technique, similarity, lure, infra) plus additive evidence categories (threat intel, branding, forms, redirects). `analyze_candidate` delegates to it; `assess_domain` uses the same function; severity thresholds are unified (75/55/35 + subdomain rule) without a liveness gate.
- **Verification:** identical evidence produces identical scores initial vs final (`test_initial_and_final_share_one_model`); inspection only changes the final when inspection evidence is present; changed facts can reduce risk (`test_risk_can_decrease_when_evidence_changes`).

### H-005 / DEFECT-4-005 — DNS failure treated as NXDOMAIN — **FIXED**
- **Root cause:** `_live_facts` collapsed all non-live outcomes into `is_live=False`; confidence then awarded “NXDOMAIN/inactive” +15.
- **Changes:** `DnsFacts` gains `dns_status` (`resolved`, `nxdomain`, `nodata`, `timeout`, `servfail`, `refused`, `lookup_failed`, `source_unavailable`, `not_collected`, `unknown`, `fixture`) and `observed_at`; `_live_facts` classifies the primary lookup; confidence only credits confirmed `nxdomain` (10) / `nodata` (8), never failures/unavailability. Fixture facts use `dns_status="fixture"` and earn only labelled fixture confidence.
- **Tests:** parametrized `test_dns_status_classification` covers all states; failure vs NXDOMAIN confidence test.

### H-006 / DEFECT-4-006 — Threat-intel unreachable — **FIXED**
- **Root cause:** `app.run_scan_job` passed `threat_intel=None` always; only `resolver.lookup` (facts) was used.
- **Changes:** scan loop uses `DynamicResolver.resolve` and `_threat_intel_from_enrichment`, which maps `Reputation` FOUND → `malicious_votes`/`suspicious` with `source` + `checked_at`, NO_RECORDS → explicit clean observation, and failures/unavailable → `None`. Stale (>7 days) hits are flagged and excluded. The mapping feeds `analyze_candidate`, `assess_domain`, and confidence; signals carry `provenance="threat_intel"` and evidence names the provider/time.
- **Tests:** `test_threat_intel_mapping_hit_no_hit_unavailable_and_stale`, `test_low_similarity_with_strong_intel_produces_intel_signal`, and `test_api_wires_threat_intelligence_into_scoring` (API scan with a fake resolver shows the signal and confidence factor).

### H-007 / DEFECT-4-007 — Hash-derived drift/PreCrime/DNA — **FIXED**
- **Root cause:** SHA-256 heuristics produced `DRIFT DETECTED`/`PRECRIME` and DNA values without observation provenance.
- **Changes:** `get_precrime_risk` returns `None` (retired); `get_drift_status` only reports drift from live-source, recorded past IPs where the current A/AAAA differs, with `basis="observed DNS history"`, `synthetic=False`; fixture/hash history never produces drift. `get_brand_dna` keeps display values but adds `basis="deterministic heuristic (display only; not observed)"` and `synthetic=True`; the dossier labels “Brand DNA Match (heuristic — display only)” and shows the basis. `_to_finding_schema` no longer emits `PRECRIME` status; drift status requires genuine drift.
- **Tests:** `test_hash_outputs_are_not_observations_or_status_inputs`; existing “hash logo not a live signal” test remains green.

---

## 3. MEDIUM defects — disposition

| ID | Disposition | Notes |
|---|---|---|
| M-008 Inspection toggle absent | **Fixed** | `#inspect-toggle` added; `runScan` now sends `inspect_websites`. Headless check confirms the dashboard starts scans cleanly. |
| M-009 Fixture influence | **Partially fixed** | Signals now carry `provenance="fixture"`, facts expose `source`/`dns_status`, confidence gives no live credit, and exports/UI label fixtures. Offline fixtures remain the deterministic demo input by design; scoring still consumes their values. |
| M-010 Score 100 vs signal total 126 | **Fixed** | FindingSchema adds `signal_total` and `score_capped`; UI shows “Signal contributions total X; score capped at 100”; exports include both. |
| M-011 SPF/DMARC on non-mail domains | **Fixed** | Both engines require MX before absent-SPF/DMARC signals. |
| M-012 Lexical calibration | **Deferred** | Weights were not re-tuned; signals now record lexical/heuristic provenance and the UI shows provenance. Empirical calibration needs labelled data. |
| M-013 Provenance loss | **Partially fixed** | Signal provenance, CSV `facts_source`/confidence/impact/initial fields, JSON confidence/impact/initial_signals. Inspection per-observation statuses remain flattened (deferred). |
| M-014 Confidence semantics | **Fixed (model) / documented** | Confidence is explicitly “observation corroboration”; independent-source convergence replaces raw source counting; fixture/failed/stale excluded. Residual: correlation between DNS and page serving the same domain is inherent. |
| M-015 Impact coupling | **Partially fixed** | Per-finding impact is delivered; aggregate is separate; risk-score fallback removed. Similarity still informs brand-deception impact (deliberate). |
| M-016 Misleading labels | **Fixed** | KPI “Live Domains”, “Observed Drift”; geo `threats` now counts CRITICAL/HIGH tiers, not liveness; cluster label shows relationship level + evidence. |
| M-017 Unused correlation/clustering | **Deferred** | `analysis.correlation/clustering` remain a tested library; production uses the new multi-indicator `intel` builder. Removing/merging them would touch unrelated Phase 3 code. Documented. |
| M-018 Freshness | **Partially fixed** | Facts carry `observed_at`/`dns_status`; confidence rejects stale observations. Scoring still does not apply a freshness weight (deferred). |
| M-019 Test gaps | **Fixed (30 new tests)** | Covers the requested scenarios except explicit multi-provider independence and per-signal contradiction (partially covered by changed-fact reduction). |

## 4. LOW defects — disposition

| ID | Disposition |
|---|---|
| L-020 Silent signal truncation | **Fixed (visibility)** — `signal_total`/`score_capped` + UI note; truncation itself remains by design. |
| L-021 UI omits initial/final/confidence | **Fixed** — header shows confidence with definition, initial→final when they differ, cap note; DNA is labelled heuristic. |
| L-022 Time-dependent timeline | **Deferred** — timeline still derives dates from `now`/hashes; not used in scoring or status. Documented as display-only. |
| L-023 Import/doc drift | **Fixed** — `Sequence` imported; documentation updated by this report. |

---

## 5. Files and functions changed

- `core/models.py`: `Signal.provenance`; `DnsFacts.dns_status`, `observed_at`; `from_dict` support.
- `core/resolver.py`: `_dns_status`, `_live_facts` status/provenance, fixture `dns_status`.
- `core/scoring.py`: `analyze_candidate` delegates to `calculate_risk`; unified `_tier`; SPF/DMARC require MX.
- `core/analysis/risk.py`: authoritative `calculate_risk` (base A dimensions + evidence categories), provenance helper, unified caps/thresholds, intel stale/provider evidence.
- `core/analysis/confidence.py`: rewritten evidence-only confidence, DNS state handling, fixture/stale exclusion, independence-aware convergence.
- `core/analysis/impact.py`: removed risk-score fallback; imports fixed.
- `core/analysis/__init__.py`: signal provenance propagated.
- `core/intel.py`: genuine drift only; PreCrime retired; DNA basis; multi-indicator evidence-weighted clusters; tier-based geo threats.
- `core/schemas.py`: Finding confidence/impact/cap fields; Signal/DnsFacts/Cluster provenance and cluster evidence fields.
- `app.py`: threat-intel wiring, unified scoring calls, per-finding confidence/impact maps, final cluster rebuild, CSV export simplification, `_to_finding_schema` fields.
- `core/exporters.py`: JSON/CSV confidence, impact, provenance, source, initial fields; initial signals serialization.
- `static/index.html`, `static/app.js`: inspect toggle, confidence definition, per-finding impact, cap note, initial/final, provenance, cluster evidence/level, labels.
- `tests/test_analysis.py`: marked test facts as `LIVE PUBLIC` (fixtures are no longer live corroboration).
- `tests/test_stage4_remediation.py` (new, 30 tests).

---

## 6. Remaining limitations

- No live external validation; fixtures remain the deterministic demo path and are labelled, not treated as live.
- Lexical similarity is still a major score driver; calibration is not empirically validated.
- Threat-intel quality depends on providers/API keys; only one provider is selected by credential precedence.
- Cluster edges remain circumstantial; “confirmed campaign membership” is intentionally never inferred.
- Inspection evidence statuses/timestamps are still flattened at `InspectionResultSchema`.
- Timeline/drift dates derived from `now` can change between runs; scoring/clusters are deterministic.
- Aggregate monetary exposure remains a documented model, not a loss estimate.
- Confidence partly correlates with the same underlying observations as risk (DNS liveness can support both), by design.

## 7. Deferred issues (explicit)

1. **M-012** empirical recalibration of lexical weights.
2. **M-017** consolidation/removal of the unused `analysis.correlation/clustering` library.
3. **M-018** freshness weighting in scoring (confidence already rejects stale evidence).
4. **M-013 (residual)** per-observation evidence statuses in the inspection schema.
5. **L-022** deterministic timeline generation.
6. **M-009 (residual)** full separation of fixture values from scoring (they remain labelled demo input).

## 8. Behavior intentionally not changed

- Base risk weights for technique/similarity/lures/infrastructure (no score inflation).
- Similarity still contributes to risk and to brand-deception impact.
- Aggregate impact formula/constants (documented model).
- Existing Phase 3 APIs except additive fields.
- Fixture-based offline scanning (now provenance-labelled).
- Analysis correlation/clustering modules (retained as library).

## 9. Evidence that outputs are explainable

- Every signal carries `provenance` (observed/fixture/lexical/heuristic/static/threat_intel).
- Confidence exposes score, level, factors, missing evidence, and a definition in the UI.
- Each finding carries its own business impact; the scan aggregate remains separate.
- Scores expose `signal_total`/`score_capped`; initial and final scores/tiers/signals are preserved.
- Clusters expose relationship level, pivot, per-indicator evidence, and a co-location caveat.
- CSV/JSON include confidence, impact, source, initial/final fields, and signal provenance.
- DNS status distinguishes resolved/NXDOMAIN/NODATA/timeout/SERVFAIL/REFUSED/failure/unavailable.

## 10. Validation

| Run | Result |
|---|---|
| Focused remediation (`tests/test_stage4_remediation.py`) | **30 passed** (0.33 s) |
| Analysis + engine + pipeline + API + remediation | **98 passed** (17.01 s) |
| Full suite (`pytest tests/ -q`) | **275 passed, 1 skipped, 8 subtests** (129.13 s) |
| JS syntax (`node --check static/app.js`) | exit 0 |
| Headless dashboard on current code | scan completed, 262 findings rendered, confidence shown, no page/console errors, 0 leftover browsers |

The skipped test is the opt-in `tests/test_live_dns.py` (`PROTEUS_LIVE_DNS=1`). No existing test was deleted or weakened; deterministic tests remain independent of public DNS/APIs.

## 11. Git status

```
## main...origin/main [ahead 8]
 M app.py
 M core/analysis/__init__.py
 M core/analysis/confidence.py
 M core/analysis/impact.py
 M core/analysis/risk.py
 M core/exporters.py
 M core/intel.py
 M core/models.py
 M core/resolver.py
 M core/schemas.py
 M core/scoring.py
 M static/app.js
 M static/index.html
 M tests/test_analysis.py
?? docs/validation/STAGE_4_PRE_IMPLEMENTATION_AUDIT.md
?? tests/test_stage4_remediation.py
```

No commit, no push, no amend. HEAD unchanged at `697a78d`. The original audit is unchanged.

## 12. Stage 4 readiness recommendation

**Remediation substantially completed; Stage 4 is ready for review — not for acceptance.**

All seven HIGH defects are fixed with tests. Several MEDIUM/LOW items are partially fixed or deliberately deferred (above), and no live validation or accuracy claim has been made. Stage 4 acceptance should not be declared from passing tests alone.
