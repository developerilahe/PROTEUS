# Stage 4 Final Independent Acceptance Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3`
**Remote:** `origin/main` = `804c4f1` (0 ahead / 0 behind before this review)
**Mode:** read-only review. No code, tests, reports, Git history, staging, remotes, or `.env` were modified. This is the only file created.

---

## 1. Executive verdict

**PASS WITH LIMITATIONS**

Stage 4's assessment semantics are functionally acceptable:

- ACC-4-001 deterministic cluster summaries: **PASS**. Independent 24/120 permutation checks produced byte-identical full cluster JSON; headline IP, `ips`, pivot, tied evidence values, members, edges, cores, bridges, cohesion, and cluster ordering are deterministic. API and JSON cluster structures are equal.
- ACC-4-002 freshness boundary: **PASS** for clustering/campaign semantics. The production clusterer now distinguishes `fixture`, `unavailable`, `stale`, `unknown_freshness`, and `current`; unknown, stale, unavailable, and mixed-source evidence cannot create current edges, strong cores, bridges, cohesion, or campaign confidence. Fresh timestamped evidence still can.
- ACC-4-003 fixture/live provenance: **PASS**. Fixture-only cores/edges remain usable and are labelled at cluster, core, and edge levels; live/fixture pairs are excluded from current strength; the online resolver has no fixture fallback.

No material acceptance defect was found in the cluster/campaign corrections. The remaining issues are documented limitations and production/empirical gaps, not cluster defects. The principal cross-component caveat is that **finding-level confidence** still treats a missing timestamp as not stale and can show “Direct DNS resolution confirmed” for an unknown-freshness finding. It does not feed cluster member confidence, core confidence, or cohesion; it is a documented, non-blocking finding-confidence limitation.

The latest ACC-4-002 code and tests are **unstaged working-tree changes**, not part of commit `804c4f1`. Acceptance below covers the reviewed working tree; committing them is a release step, not a code change.

No real-world detection-accuracy, production-readiness, or deployment-security claim is made.

---

## 2. Repository integrity

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3` |
| Reported commit is HEAD | **Yes** |
| `origin/main` | `804c4f1b843002c88dc4c2afb64229eabbe301f3`; divergence `0` behind / `0` ahead before this review |
| Staged changes | none |
| Unstaged changes | `core/intel.py`, `tests/test_stage4_remediation.py` (ACC-4-002 working-tree changes) |
| Untracked | `docs/validation/ACC_4_002_FRESHNESS_BOUNDARY_REPORT.md` |
| Previous Stage 4 reports | unchanged at HEAD; no tracked documentation modifications |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

Report hashes:

| Report | SHA-256 |
|---|---|
| `STAGE_4_PRE_IMPLEMENTATION_AUDIT.md` | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` |
| `STAGE_4_REMEDIATION_REPORT.md` | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` |
| `STAGE_4_INDEPENDENT_REVIEW.md` | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` |
| `STAGE_4_FINAL_REMEDIATION_REPORT.md` | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` |
| `STAGE_4_FINAL_INDEPENDENT_REVIEW.md` | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` |
| `STAGE_4_TARGETED_REMEDIATION_REPORT.md` | `683E6E08198F84A3A126081606C8BC296B625F8EA5C7699F355F2BAFD06119FD` |
| `STAGE_4_TARGETED_FINAL_INDEPENDENT_REVIEW.md` | `AC83E8BCFB706350CB35154AF9A1FB6357D94417FBB0C27C66DFBEFE59985210` |
| `STAGE_4_ACCEPTANCE_CORRECTIONS_REPORT.md` | `620C48434C4E579A314EC8E4693A77886BA30D4AF0133EDA6BB9AAE719A6BBB0` |
| `STAGE_4_ACCEPTANCE_CORRECTIONS_FINAL_INDEPENDENT_REVIEW.md` | `D6A4BE5A3B362AB8A36DB903F7F30B591C6F99338336F756206EF8B40F08A10E` |
| `STAGE_4_FINAL_TARGETED_REMEDIATION_REPORT.md` | `DC5998474801FACD1C676075886F6ACE31F36B8FC003B6172B6D8D0EC695E65A` |
| `ACC_4_002_FRESHNESS_BOUNDARY_REPORT.md` | `F61FF87D202D7EE7252B9EA66D048D1741A05673C57B46E6719EE256287FFFC5` |

The final targeted remediation and freshness-boundary reports exist and match the hashes above. No previous report was modified.

---

## 3. Files and code paths reviewed

- **Freshness/clustering:** `core/intel.py` (`_record_view`, `_freshness_class`, `_evidence_class`, `_pair_provenance`, `_pair_edges`, `_pair_metrics`, `_max_spanning_tree`, `_core_subtree`, `_cluster_evidence`, `build_campaign_clusters`).
- **Schemas/serialization:** `core/schemas.py` (`ClusterSchema`, `DnsFactsSchema`), `app.py` (`run_scan_job`, `_to_dns_facts_schema`, results/export endpoints), `core/exporters.py` (`_row`, `_facts_dict`, `export_json`, cluster serialization).
- **Evidence sources:** `core/models.py` (`DnsFacts`), `core/resolver.py` (`_dns_status`, `_live_facts`), `core/analysis/confidence.py` (`_is_stale`, finding-level confidence), `core/analysis/risk.py`, `core/analysis/impact.py`.
- **Frontend:** `static/app.js` (`renderDossier`, `renderClusters`, `renderIPMatrix`), `static/index.html`.
- **Tests:** `tests/test_stage4_remediation.py`, `tests/test_frontend_dossier.py`, `tests/test_analysis.py`, `tests/test_engine.py`, `tests/test_inspection_pipeline.py`, `tests/test_api.py`, plus the full suite.

---

## 4. ACC-4-001 — deterministic cluster summaries

### Result: PASS

Independent permutation checks against the current working tree:

| Case | Permutations | Mismatches |
|---|---:|---:|
| Bridge: A/B strong (AA + 203.0.113.10), C/D strong (CC + 198.51.100.20), B–C weak NS | 24 | **0** |
| Tie-prone: two cores plus a peripheral sharing the same NS | 120 | **0** |

The complete serialized cluster object was compared, not only assessment fields. Values were stable across permutations:

- `ip` = `198.51.100.20` (canonical; not first encountered)
- `ips` = `["198.51.100.20", "203.0.113.10"]` (all relevant IPs retained)
- pivot TLS: `value=AA`, `values=["AA","CC"]`
- evidence: TLS `AA|CC`, IP both values, NS `ns.bridge.example`, ASN `AS1`
- `cores`, `bridges`, `cohesion`, `members`, `edges`, `data_source`, `relationship_level`, `confidence`, `core_confidence` stable
- evidence/edge/member/core/bridge ordering deterministic

The API/JSON cluster-equality test compares the entire exported cluster object and passes. The implementation preserves tied values rather than discarding them or implying one unique representative; the UI renders the full `IPs` list and `AA | CC` aggregate values.

The deterministic summary change does not affect strong-core selection, bridges, cohesion, member classification, or confidence.

---

## 5. ACC-4-002 — freshness boundary

### Result: PASS for cluster/campaign semantics

Independent production-path matrix (`build_campaign_clusters`):

| Condition | Result |
|---|---|
| Explicit `OFFLINE FIXTURE` | fixture cluster; edges `provenance=fixture` |
| Non-live/unknown source (`OTHER`) | no cluster |
| DNS status `timeout` | DNS indicators unavailable; a fresh TLS observation can still form a TLS-only 25-point relationship |
| Missing `observed_at` | no current edges/cluster |
| Empty `observed_at` | no current edges/cluster |
| Malformed timestamp | unknown; no current edges |
| Timezone-naive timestamp | unknown; no current edges |
| Future timestamp >5 minutes | unknown; no current edges |
| 8-day-old timestamp | stale; no current edges |
| 7-day-old timestamp | current; strong pair (48) |
| Fresh IP/NS/ASN | IP+NS+ASN 38 → connected/potential |
| Fresh IP/TLS | strong 48 |
| DNS unknown + TLS fresh | TLS-only 25 → potential, no core |
| DNS fresh + TLS unknown | IP/NS/ASN only (≤38), no TLS, no core |

The exact policy:

- `fixture`: `source == "OFFLINE FIXTURE"`.
- `unavailable`: non-live source, or live DNS with `dns_status != "resolved"`.
- `unknown_freshness`: missing/empty/malformed/timezone-naive timestamp, or >5 minutes in the future.
- `stale`: valid timestamp older than 7 days.
- `current`: valid UTC-aware timestamp within 7 days.

Pair eligibility is `current/current` → current edge or `fixture/fixture` → fixture edge; all other combinations produce no current edge. IP/AAAA, NS, and ASN use `observed_at`; TLS uses `tls_observed_at`. Unknown/stale evidence cannot enter strong-core union, bridges, cohesion, or campaign confidence. The underlying records and timestamps remain in finding facts and API/JSON; stale is distinguishable as an old ISO timestamp and unknown as `null`. No negative-evidence claim is made.

### Cross-component confidence check

`core.analysis.confidence._is_stale` still treats a missing timestamp as not stale. In the independent check, an unknown-freshness finding received finding-level confidence **40** with factors:

- `Direct DNS resolution confirmed (1 IP records)`
- `ASN ownership identified (AS1 - Org)`

The same finding has **no cluster edges** and cannot affect campaign confidence, member confidence, core confidence, or cohesion. `build_campaign_clusters` does not call `calculate_confidence`; cluster member/core confidence comes from edge weights, and cohesion comes from the bridge bottleneck. Therefore there is **no indirect path** from the finding-confidence mismatch into assessment-bearing cluster fields.

This is classified as an **acceptable documented finding-confidence limitation**, not a cluster/campaign blocker. If strict consistency across every assessment surface is required, the confidence scorer should treat missing freshness as missing/unknown in a separate approved change. The current task explicitly says not to require the confidence scorer to adopt the clusterer’s policy unless semantics demand it; the cluster semantics are correct, and the live resolver normally supplies timestamps.

---

## 6. ACC-4-003 — fixture/live provenance

### Result: PASS

- Fixture-only pairs/clusters remain available for offline demonstrations even with no timestamps; they are labelled `data_source="fixture"`, cores carry `source="fixture"`, edges/provenance and pivot provenance are `fixture`, and the UI prints `FIXTURE DATA` and `(FIXTURE)`.
- Live clusters print `LIVE DATA`, cores `source="live"`, and edge provenance `current`.
- Live/fixture pairs are not eligible for current edges; a mixed input separates into live and fixture clusters rather than creating a mixed strong core. The `MIXED DATA`/`source="mixed"` branch remains for any future mixed member set.
- The online resolver has no fixture fallback (`DynamicResolver(online=True)` sets `_fixture=None`).
- The aggregate/headline does not hide provenance: cluster data source, core source, edge provenance, evidence provenance, and pivot provenance are exposed. The headline `ip`/`ips` are deterministic; the cluster card labels the data source.

---

## 7. Previously accepted corrections — regression review

| Item | Status |
|---|---|
| 1. Confidence score/level/factors/missing delivered | PASS — API/JSON/CSV/UI; finding-confidence unknown caveat documented in §5 |
| 2. Per-finding vs aggregate business impact | PASS — dossier per-finding; aggregate remains in KPI; no aggregate dollars in dossier |
| 3. One authoritative scoring model | PASS — `analyze_candidate`/`assess_domain`/`calculate_risk` consistent |
| 4. DNS NXDOMAIN/NODATA vs timeout/failure | PASS — distinct states; timeout is not NXDOMAIN |
| 5. Threat intelligence integration/provenance | PASS — provider/time attribution; hit/no-hit/unavailable/stale distinct |
| 6. Synthetic timeline/drift/DNA/PreCrime | PASS — TLS observation vs validity; fixture timeline empty; PreCrime absent |
| 7. Fixture/live distinction | PASS — status/provenance/labels; mixed pairs isolated |
| 8. Campaign evidence/member confidence | PASS — strong-core/bridge/cohesion model; per-member confidence; no transitive promotion |
| 9. TLS observation vs validity timestamps | PASS — `tls_observed_at` separate from `not_before`/`not_after` |
| 10. Strong-core/bridge/cohesion mathematics | PASS — prior brute-force verification; current changes do not alter the model |
| 11. JSON `past_ips` structural preservation | PASS — dictionaries preserved; arrays preserved; API/JSON equal |
| 12. API/JSON/CSV/frontend consistency | PASS for assessment fields; documented LOW omissions: JSON timeline/status, CSV finding-level only, CSV no cluster membership |

No material regression was found from the ACC-4-002 freshness change. Existing fixture-only, mixed-isolation, permutation, strong-core, bridge, cohesion, scoring, API, and frontend tests pass.

---

## 8. Tests and results

| Run | Result |
|---|---|
| Stage 4 remediation + frontend dossier | **85 passed** (3.00 s) |
| Focused (Stage 4, frontend, analysis, engine, pipeline, API) | **153 passed** (11.99 s) |
| Full suite | **330 passed, 1 skipped, 8 subtests** (37.72 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (offline Uvicorn, two runs) | 262 findings; cluster text identical across both scans; FIXTURE DATA; classes/edges; no page/console errors |
| Headless component check | LIVE DATA/current edges; FIXTURE DATA/fixture core/edges; stale label + old timestamp + no current cluster; no page errors |

These match the reported baseline exactly (85 / 153 / 330 / 1 / 8). The single skip is the opt-in `tests/test_live_dns.py` (public DNS). No test was weakened, deleted, or skipped. The new tests exercise the production clusterer and real `run_scan_job`/API/JSON path, not only private helpers.

The component-only static harness logs one expected “#scan-btn not found” message because it mounts only the dossier/cluster components without the dashboard shell; the real dashboard run had no console or page errors.

---

## 9. Limitations classification

| Limitation | Classification |
|---|---|
| Seven-day freshness threshold not empirically calibrated for campaign correlation | **Empirical validation gap** — not a software defect |
| DNS observation timestamps flattened across A/AAAA/NS/ASN | **Acceptable documented limitation** (LOW); production DNS lookups occur within one cache window |
| ASN lacks its own observation timestamp; live resolver does not populate ASN fields | **Acceptable documented limitation** + **production-readiness gap** (LOW/MEDIUM); when supplied, ASN is gated by DNS `observed_at` |
| Live TLS fingerprints unavailable (`crt.sh` has no SHA-256); strong/core tier is reached with fixture/test TLS | **Production-readiness gap** (MEDIUM); under-claims, does not overstate common control |
| Live drift remains limited/inert because live facts do not populate `past_ips` | **Production-readiness gap** (MEDIUM) |
| JSON timeline/status omissions; CSV is finding-level and has no cluster membership | **Acceptable documented limitation** (LOW) |
| Campaign relationships remain circumstantial; “strong evidence” is not proof of ownership | **Acceptable documented limitation** (MEDIUM); caveat present |
| No independently labelled real-world detection-accuracy dataset | **Empirical validation gap** |
| No production deployment/security/operational validation | **Production-readiness gap** |
| Finding confidence treats missing timestamps as not stale; cluster fields do not | **Acceptable documented limitation** (MEDIUM) — explicit cross-component caveat; no cluster/campaign impact |
| ACC-4-002 code/tests are unstaged; commit `804c4f1` does not contain them | **Release/process gap** — reviewed working tree is functionally acceptable; commit required to make it the repository state |

No item in the cluster/campaign acceptance scope is classified as an **acceptance-blocking defect**.

---

## 10. Blocking defects

**None found in the reviewed cluster/campaign corrections.**

If the acceptance bar requires consistency between finding-level confidence and the clusterer's unknown-freshness policy, the confidence caveat in §5 is the single remaining semantic gap; it is non-cluster and was explicitly left out of the narrow ACC-4-002 scope. If acceptance requires the repository commit (not only the working tree), the unstaged ACC-4-002 changes must be committed first; that is a release step, not a review finding.

---

## 11. Final verdict

**PASS WITH LIMITATIONS**

The central acceptance question can be answered **yes for the cluster/campaign semantics**:

- Current, stale, unknown, unavailable, and fixture evidence are consistently distinguished in the production clustering path.
- Deterministic cluster summaries retain all tied evidence and are permutation-invariant.
- Campaign relationships expose pairwise evidence, strong cores, weak bridges, cohesion, member confidence, and per-core/per-edge provenance without promoting weak members or overstating common control.
- API, JSON, CSV, and frontend are consistent for assessment-bearing fields, with documented LOW export omissions.
- All 330 tests, the frontend suite, `node --check`, and the headless dashboard pass.

The remaining items are documented limitations or empirical/production gaps; none is a material acceptance defect in the corrected Stage 4 cluster/campaign scope. The finding-level confidence caveat and the uncommitted ACC-4-002 working-tree state should be recorded as follow-ups before production use.

**Stage 4 is not declared production-ready and no real-world detection-accuracy claim is made.** No code, tests, reports, Git history, staging, remotes, or `.env` were modified.
