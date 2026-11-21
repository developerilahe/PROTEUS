# PROTEUS — Stage 4 Acceptance Corrections Final Independent Review

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Reviewed target:** `docs/validation/STAGE_4_ACCEPTANCE_CORRECTIONS_REPORT.md` (SHA-256 `620C4843…A6BBB0`)
**Mode:** review only. No production code, tests, commits, pushes, or previous reports were modified. One review document was created.

---

## 1. Executive verdict

**PASS WITH LIMITATIONS**

The two acceptance corrections are implemented correctly at the core level:

- **REVIEW-4-020 (strong cores vs weak bridges): PASS.** The model now computes strong cores first, then inter-core bridges, then cross-core cohesion. The weak-private-NS bridge between two strong pairs produces `strong_cores_with_weak_links`, cross-core 21%, core 48%, two cores, and bridge strength 18 — not a 48% strong-control cluster. I independently verified the maximum-spanning-tree total optimality and the bottleneck optimality against exhaustive brute-force search over 500 random strong-core graphs.
- **REVIEW-4-021 (JSON `past_ips`): PASS.** Dictionary records remain dictionaries, match the API, and legacy arrays remain arrays. Empty/null/missing/nested cases behave correctly.

No HIGH defect remains. Four residual limitations were found; the principal one is **MEDIUM**: for multi-core clusters, the summary fields `ip`, `pivot`, and the aggregate `evidence` are **input-order dependent** (the cores, bridges, cohesion, confidence, members, and edges are stable). The cluster headline IP and "Aggregate indicators" line can change with finding order, which fails strict permutation determinism. Two further MEDIUM/LOW evidence-gating gaps exist: stale live facts are not freshness-gated by the clusterer, and a mixed fixture/live component labels the whole cluster `mixed` without per-core provenance. These do not reintroduce the original weak-bridge or serialization defects, but they should be fixed before production use.

Stage 4 meets the core assessment criteria with these documented limitations. If the acceptance bar requires every cluster output field to be permutation-invariant and every cluster edge to be freshness-gated independently of the live resolver, ACC-4-001/002 remain blocking.

No real-world detection-accuracy or production-readiness claim is made.

---

## 2. Repository integrity

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | 16 modified tracked files + 9 untracked (8 Stage 4 reports plus this review, 2 Stage 4 test files); no unrelated changes |
| Production code changed after the corrections report | **No** — `core/intel.py` 10:01, `core/exporters.py` 10:00, `app.py` 09:57, `static/app.js` 09:57; report 10:06 |
| Original audit | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Prior remediation report | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` (unchanged) |
| Final remediation report | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` (unchanged) |
| Final independent review | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` (unchanged) |
| Targeted remediation report | `683E6E08198F84A3A126081606C8BC296B625F8EA5C7699F355F2BAFD06119FD` (unchanged) |
| Targeted final independent review | `AC83E8BCFB706350CB35154AF9A1FB6357D94417FBB0C27C66DFBEFE59985210` (unchanged) |
| Acceptance corrections report | `620C48434C4E579A314EC8E4693A77886BA30D4AF0133EDA6BB9AAE719A6BBB0` (unchanged by this review) |
| Stage 3 closure / follow-up | present, untouched |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

---

## 3. Files and code paths inspected

- **Cluster model:** `core/intel.py` (`_pair_edges`, `_pair_metrics`, `_max_spanning_tree`, `_core_subtree`, `build_campaign_clusters`), `core/schemas.py` (`ClusterSchema`), `app.py` (`run_scan_job`, final-cluster rebuild, JSON export endpoint), `static/app.js` (`renderClusters`, `renderIPMatrix`).
- **Serialization:** `core/exporters.py` (`_facts_dict`, `_past_ip_record`, `_cluster_dict`, `export_json`, CSV columns).
- **Evidence/confidence/scoring/impact:** `core/resolver.py`, `core/analysis/confidence.py`, `core/analysis/risk.py`, `core/analysis/impact.py`, `core/scoring.py`, `app.py` (`_threat_intel_from_enrichment`, `_to_finding_schema`).
- **Tests:** `tests/test_stage4_remediation.py`, `tests/test_frontend_dossier.py`, `tests/test_enrichment_cache.py`, `tests/test_enrichment_collectors.py`, `tests/test_enrichment_sources.py`, `tests/test_enrichment_models.py`, `tests/test_api.py`, `tests/test_analysis.py`, `tests/test_engine.py`, `tests/test_inspection_pipeline.py`.

---

## 4. Methodology

- Direct code inspection of the cluster and serialization paths.
- Independent execution of the mandatory A–F graph cases and additional indirect/three-core/moderate-bridge cases.
- Exhaustive brute-force verification of the maximum spanning tree and cross-core bottleneck on 500 random graphs with guaranteed strong cores (internal edge 48; cross edges 7–39; 2–3 cores; peripherals; extra edges).
- Permutation testing (24 bridge permutations, 120 tie-prone permutations) comparing the full cluster JSON and the assessment-bearing fields separately.
- API/JSON/CSV execution with controlled resolvers, including `past_ips` and cluster export.
- Playwright rendering of the multi-core cluster and all DNS badge states; a real Uvicorn dashboard scan.
- Independent full-suite, focused-suite, and `node --check` execution.
- No success was inferred from the corrections report.

---

## 5. REVIEW-4-020 — strong cores, bridges, and cohesion

### 5.1 Model verification

The implementation now genuinely separates four concepts:

1. **Pairwise edges** — `_pair_edges` emits at most one edge per indicator type (IP 20, or 5 for shared CDN/hosting; TLS 25; private NS 15; public NS 8; ASN 3). Multiple A/NS records do not create extra edges.
2. **Strong cores** — union-find over pairs whose `_pair_metrics` level is `strong` (total ≥ 40, at least two indicator types, non-weak evidence). Cores are sorted graph-derived groups, not ownership claims.
3. **Inter-core bridges** — the minimal subtree connecting the cores in the component's maximum spanning tree, after pruning non-core leaves; edges wholly inside one core are excluded from `bridges`.
4. **Cross-core cohesion** — the weakest inter-core edge on that connecting subtree, exposed as `cohesion.{confidence,level,bottleneck_strength}`.

Cluster-level fields:

- multi-core: `confidence` is cross-core cohesion, `core_confidence` is the strongest core, `relationship_level` is `strong_cores_with_weak_links` / `strong_cores_with_moderate_links`.
- single core: `confidence` is the weakest member, `core_confidence` is the core's confidence, level `strong_evidence_of_common_control` (all members) or `strong_core_with_peripheral_members`.
- no core: existing moderate/weak semantics.

Member classification and `membership_confidence` are unchanged. `edges` retains every pairwise edge; `bridges` is the selected connecting path.

### 5.2 Mathematical verification

**Maximum spanning tree.** The implementation is Kruskal over `(-total, -independent, pair)` with deterministic union-find. On 500 random strong-core graphs, the selected tree's total weight always equalled the brute-force maximum spanning tree total.

**Cohesion.** On the same 500 graphs, the implementation's inter-core bottleneck always equalled the brute-force maximum-bottleneck Steiner tree value over the core terminals. This is the expected MST threshold-connectivity property: edges above a threshold form a maximum spanning forest of that threshold subgraph, so the core-connecting subtree preserves the best bottleneck. Cohesion is the bottleneck of the **best available** connecting structure, not merely the first weak edge.

The brute-force check included 2- and 3-core cases, peripheral nodes on the path, extra inter-core edges, and ties; zero failures.

### 5.3 Mandatory graph cases

| Case | Result |
|---|---|
| **A. Two strong pairs + weak bridge** (B–C private NS 15 + ASN 3) | one composite cluster; `strong_cores_with_weak_links`; cross-core **21%**; core 48; 2 cores; bridge 18 weak; cohesion 21 weak; all four members `core 48%` (each genuinely has a strong partner) |
| **B. Two strong pairs, no bridge** | two separate `strong_evidence_of_common_control` clusters, each one core, no bridges/cohesion |
| **C. Strong pair + weak peripheral** | `strong_core_with_peripheral_members`; 21%; core 48; one core; no bridges |
| **D. Strong → weak → weak chain** | `strong_core_with_peripheral_members`; D stays peripheral 21%; one core; no bridges |
| **E. Correlated bridge (IP + implied ASN; repeated records)** | `strong_cores_with_moderate_links`; cross-core 25%; bridge 23 moderate; indicators `ip`+`asn`; repeated records do not add edges |
| **F. Genuinely strong cross-core indicators** | one strong core of four; `strong_evidence_of_common_control`; 48%; no bridges/cohesion |

Additional checks: indirect bridge through peripheral E/F (bridge path, cohesion 21 weak); three cores chained by weak bridges (3 cores, cohesion 21 weak, strongest core 61); moderate IP-only bridge (`strong_cores_with_moderate_links`, 25%); shared CDN only (no cluster); missing/unavailable facts (no cluster); NS-only pair (peripheral 13%, `infrastructure_cooccurrence`).

### 5.4 Determinism and tie-breaking

**Assessment-bearing fields are stable.** Across all 24 permutations of the bridge graph and 120 permutations of a tie-prone graph, the following fields were byte-identical: `relationship_level`, `confidence`, `core_confidence`, `cohesion`, `cores`, `bridges`, `data_source`, `members`, and `edges`.

**Summary fields are not stable (ACC-4-001, MEDIUM).** The same permutations changed:

- `ip` (cluster headline; e.g. `203.0.113.10` vs `198.51.100.20`),
- `pivot.value` (the TLS certificate value from one core),
- the aggregate `evidence` values (one core's TLS/IP instead of the other's).

Cause: `indicator_best` keeps the first edge per indicator type encountered in `edges_by_pair` (input-order dependent), and the headline `ip` falls back to `sample["a"][0]` where `sample = members[0]` in component order. The UI then renders `203.0.113.10` / `tls_certificate=AA` or `198.51.100.20` / `tls_certificate=CC` and labels the line "Aggregate indicators", even though it is one core's evidence, not an aggregate of both cores.

This is a real determinism/display defect. The core cohesion, level, cores, bridges, and member classifications are unaffected. A canonical tie-break by pair/value and a deterministic representative (or per-core evidence for multi-core clusters) would close it.

### 5.5 Strong-edge gating

- **Missing / failed / unavailable:** no records → no edges → no cluster. Verified.
- **Repeated observations:** one edge per indicator type; multiple A records do not create independent IP edges. Verified.
- **Correlated indicators:** IP + its ASN is 23 (moderate), not strong; repeated records do not increase it. TLS + IP (45) and TLS + private NS (40) meet the documented strong rule and are treated as independent indicator types. This is a defensible model choice, not a defect.
- **Stale live facts (ACC-4-002, MEDIUM):** the clusterer does not check `observed_at` age. A live-sourced pair with 2020 observation times and current records still forms a strong core at 48%. The live scan path collects fresh facts and the enrichment cache TTL is 300 s, so this is not reachable through normal scan execution, but the clusterer itself is not freshness-gated. Defense-in-depth gap.
- **Fixture-only evidence (ACC-4-003, LOW/MEDIUM):** a mixed live/fixture component can contain a fixture-only strong core. The cluster is labelled `data_source="mixed"` and the UI prints `MIXED DATA`, but the `cores` objects do not carry per-core source; a reader cannot tell which core is fixture. The live resolver has no fixture fallback, so mixed input is test/manual only.
- **Connected-component construction:** deterministic; strong groups sorted, core IDs sorted, bridges sorted.

### 5.6 Meaning and caveat

`strong_evidence_of_common_control` is explicitly evidence of a relationship, not proof of ownership. The cluster caveat says co-location on shared hosting/CDN does not prove common ownership and a confirmed campaign requires independent supporting evidence. The docstring says confirmed campaign membership is never inferred. This is accurate for a graph-derived relationship group.

---

## 6. REVIEW-4-021 — JSON `past_ips`

### Result: PASS

`_past_ip_record` preserves shape:

- Mapping → dictionary copy (keys, scalar fields, nested structures preserved).
- List/tuple → list (legacy arrays remain arrays).
- `None` → `None`; empty/missing → `[]`.

Verified:

- API: `[{"ip":"45.144.248.249","seen":"2026-11-19T06:11:24.710277+00:00"}]`
- JSON export: identical.
- Two historical records, extra scalar field `source`, nested `meta` dictionary, empty, missing, and null cases.
- The endpoint `/api/export/json` now also includes a top-level `clusters` array; `cores`, `bridges`, and `cohesion` match the API exactly.

No unrelated export behavior was changed; CSV remains finding-level.

---

## 7. Seven original HIGH defects — current status

| Defect | Status | Evidence |
|---|---|---|
| **H-001** confidence delivery/semantics | **PASS** | API/JSON/CSV/UI carry score/level/factors/missing; fixture/failed/stale earn no live credit; one-provider wording; risk/confidence divergence (62 vs 40/LOW). |
| **H-002** per-finding impact | **PASS** | Dossier renders per-finding impact; headless MODERATE/LOW; no N/A; no aggregate dollars in dossier; aggregate remains in KPI. |
| **H-003** campaign correlation | **PASS with MEDIUM limitations** | CDN-only no cluster; weak member peripheral; weak bridge now composite `strong_cores_with_weak_links`; MST/cohesion mathematically verified; summary-field determinism and stale/mixed gating gaps remain (ACC-4-001/002/003). |
| **H-004** one scoring engine | **PASS** | `analyze_candidate`, `assess_domain`, and `calculate_risk` produced identical scores/signals for identical facts; inspection/threat-intel additive. |
| **H-005** DNS semantics | **PASS (LOW timestamp-flattening limitation)** | resolved/nxdomain/nodata/timeout/servfail/refused/lookup_failed/source_unavailable/not_collected/fixture distinct; API/JSON/CSV expose `dns_status`; badge matrix all correct. A/MX share one `observed_at` (documented). |
| **H-006** threat intelligence | **PASS (controlled path)** | hit/no-hit/unavailable/stale distinct; provider + timestamp in evidence; no fixture fallback online. Live credentials not exercised. |
| **H-007** synthetic history | **PASS** | TLS observation time separate from validity; fixture timeline empty; PreCrime absent; drift requires genuine history; DNA labelled heuristic. |

---

## 8. API / export / UI consistency

- **API:** clusters include `cores`, `bridges`, `cohesion`, `core_confidence`, new levels; members retain per-member confidence/evidence.
- **JSON export:** includes clusters matching the API; `past_ips` matches the API; legacy arrays preserved.
- **CSV:** finding-level; no cluster membership, so no cluster claim is misrepresented; DNS/observed/tls/confidence/impact/signal provenance present.
- **UI:** multi-core card shows `21% cross-core coherence`, `Strongest core: 48%`, `Cores: Core 1 […] · Core 2 […]`, `Bridge 1: … = 18 (weak)`, `CORE 48%` per member, `Aggregate indicators`, and every edge. The moderate variant shows `STRONG_CORES_WITH_MODERATE_LINKS`, 25%, and `= 23 (moderate)`. The single-core weak-member card still shows `weakest member` / `Core confidence: 48%`.
- **Consistency gap:** the summary `ip`/`pivot`/`evidence` values are order-dependent and the "Aggregate indicators" line shows one core's values (ACC-4-001). The cores/bridges/edges let a reader recover the full picture.

---

## 9. Tests executed

| Command | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py -q` | **68 passed** (2.82 s) |
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **136 passed** (9.53 s) |
| `pytest tests/ -q` | **313 passed, 1 skipped, 8 subtests** (36.65 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (Uvicorn, current code) | 262 findings; FIXTURE badge; impact MODERATE/LOW; no N/A; no aggregate dollars in dossier; empty genuine timeline; FIXTURE DATA clusters with classes/edges; no PRECRIME; no page errors |

Test integrity:

- New tests exercise behavior (timeline observation times, membership, cores/bridges/cohesion, badge text, API/JSON equality), not just mocks.
- **Gap:** the determinism test calls `build_campaign_clusters` twice with the **same input order**; it does not permute findings. My permutation test found the summary-field mismatch. No stale-cluster or mixed-provenance test exists.
- The cluster strong-pair tests use synthetic `LIVE PUBLIC` facts with TLS fingerprints that the live resolver does not produce; they exercise the algorithm, not live data.
- `test_analysis.py` marks synthetic facts `LIVE PUBLIC`; test-only doubles, no product contamination found.
- No test was weakened, deleted, or skipped. The only skip is the opt-in live-DNS test.

---

## 10. Remaining defects and limitations

| ID | Severity | Finding | Action |
|---|---|---|---|
| **ACC-4-001** | **MEDIUM** | Multi-core cluster `ip`, `pivot.value`, and aggregate `evidence` are input-order dependent (12/24 bridge permutations, 60/120 tie permutations changed; assessment-bearing fields stable). The "Aggregate indicators" line mixes one core's evidence. | Canonical tie-break by pair/value; deterministic representative; per-core evidence for multi-core. |
| **ACC-4-002** | **MEDIUM** | Stale live facts can form a strong core; the clusterer does not check `observed_at` age. The live scan path collects fresh facts, so not reachable normally. | Add a freshness gate or explicitly document the resolver guarantee. |
| **ACC-4-003** | **LOW/MEDIUM** | A mixed fixture/live component can contain a fixture-only strong core; the cluster is labelled `mixed`, but per-core source is not exposed. | Add per-core source or exclude fixture facts from live cores. |
| **ACC-4-004** | **LOW** | `bridges` is the selected MST core-connecting path, not the complete set of inter-core edges; all pairwise edges are in `edges`. | Document/label; optionally expose all inter-core edges. |
| **ACC-4-005** | **LOW** | If multiple bottleneck edges tie on total but differ in independence, `cohesion.confidence` can reflect the lower-independence edge; `bottleneck_strength` is correct. | Derive cohesion confidence from the best bottleneck edge or document. |
| **ACC-4-006** | **LOW** | Test gaps: no permutation determinism, stale-cluster, or mixed-provenance tests. | Add regression tests. |

No HIGH defect remains. The original weak-bridge defect is fixed at the core; the MST/cohesion claim is mathematically correct; `past_ips` is fixed.

---

## 11. Implementation validation vs real-world validation

- **Implementation validation:** complete for the corrected behavior — 313 tests, 136 focused, `node --check`, headless dashboard, mandatory graph cases, 500-case brute-force MST/bottleneck verification, permutation tests, and API/JSON equality.
- **Real-world validation:** **not performed.** Live DNS, crt.sh, reputation providers, and browser inspection credentials were not exercised. The strong/core tier still depends on TLS fingerprints that the live resolver does not supply; live drift remains inert; DNS/MX timestamps are flattened. No detection-accuracy or production-readiness claim is made.

---

## 12. Final verdict

**PASS WITH LIMITATIONS**

The two acceptance corrections are resolved at the data-model, API, JSON export, and UI levels:

- A weak bridge between two strong cores no longer produces a strong-control cluster at the cores' confidence. The implementation correctly identifies cores first, computes a maximum spanning tree, derives the core-connecting subtree, and reports its bottleneck as cross-core cohesion. Brute-force verification over 500 random strong-core graphs found no MST-total or cohesion-bottleneck mismatch.
- JSON `past_ips` dictionaries are preserved and match the API; legacy arrays remain arrays.

The remaining MEDIUM issues (permutation-dependent summary fields, stale-evidence gating, mixed per-core provenance) are documented and do not reintroduce the original defects or change the core cohesion/level for a given finding set. They should be scheduled before production use. If the acceptance bar requires every cluster output field to be permutation-invariant or the clusterer to reject stale/fixture evidence independently of the live resolver, ACC-4-001/002 remain blocking.

Stage 4 is not declared accepted by this review; it remains **awaiting the project's acceptance decision**. No commit or push was performed, all previous reports are byte-identical, and no real-world accuracy or production-readiness claim is made.
