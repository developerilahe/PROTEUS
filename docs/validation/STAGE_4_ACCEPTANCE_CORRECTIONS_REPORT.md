# Stage 4 Acceptance Corrections Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Scope:** REVIEW-4-020 (weak bridge between strong campaign cores) and REVIEW-4-021 (JSON `past_ips` serialization)
**Mode:** implementation remediation. No commit or push. No previous report modified.
**Status:** corrections complete; **Stage 4 remains NOT READY pending independent verification**.

---

## 1. Repository preflight

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | 16 modified tracked files + 9 untracked (7 Stage 4 reports, 2 Stage 4 test files); no unrelated changes |
| Code changed after the targeted final review | Yes — this task: `core/intel.py`, `core/schemas.py`, `core/exporters.py`, `app.py`, `static/app.js`, plus the Stage 4 tests |
| Original audit | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Prior remediation report | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` (unchanged) |
| Final remediation report | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` (unchanged) |
| Final independent review | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` (unchanged) |
| Targeted remediation report | `683E6E08198F84A3A126081606C8BC296B625F8EA5C7699F355F2BAFD06119FD` (unchanged) |
| Targeted final independent review | `AC83E8BCFB706350CB35154AF9A1FB6357D94417FBB0C27C66DFBEFE59985210` (unchanged) |
| Stage 3 closure / follow-up | present, untouched |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

---

## 2. REVIEW-4-020 — weak bridge between strong cores

### Root cause

The previous model grouped a connected component into one cluster, classified each member by its **best pairwise link**, and used `confidence = min(member confidence)`. With A–B and C–D strong and B–C weak private-NS (15) + ASN (3), every member had a strong partner, so all four were `core` and the whole component was labelled `strong_evidence_of_common_control` at 48%. The weak **inter-core** link was visible only in the flat `edges` list; the cluster headline did not distinguish the two cores from the bridge.

### Chosen model

The cluster model now distinguishes four concepts:

1. **Pairwise edge strength** — one edge per indicator type per pair: IP 20 (5 for shared CDN/hosting), TLS 25, private NS 15, public NS 8, ASN 3. Every edge remains in `cluster["edges"]`.
2. **Strong cores** — connected components of **strong** pairwise relationships only. A pair is strong when total ≥ 40, at least two indicator types, and non-weak evidence. A core has at least two members.
3. **Inter-core bridges** — the minimal tree connecting the strong cores, obtained from the component's maximum spanning tree after pruning non-core leaves. Edges wholly inside one core are not bridges. `bridges` lists the connection path; all other pairwise edges remain in `edges`.
4. **Cross-core cohesion** — the bottleneck (weakest) edge on the core-connecting tree. `cohesion.confidence` / `cohesion.level` are the bridge-derived values, and `cohesion.method` records the rule.

### Cluster fields

- `cores`: `[{id, members, confidence, level}]`, where each core's confidence is bounded by its weakest core member.
- `bridges`: `[{from, to, from_core, to_core, edges, strength, independent_indicators, confidence, level}]`.
- `cohesion`: `{confidence, level, method, core_count, bridge_count, bottleneck_strength}` or `null`.
- `confidence`:
  - **multi-core** — cross-core cohesion (the bottleneck), not a core's confidence and not a peripheral member's confidence;
  - **single core** — the weakest member confidence (existing behavior);
  - **no core** — the weakest member confidence (existing behavior).
- `core_confidence`:
  - **multi-core** — the strongest core's confidence;
  - **single core** — the core's confidence (bounded by its weakest core member);
  - **no core** — `null`.
- `relationship_level`:
  - multiple cores with a weak bottleneck → `strong_cores_with_weak_links`
  - multiple cores with a moderate bottleneck → `strong_cores_with_moderate_links`
  - one strong core with every member in it → `strong_evidence_of_common_control`
  - one strong core plus weaker members → `strong_core_with_peripheral_members`
  - no core → existing `potential_operational_relationship` / `infrastructure_cooccurrence`

Member classification is unchanged: `core`, `connected`, `peripheral`, with each member's own `membership_confidence`, `membership_strength`, `connected_to`, and `membership_evidence`.

The model does **not** lower single-core confidence or alter pair weights. It only prevents a weak bridge from being absorbed into a strong whole-cluster label.

---

## 3. REVIEW-4-020 — before/after behavior

Mandatory graph cases (independently executed; all deterministic):

| Case | Before | After |
|---|---|---|
| **A. Two strong pairs + one weak bridge** (A–B and C–D strong; B–C private NS 15 + ASN 3) | one cluster, `strong_evidence_of_common_control`, 48%, all four `CORE 48%` | one composite cluster, `strong_cores_with_weak_links`, **cross-core 21%**, `core_confidence 48`, `cores=2`, bridge B–C strength 18 (weak), `cohesion` 21 weak. All four remain `CORE` because each genuinely has a strong partner; the distinction is the separate bridge/cohesion. |
| **B. Two strong pairs, no bridge** | two clusters, each strong 48% | two clusters, each `strong_evidence_of_common_control`, one core, no bridges/cohesion |
| **C. One strong pair + one weak peripheral member** | `strong_core_with_peripheral_members`, 21%, core 48 | unchanged; `cores=1`, no bridges, no cohesion |
| **D. Chain strong → weak → weak** | `strong_core_with_peripheral_members`, 21%; D peripheral | unchanged; D stays `peripheral 21%`; `cores=1`, no bridges/cohesion |
| **E. Weak bridge from correlated indicators** (shared IP + the ASN implied by it; repeated records) | old model: all core, strong 48% | `strong_cores_with_moderate_links`, **cross-core 25%**, core 48; bridge strength 23 (moderate), indicators `ip`+`asn`; repeated records do not create extra IP edges |
| **F. Strong pair with genuinely independent cross-core indicators** (TLS + IP + private NS + ASN = 63) | one strong cluster, 48%, `core_confidence` 61 (max member) | one strong core of four, `strong_evidence_of_common_control`, 48%, `core_confidence` 48 (core bounded by its weakest member); no bridges/cohesion |

Additional graph checks:

- **Indirect bridge** through peripheral E/F: two cores, bridge path B–E, E–F, F–C; `strong_cores_with_weak_links`, cohesion 21 weak. `from_core`/`to_core` are `null` on the peripheral-only legs and the UI labels them `Bridge path`.
- **Three cores chained by weak bridges**: `cores=3`, two core-connecting edges, cohesion 21 weak, `core_confidence` 61 (strongest core).
- **Moderate bridge** (shared non-CDN IP only): `strong_cores_with_moderate_links`, cohesion 25, core 48.
- **No bridge but shared ASN**: no union; separate clusters.
- **Shared CDN only**: no cluster.

API and JSON export reproduce the same distinction (verified with a fake resolver and the real `run_scan_job`): level `strong_cores_with_weak_links`, `confidence=21`, `core_confidence=48`, two cores, one bridge (18 weak), cohesion 21 weak. The JSON export's `clusters` array equals the API cluster for `cores`, `bridges`, and `cohesion`.

---

## 4. UI behavior

Bridge cluster rendered from the current `static/app.js`:

```
Strongest core: 48%
21%
cross-core coherence
STRONG_CORES_WITH_WEAK_LINKS · 4 DOMAINS · 0 THREATS
a.example · via b.example     CORE 48%
b.example · via a.example     CORE 48%
c.example · via d.example     CORE 48%
d.example · via c.example     CORE 48%
Cores: Core 1 [a.example, b.example] 48% · Core 2 [c.example, d.example] 48%
Bridge 1: Core 1 ↔ Core 2 · b.example → c.example · nameserver=ns.bridge.example (+15) + asn=AS1 (+3) = 18 (weak)
Aggregate indicators: ...
Edge: ...
```

A moderate bridge renders `STRONG_CORES_WITH_MODERATE_LINKS`, `25% cross-core coherence`, and `= 23 (moderate)`. The single-core weak-member case still shows `weakest member`, `Core confidence: 48%`, `PERIPHERAL 21%`, and the existing edge list. The aggregate indicator line is relabelled **Aggregate indicators** for multi-core clusters so it is not mistaken for a single shared set.

The IP matrix remains a simple infrastructure table and does not repeat the cluster-level claim.

---

## 5. REVIEW-4-021 — JSON `past_ips` serialization

### Root cause

`core/exporters.py::_facts_dict` used `[list(p) for p in facts.past_ips]`. That works for core `DnsFacts` tuples but iterates the **keys** of the `dict` records in `DnsFactsSchema` (the shape passed by `/api/export/json`):

- API: `[{"ip":"45.144.248.249","seen":"2026-11-19…"}]`
- Old JSON: `[["ip","seen"]]`

### Fix

`_past_ip_record()` preserves the input shape:

```python
def _past_ip_record(value):
    if isinstance(value, Mapping):
        return dict(value)          # dictionaries stay dictionaries
    if isinstance(value, (list, tuple)):
        return list(value)          # legacy arrays stay arrays
    return value
```

`_facts_dict` now uses `[_past_ip_record(value) for value in (facts.past_ips or [])]`.

### Before/after

| Input shape | Before | After |
|---|---|---|
| `DnsFactsSchema.past_ips = [{"ip":"45.144.248.249","seen":"2026-11-19…"}]` | `[["ip","seen"]]` | `[{"ip":"45.144.248.249","seen":"2026-11-19…"}]` |
| Multiple records with extra scalar field `source` | keys only | all fields preserved |
| Nested dict inside a record | corrupted | preserved by the `dict()` copy |
| Legacy `DnsFacts` tuple pairs | `[["ip","seen"]]` (arrays) | `[["ip","seen"]]` (arrays preserved) |
| Empty tuple/list | `[]` | `[]` |
| `None` record | error/mis-shape | `None` |
| Missing `past_ips` | `[]` | `[]` |

The API and JSON export now match for the same finding. Verified with two historical records through the real scan and `/api/export/json`: both return the same list of dictionaries. The legacy core-Finding array shape is intentionally preserved; only the dictionary-key corruption is fixed. No other export field behavior was changed.

---

## 6. API / export / UI consistency

- **API (`/api/scan/{id}/results`)**: clusters now include `cores`, `bridges`, `cohesion`, `core_confidence`, and the new relationship levels; members retain per-member confidence/evidence.
- **JSON export (`/api/export/json`)**: now includes a top-level `clusters` array with the same `cores`, `bridges`, and `cohesion`. Finding facts preserve `past_ips` dictionaries exactly as the API does. Timeline/status/drift/osint remain API/UI-only (documented LOW limitation).
- **CSV**: unchanged finding-level export; it does not carry cluster membership, so no cluster distinction is lost or misrepresented. `dns_status`, `observed_at`, `tls_observed_at`, confidence, impact, and signal provenance remain present.
- **UI**: cluster cards show cross-core coherence, strongest core, cores, bridges, every per-pair edge, and per-member classifications. Per-finding impact, confidence factors/missing, timeline observation times, fixture badges, and aggregate separation remain intact.
- **Schema**: `ClusterSchema` adds `cores`, `bridges`, and `cohesion`; existing consumers receive empty lists/`None` for single-core/no-core clusters.

---

## 7. Tests and results

| Run | Result |
|---|---|
| Stage 4 remediation + frontend dossier | **68 passed** (2.90 s) |
| Focused (Stage 4, frontend, analysis, engine, pipeline, API) | **136 passed** (9.59 s) |
| Full suite | **313 passed, 1 skipped, 8 subtests** (36.19 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (Uvicorn, current code) | 262 findings; FIXTURE badge; impact MODERATE/LOW; no N/A; no aggregate dollars in dossier; empty genuine timeline; FIXTURE DATA clusters with classes/edges; no PRECRIME; no page errors |

New regression coverage:

- REVIEW-4-020: weak bridge (A), no bridge (B), weak peripheral (existing + cores assertions), chain (D), correlated/moderate bridge (E), strong cross-core merge (F), API + JSON bridge reproduction, determinism.
- REVIEW-4-021: two-record dictionary preservation, extra scalar fields, nested dictionary helper, empty/missing/`None`, legacy array preservation, API-vs-JSON equality through the real endpoint.
- Frontend: multi-core card shows `STRONG_CORES_WITH_WEAK_LINKS`, `cross-core coherence`, `Strongest core`, `Cores`, `Bridge 1`, four `CORE 48%`, `Aggregate indicators`, and `Edge:`; moderate variant shows `STRONG_CORES_WITH_MODERATE_LINKS`, `25%`, and `= 23 (moderate)`.
- The existing single-core weak-member UI assertions still pass unchanged.

The only full-suite skip is the opt-in `tests/test_live_dns.py` (public DNS). The headless run logged four `ERR_NAME_NOT_RESOLVED` failures for `fonts.gstatic.com` (external Google Fonts); these are environment font-fetch failures, not application or page errors. No test was weakened, deleted, or skipped.

---

## 8. Remaining limitations

| Limitation | Severity |
|---|---|
| Cluster coherence is a heuristic maximum-spanning-tree bottleneck over strong cores. It is defensible but not proof of ownership; `bridges` is the core-connecting tree path, while other inter-core edges remain in `edges`. | MEDIUM — documented model |
| `confidence` is cross-core for multi-core clusters, weakest-member for single-core clusters, and member-specific values remain in `members`; consumers must read `cores`/`cohesion` for the full picture. | LOW — documented semantics |
| Live `tls_fingerprint` remains unavailable (crt.sh provides no hash), so the `core`/`strong` tier is reached only with fixture/test TLS fingerprints; live-only pairs top out at `connected`. | MEDIUM — pre-existing, under-claims |
| Live drift is inert because live facts do not populate `past_ips`. | MEDIUM — pre-existing |
| DNS/MX share one `observed_at`; per-record collection times are flattened. | LOW/MEDIUM — pre-existing |
| JSON export still omits the timeline/status/drift/osint arrays; findings and facts carry the underlying timestamps/evidence. | LOW — documented |
| CSV is finding-level and does not carry cluster membership; the JSON export now does. | LOW — documented |
| No real-world or live-provider validation; the review used controlled doubles and fixtures. | Limitation, not a defect |

---

## 9. Files changed in this task

- `core/intel.py` — pair metrics, strong-core detection, maximum-spanning-tree core connectivity, core subtree, multi-core cluster fields and labels.
- `core/schemas.py` — `ClusterSchema.cores`, `bridges`, `cohesion`.
- `core/exporters.py` — `past_ips` shape preservation; optional cluster array in JSON export.
- `app.py` — JSON export passes clusters.
- `static/app.js` — multi-core labels, cores, bridges, cohesion, strongest-core/cross-core display.
- `tests/test_stage4_remediation.py` — graph cases A–F, API/JSON bridge, past-IP serialization regressions.
- `tests/test_frontend_dossier.py` — multi-core and moderate-bridge UI rendering.

No previous report was modified.

---

## 10. Status

Both corrections are implemented at the data-model, API, JSON export, and UI levels:

- A weak bridge between two strong cores no longer produces a `strong_evidence_of_common_control` cluster at the cores' confidence; the cluster exposes separate cores, the weak/moderate bridge, and a cross-core cohesion value.
- JSON `past_ips` dictionary records are preserved, match the API, and legacy arrays remain arrays.

**Stage 4 is not accepted by this report.** It remains **AWAITING INDEPENDENT REVIEW**. No commit or push was performed; no previous report was changed; no real-world accuracy or production-readiness claim is made.
