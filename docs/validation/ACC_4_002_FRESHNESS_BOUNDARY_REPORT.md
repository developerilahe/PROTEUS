# ACC-4-002 Freshness Boundary Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3`
**Remote divergence:** `0` ahead / `0` behind `origin/main` before this task
**Working tree:** 2 modified tracked files (`core/intel.py`, `tests/test_stage4_remediation.py`) plus this new untracked report; nothing staged, committed, amended, or pushed
**Status:** targeted remediation complete; **Stage 4 remains NOT READY pending independent acceptance review**.

---

## 1. Root cause

ACC-4-002 found that timestamp-less live observations could contribute to current relationship strength.

The previous `_evidence_class` used:

```python
return "stale" if _is_stale(record.get("observed_at"), 7) else "current"
```

`core.analysis.confidence._is_stale(None)` returns `False`, so a live observation with **no `observed_at`** was classified `current`. The same applied to TLS when `tls_observed_at` was missing. Because `_pair_provenance` accepted both ends as `current`, timestamp-less IP/NS/ASN/TLS evidence could create strong cores, bridges, and cross-core cohesion.

The strict distinction required for clustering was missing:

- `stale` (old but timestamped) and `unknown_freshness` (live but no trustworthy timestamp) were indistinguishable at the relationship layer;
- missing timestamps incorrectly earned current-strength credit;
- the finding facts retained the records, so the relationship could be built without a collection time.

---

## 2. Affected code paths

| Path | Role |
|---|---|
| `core/intel.py::_record_view` | Carries `source`, `dns_status`, `observed_at`, `tls_observed_at` into clustering for both core `Finding` and schema-like inputs. |
| `core/intel.py::_freshness_class` | New explicit classification: `current` / `stale` / `unknown_freshness`. |
| `core/intel.py::_evidence_class` | Adds `fixture` and `unavailable`; dispatches DNS-family and TLS timestamps separately. |
| `core/intel.py::_pair_provenance` | Only permits `current`/`current` or `fixture`/`fixture` pairs; all other combinations produce no edge. |
| `core/intel.py::_pair_edges` | IP/AAAA, nameserver, and ASN use the DNS observation class; TLS uses the TLS observation class. |
| `core/intel.py::build_campaign_clusters` | Strong-core union, maximum spanning tree, bridges, and cohesion consume only eligible edges. |
| `core/models.py` / `core/resolver.py` | `DnsFacts.observed_at` and `tls_observed_at` are the collection timestamps; the live resolver sets them from DNS and certificate lookups. |
| `app.py` / `core/exporters.py` | Preserve `observed_at`, `tls_observed_at`, `dns_status`, and `source` in API/JSON facts; no unknown-freshness edges are exported as current. |
| `tests/test_stage4_remediation.py` | New production-path tests and freshness-helper updates. |

`_cluster_evidence` and all ACC-4-001 deterministic summary rules were not changed.

---

## 3. Exact classification policy

### Per-observation classes

| Condition | Class |
|---|---|
| `source == "OFFLINE FIXTURE"` | `fixture` |
| `source != "LIVE PUBLIC"` | `unavailable` |
| DNS-family observation (A/AAAA, NS, ASN) with `dns_status != "resolved"` | `unavailable` |
| Live timestamp missing, empty, malformed, timezone-naive, or materially in the future (>5 minutes) | `unknown_freshness` |
| Live timestamp older than 7 days | `stale` |
| Live timestamp present, valid, UTC-aware, not future, and within 7 days | `current` |

The 7-day threshold reuses the existing `core.analysis.confidence._is_stale(..., 7)` policy. The 5-minute future tolerance is a clock-skew guard for untrustworthy collection timestamps, not a second freshness window.

### Pair eligibility

| End A / End B | Result |
|---|---|
| `current` / `current` | edge eligible, `provenance="current"` |
| `fixture` / `fixture` | edge eligible for fixture-only clusters, `provenance="fixture"` |
| any `stale`, `unknown_freshness`, `unavailable`, or mixed live/fixture combination | **no current edge** |

A pair can still contribute a fresh TLS indicator when its DNS observation is stale/unknown; the DNS-family indicators are excluded individually. Conversely, a fresh DNS observation does not make a timestamp-less TLS fingerprint current.

### What unknown freshness does not do

- It is **not** converted to negative evidence.
- It does **not** create or remove a finding or a claimed absence of infrastructure.
- It **does not** enter `edges`, strong cores, bridges, cohesion, or campaign confidence.
- The underlying records and timestamps remain in the finding facts, API, and JSON (`observed_at`/`tls_observed_at` are `null` for unknown, an old ISO timestamp for stale, and a recent ISO timestamp for current).

### Timestamp trace by indicator

| Indicator | Timestamp source | Current eligibility |
|---|---|---|
| A / AAAA | `facts.observed_at` (DNS lookup `checked_at`) | live + resolved + current timestamp |
| Nameserver | `facts.observed_at` | live + resolved + current timestamp |
| ASN | `facts.observed_at` (no separate ASN timestamp) | live + resolved + current timestamp |
| TLS fingerprint | `facts.tls_observed_at` (certificate lookup `checked_at`) | live + current timestamp |
| Other indicators | Clustering uses only IP, NS, TLS, and ASN; MX is not used | n/a |

The live resolver sets `observed_at` from the DNS lookup result and `tls_observed_at` only when certificate data was found. A cache hit preserves the original `checked_at` (verified in the prior remediation). ASN has no separate collection timestamp; if a caller/test supplies ASN on live facts, it is gated by the DNS `observed_at`. The live resolver currently does not populate ASN/org/country/role in `_live_facts`; that is a pre-existing data-source limitation, not a freshness bypass.

---

## 4. Before / after examples

| Scenario | Before | After |
|---|---|---|
| Live A/B: IP + TLS + ASN, both `observed_at` and `tls_observed_at` **missing** | current → strong 48%, core and confidence | **no cluster**; records remain in facts with `observed_at=null` |
| Live A/B: IP + TLS + ASN, DNS `observed_at` missing, TLS timestamp fresh | current DNS contributed; strong | only TLS 25 → `potential_operational_relationship` 22%, no core |
| Live A/B: IP + TLS + ASN, DNS fresh, `tls_observed_at` missing | TLS contributed; strong | only IP/NS/ASN (≤38) → connected/potential, no TLS edge, no core |
| Live A/B: IP + NS + ASN, timestamped fresh | current relationship | same relationship: IP+NS+ASN 38 → connected/potential |
| Live A/B: IP + TLS, timestamped fresh | strong 48% | strong 48% unchanged |
| Stale vs unknown, same indicators | stale excluded; unknown incorrectly current | both no current edge; facts distinguish old timestamp vs `null` |
| Fixture A/B with missing timestamps | fixture cluster | fixture cluster, `data_source="fixture"`, core `source="fixture"`, edges `provenance="fixture"` |
| Live + fixture sharing IP/TLS | could form a mixed core | no cross-source edge; separate live and fixture clusters |
| API/JSON for unknown/stale | unknown could appear current | API/JSON preserve `observed_at=null` vs old ISO; clusters contain only the fresh pair |

---

## 5. Regression tests

New/updated tests in `tests/test_stage4_remediation.py`:

1. `test_fresh_timestamped_ip_and_ns_contribute_to_relationship`
2. `test_missing_observed_at_cannot_create_current_strong_relationship`
3. `test_missing_tls_observed_at_cannot_make_tls_current`
4. `test_one_fresh_indicator_with_unknown_indicators_counts_only_fresh`
5. `test_unknown_freshness_cannot_create_cores_or_bridges`
6. `test_stale_and_unknown_freshness_are_distinguishable_in_facts`
7. `test_malformed_or_naive_timestamps_are_unknown_freshness` (also future timestamp)
8. `test_api_and_json_do_not_present_unknown_or_stale_as_current` — real `run_scan_job`, API, and JSON export
9. `test_freshness_boundary_and_equal_timestamps_are_deterministic` — extended with the unknown case

Existing fixture-only, mixed-live/fixture, deterministic-summary, strong-core, bridge, and cohesion tests remain. The production clustering path (`build_campaign_clusters`) and the real API/JSON scan path are exercised; tests do not rely only on the private classifier.

### Results

| Run | Result |
|---|---|
| Stage 4 remediation + frontend dossier | **85 passed** (2.98 s) |
| Focused (Stage 4, frontend, analysis, engine, pipeline, API) | **153 passed** (10.14 s) |
| Full suite | **330 passed, 1 skipped, 8 subtests** (35.91 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (offline Uvicorn scan, two runs) | 262 findings; cluster text identical across both scans; FIXTURE DATA; CONNECTED classes; per-edge evidence; no PRECRIME; no page errors |
| Headless component check (live/fixture/stale) | LIVE DATA + current edges; FIXTURE DATA + fixture core/edges; stale finding shows `DNS observation is stale` and the old timestamp; no current cluster; no page errors |

Count changes versus the prior baseline:

- Stage 4 + frontend: 77 → **85** (+8 tests).
- Focused: 145 → **153** (+8).
- Full: 322 → **330** (+8), same 1 skip (opt-in live DNS), same 8 subtests.

No test was weakened, deleted, or skipped. The component-only static harness logged one expected “#scan-btn not found” message because that page mounts only the dossier/cluster components and not the dashboard shell; the real dashboard run had no console or page errors.

---

## 6. Remaining limitations / follow-up

| Limitation | Severity |
|---|---|
| The 7-day freshness window is the existing confidence policy, not a campaign-specific calibration. | LOW — documented |
| Future timestamps beyond 5 minutes are `unknown_freshness`; a clock-skew window still exists inside 5 minutes. | LOW |
| ASN has no independent timestamp and the live resolver does not currently populate ASN fields in `_live_facts`; when supplied, ASN is gated by DNS `observed_at`. | LOW/MEDIUM — pre-existing data-source gap |
| A/AAAA/NS/ASN share one `observed_at`; per-record DNS timestamps remain flattened. | LOW — pre-existing |
| The API does not expose an explicit `freshness` enum; it preserves raw `observed_at`/`tls_observed_at`, and unknown freshness is distinguishable as `null` versus stale as an old timestamp. Clusters contain only current/fixture edges. | LOW |
| `core.analysis.confidence` still treats a missing timestamp as “not stale” for its own scoring; the cluster layer is stricter. This was left unchanged to avoid unrelated confidence-semantics changes. | MEDIUM — documented boundary |
| Stale/unknown observations are not listed as cluster edges; they remain in finding facts, timeline, and (for stale) confidence-missing. | LOW |
| Fixture clusters remain a deterministic demonstration path, clearly labelled; live TLS fingerprints and live drift remain pre-existing limitations. | MEDIUM — documented |
| No real-world/live-provider validation was performed. | Limitation, not a defect |

---

## 7. Confirmation

- ACC-4-002 is remediated: `unknown_freshness` is explicit, cannot contribute to current edges, strong cores, bridges, cohesion, or campaign confidence; fresh timestamped evidence still does.
- ACC-4-001 deterministic summaries, the strong-core/bridge/cohesion model, per-core/per-edge provenance, and fixture isolation are preserved.
- No previous validation report was modified.
- **No commit, push, amend, or stage was performed.** The changes remain unstaged in the working tree.
- **Stage 4 is not declared accepted**; it remains awaiting a separate independent acceptance review.
