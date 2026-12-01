# DIE-08 — Controlled Visual Benchmark (synthetic-controlled; not a detection result)

**Status:** documentation deliverable reporting **controlled synthetic** measurements only. It creates no acquisition, live site visit, provider request, human annotation, scoring change or gate pass. **Date:** 2026-11-29. **Baseline at writing:** `bbdfd3c1011ab451c18967e01939c8db3ed9e5d9`; final integrated SHA/tests/CI are verified by the parent session and recorded in `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`.

## 0. Headline boundary

**All results in this document are labelled `SYNTHETIC_CONTROLLED`.** Fixtures are original, locally generated, fictional-brand pages with declared transformation expectations; labels describe intended synthetic observations, **not verified real-world phishing ground truth**. There are **0 real site visits, 0 external providers, 0 live requests, 0 independent human labels and 0 independent threat verdicts**.

**Controlled similarity does not establish real-world phishing detection.** Precision/recall on real phishing, false-positive burden in production, novel-brand coverage and customer protection remain `UNKNOWN` / `NOT MEASURED`, never `0`. `NO_THREAT_VERDICT` is not a benign label. No production scoring weight or threshold was added, removed or reweighted; benchmark decision thresholds are declared checks only.

## 1. Frozen fixtures and splits

| Item | Value |
|---|---|
| Artifact | `docs/intelligence/benchmarks/artifacts/die08_fixture_manifest.json` (full SHA-256 recorded in the artifact file and re-read from the final integrated tree) |
| Population | **43 fixtures**: 24 `positive`, 8 `hard_negative`, 8 `behavioral`, 3 `reference` (all `SYNTHETIC_CONTROLLED`). |
| Splits | `dev` 13, `threshold` 15, `held-out` 15 fixtures; group map frozen in `scripts/bench/die08_benchmark.py`; `groups_crossing_splits: {}` (leakage unit = group). |
| Brands / transformations | Fictional brands northwind / lumen / cobalt; transformations `identical`, `resized`, `compressed`, `minor_layout`, `changed_text`, `colours`, `responsive`, `similar_structure` with declared expectations (e.g. geometry-sensitive, compression-tolerant, lower-confidence), not real adversary samples. |
| Network policy | `live_network: false`, `external_providers: false`, `transmission: false`, `credential_harvesting: false`. No host is resolved or fetched. |

**Held-out denominators:** 8 positive + 3 hard-negative cases are used for the per-method confusion counts below (3 additional held-out fixtures are behavioral/reference context cases). The overall positive denominator is **24**, hard-negative denominator **8**, and the missing-reference and misleading-destination control denominators are **8** each. Availability denominators are stated per method; unavailable cases are not counted as negatives.

## 2. Method verdicts on the held-out slice

Source: `die08_algorithm_results.json` (full SHA-256 recorded in the final artifact; last re-read after the benchmark agent's final regeneration), `precision_recall_interpretable` only where availability exists. Denominators: positives 8 / negatives 3; precision `null` when no positive prediction exists.

| Method | Available cases | TP / 8 positives | FP / 3 negatives | Recall | Precision | Verdict |
|---|---|---|---|---|---|---|
| `screenshot_hash` (exact SHA-256) | 32 / 43 | 1 | 0 | 1/8 = 0.125 | 1/1 | **CONTROLLED — exact-match only**; detects only byte-identical captures. |
| `structural_similarity` (dhash/ahash/phash) | 32 / 43 | 7 | 1 | 7/8 = 0.875 | 7/8 = 0.875 | **CONTROLLED — graded similarity**; threshold ≥0.90, benchmark-only. One controlled hard negative exceeded the threshold. |
| `favicon_match` (direct SHA-256 seam) | 32 / 43 | 8 | 0 | 8/8 = 1 | 8/8 = 1 | **CONTROLLED seam only**; fixture favicon bytes were unchanged across transformations. Not the production analyzer favicon path (no remote fetch). |
| `logo_match` (direct dhash seam) | 32 / 43 | 8 | 0 | 8/8 = 1 | 8/8 = 1 | **CONTROLLED seam only**; fixture logo bytes were unchanged. Production analyzer reports logo `UNAVAILABLE` (no crop/object detection). |
| `ocr_text` | 0 / 43 | 0 | 0 | `null` (not interpretable) | `null` | **OMITTED** — default `UnavailableOcrEngine`; no OCR binary. |
| `dom_comparison` (exact normalized signature) | 32 / 43 | 1 | 0 | 1/8 = 0.125 | 1/1 | **CONTROLLED — exact equality only**; only the byte-identical fixture matched. |
| `behavioral` | 37 / 43 | 0 | 0 | 0/8 = 0 | `null` | **CONTROLLED** — static form/destination facts are observed, but declaration-level held-out decisions yielded no positive match. |

Failure-mode counters: 11/43 `UNAVAILABLE` for screenshot/structural/favicon/logo/DOM methods (no registered reference asset or no reference signature); 6/43 for behavioral (`No conclusive behavioral evidence`); 43/43 for OCR (`No OCR backend configured`); **0 ERROR** outcomes for every method. Unavailable cases are explicit absence states, not `false` matches.

Transformation sensitivity (denominator 3 per transformation per method where available) is recorded in the artifact. Structural similarity matched 3/3 for `identical` (mean 1.0), 1/3 for `resized` (0.8997), 3/3 for `compressed` (0.9740), 3/3 for `minor_layout` (0.9701), 3/3 for `changed_text` (0.9805), 3/3 for `colours` (0.9935), 0/3 for `responsive` (0.7695) and 3/3 for `similar_structure` (0.9818). DOM signature matched 3/3 for `identical` and 0/3 for every transformation. These are fixture-internal observations, **not** robustness estimates for real phishing pages. Logo/favicon direct-seam match rates of 3/3 for all transformations reflect unchanged fixture assets rather than demonstrated invariance to asset modification.

## 3. Incremental V0–V5 arms

Source: `die08_v0_v5_comparison.json` (full SHA-256 recorded in the final artifact). All arms use the same fixtures; no scoring weight changes.

| Arm | Method set | Recovered / 24 positives | Incremental recovery | False matches / 8 hard negatives | Missing-reference false matches / 8 controls |
|---|---|---|---|---|---|
| V0 | Non-visual evidence only | 0 | — | 0 | 0 |
| V1 | + screenshot hashing | 3 | +3 | 0 | 0 |
| V2 | + favicon and logo seams | 24 | +21 | 0 | 0 |
| V3 | + OCR seam | 24 | +0 | 0 | 0 |
| V4 | + DOM/structural signatures + behavioral | 24 | +0 | **6** | 0 |
| V5 | Combined reporting of the same V4 methods | 24 | +0 | **6** | 0 |

Interpretation is strictly **controlled**: V1's three recoveries are byte-identical fixtures; V2's jump comes from direct logo/favicon seams fed unchanged reference assets; V3–V5 add no incremental controlled recovery. V4/V5 flag **6 of 8 hard negatives** in this controlled set — the combined decision is **not** a working detector here and must not be presented as one. Zero missing-reference false matches / 8 controls is a fixture-level sanity result, not a production false-positive measurement.

## 4. Performance scope and omissions

Source: `die08_performance.json` (full SHA-256 recorded in the final artifact), local `win32` / Python 3.14.7 with tracemalloc, 5 repeats, in-process fixture bytes. **No real network latency was measured or extrapolated.**

| Measurement | Result | Boundary |
|---|---|---|
| Structural similarity, single call | mean 222.699 ms wall, p95 271.156 ms, peak traced 314,745 bytes | Pure-Python DCT; local only; no production latency claim. |
| DOM signature, single call | mean 2.060 ms wall, peak traced 8,109 bytes | Local fixture HTML only. |
| SHA-256/DOM/logo/ocr seams | <1 ms median wall | Direct seams, not end-to-end browser cost. |
| Combined production analyzer timing | mean 181.102 ms wall, p95 187.129 ms, peak traced 330,012 bytes; **0/5 single-call and 0/4 (w2) concurrent failures** in the final artifact | Earlier draft artifacts recorded harness failures during API reconciliation; those interim results are superseded by the final artifact. Still local-only, no browser/network latency. |
| Cache hit counters | `observable: false`, `hits: null` | Two identical calls were made; **no cache hit is claimed**. |

Omitted from measurement: real OCR backend, real-network latency, browser navigation time, replica/multi-worker behaviour, live provider timing. No extrapolation was performed.

### 4a. Controlled browser E2E (separate from algorithm scoring)

Source: `docs/intelligence/benchmarks/artifacts/die08_browser_e2e.json` (`SYNTHETIC_CONTROLLED`, recorded `git_head_sha bbdfd3c1…`; run id and execution SHA-256 are retained in the final artifact). Real Chromium + real FastAPI/Vite HTTP over loopback with a disposable PostgreSQL (Mode B, not Neon); **no fetch mock**, **0 live network requests**, **0 external providers**, 9 aborted browser external requests and 16 blocked Python external socket attempts. Screenshots written: **0**.

Final artifact status: **`PASSED`, 13/13 checks**. Checks cover authenticated session, controlled local fixture observation, investigation creation/completion, persisted visual + behavioral evidence display, reference attribution/version visibility, explicit unavailable states, behavioral evidence sourced from controlled inspection, lexical-never-visual labelling, refresh persistence, foreign-tenant denial (404), no unexpected browser JavaScript errors and external-request containment. This is **controlled execution evidence only**: it proves the honest UI/API path on local fixtures, not real phishing detection, production latency or replica behaviour.

## 5. Interpretation rules

1. Availability, match and absence are reported with their own denominators; `UNKNOWN`/`null` is never written as `0` when the denominator is missing.
2. Benchmark thresholds (structural ≥0.90, direct dhash ≥0.90, exact-hash ≥0.999999) are **benchmark-level checks**, not production scoring weights.
3. One screenshot feeds several methods; evidence correlation marks them as shared-upstream and credit-free, so multiple matches are not independent corroboration.
4. No human annotation was completed (0/100 packaged DIE-05D rows; 0/20–30 held-out brands). Matcher relevance is not a label; resemblance is not targeting, legitimate association, ownership/authorization or an independent security verdict.
5. No empirical discovery or detection gap (DIE-GAP-006/237/402/406/416, 400/414/415) is closed; G3-B/C/G4 remain not passed; DIE-06 remains deferred.

## 6. Evidence inventory

`die08_fixture_manifest.json`, `die08_algorithm_results.json`, `die08_v0_v5_comparison.json`, `die08_performance.json`, `die08_browser_e2e.json` (full SHA-256 values recorded in the final artifact files), `scripts/bench/die08_benchmark.py`, `tests/visual/`, `tests/evaluation/test_die08_visual.py`; cross-references `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md`, `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md`, `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`.
