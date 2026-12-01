# DIE-08 — Website Intelligence Security Report (controlled visual/behavioural evidence)

**Status:** documentation deliverable. Security review of the DIE-08 visual/behavioural boundary; no code, test, CI, acquisition, provider activation, deployment, human annotation or gate-pass change is made by this report. **Date:** 2026-11-29. **Baseline:** `bbdfd3c1011ab451c18967e01939c8db3ed9e5d9`; final integrated SHA/tests/CI are verified by the parent session (`docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`).

## 1. Scope and verdict

Reviewed: `core/visual/` (configuration, hashing, OCR seam, reference registry, static DOM/destination analysis, analyzer), `core/inspection/` (browser extraction, evidence models, orchestrator), `core/intelligence/{adapters,evidence}.py`, `core/intel.py`, `core/schemas.py`, `app.py`, `deploy/requirements.txt`, frontend DTO/presentation changes and the controlled DIE-08 artifacts.

**Verdict: IMPLEMENTED — CONTROLLED / DEFAULT-OFF, NO GATE PASS.** The implementation replaces fabricated visual display values with explicit absence states and confines analysis to caller-supplied data. It does not establish real-world phishing detection; precision/recall on real threats remain `UNKNOWN` with **0 independent threat labels**. No live request, no new acquisition, no completed human annotation, no production scoring change and no provider activation occur in DIE-08. Empirical discovery/detection gaps and G3-B/C/G4 remain **OPEN / NOT PASSED**.

Controlled browser E2E (`die08_browser_e2e.json`, `SYNTHETIC_CONTROLLED`) ended **`PASSED` 13/13 checks** with **0 live network requests / 0 external providers**; 9 browser external requests were aborted and 16 Python socket attempts blocked. It confirms the honest UI/API path, tenant denial and explicit absence states on local fixtures — not real-world detection, production latency or replica behaviour. Earlier DIE-05C/DIE-07C browser-artifact qualifications are preserved and are not rewritten by this new artifact.

## 2. Security controls observed

| Area | Control | Residual boundary |
|---|---|---|
| Untrusted image bytes | Byte and dimension caps (8 MiB / 8192 px / 16 Mpx), Pillow format allowlist (PNG/JPEG/WEBP/GIF/BMP), decompression-bomb guard promoted to error, serialized decode, blank-image rejection, active SVG rejection. | No image is fetched by the analyzer; no SVG rendering. Rejected inputs stay `BLOCKED`, never a negative match. |
| Untrusted HTML/DOM | Standard-library `HTMLParser` only; no script execution, no resource fetch; script/style bodies skipped; volatile tokens/UUIDs/timestamps/queries normalized before hashing; size cap (256 KiB). | DOM signature is exact-equality only; a mismatch is not a graded or maliciousness signal. |
| Forms and redirects | Field names/types/autocomplete hints only; field **values** are never read; no submission or credential entry; destinations reduced to host names; relative/missing actions are `AMBIGUOUS`; recognised IdP/payment hosts are names, never legitimacy or ownership claims. | Default inspection target is still `http://{host}` (DIE-GAP-015); HTTPS-only lookalikes remain under-detected. |
| Favicons | Bounded, opt-in passive observation of declared same-origin favicons; same-origin `/favicon.ico` fallback only when explicitly authorized; byte/timeout/count caps; **no remote asset fetch by the analyzer**. | No cross-origin favicon comparison; production logo/favicon comparison seam reports `UNAVAILABLE` without supplied assets. |
| OCR | No OCR binary selected; default engine reports `UNAVAILABLE`; injected text is whitespace-normalised, capped, digest-compared and treated as untrusted **data**, never as instructions. Bounded fake is test-only with a hard call budget. | No production text-recognition claim; no model-weight/licence obligation taken on. |
| Reference isolation | Explicit process-local registration keyed by brand/tenant; no DB, no network, no implicit disk load; missing reference yields `UNAVAILABLE`, never a guess or cross-tenant fallback. | No durable version history, retention or cross-restart availability (DIE-09 handoff). |
| Evidence integrity | Visual observations are URL-scoped, `INCONCLUSIVE`, credit-free, carry `NO_THREAT_VERDICT` / `NO_SCORING_CREDIT` restrictions, and share one `observation_source_group` with `correlated_with` links. | Hash, DOM, OCR and favicon outputs from one screenshot **cannot** be counted as independent corroboration. |
| Legacy UI fields | `logo_match` / `visual_match` / `login_form` are `null` with `NOT COLLECTED`; invented matched phrases removed; `similarity_pct` explicitly lexical; frontend renders a legacy boolean only if backend marks it observed **and** eligible. | Old persisted scans deserialize without inventing observations; no synthetic value is promoted to evidence. |
| Public endpoints / tenancy | No new endpoint; existing scan/screenshot tenant authorization and 403/404 distinction are preserved. | Cross-restart/replica screenshot resolution remains unproven. |

## 3. Capability-specific security verdicts

| Capability | Verdict | Evidence boundary |
|---|---|---|
| Screenshot SHA-256 comparison | **CONTROLLED / OBSERVED only with supplied bytes + reference digest** | 1/8 held-out positives, 0/3 false positives; exact bytes only. |
| Perceptual structural similarity (dhash/ahash/phash) | **CONTROLLED / OBSERVED** | 7/8 held-out positives and **1/3 controlled hard negatives** over the ≥0.90 benchmark threshold; not a production rule. |
| Logo comparison | **UNAVAILABLE in production analyzer** | Controlled direct-dhash seam only (8/8 fixtures with unchanged logo bytes); no object detection. |
| Favicon comparison | **UNAVAILABLE in analyzer; bounded observation only** | Controlled direct-sha256 seam (8/8 unchanged fixture bytes); no remote fetch. |
| OCR/text comparison | **OMITTED — NO OCR BINARY** | 0/43 cases available; `UNAVAILABLE` reported explicitly. |
| DOM signature | **CONTROLLED / exact equality** | 1/8 held-out positives (byte-identical fixture only); no graded distance. |
| Behavioral form/destination semantics | **CONTROLLED / OBSERVED where evidence exists** | Static counts and host relationships; 0/8 held-out positive decisions; no maliciousness inference. |
| Combined V4/V5 visual decision | **NOT A WORKING DETECTOR IN THE CONTROLLED SET** | 24/24 positives recovered but 6/8 hard negatives flagged; no scoring weight changed. |
| Page/console errors, HTTP status, render stability | **CONTROLLED OBSERVATIONS** | Bounded passive capture; not security verdicts; no field validation. |
| Synthetic Brand-DNA display values | **REMOVED FROM LIVE PATH** | Null legacy booleans; lexical-only similarity; no invented phrases. |
| Durable screenshots / temporal visual change | **NOT IMPLEMENTED — DIE-09** | 003/225/408 remain open; replica NOT MEASURED. |
| Real-world phishing detection | **NOT MEASURED** | Controlled similarity is not empirical detection; no independent labels. |

## 4. Selected technologies and licence posture

- **Pillow** (`Pillow>=10`; installed 13.0.0): image decode/thumbnail/resample only; **MIT-CMU permissive** licence (historically HPND), notices retained by the dependency; no copyleft or service-use obligation.
- Python standard library (`hashlib`, `html.parser`, `urllib.parse`): digests, static parsing, host normalization; no extra dependency.
- **Omitted technologies:** OCR binaries and native/model-weight stacks, numpy/OpenCV and other native image libraries, remote logo/favicon fetch. Rationale: external native binary and model/trained-data licence obligations, CI portability and reproducible-build cost, and no need for fixed-size hashing. Omission is documented with `UNAVAILABLE` statuses, never a guessed score.
- No paid provider, account, API key, credit, dataset purchase or deployment change was created by DIE-08.

## 5. DIE-05D follow-up register (short; carried forward, not closed here)

All items are inherited from DIE-05D artifacts and remain OPEN follow-ups; nothing below authorizes new acquisition, annotation, gate pass or product claim.

| # | Follow-up | Verified record | Disposition |
|---|---|---|---|
| FUP-05D-01 | One-day NRD limits | 1 WhoisDS free domain-only snapshot dated 2026-11-28, 70,000 domains = deterministic daily subset, not global NRD; authorized ceiling ≤100,000 records; no registration timestamps used. | **OPEN** — no trend/global-coverage claim; retention wording unresolved (OD-D1). |
| FUP-05D-02 | Zero M4 positives | 0 observed M4-positive brand matches / 69,970 eligible observations across 5 frozen brands; single lexical hit `megablender.co` scored 0; D2 = D0. | **OPEN** — coverage result only; add matcher diagnostics; never interpret as detector failure or success. |
| FUP-05D-03 | Missing registrable-domain layer | Observed identity layers recorded 0 `icann_registrable_domains` (no observed matches), while generated layers are 285/287 etc.; L1 contract requires eTLD+1 denominators. | **OPEN** — do not report hostname-layer counts as registrable-domain results. |
| FUP-05D-04 | Matcher diagnostics | Per-brand score/threshold/reject reasons not published in results artifacts; `independently_validated_relevance` is a documented misnomer for matcher relevance. | **OPEN** — required before any coverage interpretation. |
| FUP-05D-05 | 99.7× storage amplification | 115,022,658 output bytes / 1,153,277 input bytes = 99.735× in `die05d_performance.json`; local run, no extrapolation. | **OPEN → DIE-09** — content-addressed dedup/retention. |
| FUP-05D-06 | Acquisition timestamp discrepancy | Manifest `access_date: 2026-11-29`, snapshot `observation_date: 2026-11-28` (`LIST_CREATION_DATE`), `collection_timestamp: 2026-11-29T00:00:00Z` placeholder, `registration_timestamp_used: false`. | **OPEN** — record exact acquisition time before temporal claims. |
| FUP-05D-07 | Annotation hash-scope reconciliation | Embedded self-declarations `4236219d…` (acquisition) / `eef81057…` (brands) differ from current byte-level SHA-256 `2E5BA163…` / `3AA29105…` pinned by `die05d_annotation_manifest.json`. | **OPEN** — cite both scopes; do not treat embedded values as file-byte hashes. |
| FUP-05D-08 | Increased CI skips | Baseline browser artifact `die07c_browser_e2e.json` = `SKIPPED`; no-DB Mode A suites skip 432 DB/browser/live guards; 2 frontend live-proxy skips are pre-existing; earlier CI records cite 2 skips. | **OPEN** — skips are not passes; parent verification on final integrated SHA recorded separately; do not weaken guards to reduce skips. |
| FUP-05D-09 | Corrected annotation taxonomy | Instrument has 3 dimensions (`brand_relationship`, `authorization`, `security_verdict`); 0 completed CSV rows / 100 packaged, 0/20–30 held-out brands. | **OPEN** — keep **resemblance** (lexical/visual similarity, not a label) distinct from **targeting**, **legitimate association**, **ownership/authorization** and an **independent security verdict**; never infer one from another. |

DIE-05D levels remain: L1 MEASURABLE FROM REAL OBSERVATIONS (bounded), L2 AWAITING_HUMAN_ANNOTATION, L3 BLOCKED — NO INDEPENDENT LABELS, L4 BLOCKED — NO OWNERSHIP INVENTORY / DISPLAY RIGHTS. G3-B/C/G4 not passed. No completed human annotation is claimed by DIE-08.

## 6. Evidence inventory and cross-references

`DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md`, `DIE_08_CONTROLLED_VISUAL_BENCHMARK.md`, `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`, `core/visual/*`, `core/inspection/*`, `core/intelligence/{adapters,evidence}.py`, `core/intel.py`, `core/schemas.py`, `app.py`, `deploy/requirements.txt`, `docs/intelligence/benchmarks/artifacts/die08_*.json`, `DIE_01_GAP_REGISTER.md` (DIE-08 annotations), `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3h`, DIE-05D acquisition/annotation/implementation documents and artifacts cited in §5.
