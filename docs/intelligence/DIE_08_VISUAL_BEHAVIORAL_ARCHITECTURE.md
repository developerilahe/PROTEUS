# DIE-08 — Visual and Behavioural Architecture (controlled implementation; evidence scope)

**Status:** documentation deliverable. It describes the DIE-08 visual/behavioural implementation and its evidence boundary; it does not create a gate pass, a real-world detection claim, a new acquisition, provider activation, a database migration or a completed human annotation. **Date:** 2026-11-29. **Repository baseline at writing:** `bbdfd3c1011ab451c18967e01939c8db3ed9e5d9` (`HEAD`); the final integrated SHA, tests and CI are verified by the parent session and recorded in `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`.

**Authoritative order after DIE-08:** **DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16**. DIE-06 production promotion remains DEFERRED and gated on G3-B/C/G4. G3-B, G3-C and G4 are **not** passed by DIE-08; no empirical discovery or detection-effectiveness gap is closed here.

## 0. Labels used in this document

| Label | Meaning |
|---|---|
| **CONTROLLED / SYNTHETIC-CONTROLLED** | Bounded local fixtures and transformations; no real phishing site, no live site visit, no independent human label. |
| **EMPIRICAL** | Measured on real observed data. DIE-08 performs **no new empirical acquisition**; DIE-05D real-observation results remain separately scoped. |
| **OBSERVED** | A value was genuinely computed from caller-supplied data in this call. |
| **UNAVAILABLE / BLOCKED / FAILED / AMBIGUOUS / NOT_COLLECTED** | Explicit absence states. They are never rewritten as `false`, `0`, a benign verdict or a match. |
| **NOT MEASURED / UNKNOWN** | No defensible denominator exists; never reported as zero. |

Controlled similarity on fictional fixtures **does not establish real-world phishing detection**. Precision, recall and false-positive burden on real threats remain `UNKNOWN` with **0 independent threat labels** (`NO_THREAT_VERDICT` is not a benign label).

## 1. Scope and non-claims

DIE-08 replaces fabricated visual display values with honest absence states and adds a local, opt-in analysis seam. It does **not**:

- change production scoring weights, caps, risk tiers or confidence semantics;
- navigate suspicious sites, fetch remote logos/favicons/assets or resolve hosts from the visual engine;
- execute HTML/JavaScript, submit forms or enter credentials;
- persist screenshots or reference profiles durably (that is the DIE-09 handoff in §6);
- select or activate any external provider, consume a quota or make a live request;
- claim a completed annotation, an independent verdict, an ownership fact or customer protection.

## 2. Component map and data flow

| Component | Role | Boundary |
|---|---|---|
| `core/visual/config.py` | `VisualConfig`: per-method opt-in flags and byte/pixel/dimension/DOM caps; deterministic config fingerprint. | All flags default off; bounds enforced before decode/parse. |
| `core/visual/hashing.py` | Pillow grayscale thumbnail + pure-Python `dhash`, `ahash`, `phash` (16×16 bit bytes); `sha256` exact-hash helpers; Hamming and normalized similarity. | No numpy, no native extension, no network. Hash format `<algorithm>-<version>:<bit-hex>`. |
| `core/visual/ocr.py` | Injectable `OcrEngine` protocol; default `UnavailableOcrEngine` returns `UNAVAILABLE`; bounded fake exists for controlled tests only. | **No OCR binary is selected**; text is untrusted data, never interpreted as instructions. |
| `core/visual/reference.py` | Tenant-scoped `ReferenceProfile` (brand/reference-id/version, official domains, aliases, source, permission, asset hashes) and in-memory `ReferenceRegistry` with deterministic newest/version selection and an explicit JSON file seam. | Explicit registration only; no DB, no network, no implicit disk load. Missing profile → unavailable evidence; versions are process-local, not durable history. |
| `core/visual/dom.py` | Standard-library `HTMLParser` static DOM signature with volatile-value normalization; form/field counts; form-action and redirect-destination classification against official domains. | No script execution, no resource fetch; relative/missing destinations are `AMBIGUOUS`, never "same origin" proof. |
| `core/visual/analyzer.py` | `VisualAnalyzer.analyze()` returns per-method `MethodResult` plus screenshot digest, reference identity/lineage, canonical-domain status, form/destination features and uncertainty list. | Caller supplies all bytes/HTML/evidence; no filesystem path or URL is read by the analyzer. |
| `core/inspection/*` | Passive page/console error capture, main HTTP status, bounded render-stability observation, bounded favicon observation (default off), form semantic classification and destination annotation. | Existing browser lifecycle is reused; observations are source-attributed and never a threat verdict. |
| `core/intelligence/adapters.py` | `observations_from_visual(...)` projects one analysis into DIE-03 evidence objects. | URL-scoped, `INCONCLUSIVE`, credit-free, shared `observation_source_group` + `correlated_with`; methods from one screenshot cannot corroborate one another. |
| `core/schemas.py`, `app.py`, frontend DTOs/presentation | Optional `visual_evidence` / `behavioral_evidence` on findings; inert app-level config/registry seam; null legacy booleans and lexical-similarity labelling in the UI. | Optional fields deserialize old scans without inventing observations. |

Flow: **caller-supplied screenshot bytes / static HTML / inspected forms and redirects → explicit reference selection → `VisualAnalyzer` → per-method statuses and algorithm labels → evidence observations and finding fields → UI presentation**. No step in this flow creates a positive risk signal or a threat verdict.

## 3. Capability-specific verdicts

Each capability is reported separately; an unavailable capability is omitted from operation and documented here rather than replaced by a guess.

| Capability | Verdict | What is actually established | What is not established |
|---|---|---|---|
| Screenshot exact SHA-256 comparison | **IMPLEMENTED — CONTROLLED** | Byte-identical comparison against a registered reference digest; `OBSERVED` only when safe screenshot bytes and a reference `sha256` asset are supplied. | No tolerance to resizing/recompression; no claim about page identity or maliciousness. |
| Structural/layout perceptual similarity | **IMPLEMENTED — CONTROLLED** | `dhash`/`ahash`/`phash` similarity in [0,1] from Pillow thumbnails; algorithm and bit count recorded; PIL decode-bomb guard and format allowlist. | Not calibrated against real phishing variants; similarity is a controlled comparison, not a probability. |
| Logo comparison | **UNAVAILABLE — OMITTED FROM OPERATION** | No logo crop is supplied and no object detection is performed; the seam reports the missing input explicitly. | No claim that a site logo matches a brand. |
| Favicon comparison | **UNAVAILABLE in the analyzer; bounded observation only in inspection** | Inspection can passively observe declared same-origin favicons under an explicit opt-in and size/timeout caps; the analyzer does not fetch remote favicons. | No remote asset fetch, no cross-origin favicon comparison, no maliciousness inference. |
| OCR / text-in-image comparison | **OMITTED — NO OCR BINARY** | Injectable seam; default engine returns `UNAVAILABLE`; any injected text is limited, digest-compared and never interpreted as instructions. Controlled tests may use a bounded fake, which is not a recognition result. | No production OCR accuracy, language coverage or text evidence. |
| DOM/structure comparison | **IMPLEMENTED — CONTROLLED** | SHA-256 of normalized static token stream with volatile values replaced; exact equality only, reported with its signature and reference version. | A signature mismatch is not a graded distance and is not proof of impersonation. |
| Behavioural form and destination semantics | **IMPLEMENTED — CONTROLLED** | Static counts (form, credential, OTP, payment, hidden fields), destination host relationships (`same_origin`/`cross_origin`, approved domain, `AMBIGUOUS`), with no form submission. Recognised IdP/payment hosts are names only. | Not proof of credential harvesting, not ownership/authorization, not legitimacy of a third party. |
| Brand-DNA display fields | **SYNTHETIC VALUES REMOVED FROM LIVE PATH** | Legacy `logo_match`/`visual_match`/`login_form` are `null` with `NOT COLLECTED`; invented matched phrases removed; `similarity_pct` is explicitly a domain-name lexical heuristic. | No page text or visual observation is implied by lexical lure hints. |
| Page/console errors, main HTTP status, render completeness | **IMPLEMENTED — CONTROLLED OBSERVATIONS** | Bounded passive event capture, main-document status and fixed-budget load/sampling, recorded as source-attributed evidence with explicit absence states. | Not a security verdict; no field/live validation; HTTP-only target construction still under-detects HTTPS-only lookalikes (DIE-GAP-015). |
| Durable screenshots, reference version history, temporal visual change | **NOT IMPLEMENTED — DIE-09 HANDOFF** | Current screenshot references remain process-local; references can break after restart/replica. | No cross-restart availability, dedup store, retention policy or temporal diff is claimed. |
| Real-world phishing detection | **NOT MEASURED** | No new empirical acquisition and no independent labels in DIE-08. | No precision/recall, incremental coverage or customer-protection claim. |

## 4. Selected technologies and licences

| Technology | Use | Licence / rationale |
|---|---|---|
| **Pillow** (`deploy/requirements.txt`: `Pillow>=10`; installed and verified as 13.0.0 in the local environment) | Image validation, grayscale conversion, resampling and decoding only; hashing arithmetic is pure Python. | **MIT-CMU permissive** (historically HPND); copyright/attribution notices retained by the dependency. No copyleft obligation for this use. |
| Python standard library (`hashlib`, `html.parser`, `urllib.parse`, `dataclasses`) | SHA-256 digests, static DOM parsing, host normalization, immutable result records. | Standard library; no extra licence/purchase. |
| Existing browser inspection stack | Passive page evidence and screenshot capture; no new browser service. | Preserved from earlier checkpoints; no new provider or licence. |
| **OCR binary (e.g. Tesseract), native image libraries (e.g. numpy/OpenCV)** | **Not selected.** | OCR engines add an external native binary, model/trained-data obligations and CI/reproducible-build portability cost; heavier native image stacks are unnecessary for fixed-size hashes. Omission is explicit and results are `UNAVAILABLE`, never guessed. |

No paid provider, account, API key, credit, dataset purchase or deployment change belongs to DIE-08.

## 5. Evidence and scoring boundary

- Visual method observations are `INCONCLUSIVE`, URL-scoped, carry `NO_THREAT_VERDICT` / `PASSIVE_OBSERVATION_ONLY` / `NO_CREDENTIAL_ENTRY` / `NO_EXTERNAL_ASSET_FETCH` / `NO_SCORING_CREDIT` restrictions, and share one `observation_source_group`; they cannot be counted as independent corroboration.
- Algorithm identity (`screenshot-sha256`, `perceptual-hash-comparison`, `logo-dhash`, `favicon-sha256`, `injectable-ocr`, `dom-signature-sha256`, `static-form-and-destination-semantics`), version, engine version and config fingerprint provide lineage for later replay.
- Disabling a flag, missing a reference, rejecting an oversized/SVG/blank image, ambiguous destination or failed method stays visible as an absence status; no boolean is flipped to mean "no match".
- Provenance labels for legacy DNA fields remain `synthetic / not collected` and `eligible_for_evidence: false`; the frontend only renders a legacy boolean when the backend explicitly marks it observed and eligible (which current production code never does).

## 6. DIE-09 handoff (explicitly deferred)

DIE-08 intentionally stops at an in-memory/process-local seam. DIE-09 must provide:

1. **Durable screenshot storage** — authorized artifact/blob storage outside publicly served static paths; tenant-scoped, RLS-protected, immutable payloads; a per-scan reference mapping that survives process restart and replica failover.
2. **Content-addressed dedup** — SHA-256-addressed blobs so identical captures are stored once; explicit reference → digest mapping, with byte/size/hash validation on retrieval and 403/404 behaviour preserved.
3. **Reference version history** — tenant-scoped profiles keyed by brand/reference-id/version with `created_at`, source, permission and asset-hash lineage; deterministic selection rules; no silent overwrite or cross-tenant resolution.
4. **Retention** — an owner-approved TTL/deletion policy covering screenshots, raw captures and derived observations, with auditability and no raw redistribution; note the unresolved DIE-05D WhoisDS retention inconsistency and 7-day raw-scope limit are a separate source obligation.
5. **Temporal visual changes** — append-only hash/signature timelines per scan and reference, with deterministic diffs; no "continuous monitoring" claim before DIE-11/12.
6. **Cross-restart availability** — proof that an authorized screenshot endpoint resolves references and bytes after restart; replica/multi-worker behaviour is **NOT MEASURED** in DIE-08 and must be tested explicitly.

This handoff covers DIE-GAP-003, 225 and 408; it does not pass G4 (lineage/idempotency), which remains owned by DIE-06.

## 7. Evidence inventory

Primary: `core/visual/{config,hashing,ocr,reference,dom,analyzer}.py`, `core/inspection/{browser,models,orchestrator}.py`, `core/intelligence/{adapters,evidence}.py`, `core/intel.py`, `core/schemas.py`, `app.py`, `deploy/requirements.txt`, `frontend/src/lib/presentation.ts`, `frontend/src/types/proteus-api.ts`.
Controlled artifacts: `docs/intelligence/benchmarks/artifacts/die08_fixture_manifest.json`, `die08_algorithm_results.json`, `die08_performance.json`, `die08_v0_v5_comparison.json`; see `DIE_08_CONTROLLED_VISUAL_BENCHMARK.md` for labels, denominators and hashes.
Cross-references: `DIE_01_GAP_REGISTER.md` (DIE-08 annotations), `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3h`, `docs/security/DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md`, `docs/validation/DIE_08_IMPLEMENTATION_REPORT.md`.
