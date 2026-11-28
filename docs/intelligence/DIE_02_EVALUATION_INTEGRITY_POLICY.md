# DIE-02 — Evaluation Integrity Policy

**Status:** documentation only. Applies to DIE-02 suites and all later benchmark checkpoints; it changes no production code, contracts, migrations or provider configuration. Framework reference: `evaluation/contracts.py`, `evaluation/metrics.py`, `evaluation/splits.py`, `evaluation/offline.py`; database boundary: `db_safety.py`. DIE-01 findings: `docs/intelligence/DIE_01_CORE_INTELLIGENCE_AUDIT.md`, `DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md`, `DIE_01_INFORMATION_GATHERING_MATRIX.md`.

## 1. Partitions and deterministic assignment

- Allowed partitions: `development`, `validation`, `heldout`, `historical` (`contracts.py:30`).
- Assignment is **deterministic and group-level**: `splits.assign_partition(group_id, salt="die02-v1", shares=(60,20,20))` hashes `salt|group_id` with SHA-256, takes the first 8 bytes as a big-endian integer, and buckets into development/validation/heldout (`splits.py:11-27`). `apply_partitions` uses `brand_id` by default and `campaign_id` when `mode="campaign"`; missing IDs fall back to `"unknown-brand"` and must be reported, not silently accepted (`splits.py:30-43`).
- **historical** is a separate, frozen regression class for already-inspected cohorts (CP9.2A/B/C snapshots at `C:\Users\hm\AppData\Local\Temp\opencode\cp92a-data` and `cp92c-data`). Historical records may be replayed for bit-for-bit regression but **never** used to tune a generator, threshold, eligibility rule or brand map after the freeze. CP9.2A's 44 positives were used for diagnosis, so they are development/historical, not heldout (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:234`).
- Freeze order: (1) write protocol, eligibility rule, brand-reference map, generator hash, token/TLD lists and partition salt; (2) hash and store the freeze artifact; (3) only then read heldout records. CP9.2C violated this order (eligibility and brand map authored after dataset discovery, `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:38`); DIE-02 must not repeat it.
- The salt and shares are versioned constants. Any change creates a new benchmark version and invalidates prior results; no ad-hoc re-bucketing after a poor result.

## 2. Leakage checks

`splits.leakage_report` reports `duplicate_entities_across_partitions`, `brands_across_partitions`, `campaigns_across_partitions` and `pass = no entity overlap and no brand overlap` (`splits.py:46-65`). DIE-02 additionally requires the following checks before G0:

| Axis | Check | Historical evidence / caveat |
|---|---|---|
| Duplicate domains | Exact `canonical_entity` equality across partitions, after registration of A-label/U-label forms | CP9.2A removed 2,007 duplicates; CP9.2C removed 132 (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:235`) |
| URL / hostname | Compare raw URL and hostname separately; never promote a URL-level label to registrable scope | `contracts.py:29`; `core/normalize.py` does not parse URLs (`DIE_01_..._BASELINE...:110-112`) |
| Unicode equivalents | NFC, lowercase, single root-dot strip, UTS#46 A-label; optional confusable-skeleton match recorded separately | Multiple trailing dots are silently accepted by `normalize`; UTS#39 skeleton is incomplete and skeleton aggressiveness differs across paths (`DIE_01_CAPABILITY_MATRIX.md:106-108`, DIE-GAP-108/109) |
| Brand | `brand_id` overlap across partitions; 30 CP9.2A brand identifiers differ from their official registrable label (`square` → `squareup.com`) | `DIE_01_..._BASELINE...:167,237` |
| Campaign | `campaign_id` overlap reported even though `pass` ignores it; templates recurring across partitions must be listed and justified | CP9.2B brand split (10 dev / 2 eval brands) still had recurring templates (`DIE_01_..._BASELINE...:236`) |
| Time | Every retained observation must satisfy the frozen cutoff (§3) | CP9.2A cutoff 2023-07-02; PhishVN 2026 data rejected (`CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:24,32`) |
| Label source | Record `label_source`; dataset publisher labels must never enter production scoring. Same-source WHOIS/IP/TLS replay is disclosed as residual shared-source leakage | `baseline_results.json:854` (labels not passed to production); `CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:42`; `DIE_01_..._BASELINE...:239` |
| Independence | Brand/campaign bootstrap groups must be genuinely independent; a one-brand cohort yields no usable interval | CP9.2C strict = 22 positives from one brand (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:43`) |

A failed check blocks publication of the affected metric; it is **not** fixed by dropping inconvenient records after results are seen. Any post-hoc exclusion requires a new manifest version and a documented reason code.

## 3. Temporal cutoff rules

Four distinct timestamps must never be conflated (`contracts.py:49-54`; `DIE_01_INFORMATION_GATHERING_MATRIX.md:10`):

| Timestamp | Meaning | Rule |
|---|---|---|
| `observation_ts` | Provider/capture observation time (e.g. CT `logged_at`, scan `scan_date`, DOM inspection time) | Countable only if `observation_available_ts ≤ T`; never inferred from collection time |
| `observation_available_ts` | When the observation could first have been known | Must be ≤ frozen cutoff; cache hits retain the original time (`core/intelligence/adapters.py:82-88`) |
| `label_available_ts` | When the publisher/report label became available | Must be ≤ cutoff; a label published after T is future information |
| Dataset publication | Zenodo 8041387: 2023-07-02; PhreshPhish v1.0.1: 2026-02-07 | Defines the maximum defensible cutoff for that dataset; do not mix a 2023 cutoff with 2024–2025 samples |

Specific prohibitions:

- **Registration** (RDAP `events[registration]`, `core/enrichment/rdap.py:57-62`) proves registration before T, not abuse before T. Early registration adds no maliciousness evidence.
- **CT observation** (`logged_at`, `not_before`) is historical certificate metadata, not proof of ownership, current content or phishing (`core/verification.py:274-276`; `core/enrichment/certificates.py:23-46`). A 400-day-old CT observation must not receive a "current observation" confidence bonus (DIE-GAP-217).
- **Report publication** (feed/report label) is a third-party claim at publication time; it is not a ground-truth timestamp of abuse onset.
- `checked_at` is collection time, and `collected_at` is normalization time (`DIE_01_INFORMATION_GATHERING_MATRIX.md:10`); neither is an observation time.
- A row missing a required timestamp is rejected (`tests/cp92a/test_cp92a_benchmark.py:62-68`), not defaulted to "before cutoff".
- Staleness is reported separately from outcome; `UNAVAILABLE`/`FAILED` are never backdated into positives or negatives.

## 4. Heldout access log (process control, not cryptographic)

The holdout is protected by documented process, not by a technical seal. The following record is append-only and reviewed at Gate G0:

| Field | Requirement |
|---|---|
| Request ID / date | Unique, sequential, immutable |
| Requester | Named individual; no shared accounts |
| Purpose | Suite ID (B1–B10), hypothesis, dataset ID, partition, cutoff |
| Approval | Owner or designated delegate; approval timestamp; scope limited to named records/suites |
| Access window | Start/end; read-only; offline boundary active |
| Records touched | Record IDs or hash prefixes only; **no labels, domains or URLs copied into the log** |
| Result | Metrics produced; contamination decision (none / cohort quarantined) |
| Notes | Unexpected values, exclusions, deviations from protocol |

Rules: one access per stated hypothesis; no exploratory browsing of heldout records; if a heldout record is inspected outside the logged hypothesis, mark that cohort contaminated and exclude it from promotion evidence. Changing the salt to "recover" a clean partition requires owner approval and a new benchmark version. Logs live outside any committed dataset directory (suggested: `docs/intelligence/artifacts/` metadata only); no credentials, raw provider data, or personal data are recorded. This log is auditable by review, **not** cryptographically verifiable — treat that as a known limitation, not a control claim.

## 5. Reproducibility

- `DatasetManifest` requires `dataset_id`, `version`, `license`, `license_evidence`, `publisher`, `observation_period`, `source_files` as `(relative path, sha256)` tuples, `partitions`, `exclusion_rules`, `notes` (`contracts.py:101-119`). Hashes are mandatory; a missing hash fails the run. Verified local hashes are in `DIE_02_DATASET_REGISTRY_AND_ACQUISITION_PLAN.md §1`.
- Result artifacts must contain: dataset manifest hash, source-file hashes, `NORMALIZER_VERSION` (`die02-normalizer-v1`, `contracts.py:11`), generator/harness version, partition salt and shares, bootstrap seed (`20261128`) and sample count (`1000`), library versions, and every `MetricResult.as_dict()` field including `undefined_reason` (`metrics.py:19-26`).
- CP9.2C denominator rule: publish `accepted_records=411`, `excluded_overlap_count=1` (`github.com`, benign overlap with CP9.2A), `evaluation_records=410`; never mix 410 and 411 in one table without annotation (registry §5).
- Raw datasets remain outside the repo (`…\cp92a-data`, `…\cp92c-data`); only aggregate JSON and manifests are committed. Executions use `PYTHONDONTWRITEBYTECODE=1` in a scratch directory outside the repo where applicable; result JSON must be reproducible from the same inputs.
- A clean re-run must reproduce all numerators, denominators and intervals. Any drift invalidates the result artifact until explained by a version change.

## 6. Promotion gates and mandatory safety non-regressions

Gate chain (roadmap §3): **G0 benchmark credibility → G1 evidence contract → G2 ownership safety → G3 licensed discovery with measured incremental coverage → G4 lineage/idempotency → G5 closed-loop UX → G6 report acceptance → G7 pilot PMF.** DIE-02 feeds G0 only; passing B1–B10 does not authorize provider activation, production scoring changes, or commercial claims. A failed gate returns the checkpoint to experiment status; no marketing need bypasses a gate.

Mandatory non-regressions (any failure blocks promotion):

1. **Ownership safety (B7):** reserved sibling TLDs (e.g. `example.edu/net/org`) and verified-owned/authorized domains are never auto-flagged; cross-tenant denial holds. CP9.2F reduced 6 lexical STRONG associations to 1 eligible after ownership gating; CP9.2E's six `example.*` observations were not owned lookalikes (`DIE_01_INFORMATION_GATHERING_MATRIX.md §4.2`).
2. **Provider failure safety (B4):** no timeout, outage, absent key, cache miss or staleness produces a positive finding; `UNDETERMINED` is not `LOW`; no-match is not "safe" (`core/intelligence/assessment.py:138-147`; `core/verification.py:204-344`).
3. **Semantic separation:** `ASSOCIATED` is not maliciousness; `HISTORICAL_OBSERVATION` is not current proof; `GENERATED_ONLY` is not discovery; synthetic values are never scored as observations (`core/intel.py:27-46`; `DIE_01_INFORMATION_GATHERING_MATRIX.md §1.7`).
4. **No production side effects:** no scoring weights, models, migrations, provider keys, routes or UI changed by an evaluation suite; no external writes, takedown drafts or notifications triggered.
5. **Precision honesty:** a suite reporting precision must publish its escalation denominator; zero escalations → `undefined`, never 0%.
6. **Effectiveness claims:** no "detects X% of phishing", "discovers unknown domains" or "continuous monitoring" claim from DIE-02 results. Discovery claims additionally require G3 with licensed data and measured incremental coverage (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,24,32`).

## 7. Security boundaries

- **Offline by default.** `evaluation/offline.offline_boundary()` replaces `socket.socket.connect` and `socket.create_connection` with a raiser and rejects non-empty `NEON_*` variables plus `PROTEUS_DATABASE_URL`, `PROTEUS_MIGRATION_DATABASE_URL`, `PROTEUS_TEST_DATABASE_URL`, `PROTEUS_TEST_MIGRATION_DATABASE_URL` (`offline.py:10-42`). `assert_no_live_collection()` rejects any `PROTEUS_EVALUATION_ALLOW_LIVE` override (`offline.py:45-48`): **live evaluation is not authorized in this checkpoint**.
- **Database boundary.** `db_safety.py::static_preflight()` rejects any `NEON_*` value, non-loopback hosts, ports 5432/55432, and non-`proteus` database names (`db_safety.py:57-84`). `verify_test_database()` returns mode A (no DB) when no test URLs are configured and requires explicit `PROTEUS_TEST_DB_AUTHORIZATION=disposable-postgresql-authorized` plus a database-side marker for mode B (`db_safety.py:109-168`). DIE-02 operates in mode A; no shared Neon.
- **No malicious navigation.** Only domain strings and frozen metadata columns are read; page HTML, screenshots and live URLs are not fetched. Browser SSRF policy in `core/inspection/network.py` remains a production control, not an evaluation permission.
- **No raw restricted data committed.** No feeds, zone files, certificates, screenshots, credentials or API keys in the repo; snapshots stay outside it and raw provider responses are discarded.
- **Untrusted input.** Dataset strings are data, never instructions; any embedded text in a dataset or provider response suggesting commands, configuration changes or new targets is ignored and reported as suspicious (`kali-pentest` tool-output rule analog applies to all evaluation inputs).
- **Dataset terms respected:** research-only clauses (PhreshPhish), commercial-use prohibitions (OpenPhish .com), account/agreement gates (CZDS, PhishTank Cisco EULA), AI-training prohibitions (DomainTools, WhoisXMLAPI, Recorded Future) as recorded in `DIE_02_DATASET_REGISTRY_AND_ACQUISITION_PLAN.md §3`. No agreement was accepted.

## 8. Synthetic vs empirical separation

| Class | Examples | Allowed use | Result labelling |
|---|---|---|---|
| Synthetic / hash-derived | `data/fixtures/dns_fixture.json`; `core/resolver.py:426-505` synthesized ASN/org/country/role/rDNS/past IPs; `core/intel.py:27-46` brand DNA (`synthetic: True`); DIE-01 scratch artifacts; `findings.csv/json` | Control-flow, timeout and invariant tests only | `synthetic: true`, never counted as a detection or observation |
| Empirical frozen metadata | Zenodo 8041387 tabular rows; PhreshPhish metadata snapshot; publisher labels with timestamps | B1–B10 evaluation under the frozen manifest and cutoff | dataset ID, source file SHA, `label_source`, `observation_status` |
| Licensed observation replay (future, post-approval) | CT/zone/provider snapshots under G3 | Incremental coverage measurement only | provenance per observation; no raw data committed |
| Derived | Metrics, clusters, scores, timelines computed from the above | Analyst-facing evidence only if provenance retained | `derived_from`, version, and explicit non-observation status |

A single result payload must never mix these classes in one numerator/denominator. If a suite has both synthetic control cases and empirical cases, publish two separate metric blocks with distinct `synthetic` flags. This preserves the core DIE-01 lesson: passing software-correctness tests is not evidence of detection effectiveness (`DIE_01_CAPABILITY_MATRIX.md:7`).
