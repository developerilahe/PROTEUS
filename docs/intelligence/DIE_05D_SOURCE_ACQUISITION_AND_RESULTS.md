# DIE-05D — Source Acquisition and Results (bounded internal research; evidence scope)

**Status:** documentation and evidence-synthesis only. This document makes no code, test, CI, account, credential, purchase, download, live provider request, deployment or gate-pass change. **Date:** 2026-11-29. **Repository baseline at writing:** `ec4e420974a90f805e888e7a15c8659a1db58f4a` (`HEAD`; tracked tree clean apart from pre-existing untracked `frontend/dist/` and `node_modules/`).

**Authoritative order:** DIE-07C → DIE-05C → **DIE-05D** → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16. DIE-06 production promotion remains **DEFERRED** and gated on G3-B/C/G4.

## 0. Frozen inputs (read directly; hashes as recorded in the artifacts)

The two DIE-05D manifests are frozen artifacts present in the working tree at baseline `ec4e4209…` (untracked at authoring time; inclusion in the final integrated commit is the parent/owner step). Their bytes are not rewritten here.

| Artifact | Frozen content | Recorded SHA-256 |
|---|---|---|
| `docs/intelligence/benchmarks/artifacts/die05d_acquisition_manifest.json` (`schema: die05d-acquisition-manifest-v1`) | `source_id: whoisds_free_nrd_domains_only`; product: **2026-11-28 free domain-only NRD list, 70,000 domains, no WHOIS data**; `access_date: 2026-11-29`; official pages: WhoisDS newly-registered-domains and terms-of-use | **`4236219d…`** (full value in artifact) |
| `docs/intelligence/benchmarks/artifacts/die05d_brand_profiles.json` (`schema: die05d-brand-profiles-v1`) | `frozen_at: 2026-11-29T14:01:30.453670+00:00`; `freeze_precedes_acquisition: true`; `ownership_state: UNKNOWN`; **5 real research brands**: Blender (`blender.org`), KeePass (`keepass.info`), Mastodon (`joinmastodon.org`), OpenStreetMap (`openstreetmap.org`, alias `OSM`), RustDesk (`rustdesk.com`) | **`eef81057…`** (full value in artifact) |

**Authorized bounded scope (manifest `scope`):** 1 snapshot; ≤100,000 source records; ≤104,857,600 bytes compressed and decompressed each; **5 research brands**; $0 financial expenditure; 7-day raw retention; **0** live suspicious-website visits; **0** external enrichment API calls. Raw storage is outside Git in an approved temp directory; no raw records in artifacts. The stated authorization basis is the DIE-05D directive naming this exact source and bounded scope — it is **not** a broad commercial licence.

**Do not conflate brand populations.** The authoritative DIE-05C synthetic corpus has **6 synthetic brand profiles** (`northstar`, `lumenpay`, `vertexpay`, `vortexpay`, `solara_pay`, `solara_labs`; frozen config SHA-256 `b64b247e6…`, `brand_profiles.count: 6`). DIE-05D uses **5 real research brands** with `ownership_state: UNKNOWN`. Older "3 brands" figures in `CP9_1C_1_PERMUTATION_INTELLIGENCE_IMPLEMENTATION_REPORT.md` and `DIE_01_CAPABILITY_MATRIX.md` describe a different local benchmark and are not the denominator for either checkpoint.

## 1. Exact permission assessment (G3-B; historical meanings preserved)

The historical gate definition "source/license approval" (DIE-05B; `DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`) is not redefined. The consolidated interpretation is: a licensed source **and** the resolved exact permission cell for the named activity, in writing. Status: **NOT PASSED**.

Verified clauses (official pages accessed 2026-11-29; recorded in the frozen manifest and in `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md §3 / SRC-NRD-WHOISDS-FREE`):

- Product page, free "Only Domains, No Whois Data" list: *"may be reused, including for commercial purposes, without a license and without any payment."* This is an **explicit commercial-reuse clause**.
- Terms of use: *"NO REDISTRIBUTION: You may NOT redistribute our data to other parties"*, plus a one-user-per-account rule.
- Server retention window inconsistency (3 days in one clause, 10 days in another) remains **UNRESOLVED**; coverage is ~70,000 domains/day (a deterministic daily subset, not full global NRD), 1,500+ TLDs claimed.

Exact-use cells recorded in the frozen manifest:

| Activity | Manifest cell | Assessment here |
|---|---|---|
| One snapshot download and local processing | `PERMITTED` | Within bounded internal research scope only; not authorized by this document |
| Matching against frozen research brands | `PERMITTED` | Internal research use; no product claim |
| Temporary raw retention | `PERMITTED_WITHIN_7_DAY_SCOPE` | 7-day TTL only; raw data outside Git |
| Internal aggregate evaluation statistics | `PERMITTED` | L1 measurement only, with denominators |
| Internal candidate review package | `PERMITTED` | Internal only; no customer delivery |
| Commercial SaaS processing | `PERMITTED_BY_EXPLICIT_REUSE_CLAUSE` | Textual permission exists, but see blocked cells below — **not** a product activation approval |
| Persistent derived findings | `UNRESOLVED_BLOCKED` | No derived-rights grant; remains blocked |
| Customer display / customer-facing reports | `UNRESOLVED_BLOCKED` | Likely redistribution; requires written clarification (OD-D1) |
| Raw redistribution | `PROHIBITED` | Absolute ToS prohibition |

**Conclusion:** bounded **internal research** may qualify under the explicit reuse clause (subject to written clarification of whether internal storage/derived use counts as redistribution, OD-D1). **Commercial activation stays BLOCKED**: customer-facing and persistent-derived operations are `UNRESOLVED_BLOCKED`, raw redistribution is `PROHIBITED`, and no owner decision OD-D1…OD-D7 / B-01…B-15 has been recorded as granted. Sources with all 17 qualification dimensions resolved for the target use remain **0 of 15**; executed provider requests by this delivery are **0**. The source may be selected **for FURTHER RESEARCH ONLY** — never for production or customer-facing use. G3-B **NOT PASSED**; no gate pass follows from a download or a match count.

## 2. Results by level

All metrics below use explicit denominators. `UNKNOWN`, `UNDEFINED` and `BLOCKED` are never written as `0` when the denominator is unavailable.

| Level | Definition | Status | Denominator / boundary |
|---|---|---|---|
| **L1 — discovery coverage** | Measurable from real observations: source records ingested, canonical registrable domains, unique contribution against the frozen prior set, brand-conditioned matches. | **MEASURABLE FROM REAL OBSERVATIONS; awaiting re-read of the parallel experiment artifact** (see §3) | Authorized ceiling 1 snapshot / ≤100,000 records / 5 brands. No L1 value is asserted by this document before its artifact is re-read. |
| **L2 — brand association** | Human-confirmed relationship between an observed registrable domain and one of the 5 frozen brands. | **AWAITING_HUMAN_ANNOTATION** (instrument packaged) | 0 completed annotation records / 5 frozen brand profiles; the blinded instrument in `BENCHMARK_ANNOTATION_INSTRUCTIONS.md` is packaging only. Lexical or matcher similarity is not an annotation. Metrics `UNKNOWN` until annotated; annotated denominator to be fixed before pull. |
| **L3 — threat detection** | Independent security verdicts on observed candidates. | **BLOCKED — NO INDEPENDENT LABELS** | Independent threat labels **0 / 0**; precision, recall, calibration and false-positive burden `UNKNOWN`. `NO_THREAT_VERDICT` is absence of a verdict, **not** a benign label; discovery never establishes maliciousness. |
| **L4 — customer protection** | Customer-visible protection claim (display, alerts, reports). | **BLOCKED — NO OWNERSHIP INVENTORY AND NO DISPLAY RIGHT** | Owner-signed authoritative inventory **0 / 1** required; customer display and customer-facing reports `UNRESOLVED_BLOCKED`; persistent derived findings `UNRESOLVED_BLOCKED`; raw redistribution `PROHIBITED`. |

No product effectiveness claim is made at any level. L1 volume/coverage numbers, even when measured, are not L2/L3/L4 evidence.

## 3. Experiment artifacts (re-read rule)

The companion `DIE_05D_ANNOTATION_PROTOCOL.md` fixes denominators and label requirements. At authoring time the only DIE-05D artifacts present are the two frozen manifests in §0; no experiment-result or annotation artifact had been produced/re-read. Therefore:

- L1 values sourced from a real NRD observation artifact are **UNKNOWN — NOT RE-READ** until that artifact exists and is read directly; the ceiling above is an authorization bound, not a result.
- L2 is **AWAITING_HUMAN_ANNOTATION**; the packaged blinded instrument (`BENCHMARK_ANNOTATION_INSTRUCTIONS.md`) has been re-read, but no completed annotation CSV has been produced/re-read. Any future counts must be quoted with annotator identity and adjudication rule.
- Any later update must cite the artifact filename and its recorded SHA-256, and must preserve the historical values and gate meanings in this document. A re-read alone never upgrades `UNKNOWN`/`BLOCKED` to a pass.

## 4. Corrections to experiment-affecting DIE-05C discrepancies (scoped)

Only experiment-affecting discrepancies are corrected; historical artifacts, their bytes and gate meanings are preserved.

| # | DIE-05C-level discrepancy | Authoritative value used in DIE-05D | Why it matters |
|---|---|---|---|
| 1 | "Three synthetic brand profiles" carried over from unrelated local benchmarks | **6** frozen synthetic profiles in `die05c_frozen_config.json` (SHA `b64b247e6…`); DIE-05D separately freezes **5** real research brands (`eef81057…`) | Brand count is the denominator for per-brand coverage and holdout claims |
| 2 | Global "eight-slot budget" reading | Production verification/live-request cap is **8 per brand scan** (`VERIFICATION_REQUEST_CAP = 8` in `core/permutations.py`, `DynamicResolver.LIVE_CAP = 8` in `core/resolver.py`, applied per scan in `app.py`); DIE-05C's `K=8` is an offline ranking depth, not the production budget | Equal-budget comparisons must use the per-brand production cap; a global-8 reading misstates both arms |
| 3 | Canonical hostname counts tied to ranking depth | **1,248 / 1,250** unique valid canonical hostnames is a source-layer canonicalization result, independent of `K=8/20/50/100/250`; the 250-entity D1 pool is a retention cap, not a hostname count | Prevents a source-layer count being reported as a ranked/retained result |
| 4 | Source-neutral M4 ranking treated as the production scheduler | DIE-05C's source-neutral M4 key is an **offline experimental control** (`experiments/discovery/die05c_scheduler.py`); the actual production scheduling path is not that key | G4 requires equal-budget improvement on the production scheduler with lineage/idempotency; owned by DIE-06, not passed here |
| 5 | Claim that browser rerun lacks execution evidence | Browser E2E execution evidence **exists in the repository**: the `379eaacf…` artifact records `PASSED`, and `tests/test_die07c_browser_e2e.py` implements the `_unexpected_browser_errors` JS-error classifier / `no_unexpected_browser_javascript_errors` check. `die05c_correction_record.json` DIE05C-C6 still qualifies the earlier `PASSED` (uncaught `loopGate` `pageerror`; run at `9043f0b7…`) and the baseline `ec4e4209…` artifact is `SKIPPED`; no committed artifact proves a full run at the final integrated SHA. Preserve both facts; do not rewrite either artifact. | Corrects an evidence-availability statement without changing the historical JS-error acceptance qualification |

## 5. Gate, gap and decision status

| Item | Status |
|---|---|
| G3-B source/licence approval | **NOT PASSED** — internal research may qualify; commercial activation, customer display and persistent-derived use blocked; 0 authorizations granted |
| G3-C independent-label incremental coverage | **LIKELY NOT PASSED / BLOCKED** — pass requires independent labels **and** equal per-brand budgets; 0 labels, 0 equal-budget labelled arms today |
| G4 equal-budget production improvement | **NOT PASSED BY DIE-05D — owned by DIE-06**; no production scheduling-path ablation, no lineage/idempotency evidence |
| DIE-GAP-006/237/402/406/416 | **OPEN** — no production discovery integration or licensed production source |
| DIE-GAP-400/414/415 | **OPEN** — L3/L4 effectiveness `UNKNOWN`, denominator 0 independent labels |
| DIE-06 production promotion | **DEFERRED** — gated on G3-B/C/G4 |
| Live validation / commercial activation | **BLOCKED — 0 requests by this delivery**; one consolidated owner decision required for any broader use |

**Decision:** the WhoisDS free domain-only NRD snapshot may be treated as a **FURTHER RESEARCH** candidate only, under the frozen scope and with raw data outside Git, no customer display, no derived product, no benchmark publication and independently authored held-out labels. It is **not** selected for production, for a commercial feature, or for G3-C/G4.

## 6. Non-authorization and evidence inventory

Nothing here authorizes account creation, agreement acceptance, balance checks, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, production discovery integration, label creation or any gate pass. Bounded results, once produced, must be reproducible from the frozen manifests and recorded SHA-256 hashes with raw bodies outside Git; no raw provider data is committed.

Evidence read: `die05d_acquisition_manifest.json`, `die05d_brand_profiles.json`, `BENCHMARK_ANNOTATION_INSTRUCTIONS.md` (packaged instrument only; no completed labels), `die05c_frozen_config.json`, `die05c_correction_record.json`, `die07c_browser_e2e.json` (committed blobs at `379eaacf…` and `ec4e4209…`), `tests/test_die07c_browser_e2e.py`, `core/permutations.py`, `core/resolver.py`, `app.py`, `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md §3`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `DIE_05C_IMPLEMENTATION_REPORT.md`, `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md §§7–9`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3`, `docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`.


## Actual real-data results (post-acquisition)

Acquired one WhoisDS free domain-only snapshot (`nrd_2026-11-28.zip`, ZIP SHA-256 `f81c61c6f000d523858c74c2a736ffa1643d5b340e839389c9f314aa65adac14`, compressed 583,291 bytes, extracted `domain-names.txt` 1,153,277 bytes). Safety-checked: one safe member, no traversal, no decompression bomb. 70,000 lines read; 21 malformed rejected; 9 duplicates (9/70,000 = 0.000129); 69,970 eligible observations; 0 ineligible. No raw domain enters Git or committed artifacts.

Per brand (generated / observed / overlap / observed-and-not-generated; M4-selected under D0=D2; selected at K=8; abstentions/generated):
- blender 287 / 0 / 0 / 0; 133; 8; 154/287 (0.537)
- keepass 291 / 0 / 0 / 0; 133; 8; 158/291 (0.543)
- mastodon 386 / 0 / 0 / 0; 211; 8; 175/386 (0.453)
- openstreetmap 403 / 0 / 0 / 0; 221; 8; 182/403 (0.452)
- rustdesk 307 / 0 / 0 / 0; 146; 8; 161/307 (0.524)

D1 retained 0 and filled 0/8 slots per brand; D2 equals D0 because the snapshot contained no M4-positive brand names (the single lexical hit `megablender.co` scored 0). P0 (actual production generation plus `rank_candidates`) selected 8 per brand. Schedulers D2–D5 selected 8 each with 0/8 displacement. Per-brand budgets held: generation ≤2,000, retention ≤250, investigation selection 8 (max 40 across arms). K=20/50/100/250 are offline diagnostics only; no live verification of selections was performed. Label-dependent metrics remain UNKNOWN with zero independent labels; `NO_THREAT_VERDICT` preserved.

Performance: parse 872.6 rec/s (70,000), canonicalize 3,962.9/s (69,970), match 29,330.5/s (69,970), rank 13,161.2/s (4,220 views), wall 196.7 s, peak 261.9 MB, storage amplification 99.7×. Resume replay exact; bad checkpoint FAILED. No extrapolation.
