# DIE-05D — Annotation Protocol and Evidence Levels

**Status:** documentation-only protocol. This document creates **no labels**, performs no annotation, makes no code/test/CI change and passes no gate. **Date:** 2026-11-29. **Baseline:** `ec4e420974a90f805e888e7a15c8659a1db58f4a`.

Historical gate meanings (`docs/architecture/DIE_07B_DURABLE_PROVIDER_ACCOUNTING.md §3`) and the DIE-05C gate interpretations are preserved verbatim; this protocol only states what evidence each level requires.

## 1. Frozen frame for any annotation

| Item | Frozen value | Source |
|---|---|---|
| Research brand profiles | **5 real brands**, `ownership_state: UNKNOWN`, `freeze_precedes_acquisition: true`, SHA-256 `eef81057…` | `die05d_brand_profiles.json` |
| Acquisition scope | 1 WhoisDS free domain-only NRD snapshot; ≤100,000 records; ≤100 MiB; 5 brands; $0; 7-day raw retention; 0 live site visits; 0 external enrichment calls; SHA-256 `4236219d…` | `die05d_acquisition_manifest.json` |
| DIE-05C synthetic reference corpus | **6 synthetic brand profiles**, frozen config SHA-256 `b64b247e6…` — **not** the DIE-05D annotation target | `die05c_frozen_config.json` |
| Production per-brand verification cap | **8 slots per brand scan** (`VERIFICATION_REQUEST_CAP`/`LIVE_CAP` = 8), 250 retained candidates, 2,000 generated, 20 inspections, 20 observations | `core/permutations.py`, `core/resolver.py`, `app.py`; DIE-05C correction §4 |
| DIE-05C independent labels | **0 / 20–30** held-out brands; partitions `NOT_INSTANTIATED_NO_POPULATION`; leakage checks `NOT_RUN` with 0 records / 0 partitions / 0 datasets; salt `die05c-v1` UNFROZEN | `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md` |

The "3 brands" figures in older CP9.1C/DIE-01 reports belong to a different local benchmark and are not an annotation denominator here.

## 2. Level definitions — no level implies the next

| Level | Question it can answer | Required evidence | Current status |
|---|---|---|---|
| **L1 — discovery coverage** | Did the source surface registrable domains not already in the frozen prior set, for the 5 frozen brands? | Real observation artifact with explicit denominators; frozen inputs and hashes; source-layer canonicalization | **MEASURABLE FROM REAL OBSERVATIONS** — awaiting re-read of the parallel experiment artifact; no value asserted here |
| **L2 — brand association** | Does a human confirm that an observed name targets one of the 5 frozen brands? | Independently authored labels with annotator identity and adjudication rule, frozen before pull | **AWAITING_HUMAN_ANNOTATION** |
| **L3 — threat detection** | Do independent verdicts show detection value on held-out entities? | Independent security labels from a separate publisher/analyst, hard negatives, campaign/temporal holdout | **BLOCKED — NO INDEPENDENT LABELS** |
| **L4 — customer protection** | Can a customer-facing claim be made? | Owner-signed inventory plus resolved display/derived rights | **BLOCKED — NO OWNERSHIP INVENTORY; DISPLAY RIGHTS UNRESOLVED** |

L1 volume is not L2 relevance, L2 relevance is not L3 maliciousness, and none of them is L4 protection.

## 3. L1 measurement contract (denominators)

When the real observation artifact is re-read, report exactly these counts, each with its own denominator; do not substitute a DIE-05C synthetic number:

1. Source records admitted / **≤100,000** authorized ceiling.
2. Unique valid canonical **registrable domains** (eTLD+1) / admitted records; record rejects and duplicates separately.
3. `U = S − P` observed-and-not-in-prior-set domains / unique registrable domains; overlap `O = S ∩ P` / unique registrable domains.
4. Brand-conditioned matches to the **5** frozen profiles / unique registrable domains; matcher relevance is not an annotation.
5. Post-`K` retained candidates at the **per-brand 8-slot** production budget / admitted candidates; any other `K` is an offline diagnostic.
6. Freshness, provider failures/staleness and dedup inflation with their own denominators.

Canonical hostname counts (DIE-05C: **1,248 / 1,250** source records) are a source-layer canonicalization result and must **not** be tied to ranking depth `K=8/20/50/100/250` or to the 250-entity retention cap. Source-neutral M4 ranking is an offline experimental control, **not** the production scheduler; an equal-budget G4 claim requires the actual production path with lineage/idempotency.

## 4. L2 annotation contract (AWAITING_HUMAN_ANNOTATION)

Minimum fields any future annotation package must carry (proposed here; no package is instantiated by this document):

- `annotator_id` / independent labelling party, `annotated_at`, `adjudication_rule`, `label_source`, `label_scope`, `label_confidence`;
- frozen `brand_profiles_sha256` (`eef81057…`) and acquisition manifest SHA-256 (`4236219d…`);
- entity identity at registrable-domain layer, not raw hostname-only;
- explicit classes for confirmed brand targeting, benign homonym/unrelated, parked/shared-hosting control, and ambiguous/unresolved; do not infer maliciousness at this level.

**Packaged instrument (re-read; no completed labels):** `docs/intelligence/BENCHMARK_ANNOTATION_INSTRUCTIONS.md` is a blinded, internal-use-only annotation instrument for this checkpoint. It withholds arm, rank, matcher score, scheduler and source; forbids visiting candidates, LLM/copied verdicts and cross-dimension inference; and requires three independent dimensions — `brand_relationship` (`ASSOCIATED`/`NOT_ASSOCIATED`/`AMBIGUOUS`/`UNKNOWN`), `authorization` (`VERIFIED_OWNED`/`VERIFIED_AUTHORIZED`/`VERIFIED_NOT_OWNED`/`CONFLICTED`/`UNKNOWN`) and `security_verdict` (`CONFIRMED_MALICIOUS`/`CONFIRMED_BENIGN`/`SUSPICIOUS_UNCONFIRMED`/`UNKNOWN`). All status columns start `UNKNOWN`, and `UNKNOWN` is an expected answer. No completed CSV has been re-read, so L2 remains **AWAITING_HUMAN_ANNOTATION**; the instrument's existence is packaging, not evidence.

Requirements inherited from `DIE_05C_RESUMPTION_HANDOFF.md §6` and `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`:

- 20–30 owner-supplied unseen brands frozen with generator hash, brand map, TLD/token dictionaries and partition salt **before the first pull**; current count **0 / 20–30**.
- Labels authored separately from the acquired source, generation output, matcher scores and brand-string similarity.
- Campaign-grouped / temporal holdout and a leakage log for every held-out inspection; leakage checks currently `NOT_RUN — NO ELIGIBLE POPULATION` (0 records / 0 partitions / 0 datasets).
- The artifact field `independently_validated_relevance` in DIE-05C is a documented misnomer for matcher-relevance counts and must not be treated as an L2 label.

With 0 annotation records, L2 precision/confirmation rates are **UNKNOWN / UNDEFINED** (`undefined_reason: awaiting_human_annotation`), never `0`.

## 5. L3 detection contract (BLOCKED)

- Requires independent security verdicts from a publisher/analyst separate from the annotator, plus hard negatives: benign lexical lookalikes at the same threshold, reserved sibling TLDs, and parked/shared-hosting controls.
- Denominators: independent threat labels **0 / 0**; labelled true positives **0 / 0**. Precision, recall, incremental labelled coverage, cost per labelled true positive, novel-brand count and false-positive burden are **UNKNOWN / BLOCKED**, never `0`.
- `NO_THREAT_VERDICT` means no threat classification was made — not a benign label — and must not be inverted into a negative signal. Provider-reported ASN/country/WHOIS fields are enrichment observations with provenance, not threat verdicts. Association edges are not common control or maliciousness (`DIE-GAP-313`).

## 6. L4 protection contract (BLOCKED)

- Requires an owner-signed authoritative inventory with `VERIFIED_OWNED` / `VERIFIED_AUTHORIZED` → `PROTECTED`, and unknown / expired / revoked / conflicted → `ABSTAIN`; independent compromise → `ESCALATE`. Inventory count today **0 / 1**.
- Hard invariants: zero false suppression of genuine threats and zero auto-flagging of verified-owned/authorized domains. DNS control is not ownership.
- WhoisDS exact-use cells for customer display, customer-facing reports and persistent derived findings are `UNRESOLVED_BLOCKED`; raw redistribution is `PROHIBITED`. Even with labels, L4 stays blocked until those rights and the inventory are resolved in writing.

## 7. Equal-budget and gate consequences

G3-C passes only with **independent labels and equal budgets**. Equal budget means the same **per-brand production caps** (2,000 generated / **8 per-brand verification slots** / 250 retained / 20 inspections / 20 observations) for every arm, with frozen inputs, offline replay from manifests with SHA-256, and discovery separated from enrichment. Today: independent labels **0**, equal-budget labelled arms **0 / 2**, live requests **0**, replica runs **0**. **G3-C is LIKELY NOT PASSED (BLOCKED).** G4 is **NOT PASSED BY DIE-05D** and remains owned by DIE-06. DIE-06 promotion is **DEFERRED** on G3-B/C/G4.

## 8. Evidence inventory

`die05d_brand_profiles.json`, `die05d_acquisition_manifest.json`, `BENCHMARK_ANNOTATION_INSTRUCTIONS.md` (packaged instrument; no completed labels re-read), `die05c_frozen_config.json`, `die05c_frozen_config.json::scheduler`, `experiments/discovery/die05c_scheduler.py`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `DIE_05C_RESUMPTION_HANDOFF.md §§4–7`, `DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md §§3–4,7`, `DIE_06_PRODUCTION_DISCOVERY_HANDOFF.md §§7–9`, `DIE_05D_SOURCE_ACQUISITION_AND_RESULTS.md`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md`.
