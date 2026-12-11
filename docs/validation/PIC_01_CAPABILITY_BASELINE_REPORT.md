# PROTEUS PIC-01 — Detection Capability Baseline and Bottleneck Analysis

**Branch:** `feature/pic-01-capability-baseline` · **Base:** `main` @ `29516673`
(docs on top of accepted hosted release `ab8f6d1a`; preserved, not modified)
· **Expenditure: $0** · No network requests, no AI inference, no production
DB writes, no push/deploy. Owner working-tree changes present at start were
preserved and are **not** part of this commit (see §12).

**Reproduce (one command, offline):**

```
python -m evaluation.pic01_baseline
```

Writes `docs/validation/pic-01/{baseline-results,pipeline-resource-profile,assessment-error-analysis,evidence-completeness,dataset-suitability}.json`.
Backlog: `docs/validation/pic-01/improvement-backlog.md` (PIC01-B01…B10).

## Executive summary (owner questions)

**1. Three biggest measured intelligence limitations.**
(a) *Verification starvation under the live budget:* at the production
budget-8 cap only **2 of 80** development records (2/120 full corpus,
0/40 held-out historically) ever reach assessment — 76 dev records are
deferred before any evidence is looked at. The system generates
1,632 unique candidates for the 5 corpus brands but verifies 8 per brand.
(b) *Assessment cannot credit legitimate evidence:* scoring is
additive-positive only, so established age/SPF/DMARC earn no offset and
mere existence (live A/MX) earns +9 risk points; **11 of 26** evaluated
development negatives sit at HIGH tier (full corpus: 15/35), all with
confidence 15/LOW — tier and confidence contradict each other.
(c) *No independent way to measure real effectiveness:* website and visual
evidence are absent from 78/78 evaluated dev records, and no local dataset
is brand-mapped in both classes (PhreshPhish eligible population contains
0 benign records), so historical effectiveness remains NOT EVALUABLE.

**2. Caused by implementation defects?** One genuine scoring-semantics
defect-class finding: existence observations counted as risk points are
the marginal contributor in 10/11 elevated dev negatives (PIC01-B02) —
that is incorrect evidence interpretation in code, not just triage taste.
No invariant violations were found (missing evidence abstains correctly
9/9 evaluated; stale/conflicting reputation contributes no threat points).
The 2 `not_generated` dev records are a *corpus template* mismatch
(PIC01-B10), not a generator defect.

**3. Caused by unavailable evidence?** Yes, substantially: budget-8 blocks
evidence collection entirely (76/80 dev deferred); website/visual/
historical-live dimensions are not collected by the offline corpus at all
(78/78 not_collected); reputation is a fixture flag, not a provider result
(62/78 not_collected, 7 conflicting, 3 stale, 6 unavailable).

**4. Caused by evaluation methodology?** Yes: the only runnable corpus is
synthetic fixtures whose labels are construction classes; two template
domains are unreachable by the production generator; LegitPhish/PhiUSIIL
cannot measure PROTEUS at all; PhreshPhish cannot measure FPR. DEMO-03C's
corrected accounting (evaluated-only abstention credit, dual denominators)
is retained throughout PIC-01.

**5. Implement first?** PIC01-B01 needs an owner decision (budget/staging),
so the first *engineering* step is PIC01-B05's corpus design plus the
B02/B03 ablation experiments on the development partition — these are
$0, offline, and prerequisite to trusting any effectiveness claim.

**6. How will improvement be measured?** Same corrected metrics
(`evaluation/demo03b_metrics.py:corrected_metrics`): evaluated/deferred/
not-generated reconciliation, emission with evaluated-only *and*
full-corpus denominators, elevated-priority counts, evaluated-only
abstention — on development first, held-out touched once after freezing.

**7. Achievable without paid services?** The diagnostic findings, ablation
experiments, corpus-v2 fixtures, and ranking/budget-staging *design* are
all $0. Public CC-licensed brand-mapped data would be needed for B05;
live provider activation (B06) is owner-gated and may incur quota cost —
not assumed here.

**Verdict: PASS as a diagnostic checkpoint** (baselines reconciled,
bottlenecks measured, backlog actionable). A PASS does **not** mean
detection effectiveness improved; no production behaviour was changed.

## 1. Frozen baseline reconciliation (§5)

- Corpus checksum verified: `docs/validation/demo-03a/corpus.jsonl`
  sha256 `bf79bd94…f918` matches DEMO-03A manifest and DEMO-03B's frozen
  `corpus_sha256` (`ef017be8` implementation revision). Historical
  artifacts were not modified by PIC-01 (hashes recorded in
  `baseline-results.json`; the one pre-existing owner diff to
  `demo-03a/baseline-results.json` touches only two `runtime_ms` values
  and is excluded from this commit).
- Development partition (80 records) reproduced **exactly** against frozen
  DEMO-03C development aggregates in both modes
  (`matches_frozen_development: true`):
  - unlimited: 78 evaluated, 69 emitted; positives 43/43 evaluated emitted,
    negatives 26/26 emitted of which **11 elevated**; abstention 9/9 evaluated-correct.
  - budget8: **2 evaluated, 76 deferred, 2 not_generated**; abstention 0 credited (9 deferred, not credited).
- Historical full-corpus results preserved verbatim (not recomputed here):
  unlimited 117/120 evaluated; budget-8 2/120; held-out budget-8 0/40;
  elevated negatives 15/35. Held-out records were **not** profiled, tuned,
  or used for any decision in PIC-01 — `profile_development` raises if
  handed a held-out record (regression-tested).
- Metric distinctions preserved: emission (candidate inclusion) ≠
  investigation priority (WATCH) ≠ elevated priority (HIGH/CRITICAL) ≠
  POSITIVE polarity (≥1 positive observation; establishes existence, not
  suspicion) ≠ abstention (evaluated-only) ≠ confirmed maliciousness
  (NOT EVALUABLE in this corpus).

## 2. Actual detection architecture (§4)

```
brand input (app.py run_scan_job)
  └─[1] generate()              core/permutations.py:438  (rank_by_similarity=True)
  └─[2] normalize/dedup         core/normalize.py, core/discovery/deduplication.py
  └─[3] scheduler plan          core/intelligence/orchestrator.py:49
  └─[4] resolver.resolve()      core/resolver.py (once per planned domain; app.py:1479)
  └─[5] eligibility             core/verification.py:assess_verification
  └─[6] scoring                 core/scoring.py:analyze_candidate → core/analysis/risk.py:calculate_risk
  └─[7] emission gate           core/verification.py:should_emit_finding
  └─[8] persistence             app.py:1798+ (durable write failure-isolated, never alters tier)
  └─[9] presentation/reporting  finding schemas, confidence (core/analysis/confidence.py), PDF (core/reporting/)
        (optional inspection between [6] and final [6]: app.py:1517-1567, re-assess + assess_domain)
```

| Stage | Implementation | Limits | Failure/timeout behaviour |
|---|---|---|---|
| 1 Generation | `permutations.generate` (18 techniques) | global 2000, technique 250, context 24, TLD 32 | invalid domains dropped, never truncated into validity |
| 2 Dedup/rank | `deduplication.deduplicate_candidates`, `similarity.rank_candidates` | ASCII-form key; highest-weight canonical wins | deterministic; provenance merged |
| 3 Allocation | `VerificationScheduler.plan` | 8 requests/brand when `online_enrich`, else unlimited (`app.py:1449`); cache reuse first | excess → `unverified_budget` decisions; deferred stored ≤250 rows (`DISCOVERY_CANDIDATE_CAP`) |
| 4 Evidence | `resolver.resolve` (DNS/RDAP/cert/reputation fan-out per request) | live scan 40 s, domain 3 s (`core/resolver.py:63-64`) | per-lookup timeouts → LOOKUP_FAILED; scan continues; failures never fabricate evidence |
| 5 Eligibility | `verification.assess_verification` | — | timeouts → UNKNOWN/INCONCLUSIVE, ineligible; stale cert/reputation → HISTORICAL only |
| 6 Scoring | `calculate_risk` (caps: technique 50, similarity 25, lure 10, infra 15; +threat 20/branding 15/forms 25/redirect 10 only via inspection/intel paths) | tiers CRITICAL ≥75, HIGH ≥55, WATCH ≥35 (subdomain ≥60) | no signals → no finding; allowlisted/brand registrable → None |
| 7 Inclusion | `should_emit_finding` | heuristic ∧ eligible | budget-exhausted → INCONCLUSIVE assessment, never emitted as observed |
| 8 Persistence | `persistence_service.prepare_durable_evidence` | additive only | exception → scan still succeeds, history "unavailable" |
| 9 Presentation | schemas + `calculate_confidence`, reports | legacy score/tier retained for API compat alongside final assessment | final assessment tier replaces displayed tier (`app.py:1653-1657`) |

Active vs inactive: the DIE-10 unified assessment is **shadow-only**
(`app.py:1757` — never feeds tier/gates). `core/experimental/*` is not on
the scan path. Provider adapters WhoisJSON/IPinfo are production code but
**default-off**; WhoisFreaks/DNSniffer are experimental clients denied at
durable/customer sinks; AbuseIPDB/Pulsedive/OTX exist only as HCD
operations; URLhaus blocked by licensing (DEMO-03C §2 matrix, unchanged).

## 3. Resource & coverage diagnostics (§6, development partition)

Stage accounting (both modes generate identically; full table in
`pipeline-resource-profile.json`):

| Quantity | Unlimited | Budget-8 |
|---|---:|---:|
| Generated raw (5 brands) | 1,706 | 1,706 |
| Invalid / technique-cap dropped | 0 / 0 | 0 / 0 |
| Duplicates collapsed in dedup | 74 (4.3%) | 74 |
| Unique candidates (291–352/brand) | 1,632 | 1,632 |
| Global-cap truncation | 0 | 0 |
| Scheduler-planned | 1,632 | 40 (8/brand; 1,592 budget-exhausted) |
| Dev records evaluated / deferred / not-generated | 78 / 0 / 2 | **2 / 76 / 2** |
| Dev emitted | 69 | 2 |
| Correct abstentions (evaluated only) | 9/9 | 0 credited (9 deferred) |
| Records with ≥1 unavailable dimension | 6 | 0 of 2 evaluated |

Timings (wall-clock, order-dependent — counts above are the deterministic
result): generation+dedup+ranking dominates offline CPU (ranking is the
single most expensive stage, ~12–96 ms/brand across the two runs);
scoring over 78 records ≈41 ms, verification ≈3 ms, scheduler ≈7 ms.
Memory: tracemalloc peak 1.41 MiB during the unlimited dev profile
(comparative only; tracemalloc overstates). Repeated computation:
production calls analyze+assess twice + final `assess_domain` per planned
domain (`app.py:1485,1488,1555,1560`); the diagnostic calls each interface
once per record plus explicit breakdown/confidence calls (78 each) to
expose the same surfaces. Bottleneck conclusion: **CPU is not the
constraint offline — the request budget is.** At cap 8, 97.5% of unique
candidates and 95% of dev records are excluded before evidence collection.

## 4. Assessment error analysis (§7)

11/26 evaluated dev negatives are HIGH (none CRITICAL in dev subset;
full-corpus elevated = 15/35). Per-record traces (signals with
provenance, breakdown, confidence, dimensions, rationale) are in
`assessment-error-analysis.json`. Measured structure, identical across
all 11: confidence **15/LOW** for every record; breakdown
technique 32–37 + similarity 12 + lure 0–6 + infra 9–11; threat-intel 0.
Classification by the pre-stated rules in the artifact:

- **10/11 `incorrect_evidence_interpretation_existence_counted_as_risk`** —
  infra existence points (`a_record`+5, `mx_present`+4, sometimes
  `risky_tld`+2) are the marginal points over HIGH (55). E.g.
  `globexbank.co`: 35+12+11 = 58 HIGH despite established age/SPF/DMARC.
- **1/11 `intended_triage_behavior_lexical_baseline_no_mitigating_credit`** —
  `umibankhelp.net` reaches 53 on lexical/technique/lure alone.
- In **all 11**, mitigating evidence (age ≈2500 d, SPF, DMARC present in
  fixture facts) contributes zero offsetting points — the systemic issue
  behind both classes (PIC01-B03).
- No duplicate signal keys in any record; no stale/conflicting scoring
  errors (conflicting-intel scenario correctly contributes 0 threat
  points while remaining visible via `contradictory`/verification state);
  no unsupported-inference or genuine-defect classifications beyond B02's
  interpretation issue. Elevated priority here is triage inclusion of a
  suspicious-*pattern* domain, not a maliciousness verdict — but a HIGH
  tier on a domain whose only over-threshold contributions are its name
  pattern and the fact that it resolves is a real calibration defect
  worth the B02/B03 experiments.

Invariants re-verified on this run: timeout records abstain (not emitted,
polarity INCONCLUSIVE); similarity-without-evidence abstains
(GENERATED_ONLY); stale intel contributes no points; conflicting intel
retained visibly with no points; shared-ASN fixture remains
association-only.

## 5. Evidence completeness (§8, development, unlimited; full matrix in JSON)

Evaluated denominators: 78 (unlimited) / 2 of 80 (budget-8, remainder
`excluded_by_context_limits`).

| Dimension | Available | Not collected | Unavailable | Stale | Conflicting | Notes |
|---|---:|---:|---:|---:|---:|---|
| Registration/RDAP | 69 | 3 | 6 | 0 | 0 | authoritative-negative state exists in code, unused by fixtures |
| DNS | 66 (+3 stale) | 3 | 6 | 3 | 0 | |
| IP/ASN | 66 | 6 | 6 | 0 | 0 | synthetic single ASN; association only |
| TLS | 69 | 3 | 6 | 0 | 0 | fixture certs |
| Reputation | 0 | 62 | 6 | 3 | 7 | fixture flags only — no provider evidence in corpus |
| Website behaviour | 0 | 78 | 0 | 0 | 0 | no inspection input in corpus |
| Visual | 0 | 78 | 0 | 0 | 0 | no DNA/visual input in corpus |
| Historical | 66 cert-only | 3 | 6 | 3 | 0 | no temporal replay pairs |
| Infrastructure relationships | 66 assoc.-only | 6 | 6 | 0 | 0 | never ownership evidence |

Missing dimensions that block reliable assessment: website/visual (entire
branding/form/redirect score categories unreachable offline), live
reputation (no provider record in any fixture), and historical replay.
Provider readiness is unchanged from DEMO-03C §2 (no external requests
made; credential presence ≠ live validation).

## 6. Dataset suitability (§9)

Details in `dataset-suitability.json` (checksums re-verified this run).
LegitPhish V2 (101,219 rows, sha `8685e790…`, ClassLabel distribution by
proper CSV parse 0:63,678 / 1:37,540 / 1 empty-label row — the DEMO-03
inventory's naive split reported 63,680/37,535 +3 malformed; the
difference is parse method, not file content) and PhiUSIIL V2 (235,795
rows, sha `a236549c…`) are URL-feature datasets: no brand identity, no
evidence dimensions, no local license manifest → suitable only for
URL-classifier benchmarks, unsupported for PROTEUS. PhreshPhish shard
(1,000 records, sha matches manifest `e470206d…`, CC BY 4.0): 453
phish-with-target, **0 benign-with-target** → brand-conditioned
eligibility/abstention only; binary precision/FPR NOT EVALUABLE.
DEMO-03A corpus: the only brand-mapped, both-classes dataset, synthetic
only. Minimum requirements for a new independent corpus are listed in
the JSON (brand-mapped both classes, recorded evidence with provenance,
independent labels, local license manifest, family partition with
leakage audit, explicit completeness states).

## 7. Validation (§12)

Commands run (Windows/PowerShell, Python 3.15):

```
python -m evaluation.pic01_baseline
python -m pytest tests/test_pic01_baseline.py tests/test_demo03a_corpus.py tests/test_demo03b_invariants.py tests/test_demo03c_metrics.py -q   → 30 passed
python -m pytest tests/evaluation -q                                                                                                            → 219 passed
```

- New tests (`tests/test_pic01_baseline.py`, 8): frozen checksum match;
  instrumented generation ≡ production `generate()`; held-out rejection;
  determinism + socket-blocked no-network run; budget-8 deferral/abstention
  accounting; evidence-matrix sums; elevated-negative traceability;
  PhreshPhish/dataset inventory counts.
- Frozen artifacts unchanged by PIC-01 (corpus sha re-verified after all
  runs; historical JSON files read-only inputs). Partitions isolated
  (held-out never profiled). No credentials in generated artifacts
  (none are emitted; provider keys are never read by the diagnostic).
- Pre-existing owner working-tree modifications (64 files incl. two
  `runtime_ms` lines in `demo-03a/baseline-results.json`) predate PIC-01,
  were present before branching, and are excluded from the PIC-01 commit.
- Limitations: timings/memory are single-run wall-clock/tracemalloc
  figures (counts are deterministic); confidence staleness uses wall
  clock by design in production code; live-provider behaviour cannot be
  measured offline and was not.

## 8. Files changed

- `evaluation/pic01_baseline.py` (new diagnostic; reuses DEMO-03A corpus +
  production interfaces; no production code modified)
- `tests/test_pic01_baseline.py` (new, 8 tests)
- `docs/validation/PIC_01_CAPABILITY_BASELINE_REPORT.md` (this report)
- `docs/validation/pic-01/{baseline-results,pipeline-resource-profile,assessment-error-analysis,evidence-completeness,dataset-suitability}.json`
- `docs/validation/pic-01/improvement-backlog.md`

**Total expenditure: $0.** Stopping for owner review. PIC-02 not begun;
no production detection behaviour changed; nothing pushed or deployed.
