# CGO2 measured internal research report

## Decision: do not promote

The implemented redesign changes allocation and expansion but demonstrates no
selected-coverage gain. Independent brand profiles remain unresolved (R2 not
run), so this is a target-conditioned internal diagnostic, not completion of
the full CGO2 acceptance programme. G3-B/C/G4 remain open.

Implementation baseline: `455711077766d46653a6526c5271f2913409830b`.
Final delivery SHA and exact-SHA CI are reported in the owner delivery message;
this report does not claim a CI outcome before execution.

## Population and isolation

Pinned source: 5,780 training rows. Included 2,381; excluded 3,184 non-phishing,
205 without prior eligibility evidence, 10 invalid identities. New group-aware
split: 1,934 development / 447 validation. Membership hashes are committed;
record-level evidence is external. Reconstruction was repeated deterministically.
No group crosses partitions under the repository's partial-suffix contract.

The development-selected 30-brand cohort contains:

| Population | Development | Internal validation |
|---|---:|---:|
| URL rows / unique URLs | 658 | 95 |
| Unique hostnames | 572 | 77 |
| Unique registrable domains | 343 | 76 |
| Brand/hostname pairs (recall denominator) | 575 | 77 |
| Brand/registrable-domain pairs | 367 | 76 |
| Included rows outside selected profiles | 1,276 | 352 |

Trace eligibility is inherited, not independently checked against final-test
identities. Historical validation cannot be recovered. New internal validation
is recycled historically inspected development, not an untouched benchmark.
Reserved final-test files were not opened by this work. This is not a claim
that historical work never accessed them.

## Measured comparisons

70 population/configuration/capacity results: 68 development trials (17
configurations by four capacities) plus the frozen R0/R9 validation comparison.
The 2,000 capacity is also the production global cap; 5,000 is diagnostic only.
All configurations use the same capacity ceiling, not forced equal pool sizes.

At capacity 2,000 per brand:

| Configuration | Candidates across 30 brands | Dev pool hits / 575 | Dev hits at K=250 |
|---|---:|---:|---:|
| R0 production | 9,498 | 1 | 1 |
| R1 legacy combined | 24,377 | 1 | 0 |
| R3 fixed expansion/uniform | 60,000 | 2 | 0 |
| R4 learned expansion/uniform | 60,000 | 2 | 0 |
| R5 learned fixed allocation | 60,000 | 2 | 0 |
| R6 adaptive allocation | 60,000 | 1 | 0 |
| R7 rank-only production pool | 9,498 | 1 | 1 |
| R8 fixed allocation + ranking | 60,000 | 2 | 1 |
| R9 adaptive + ranking | 60,000 | 1 | 1 |

R0/R9 development recall at K=250: **1/575 (0.17%)**. Both have zero hits at
K=8/25/50/100. R7 brings the existing hit into K=100, without creating a new hit.
On the frozen literal-resemblance subset, both R0/R9 find 1/35 at K=250;
the larger all-positive denominator remains authoritative for this diagnostic.
For both, 574/575 positives are absent from the bounded pool.

Internal validation: **0/77 for both R0 and R9 at every K**, also zero before
ranking. Zero observed hits is not proof of zero effectiveness.
Descriptive 95% Wilson intervals: development approximately 0.031%–0.978%;
validation 0%–4.75%. These ignore clustering and do not establish superiority.

TWINT contributes 1/3 development pool hits for both R0/R9, with no validation
pairs. RAKUTEN contributes 0/8 development and 0/4 validation hits; its historical
hit is not reproduced on this replacement cohort/configuration.

Fresh CG0–CG7 results are in the aggregate manifest. CG6 and CG7 again match
exactly because they are the same implementation; no adaptive claim is made.

## What actually changed

- Bounded incremental expansion with whitelisted composition learning, canonical
  deduplication, exhaustion redistribution and per-family/global attempt ceilings.
- Deterministic weighted allocation and duplicate-yield adaptive allocation.
  Adaptive versus fixed allocation changes all 30 pools at 500/1,000/2,000,
  and 22 pools at 5,000.
- At 2,000, fixed allocation accepts 21,411 TLD-family candidates; adaptation
  accepts none from that family and favours mutation/context candidates.
  This loses one pre-ranking hit. Novelty is not an effectiveness signal.
- No composition reaches the three-brand support threshold in this cohort.
  Learned support includes only the `.com` suffix; fixed weights remain uniform.
  Therefore R3/R4/R5 are empirically identical here. Synthetic tests prove the
  learned-composition path works, not that it improves real coverage.
- Rank-only and combined ranking are separately measured, with interpretable
  brand-preservation/context/TLD-support/complexity features.
- Three held-out-brand development folds: 1/408, 0/37 and 0/130 hits at K=250.
  These are grouped diagnostics, not additional independent validation.

## Performance and verification

R9/2,000 across 30 brands: one warm-up plus five repetitions, median **5.161 s**,
range 5.090–5.206 s. A separate tracemalloc run peaks at 6,044,280 Python-allocated
bytes (not process RSS). Ranking-only on identical frozen pools: median **0.060 s**,
five repetitions after warm-up. Ordered outputs match across repetitions.
Restricted ordered candidate artifact: 44,657,456 bytes, outside Git.

Local checks:

- 62 focused redesign, generation-tracer, similarity and permutation tests passed.
- Existing evaluation suite: 215 passed, four failed on committed artifact
  hash/byte-size comparisons (DIE-05D/08/10/11). Those implementation/fixture
  files were not modified here; the DIE-08 failure explicitly shows CRLF bytes.
  This is not reported as a passing full suite.
- Before this work, GitHub baseline Backend CI already failed at
  “Run backend test suite”; baseline Frontend/Evaluation CI passed.

## Remaining limitations

R2 and independently sourced brand profiles are unresolved. The experiment
does not prove prospective discovery, precision, useful learned patterns,
full-PSL domain isolation or final-test independence. Fine-grained attribution
of every missing positive to grammar versus limits remains unresolved; the
new funnel deliberately reports only bounded-pool absence and ranking outcomes.
No promotion, production integration or acceptance claim follows.

Evidence: `manifests/peep02_cgo2_partition_v1.json`,
`manifests/peep02_cgo2_research_v1.json`,
`manifests/peep02_cgo2_diagnostics_v1.json`, and
[corrections/reproduction protocol](PEEP_CGO2_CORRECTIONS.md).
