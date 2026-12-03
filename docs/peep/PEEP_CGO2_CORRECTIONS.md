# CGO2 corrections and internal research protocol

This addendum preserves historical reports; it supersedes their unsupported
interpretations, not their recorded numbers.

## Corrections established from code

- `scripts/eval/peep02_cgo_ablation.py` maps both CG6 and CG7 to
  `gen_combined`. CG6 did **not** independently test adaptive allocation.
  Any claim of an adaptive-allocation benefit from that comparison is invalid.
- The historical partition manifest contains counts, not recoverable membership.
  Its reported 3,891 development plus 688 validation rows sum to 4,579,
  not the claimed 4,580 eligible rows. Historical validation claims cannot
  be reproduced from that manifest.
- The old failure-analysis loader reads reserved test identities. It was
  inspected as source, not executed for this reconstruction. The replacement
  reads only the pinned training shard and pinned prior development trace.
- Increasing the output limit of the unchanged generator does not establish
  theoretical reachability. Absence from a bounded pool is reported only as
  absence under that configuration and budget.

## Replacement partition

Version `cgo2-internal-v1`, seed 42. Include only publisher-labelled phishing
training rows whose canonical brand/hostname pair appears in the prior
development trace. Absence from the trace means exclusion, never validation.
Group by the existing `core.normalize.registrable_domain` contract and assign
validation when SHA-256 of version/seed/group modulo 100 is below 20.

The pinned training SHA-256, pinned trace SHA-256, record digest, membership
digest, hashed record/group membership and exclusion counts are persisted in
`manifests/peep02_cgo2_partition_v1.json`. Raw reconstructed records and ordered
candidates remain outside Git in the local `cgo2-research-v1` directory.
This partition inherits historical trace exclusions; it does not independently
verify final-test non-overlap. The suffix contract is a partial list, not a full
PSL. The validation cohort comes from historically inspected development data
and is **not** an untouched acceptance set.

## Frozen experiment design

- Select at most 30 unambiguous aliases by development-row frequency only.
  Publisher target strings are diagnostic inputs, not independently established
  protected-brand profiles. R2 remains unavailable for this reason.
- Fit aggregate counts and whitelisted context compositions on development only,
  requiring support from at least three distinct brands. No observed identity,
  arbitrary learned token, or brand-specific pattern is retained.
- Capacity limits: 500, 1,000, 2,000 (also production's global cap), 5,000.
  The last is diagnostic only. K: 8/25/50/100/250.
- R0: ordered production generator. R1: legacy combined expansion, canonical
  lexical truncation. R3: fixed patterns/uniform allocation/no reranking.
  R4: learned patterns/uniform allocation. R5: learned fixed weights.
  R6: learned weights plus duplicate-yield adaptation.
  R7: redesigned ranker on exactly the R0 pool.
  R8: R5 plus ranking. R9: R6 plus ranking.
- Recompute CG0–CG7 on the same research population and budgets. Their set
  outputs require canonical lexical ordering; these are new comparisons, not
  reproductions of historical order or membership.
- Validation: only preselected R0 versus R9 at 2,000; no validation tuning.
  Development diagnostics include three brand-held-out folds.
- Adaptive priorities use only accepted-candidate yield and attempts, never
  outcomes. Global/per-family attempts and selected-candidate limits are bounded.
- Literal resemblance categories are descriptive; unknown and subdomain
  records are not asserted to be compromised or shared hosting.
- Report rare-hit intervals as descriptive, ignoring brand/domain dependence;
  do not infer superiority, precision, prospective effectiveness or acceptance.

## Reproduction

From the repository, with the existing Python environment and permitted files:

```powershell
python -m evaluation.generation_partitions --train ../die16b2-phreshphish-train-001.parquet --trace docs/peep/manifests/peep02_cgo2a_traces.json --external ../cgo2-research-v1 --aggregate docs/peep/manifests/peep02_cgo2_partition_v1.json
python scripts/eval/peep02_cgo2_research.py --records ../cgo2-research-v1/records.json --partition-manifest docs/peep/manifests/peep02_cgo2_partition_v1.json --local-output ../cgo2-research-v1/results --aggregate docs/peep/manifests/peep02_cgo2_research_v1.json
python scripts/eval/peep02_cgo2_diagnostics.py --directory ../cgo2-research-v1 --results docs/peep/manifests/peep02_cgo2_research_v1.json --output docs/peep/manifests/peep02_cgo2_diagnostics_v1.json
```

No acquisition, intelligence request, database use, deployment or production
generator modification is part of these commands. G3-B, G3-C and G4 remain open.
