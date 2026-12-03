# PEEP-02-CGO3 — owner research report

## Decision

**Do not promote.** Brand evidence, acquisition, experimental implementation and
comparative measurements are delivered. The naming-coverage objectives are not
met; G3-B, G3-C and G4 remain unpassed.

Preflight HEAD/main: `e2af698a70773ef9d37cd51a548060e0f5068db2`. Its Frontend and
Evaluation CI passed; Backend failed collection. Final delivery SHA and exact-SHA
CI are provided in the delivery message, rather than predicted here.

## Brand intelligence and R0/R2

**30 minimal official-source profiles**, from 44 researched brands, are frozen
with source URLs, retrieval dates, response hashes, quoted evidence, official
domains, DNS representations and ambiguity states. Regional/product/alternate
claims without evidence remain empty or unverified. These are not ownership
authorizations or comprehensive alias inventories.

R0/R2 are B0/B1: unchanged production generation, target-conditioned versus
independent official-domain inputs, with the same profile-derived exclusion
guard and capacity ceiling. At 2,000, both find **0/367 broad development pairs**
and **0/1,377 dedicated development pairs**. No coverage benefit is demonstrated.
Profile-specific input/count changes are in the audit manifest.

The matched broad cohort has 21 brands; it is not the previous 575-pair cohort.
In particular, an official TWINT response could not be verified, so its old hit
is not silently included in this paired comparison. The full-population funnel
still accounts for missing profiles.

## Acquisition and benchmark

| Source | Permission | Acquired records | Response bytes |
|---|---|---:|---:|
| Putra, Zenodo 8041387 v1 | CC BY 4.0 | 5,151 phishing URLs; 5,244 legitimate URLs; 86 brand definitions | 168,974,548 |
| Hranicky et al., Zenodo 13330074 | CC BY 4.0 | 958 complete publisher-benign records from a fixed byte range | 16,000,000 |

All three complete CSVs match publisher MD5 checks; local SHA-256 receipts are
retained. The second source has range integrity only, not verification of its
full 6 GB file. Total: **78 research requests, 196,055,199 measured response-body
bytes**, 321,055,199 budget-charged bytes including opaque-search overhead reserve;
292,059,050 external stored bytes. All ceilings remain respected. Raw retention
uses the 30-day local policy; attribution and change disclosure accompany derived
results. Earlier WhoisDS over-acquisition is explicitly preserved in the ledger.

Important qualification: the first source supplies publisher-curated **website**
phishing/brand labels, not independently adjudicated attacker-owned registrations.
Its detailed annotation protocol is unspecified. Therefore acquisition does not
establish a representative, high-confidence domain-name-abuse benchmark.

The full vendored PSL is reused offline. Exact hashed membership and source
hashes are committed. Of 10,430 projected brand/hostname rows, 75 invalid/unknown
suffix rows, 1,620 previously exposed broad-domain rows and four conflicting-label
rows are excluded.

| New partition | Phishing rows | Legitimate rows | Total |
|---|---:|---:|---:|
| Development | 3,578 | 3,013 | 6,591 |
| Validation | 41 | 978 | 1,019 |
| Sealed acceptance | 100 | 1,021 | 1,121 |

Brand/domain overlap is zero. Campaign independence is unknown. Original reserved
PhreshPhish identities were not checked; inherited eligibility does not prove
final-test isolation. New acceptance received no predictions.

## Comparative results

Capacity 2,000; same profiled population. Dedicated development: **1,377 unique
positive pairs, 12 represented brands, 39 naming-scope pairs**. Candidate totals
cover the frozen 13-brand development/validation union.

| Configuration | Candidates after guard | Pool hits | Hits@50 | Hits@250 |
|---|---:|---:|---:|---:|
| B0 previous baseline | 3,485 | 0 | 0 | 0 |
| B1 independent baseline | 3,679 | 0 | 0 | 0 |
| B2 previous R9 | 23,995 | 0 | 0 | 0 |
| B3 independent R9 | 25,994 | 0 | 0 | 0 |
| B4 new-model/prior allocator | 25,994 | 0 | 0 | 0 |
| B5 corrected allocation | 25,987 | 1 | 0 | 0 |
| B6 new-model/fixed allocation | 25,987 | 1 | 0 | 1 |
| B7 new-model/corrected allocation | 25,987 | 1 | 0 | 1 |
| B8 frozen B7, freshly executed | 25,987 | 1 | 0 | 1 |

B8 achieves **0.073% all-positive / 2.56% in-scope Recall@250**, below 10%;
Recall@50 is zero, below 5%. Broad selected coverage remains zero. Validation:
**0/52 broad** and **0/15 dedicated** pairs; the dedicated profiled validation
contains only one brand.

Only USPS improves. Held-out-brand development folds yield 1/783, 0/275 and
0/319 hits. B7 MRR is 0.00000643; macro Recall@250 is 0.0604%. Connected-component
uncertainty is **not computable reliably: only two independent components**.
The exploratory brand-bootstrap interval includes zero and ignores that coupling.

## Allocation, learning and attribution

Reservations, concentration ceilings and bounded exhaustion redistribution
eliminate observed TLD starvation: zero starved brands; dedicated minimum retained
TLD allocation is at least 836 at capacity 2,000. Some other family reservations
remain unmet when bounded streams exhaust. Budget violations: zero.

**No composition, family or TLD preference reaches three-brand support.**
B5/B7 pools are identical: the singleton selection gain comes from removing the
old ranking prior, not successful naming-pattern learning. No threshold was lowered.
The independent-profile guard removes official primary domains; all nine
configurations have zero such intersections. Unknown candidates are not benign;
precision is not computed.

| B7 development funnel | Broad | Dedicated |
|---|---:|---:|
| Missing profile | 1,449 | 2,169 |
| Unsupported identity scope | 238 | 809 |
| Unsupported TLD | 25 | 165 |
| Bounded budget loss | 0 | 1 |
| Ranking exclusion | 1 | 0 |
| Unknown | 103 | 401 |
| Selected@250 | 0 | 1 |
| Total | 1,816 | 3,546 |

Other recorded reasons are zero. Unknown is not mathematical impossibility.
178 outcome trials/ablations are preserved across pre/post ownership-guard runs;
B8 stayed frozen before the second validation execution.

## Engineering and evidence

B7 generation/ranking: warm-up plus five repetitions, median **2.794 s** across
13 brands, range 2.779–2.875 s; Python allocation peak **3,586,642 bytes**, not RSS.

**219 evaluation tests and 165 focused/identity/regression tests passed locally.**
The four artifact failures were CRLF drift; DIE-10 also hashed
`core.assessment.__init__`. Restoring pinned LF bytes fixes them without changing
expected hashes. PSL/confusables had the same issue. Scoped `.gitattributes`
prevents recurrence. `tests/__init__.py` fixes the Backend collection namespace
collision.

Delivery CI at `e46bbf65`: Frontend and Evaluation passed; Backend exposed nine
tests with unqualified sibling-helper imports after packaging `tests`. Those
imports are now package-qualified; combined affected/evaluation collection passes.
Database/browser execution is verified by the subsequent exact-SHA CI, not inferred
from local collection.

Implementation: `evaluation/generation_{allocation_guarded,benchmark,learning}.py`,
experimental `generation_patterns.py`, `scripts/eval/peep02_cgo3_*.py`,
`tests/test_cgo3_*.py`. Acquisition, benchmark, profiles, results and audit manifests
live in `docs/peep/manifests/`; restricted records/candidates remain external.

No final-test access, live intelligence, suspicious-site inspection, external AI
API transmission, shared Neon, production generator change, discovery activation,
prospective collection, deployment or expenditure occurred. Research ends at CGO3.
