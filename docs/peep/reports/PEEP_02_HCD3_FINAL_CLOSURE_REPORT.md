# PEEP-02-HCD3 final closure report

**Disposition: PARTIAL — no promotion.** HCD2 remains PARTIAL. This report closes the
record of the delivered experiment, not the outstanding acceptance criteria.
Requested baseline: `cbff938b92262aaa690c0ec2d9957bb588637a8e`.
Implementation parent: `0ce66194579cf6a184f607add0ac98e4eb649e98`,
including the two newer teammate frontend commits.

## Recovery and consumption

| Provider | Attempts / ceiling | Result |
|---|---:|---|
| DNSniffer | 55/80 | Authenticated probe recovered; 54 public discovery queries succeeded |
| WhoisFreaks | 5/20 | Usage, ordinary and reverse WHOIS succeeded; 100 reverse records |
| WhoisJSON | 5/30 | Corrected official host; ordinary WHOIS succeeded |
| OTX | 7/30 | Two search timeouts; alternate subscribed retrieval and indicator reads succeeded |
| Pulsedive | 4/15 | Explore recovered; indicator lookups 1 success, 2 not-found |
| abuse.ch | 2/10 | Existing-data retrieval succeeded |
| IPinfo | 2/20 | Two existing-IP lookups succeeded |
| AbuseIPDB | 2/20 | Two existing-IP lookups succeeded |
| WhoisDS | 0/2 downloads | No verified current snapshot |

Historical 403/429 causes remain **UNKNOWN**. Recovery does not prove an account
restriction or a prior configuration fault. WhoisFreaks account usage increased
from 11 to 18 of 500: **7 credits**, leaving 482, above the half-balance reserve.
The ledger's 16 documented units span providers and are not 16 WhoisFreaks credits.
Total: 82 attempts, 78 successes, 4 failures, 2,146,142 response-body bytes.

## Improvement evidence

| Measure | HCD | HCD2 | HCD3 |
|---|---:|---:|---:|
| DNSniffer parsed observations | 2,422 | 2,532 | 5,103 |
| Observed additions relative to each experiment's H0 | 278 | 285 | 643 across observed union |
| Observation-assisted hypotheses reported historically | 2,304 added | 2,728 reported | 3,503 added in same-input matcher ablation |
| Exact new identities relative to HCD2 | — | — | UNKNOWN |

Historical columns have different acquisitions and are not controlled causal
comparisons. At equal **27-query** budgets, unchanged-matcher matches increased
**314 → 354 (+12.7%)**, while parsed rows increased 2,533 → 2,571.
On identical combined HCD3 inputs, contextual matching increased matched records
671 → 698. These effects must not be conflated. Reverse WHOIS contributes four
identities; OTX, Pulsedive and abuse.ch contribute zero matched identities.

## Fresh strategies

All 30 frozen profiles are reused; generation capacity is 2,000 per brand.
Selections use global brand-candidate budgets K=8/25/50/100/250; per-brand counts
are in `peep02_hcd3_results.json`. Pool rows below are brand-candidate pairs;
observed and predictive-only columns are hostname identities.

| Strategy | Pool pairs | Observed identities | Predictive-only identities |
|---|---:|---:|---:|
| H0 | 8,812 | 0 | 8,782 |
| H1 | 694 | 694 | 0 |
| H2 | 4 | 4 | 0 |
| H3 | 0 | 0 | 0 |
| H4 | 0 | 0 | 0 |
| H5 | 698 | 698 | 0 |
| H6 | 9,455 | 698 | 8,727 |
| H7 | 10,904 | 694 | 10,210 |
| H8 | 10,907 | 698 | 10,209 |

H6 now includes the complete eligible observation union. H8 displaces 250 H0
selected identities at K=250; displacement is not accuracy. Independent
corroboration is zero. The external blinded package contains 150 items,
including 25 predictive and 10 association/ambiguity controls; human reviews: zero.

## Integration and verification

| Deliverable | Evidence / status |
|---|---|
| Real application | Protected route, tenant-scoped run files, source-selective live/replay execution |
| Boundaries | Development-only flag; CSRF/origin checks; admin-only live requests; committed shared rate limits |
| Partial success | Provider failures preserve other sources and predictions |
| Provenance | Observed/predictive separation, explanations, acquisition times, cache labels |
| Restrictions | Attribution display and age filtering; raw responses outside Git |
| Enrichment | Six providers exercised offline; UI supports bounded WhoisJSON/OTX lookups and retained evidence |
| Browser | Real Firefox: 13 checks passed on local PostgreSQL; PayPal and IBM exercised |
| Tests | 295 passed, 1 skipped discovery/provider suite; 219 evaluation tests; final focused run 45 passed |
| Frontend | Typecheck, tests and production build passed before final documentation |
| Delivery | Normal commit/push and exact-SHA CI evidence recorded in owner handoff |

Browser evidence predates final rate-limit persistence, authorization/retention
hardening and layout changes. It is not claimed as final-code acceptance.

Initial Backend CI on `cb00c341` reported 2,843 passed, 101 skipped and one
cache-expiry test failure. That test selected an arbitrary JSON file, which could
be the runtime ledger on Linux. The follow-up selects the cache record explicitly
and asserts no provider refetch; final-SHA CI is verified separately in the handoff.

## Constraint and closure status

| Requirement | Status |
|---|---|
| $0; provider ceilings; 50 free WhoisFreaks credits | Met by recorded consumption |
| 250k observations / 150 MB transfers / 500 MB storage | Below limits; research directory measured 12.9 MB before final exports |
| Half available finite balances | WhoisFreaks verified; reported WhoisJSON/Pulsedive balances reserved |
| No production scoring/deployment/shared Neon/active inspection/CT/AI | Preserved |
| No acceptance/final data; G3-B/G3-C/G4 unchanged | Preserved; gates remain unpassed |
| Exact HCD2 identity delta | BLOCKED: matching baseline identity snapshot unavailable |
| Final-code browser acceptance across 5–10 brands | OPEN: demonstrated two brands on earlier code |
| Human review and effectiveness | OPEN; no fabricated decisions or accuracy claims |
| Retention destruction | OPEN: expired data hidden; physical purge not implemented |

The missing exact-baseline comparison and final browser coverage prevent a
COMPLETE designation. See recovery, acquisition and results manifests for the
machine-readable evidence.
