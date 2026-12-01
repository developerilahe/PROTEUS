# DIE-05A — Experimental Independent Discovery Implementation Report

Initial SHA: `e32f720c019bdd5eac931f70b4b96ea9b166913d`. Final SHA, test counts, benchmark results and G3-A decision are recorded in the final checkpoint response.

## 1. Scope

DIE-05A implements isolated experimental discovery infrastructure only. No production scan imports experimental discovery, no live provider requests, no provider accounts, no restricted dataset acquisition, no new migration, no scoring/ranking/budget change, no deployment. Shared Neon was not accessed.

## 2. Targeted DIE-04 closure

B2 discovery semantics were corrected so explicit negatives, failures, generated-only entities, supplied entities, ground-truth seeds and unknown provenance cannot introduce independent discoveries. Ownership compromise semantics were tightened so generic login/payment forms and brand content do not automatically establish compromise. Browser fixtures now require explicit test-run authorization, reject staging and production, and support dependency injection. A consolidated ownership evidence matrix and corrected benchmark metadata artifact were produced.

## 3. Implemented experimental engine

Modules under `experiments/discovery/`: typed observation/origin contracts, source registry, bounded streaming normalizers, CT/zone/threat-report/passive-DNS offline adapters, brand relevance strategies M1–M4, deterministic deduplication/attribution, budgets, replay, metrics and comparative runner. Production code is not wired to these modules.

## 4. Controlled experiments

D0 (generation-only), D1 (observation-only) and D2 (combined) are compared on identical brand populations, observation windows, label populations and budgets. Controlled source-shaped fixtures demonstrate a domain absent from generation entering through an observation snapshot without ground-truth seeding, retaining provenance and brand relevance, and becoming a bounded experimental candidate. Mutations attempting to relabel generated/ground-truth/negative/duplicate/shared-upstream/future/synthetic data as discovery are rejected.

## 5. Security and governance

Offline guards block network and external database access. Observation records are treated as untrusted: bounded parsing, malformed-record accounting, no URL following, no archive extraction, no credential/token commitment. Canonical identity and DIE-03 evidence concepts are reused; confusability never establishes identity or ownership. No restricted raw data is committed.

## 6. Validation

Actual results: backend offline suite 1,212 passed, 432 skipped, 8 subtests; discovery tests 70 passed; evaluation tests 110 passed; frontend 105 passed / 0 failed / 2 skipped, lint 0, build 0. Controlled D0/D1/D2 demonstration passed all 12 steps and rejected all 11 mutations. Scaling measurements: 10,000 source records with 16 brand profiles processed in 166.1 s (~60 records/s, 20.8 MB peak, 2.29 MB input); 100,000 records are blocked by explicit adapter caps and were not silently truncated. Source feasibility and acquisition research are in the DIE-05A feasibility and DIE-05B approval documents. Empirical real-world discovery effectiveness remains blocked pending authorized observation data and independent labels.
