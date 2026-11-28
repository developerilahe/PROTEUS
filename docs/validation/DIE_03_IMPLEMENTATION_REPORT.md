# DIE-03 — Canonical Identity and Evidence Integrity Implementation Report

Initial SHA: `3ca4ecc48bda349b4a75b17bdb8bc39377039a67`. A concurrent teammate docs/UI commit (`bfa40895`) was merged normally and its changes preserved; all validations were re-run on the merged tree. Final SHA recorded in the checkpoint response. Production detection algorithms, scoring weights, verification budgets, provider integrations, database schema and deployment configuration were not changed. Deployment paused; shared Neon, live scanning, new providers and paid subscriptions were not used.

## 1. Scope and outcome

DIE-03 delivered working canonical identity and evidence-integrity infrastructure, integrated into existing normalization and deduplication paths, plus targeted frontend honesty changes and DIE-02 benchmark corrections. **Decision: PASS WITH LIMITATIONS** (G1 core invariants pass; empirical effectiveness and DIE-01 critical gaps 001/002/005 remain deferred to DIE-04).

## 2. Files and architecture decisions

- New `core/identity.py`: typed `DomainIdentity`, `ServiceRecordIdentity`, `URLIdentity`, `IPIdentity`, `CertificateIdentity`; structured rejection reasons; explicit entity-type/identity keys; policy version `die03-identity-v1`.
- New vendored data `data/identity/`: complete PSL snapshot (`2026-11-27_12-48-40_UTC`, commit `73edc270…`, SHA-256 `e2ec22b0…`, MPL-2.0) and UTS#39 confusables (Unicode 18.0.0, SHA-256 `6ed3ee96…`, Unicode Terms of Use). Full provenance in `MANIFEST.json`. No network at application startup.
- `core/normalize.py`: authoritative `canonical_identity()`, with `to_ascii()`/`registrable_domain()` delegating to the pinned identity/PSL while preserving legacy fallbacks for malformed inputs. `normalize()` remains display-oriented/permissive by design. `core/discovery/deduplication.py` is intentionally unchanged because CP9.2C frozen protocol hashes it; canonical identity already flows through `to_ascii()`.
- `core/intelligence/evidence.py`, `freshness.py`: additive evolution with separate collection outcome, polarity, freshness, provenance, scope, lineage, availability timestamp and transformation version; injectable clock; duplicate replay cannot manufacture corroboration; historical CT no longer receives current-observation credit.
- New `core/intelligence/provenance.py`, `conflicts.py`: deterministic evidence identity/dedup/source-independence and explicit conflict vs temporal-evolution handling.
- `core/intel.py`, `core/resolver.py`: fixture/synthetic provenance labels; live-mode resolver drops synthetic facts; modeled OSINT/news/financial values labelled as such.
- Frontend: `presentation.ts`, `DomainAiPanel.tsx`, `demoExampleScan.ts` targeted honesty labels (NOT COLLECTED, unavailable, external-link vs collected, outage vs no-match, hypothetical financial estimates). Teammate UI commit preserved.
- Evaluation: versioned `mrr_v1_legacy` and `mrr_v2_query_level`, explicit denominator policies, B4 production-adapter validation, campaign leakage enforcement, temporal timestamp separation, corrected B8 reconciliation doc.
- Documentation: four DIE-03 specs, DIE-04 handoff, benchmark corrections; DIE-01 gap register status annotations; immutable DIE-02 artifacts left untouched.

## 3. Provider conformance and compatibility

Existing adapters (DNS, RDAP, CT, IP infrastructure, reputation, browser inspection, ownership evidence) keep their public APIs and collect exactly the same fields; new evidence dimensions are additive with defaults, so legacy payloads remain readable and acquire `LEGACY_UNKNOWN` provenance only where provenance is genuinely absent. No new provider, request budget or collection scope was introduced. Broad collection expansion is deferred to DIE-07/08.

## 4. Tests and validation

- `tests/test_identity.py`: 81 passed (offline, `--noconftest` to avoid CI DB env).
- `tests/test_evidence_contract.py`, `test_enrichment_reliability.py`, `test_inspection_evidence.py`: 93 passed combined with synthetic containment tests; evidence suite alone 83 passed.
- `tests/test_synthetic_containment.py`: 10 passed; frontend tests 105 passed / 2 skipped, lint and build clean.
- `tests/evaluation`: 95 passed (v2 metrics, leakage, B4 adapter mutations, B8 reconciliation).
- CP9.2C freeze integrity: 11 passed after reverting the direct dedup edit; identity still applies via `to_ascii`.
- Full backend/offline and CI results are recorded in the final checkpoint response.

A temporary PSL lookup performance regression (~11 s per generation) was found and fixed with O(labels) suffix indexes; generation is back to ~0.3 s and identity parsing ~0.06 ms per domain.

## 5. Benchmark comparison

Historical reproduction was re-executed with corrected normalization under the same CP9.2A/C harness; the new versioned artifact is `docs/intelligence/benchmarks/artifacts/die03_historical_reproduction.json`, and the DIE-02 artifact remains immutable. Accepted CP9.2A samples changed 7,289 → 7,412 because the pinned PSL/IDNA validation accepts previously rejected rows; eligible positives stayed 44, Recall@250 and Recall@2000 stayed 2.27% (1/44), MRR stayed 0.0204, final classified recall stayed 0/44, and CP9.2C strict production recall stayed 0/22. The benign confusion count changed 108 → 87 with the larger accepted population — an explained dataset-scope effect, not a scoring change. Metric v2 results are stored in `die03_metric_v2_results.json` and `die03_all_suites.json`; v1 and v2 MRR are not directly comparable. B2 and B5 remain BLOCKED. B7 remains FAIL (4/6) because ownership is still unwired — a DIE-04 responsibility. B8 remains `production_equivalent=False` with seven documented adapter differences.

## 6. Security and limitations

Canonicalization cannot broaden authorization: IP literals, wildcards, private destinations and ownership scopes remain distinct/typed. Tenant isolation and `db_safety.py` are unchanged. No raw restricted dataset, credential or malicious URL was committed. Remaining limitations: no independent discovery data, no maliciousness labels, no full temporal store, no broad DNS/RDAP/TLS collection, no visual intelligence, and critical gaps 001/002/005 deferred to DIE-04.
