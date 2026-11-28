# DIE-05B — Real Observation Results

## BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED

**Status:** no real observation pilot has been executed. No source file was downloaded, no URL was fetched at the data endpoint, no account/key/agreement was created or accepted, no network/DNS/browser scan was run, no dataset was added, no Neon or production system was touched, and no empirical metric was produced by this document. The governing protocol is `DIE_05B_REAL_OBSERVATION_PILOT_PROTOCOL.md` (frozen design, not authorized). Gate G3-B (source/licence approval) and G3-C (measured incremental coverage with independent labels) are **NOT PASSED**; no discovery claim is permitted (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28,35-36`).

## 1. Empirical metrics — NOT POPULATED

Every cell below is **PENDING / UNKNOWN**, never zero and never a measured result. No numerator/denominator exists because no authorized snapshot, no owner-supplied 20–30 brand population, no independent labels and no frozen artifacts are in place.

| Metric | Value |
|---|---|
| Unique discovered names | PENDING / UNKNOWN |
| Overlap with generation | PENDING / UNKNOWN |
| Incremental coverage (explicit denominator) | PENDING / UNKNOWN |
| Recall delta at equal 8-request / 250-candidate budget | PENDING / UNKNOWN |
| Candidate-volume delta | PENDING / UNKNOWN |
| Freshness distribution, future-dated rate | PENDING / UNKNOWN |
| Provider failure / staleness rate | PENDING / UNKNOWN |
| Ownership safety outcomes / false suppressions | PENDING / UNKNOWN |
| Leakage report | PENDING / UNKNOWN |
| Cost per unique accepted name | PENDING / UNKNOWN |

All existing numeric results in the repository are synthetic controlled demonstrations (`die05a_discovery_metrics.json`, `result_kind=synthetic`, `empirical_status=NOT_CLAIMED`; `die05a_scaling_metrics.json`, `result_kind=synthetic_controlled`). They must not be restated here as real-world observations.

## 2. Preparation completed (documentation and code-state inventory only)

- **Protocol drafted and frozen as a design**: exact proposed WhoisFreaks free daily gTLD NRD sample endpoint, one snapshot ≤10,000 records, optional seven daily snapshots only with separate authorization, $0 ceiling, 20–30 unseen brands, independent labels, freeze-before-pull, storage outside Git, 7-day raw retention, no DNS/browser scans, no production integration (`DIE_05B_REAL_OBSERVATION_PILOT_PROTOCOL.md`).
- **Official documentation verified** by read-only `webfetch` on 2026-11-29 of the WhoisFreaks NRD product page: free 10,000 gTLD domains registered the previous day, no signup/no API key; exact sample URLs; full-feed prices. The sample CSV endpoint and Terms & Conditions page were not fetched/reviewed; source terms beyond these facts are `UNRESOLVED`.
- **Offline adapter present in the working tree** (concurrent implementation, final validation PENDING): `experiments/discovery/adapters/nrd_sample.py` — source-shaped, offline, `NEW_REGISTRATION` local type, personal WHOIS fields discarded, NRD never relabelled NOD/NOH or activation, sample mode `license_ref="UNRESOLVED"`, real mode fails closed without explicit license authorization.
- **Bounded streaming/checkpoint machinery present in the working tree** (final tests PENDING): `experiments/discovery/adapters/__init__.py` `StreamLimits`/`StreamReport`/`ingest_stream`, explicit `COMPLETE/INCOMPLETE/CANCELLED/FAILED`, no silent truncation.
- **Identity/eligibility corrections present in the working tree** (final tests PENDING): `normalization.py::reconcile_source_identity`, `contracts.py::observation_eligibility_reasons`, `DiscoveryCandidate.independently_observed_in`, `threat_verdict=NO_THREAT_VERDICT`.
- **Source registry entry** for the offline NRD sample added in the working tree with `license_status="UNRESOLVED"`.
- **Performance baseline reproduced** (synthetic): 10,000 records × 16 brands = 166.1 s instrumented; profiling and optimization decisions in `DIE_05B_DISCOVERY_PERFORMANCE_REPORT.md`.

## 3. What is required to unblock

1. Owner written decision selecting the Stage 1 free NRD sample (URL variant), confirming the $0 ceiling and the one-snapshot limit; optional seven daily snapshots need a separate decision.
2. Owner-supplied/approved 20–30 unseen brands and authoritative owned/authorized inventory; Gate G2 safety sign-off.
3. Named independent labelling party and `label_source`/`label_confidence`/`label_scope` fields.
4. Owner/legal determination of source terms for the exact use (sample free publication is verified; product/redistribution/AI terms are UNRESOLVED in this pass).
5. Recorded freeze artifacts/hashes and named operator with acquisition/deletion logs.
6. Separate written Go/No-Go after items 1–5, followed by protocol execution and replay verification.

Until all six items are satisfied, this document reports **no empirical metrics and no real-world discovery effectiveness**.
