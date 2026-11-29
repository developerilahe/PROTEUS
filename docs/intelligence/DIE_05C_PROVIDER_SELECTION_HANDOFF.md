# DIE-05C — Provider Selection Handoff (criteria only; not started)

**Status:** handoff criteria document. **DIE-05C is NOT STARTED.** No provider has been selected, no evidence package exists, and no request, purchase or credit consumption is authorized by this document. Access date for source facts: 2026-11-29. Repository `HEAD = 6526d1fb373019d99c71358bf6b5f86021573a35`.

## 1. Purpose and preconditions

DIE-05C selects a discovery provider **only after** Stage 2 evidence exists. Today there is no real-request evidence (`DIE_05B_REAL_OBSERVATION_RESULTS.md`), the credit balance is UNVERIFIED (`DIE_05B_CREDIT_ACCOUNTING_REPORT.md`), and all endpoint classifications are `INSUFFICIENT EVIDENCE` (`DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md §5`). A Go/No-Go decision made now would be unsupported.

Preconditions before this handoff can be acted on:
1. Owner-written authorization of the exact activity (endpoint list, query population, credit ceiling, named operator, retention and data-handling terms).
2. Verified licence for that exact use, including derived-data and redistribution language; `UNRESOLVED` sources are excluded.
3. A frozen, reproducible experiment with independent labels and explicit denominators.
4. A completed credit ledger reconciled against the provider's usage API.

## 2. Evidence required per candidate provider

| Evidence item | Minimum artifact | Current state |
|---|---|---|
| Authored endpoint costs | Official credit ledger capture with access date; ledger entries per debit | Documentation only; no debit |
| Actual credit consumption | Append-only ledger + usage-API snapshots; zero unexplained discrepancies | UNVERIFIED balance; 0 consumed |
| Rate-limit feasibility | Recorded `x-ratelimit-*` headers, 429 behaviour at free-plan 10/5/1 rpm | NOT OBSERVED |
| Coverage / incremental value | Unique discovered names, overlap, recall/candidate deltas at equal caps, all denominators reported | UNKNOWN / PENDING |
| Freshness and integrity | Freshness distribution, future/stale counts, 206/210 response classes, no positive from failure/no-match | UNKNOWN / PENDING |
| Data quality | Identity reconciliation, duplicate entities, leakage report, ownership-safety counts | UNKNOWN / PENDING |
| Rights | Written confirmation of commercial evaluation, benchmark publication, derived data, redistribution, personal-data handling; connector/AI terms reviewed | UNRESOLVED / REQUIRES AGREEMENT |
| Cost predictability | Fully loaded cost per accepted unique name; overrun stop rule demonstrated | NOT MEASURED |
| Reproducibility | Frozen hashes, offline replay, raw data outside repo, deletion confirmation | PENDING |

## 3. Selection criteria (applied only once evidence exists)

1. **Licensing gate (hard):** exact-use rights verified in writing. Any `UNRESOLVED` or prohibited use disqualifies the candidate regardless of measured quality.
2. **Evidence gate:** every denominator reported; no `UNKNOWN` reported as 0; no positive created from failure, cache, no-match, staleness or `NOT_ATTEMPTED`; optimized-vs-reference equivalence passes.
3. **Incremental value:** measurable recall/candidate-volume gain at the fixed 8-request / 250-candidate budget, with zero false suppression and zero auto-flagging.
4. **Operability:** documented per-endpoint costs and free-plan rate limits are sufficient for the intended population; 429 handling and credit reconciliation demonstrated.
5. **Data minimization:** prefer domain-only variants (`whois=false`) where discovery needs no personal data; document retention and deletion.
6. **Cost:** consumption within the owner-approved ceiling with the reserve intact; cost per accepted unique name reported.
7. **Fallback test:** a candidate is designated OPTIONAL FALLBACK only if an independent, licensed primary exists and the candidate adds redundancy without licensing conflict.

## 4. Decision outcomes and ownership

Outcomes: `SELECTED FOR G3-C`, `FURTHER EXPERIMENTATION`, `OPTIONAL FALLBACK`, `REJECTED — LICENSING`, `REJECTED — EVIDENCE`, or `REJECTED — COST`. Every outcome must name the operator, evidence artifacts, authorization reference and date. Until all criteria are met, the default outcome is **NO SELECTION**.

The NRD domain-only sample and WhoisFreaks API endpoints are currently **candidates only**. Their provisional classifications live in `DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md §5`; none is `RECOMMENDED FOR PRODUCTION`. Stage 3 (comparative real-data evaluation, G3-C) remains **NOT STARTED**, and DIE-06 production architecture (G4) remains deferred.

## 5. Explicit non-authorization

Nothing here authorizes account creation, agreement acceptance, balance checks, API calls, sample downloads, credit consumption, purchases or production integration. Silence is not approval; all owner decisions remain `PENDING` in `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md §H`.
