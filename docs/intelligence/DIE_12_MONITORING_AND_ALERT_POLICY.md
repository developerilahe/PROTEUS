# DIE-12 — Monitoring and Alert Policy

**Status:** frozen controlled policy, shadow/experimental. No threshold,
weight, probability or verdict is introduced. No effectiveness or
detection-rate claim follows. **Policy version:** `die12-monitoring-alert-policy-v1`.

## 1. What an alert is

An alert is an `AlertCandidate` produced by `AlertPolicy.evaluate(previous,
current, context)` from **caller-supplied observations**. It carries: tenant,
entity, event type, family, severity category (`informational`, `operational`,
`security_review`), condition, rule ids, opaque evidence references,
uncertainty, summary, observed time and policy version. It carries **no**
`score`, `probability`, `verdict`, `points` or calibrated confidence. DIE-12
does not decide that a domain is malicious.

Aggregate families: `DISCOVERY`, `AVAILABILITY`, `INFRASTRUCTURE`, `VISUAL`,
`BEHAVIORAL`, `RELATIONSHIP`, `SECURITY_EVIDENCE`, `OPERATIONAL`.

## 2. Mandatory rules (frozen)

| Rule | Guarantee |
|---|---|
| `R001` | First observation is informational discovery, never a threat verdict |
| `R010`/`R011`/`R012` | Meaningful DNS set changes are informational; a timeout is never a removal; NS/MX changes use the relevant-change rule |
| `R020`/`R030`/`R031` | Supported RDAP and certificate changes are informational; a new certificate is not suspicious by itself |
| `R040`/`R041`/`R042`/`R043` | Comparable screenshot changes, changed assets and added/changed auth forms are observations; an added login form is explicitly **not** credential theft |
| `R044`/`R045` | Form-destination and redirect changes require analyst context; they are not verdicts |
| `R050`/`R051`/`R052`/`R053`/`R097` | New eligible edges, strength changes and cluster membership are contextual; shared CDN is not a campaign; no threat inheritance |
| `R060`/`R061` | Independent security evidence may require review; verified ownership never suppresses it |
| `R070`–`R075` | Timeout, provider-unavailable, budget exhaustion, job failure, overdue and storage failure are **operational**, never security alerts |
| `R090`–`R094` | Unsupported temporal comparisons, unavailable OCR, fabricated visuals, prohibited data and generated candidates are suppressed |
| `R095` | Uncalibrated legacy score fields are erased from policy context |
| `R096` | Unchanged conditions are suppressed by identity, not by a score |

Unsupported comparison kinds are not coerced into a change. DNS/A/NS set
comparisons are order-insensitive and canonicalized; visual comparisons require
compatible artifact and reference metadata on both sides, so a missing or
unavailable artifact yields `UNAVAILABLE`/`INCOMPARABLE`, never a change.

## 3. Identity, deduplication and lifecycle

`condition_fingerprint(tenant, entity, event_type, policy_version, condition)`
excludes volatile event fields (`investigation_id`, `collected_at`,
`observed_at`, timestamps). Repeated unchanged observations therefore produce
`UNCHANGED` with `notify=False` and `duplicate=True`; the alert fingerprint is
stable across runs. Only authoritative evidence may `RESOLVE`; unavailable or
missing evidence returns no resolution occurrence. A resolved condition that
reappears is recorded as `RECURRED` with `recurrence_of`. Acknowledgement is an
operator action and carries no threat inference.

Dedup is verified in `die12_alert_dedup.json`: 4 duplicate deliveries produce
1 `NEW` and 3 suppressed `UNCHANGED` occurrences (3/3 invariant), and one
authoritative resolution followed by recurrence yields 1 resolved / 1
unresolved-on-unavailable / 1 linked recurrence.

## 4. Quota relationship

Budgets (`ACTIVE_ITEMS`, `SCHEDULED_DAY`, `SCHEDULED_MONTH`, `CONCURRENCY`,
`BROWSER_CAPACITY`, `NATIVE_COLLECTION`, `PROVIDER_REQUESTS`, `ARTIFACT_BYTES`,
`JOB_TIME_SECONDS`, `RETRIES`) are operational ceilings. Exhaustion produces
`R072` or an operational event and a fail-closed denial — **never** a security
alert and never a maliciousness inference (invariant INV-07: 1/1). The manager
fails closed when accounting is unavailable.

## 5. Frozen controlled results

`die12_controlled_benchmark.json` freezes 23 outcomes before execution:

- 23/23 declared outcomes match; 20/20 mandatory invariants pass with explicit
  numerators and denominators.
- Unchanged observations emit 0 alerts (0/1); eligible changes emit exactly
  one alert candidate each (6/6); unsupported comparisons emit 0 change
  alerts (0/1); timeouts emit 0 removals (0/1).
- 0 score/probability/verdict fields across all 23 outcomes (23/23) and 0 live
  provider requests (23/23).
- Real `AlertPolicy` cross-check: 10/10 scenarios MEASURED with 10/10 semantic
  agreements; 0 material disagreements; every candidate has evidence refs.

## 6. Boundaries

Controlled correctness is **not** empirical detection accuracy. There are 0
independent threat labels, 0 precision/recall measurements and 0 new weights,
thresholds or probabilities. No alert automatically blocks, disables, reports
externally or triggers takedown. No notification connector is enabled. The
live application's durable alert path is blocked by the seam gap described in
`DIE_12_CONTINUOUS_MONITORING_ARCHITECTURE.md §5`; only offline semantics are
claimed here.
