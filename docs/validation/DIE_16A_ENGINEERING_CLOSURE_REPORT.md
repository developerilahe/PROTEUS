# DIE-16A — Engineering Closure and Product Audit

Baseline: `1a851a152ec63d70e4965c42485d195593ca7db9`. Decision: **ENGINEERING
ACCEPTANCE — PASS**. All mandatory acceptance conditions were met; commercial
readiness remains separately blocked by G3-B/C/G4 and unresolved effectiveness
gates. Core feature development was frozen; no paid service,
new provider, AI capability, dashboard, scoring policy, billing feature or
vendor-specific integration was added. No shared Neon access, deployment, live
external AI request or new dataset acquisition occurred.

## 1. Outstanding issue closure

| ID | Issue | Before | After | Status |
|---|---|---|---|---|
| OI-A | Eight unshimmed relationship assertions | 7 PASS / 1 UNAVAILABLE (`relationship_explanation`) | **8 PASS / 0 UNAVAILABLE / 0 shims** | CLOSED |
| OI-B | Migration 0018 lifecycle | upgrade only | 0018 → 0017 → 0018 verified + worker test passed | CLOSED |
| OI-C | Windows subprocess warnings | 4 unexplained warnings | CPython 3.14 GC artifact, no orphan processes | CLOSED (explained) |
| OI-D | Google Fonts runtime requests | remote font links present | links removed, no third-party font request | CLOSED |
| OI-E | Report / MISP / STIX / SMTP | buttons + unit renderers only | actual bytes parsed; SMTP via controlled TLS receiver | CLOSED (MISP limited) |

OI-A root cause was a **test-harness defect**, not a product defect: DIE-14B made
AI fail-closed, so the historical harness's `/api/ai/operations` call was rightly
denied with `403 organization_ai_disabled`. The harness now enables BYOK on the
real organization through the shipped authenticated routes with a fake local key
and the existing loopback provider fixture. No assertion, eligibility rule or
shim was changed; the exact eight original assertion names are preserved.

Evidence: `../intelligence/benchmarks/artifacts/die16a_outstanding_issues.json`,
`die14b_relationship_correction.json`, `die16a_migration_lifecycle.json`,
`die16a_subprocess_investigation.json`, `die16a_format_validation.json`.

## 2. Product capability inventory

16 capabilities classified: **7 OPERATIONAL — CONTROLLED VALIDATED**,
2 IMPLEMENTED — DISABLED BY DEFAULT, 5 IMPLEMENTED — PARTIALLY VALIDATED,
1 EXPERIMENTAL, 1 BLOCKED, 0 NOT IMPLEMENTED. Every row references actual code
and validation evidence in `die16a_capability_inventory.json`. Disabled/blocked
capabilities include automatic external monitoring and vendor-agnostic SOC
deployment (worker requires explicit invocation).

## 3. Connected application workflows

Five connected workflows were validated from real application runs (relationship
harness, monitoring track, browser E2E, AI configuration, SOC delivery, SMTP
receiver). Foreign-tenant denial, permission revocation, quota behavior, zero
unexpected JS errors and evidence semantics are recorded in
`die16a_connected_workflows.json`. No manually assembled frontend payload was
substituted for a backend path.

## 4. Security validation

14 invariants verified (auth/CSRF/RLS/roles, cross-tenant, SSRF, quota/accounting,
AI + integration encryption, signatures/replay, worker fencing, evidence retention,
injection containment, export permissions, safe defaults, revocation against
queued/cached data). No critical or high engineering/security defect identified.
See `die16a_security_invariants.json`.

## 5. Regression, frontend and CI

Final integrated regression on SHA `167084f9` in a verified LF worktree:
`python -m pytest -p no:cacheprovider -q --tb=short`.
- Mode A: exit 0, **2,156 passed / 535 skipped / 20 subtests**, 265.87 s.
- Mode B: exit 0, **2,638 passed / 53 skipped / 20 subtests**, 404.65 s; four
  warnings are the already-investigated CPython/Windows GC pipe-transport artifact.
Frontend: 152 tests (150 pass / 2 skip), TypeScript lint and production build pass.
All mandatory DB tests executed; no artificial skips, weakened assertions, or
reuse of DIE-14B counts. Exact commands, logs and durations are in
`die16a_regression_results.json`. Backend/Frontend/Evaluation CI passed on the integrated SHA `5ac2128b`:
Backend `46572789262`, Frontend `46572789451`, Evaluation `46572789295`
(all success). These are recorded in `die16a_regression_results.json`.

## 6. Performance baseline

Local controlled measurements are in `die16a_performance_baseline.json`. They are
not production capacity or cost guarantees. Bottlenecks for DIE-16D: STIX
serialization, Windows CI transport-GC noise, no multi-tenant load model.

## 7. Remaining blockers and DIE-16B handoff

`die16a_remaining_blockers.json` records commercial-readiness blockers (G3-B/C/G4,
AI quality/effectiveness, MISP full compatibility, deployment activation). No
engineering-acceptance blocker remains. `DIE_16B_HANDOFF.md` summarises existing
discovery experiments, available datasets, licensing constraints, independent-label
requirements and unresolved acquisition decisions without performing research.

## 8. Confirmed gates

G3-B NOT PASSED · G3-C NOT PASSED · G4 NOT PASSED · DIE-06 promotion DEFERRED ·
Unified assessment SHADOW/UNCALIBRATED · Empirical AI quality NOT DEMONSTRATED ·
Product effectiveness NOT DEMONSTRATED.
