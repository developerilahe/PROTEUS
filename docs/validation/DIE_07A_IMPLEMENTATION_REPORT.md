# DIE-07A — Implementation and Validation Report

**Baseline:** `82f914d895e608715ec56871d137ba0d74357176`
**Status:** IMPLEMENTED · PASSED WITH LIMITATIONS
**Date:** 2026-11-29

## 1. Scope executed

- Corrected DIE-05BR reporting discrepancies offline; no new DNSniffer data.
- Fixed all six confirmed infrastructure defects (`ASN-ALWAYS-NONE`,
  `ASN-ORG-MISLABEL`, `COUNTRY-AS-GEO`, `IPINFO-NO-CLIENT`,
  `NO-OBSERVATION-TIME`, `NO-ATTRIBUTION`).
- Improved native DNS, RDAP and TLS evidence with controlled tests only.
- Added default-disabled production-capable IPinfo Lite and WhoisJSON adapters.
- Wired provider labels into the actual resolver and evidence paths through an
  injected, policy-gated enricher.
- Enforced provider policy at eleven downstream operations and added targeted
  frontend presentation.
- No live provider requests, no Neon access, no migration, no deployment, no
  scoring change, no production activation.

## 2. Implementation decisions

- Provider enrichment is an injected optional callback (`DynamicResolver`),
  not a default collector. A configured credential alone never activates it.
- Extended native DNS collection is a separate bounded function; the default
  six-query scan path is unchanged, avoiding silent query fan-out.
- WhoisJSON live transport is blocked because durable restart-safe quota
  accounting would require an unauthorized schema change.
- IPinfo live transport requires `enabled=True`, explicit owner authorization
  and explicit `enable_live_transport=True`.
- Legacy `asn`/`asn_org`/`country` fields remain readable and are marked
  semantically unverified; no historical evidence is rewritten.

## 3. Validation evidence

Targeted offline verification (specified venv, `PYTHONDONTWRITEBYTECODE=1`):

- Provider policy: 9 passed; enforcement: 7 passed; combined 16 passed.
- IPinfo production adapter: 37 passed; WhoisJSON production adapter: 20 passed.
- Infrastructure semantics: 11 passed; native DNS: 13 passed; native RDAP/TLS:
  13 passed; RDAP/TLS-related regression group: 51 passed.
- End-to-end integration (`tests/test_die07a_integration.py`): controlled
  transport → provider labels → projection → DIE-03 evidence → downstream
  enforcement; default-disabled, failure containment and unknown runtime modes
  all verified.
- Frontend: 7 new tests; `npm test` 105 passed / 2 skipped; lint 0; build 0.
- Evaluation suite: 110 passed at baseline.

Full backend suite (offline, credential-free, final integrated tree):
**1,534 passed, 441 skipped, 20 subtests passed** in 347.44 s. Provider and
discovery suites: **252 passed, 1 skipped**. Evaluation: **110 passed**.
Frontend: **105 passed, 0 failed, 2 skipped** (107 total); lint 0; build 0.

CI on the first integrated SHA found one real regression:
`test_url_risk_api.py::test_signal_assembly_and_contract` expected the legacy
live-facts country to survive the stricter projection. Fixed by retaining the
legacy value with an explicit `country_basis="LEGACY_UNVERIFIED"` in
`UrlInfrastructureSchema`, so compatibility is preserved without calling it a
verified physical hosting location. Verified by direct invocation of the
previously DB-skipped test.

Final local/remote SHA and CI check IDs are recorded in the owner-facing
response after push.

## 4. Acceptance outcomes

1. Infrastructure semantic defects corrected — YES.
2. Native DNS meaningfully improved — YES (bounds and protocol semantics).
3. DNS negative/failure semantics preserved — YES.
4. RDAP normalization improved — YES.
5. TLS evidence correctly represented — YES.
6. IPinfo production-capable adapter — YES, default-off.
7. WhoisJSON conditional fallback — YES, live blocked pending durable quota.
8. New provider capabilities disabled by default — YES.
9. Collection and downstream policies enforced — YES.
10. Attribution survives permitted outputs — YES via projection and facts view.
11. Evidence round trips preserve source/uncertainty — YES (controlled tests).
12. Frontend infrastructure accurate — YES.
13. Reports/AI respect permissions — YES; external AI forwarding denied.
14. Quota behavior safe — YES for process-local accounting; durable restart
    safety BLOCKED pending migration, so live transport remains disabled.
15. No unauthorized database/provider access — YES.
16. Existing security controls intact — YES.
17. Regression suites and CI — see owner-facing response.

## 5. Remaining gaps

- Owner decisions OD-01…OD-08 and exact commercial rights for DNSniffer and
  existing reputation providers remain unresolved.
- Durable provider quota migration requires separate review and authorization.
- Empirical detection improvement is NOT demonstrated; no independent labels.
- Production independent discovery remains deferred; G3-B/C/G4 remain open.
