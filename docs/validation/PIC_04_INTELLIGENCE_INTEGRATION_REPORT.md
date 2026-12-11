# PROTEUS PIC-04 — Intelligence Integration Quality and Provider Readiness

**Branch:** `feature/pic-04-intelligence-integration` (from PIC-03 `828accf5`)
· **Expenditure: $0** · No AI inference, no live provider requests, no
activation, no push/deploy, no production DB changes. PIC-02 scoring
corrections preserved; frozen artifacts untouched; held-out untouched.

**Reproduce:**

```
python -m evaluation.pic04_providers --phase before   # pre-fix probes (on bc3c5dd1..14b955be code)
python -m evaluation.pic04_providers --phase after    # post-fix probes + failure isolation + flow
python -m pytest tests/test_pic04_providers.py tests/providers -q
```

## Verdicts (§15, separate)

| Dimension | Verdict |
|---|---|
| Provider contract correctness | **PASS after 2 fixes** — probes 6/9 → 9/9 |
| Evidence normalization | **PASS** — normalized timestamps stored; subject identity enforced |
| Cross-provider reconciliation | **PASS (already correct)** — duplicates collapse without corroboration; contradictions retained (verified, no change needed) |
| Failure isolation | **PASS** — failed certificate provider does not invalidate DNS/RDAP observations or eligibility |
| Persistence integration | **PASS** at interface/schema level (existing suites green; no DB schema change) |
| Downstream compatibility | **PASS** — dossier/AI-context/report suites green; no API contract change |
| Current live provider readiness | **NOT ESTABLISHED** — offline only in PIC-04; PDEI-01 evidence historical |
| Commercial usage readiness | **CONDITIONAL** — WhoisJSON display-with-attribution path documented; IPinfo **Lite** CC BY-SA 4.0 permits commercial use with attribution; raw redistribution / non-Lite IPinfo data would need commercial agreements (see register) |
| Detection effectiveness | **NOT EVALUABLE** (unchanged) |

## 1. Confirmed defects fixed (§11)

### D1 — WhoisJSON subject-identity mismatch silently accepted
- **Fixture:** query `attacker.com`, payload `{"name":"victim.com","registered":true}`.
- **Before:** `validate_response` accepted; `entity="victim.com"`; downstream
  `evidence_from_observation`/resolver merge would attach another domain's
  registration data to the queried domain. Root cause: entity taken from
  payload (`core/providers/whoisjson.py:524`) with no comparison to
  `query_domain` in validator or caller (fetch path, line 1559).
  IPinfo's validator already rejects IP mismatch — WhoisJSON was inconsistent.
- **Fix:** validator now rejects `SUBJECT_MISMATCH` when an explicit payload
  entity (IDNA-canonicalized) differs from the queried domain.
- **After:** `SchemaValidationError(SUBJECT_MISMATCH)`; case/trailing-dot and
  missing-entity (query fallback) cases still accepted. Regression tests in
  `tests/test_pic04_providers.py`.

### D2 — Raw provider timestamps caused false merge conflicts
- **Fixture:** provider `created="2019-04-02 00:00:00"` vs native RDAP
  `2019-04-02T00:00:00Z` (same instant).
- **Before:** `validate_response` stored the **raw** string in `fields`
  (normalized value used only for `observation_time`), so
  `merge_registration` recorded a false `registration_date` Conflict and
  withheld the provider value.
- **Fix:** `fields` now store the normalized timestamp for whois
  `created/changed/expires` and cert `valid_from/valid_to/not_before/not_after`.
- **After:** no conflict for same instant (registrar still attaches);
  genuinely different instants still conflict with native winning (preserved-both).

Two quota-ledger tests in `tests/test_provider_durable.py` used replay
payloads naming a different domain than queried; their fixtures now echo
the queried subject (test intent — header/quota accounting — unchanged).

## 2. Already-correct behaviour verified (no change)

Adapters inspected: `core/providers/whoisjson.py`, `core/providers/ipinfo.py`
(production, default-off); `experiments/discovery/adapters/{whoisfreaks,dnsniffer}.py`
(experimental); AbuseIPDB/Pulsedive/OTX have **no production adapters**
(HCD operations only); URLhaus blocked. Verified by probes + suites:
IPinfo IP-mismatch and empty payloads rejected as malformed (never safety);
empty nslookup → NODATA semantics, not a negative verdict; auth/quota/
timeout/oversize classified single-attempt without fabricated observations;
duplicate observations from distinct providers collapse to SHARED_UPSTREAM
(not independent corroboration); contradictory observations both retained
with a conflict record; unknown lineage stays UNKNOWN; provider failure
(certificates LOOKUP_FAILED) leaves DNS/RDAP observations intact and
assessment eligible, with failure represented distinctly in schemas.

## 3. Aggregate controlled measurements (§11)

| Measurement | Before | After |
|---|---:|---:|
| Contract probes holding invariant (of 9) | 6 | **9** |
| Subject mismatches accepted | 1/1 | 0/1 (rejected) |
| False timestamp conflicts | 1/1 | 0/1 (true conflicts still preserved) |
| Valid observations retained under single-provider failure | DNS+RDAP retained | unchanged |
| Duplicate handling | collapsed, SHARED_UPSTREAM | unchanged |
| Provenance/timestamp fields in schema round-trip | present | unchanged |
| Contradiction preservation | both polarities retained | unchanged |

These are engineering measurements, not detection-accuracy changes.

## 4. Licensing (§4) — summary

Full register in `pic-04/provider-licensing-register.md` (verified
2026-12-11). WhoisJSON ToS (2026-02-09): Basic free = 1,000 req/mo,
20/min (matches code defaults); display in own products permitted with
attribution where feasible; reselling/redistributing data prohibited
without commercial agreement; GDPR responsibility on customer. IPinfo
**Lite**: CC BY-SA 4.0, commercial use with attribution (code is
Lite-only and carries the attribution note); general IPinfo API data
would need a Commercial/OEM license — not held. URLhaus restrictions
preserved (blocked). Activation prerequisites: `activation-prerequisites.md`.

## 5. Integration flow (§9)

`integration-flow-results.json`: fixture provider response → validated
observation → normalized evidence → correlation → eligibility →
`EvidenceObservationSchema` round-trip, with a failed certificate provider
alongside successful DNS/RDAP. All checks pass: failure distinct from
negative results, provenance/timestamps survive serialization, duplicates
collapsed, contradictions retained. PDF/report and AI-context compatibility
are covered by the existing suites below (deterministic, no inference).
No disposable-DB browser pass was run (no activation; interface-level
validation per §9 "wherever practical" — recorded as gap G9).

## 6. `static/app.js` investigation (§13)

`tests/test_frontend_dossier.py` (4 tests) fails reading `static/app.js`.
Investigation: the file was deleted in `8c5cc30c` when the build moved to
hashed Vite bundles; `static/index.html` references the existing
`/static/assets/index-<hash>.js`, so production serving is intact.
Classification: **retired test contract, not a regression** (predates
PIC-01–04; no frontend/API change in PIC-04). Left untouched rather than
weakened; recorded in `remaining-intelligence-gaps.md`.

## 7. Validation (§13)

```
python -m pytest tests/test_pic04_providers.py tests/providers \
  tests/test_provider_accounting.py tests/test_provider_durable.py \
  tests/test_provider_enforcement.py tests/test_provider_policy.py \
  tests/test_provider_sinks.py tests/test_peep05d_controlled_provider_isolation.py \
  tests/test_evidence_contract.py tests/test_cp91c2_intelligence.py \
  tests/test_pic02_invariants.py -q        → 240 passed
python -m pytest tests/test_pic04_providers.py tests/test_pic03_data.py \
  tests/test_pic01_baseline.py tests/test_pic02_invariants.py \
  tests/test_die15_reports.py tests/test_ai_context.py \
  tests/test_synthetic_containment.py tests/test_die09_change_detection.py -q
                                       → 115 passed
python -m pytest tests/evaluation -q   → 219 passed
```

Network activity: official licensing-doc reads only (whoisjson.com terms,
ipinfo.io terms/Lite pages); zero provider API calls. No credentials in any
artifact (provider keys never read/printed).

## 8. Files changed

- `core/providers/whoisjson.py` (subject-mismatch rejection; normalized timestamp storage)
- `evaluation/pic04_providers.py` (new probes/readiness/flow harness)
- `tests/test_pic04_providers.py` (new, 9 tests)
- `tests/test_provider_durable.py` (2 fixture payloads echo queried subject)
- `docs/validation/PIC_04_INTELLIGENCE_INTEGRATION_REPORT.md`, `docs/validation/pic-04/*`

**Total expenditure: $0.** Stopping for owner review; PIC-05 not begun,
no provider activated.
