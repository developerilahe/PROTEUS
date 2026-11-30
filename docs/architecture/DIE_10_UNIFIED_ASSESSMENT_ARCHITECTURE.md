# DIE-10 — Unified Risk Assessment Architecture

**Status:** controlled, additive, shadow/experimental implementation. This document creates no scoring weight, threshold, tier override, probability, calibration result, gate pass, provider activation, live request, acquisition or deployment. **Date:** 2026-11-30. **Implementation baseline:** `ef05d5d0fe0848874a82baca0b774450b09af2ed`. Final integrated SHA, full test suite and CI result are recorded by the parent session in its final owner response; they are not asserted here.

**Immediate order:** DIE-10 → DIE-11 → DIE-12 → DIE-13–16. G3-B, G3-C and G4 remain NOT PASSED; DIE-06 production promotion remains DEFERRED.

## 1. Boundary and invariant

DIE-10 consumes observation families produced by DIE-01/03/04/07/08/09/09C as **candidate evidence only**. It runs a deterministic, offline engine in **shadow mode** beside the authoritative legacy/evidence-aware classification. The envelope is explicitly `enforcement = SHADOW_EXPERIMENTAL`; it never feeds the finding gate, legacy score, primary tier, takedown advice or any promotion decision. Disagreements are recorded with reasons, never acted on.

Controlled execution proves honest API/UI/storage behaviour on local fixtures. It is **not** real-world phishing detection, production latency, replica behaviour, customer protection or empirical calibration.

## 2. Separate assessment dimensions

No single numeric "risk" number and no probability is produced. Each dimension is an independent, explainable label with its own basis:

| Dimension | Contract field | Meaning (not a verdict) |
|---|---|---|
| Brand relevance | `brand_relevance` | Lexical/visual association only; never ownership or maliciousness. |
| Threat assessment | `threat_assessment` | `INSUFFICIENT_EVIDENCE`, `NO_ADVERSE_EVIDENCE_OBSERVED`, `SUSPICIOUS`, `HIGH_CONCERN`, `CONFIRMED_THREAT` — triage labels, not measured outcomes. |
| Evidence confidence | `evidence_confidence` | Completeness/attribution of observation support; independent of maliciousness. |
| Investigation priority | `investigation_priority` | Analyst work ordering; not a detection verdict. |
| Potential impacts | `potential_impacts` | Candidate impact classes; not quantified loss estimates. |
| Ownership context | `ownership_state` | Authoritative tenant ownership decision, not inferred from evidence. |

Explicit forbidden inferences are enumerated in `core/assessment/contract.py::FORBIDDEN_INFERENCES` (for example: new registration is not malicious, shared certificate is not common control, `NO_THREAT_VERDICT` is not benign, timeout is not authoritative removal).

`calibration_status = UNCALIBRATED_POLICY` and `policy_version = die10-unified-assessment-policy-v1` are declared by `core/assessment/contract.py`. Zero independent threat labels exist; no weight, threshold or probability is promoted.

## 3. Evidence flow

```
controlled local fixtures / DIE-09 durable observations
        |
        v
canonical evidence observations (status, polarity, freshness, source,
provenance, data-use restrictions, independence)
        |
        v
core/assessment/eligibility.py  -- admissible uses only; fail closed
        |
        v
core/assessment/correlation.py -- conservative, shared-upstream aware
        |
        v
core/assessment/engine.py -> core/assessment/contract.py::UnifiedAssessment
        |
        v
core/schemas.py::build_unified_assessment -> UnifiedAssessmentEnvelope
        |
        v
app.py::_shadow_assessment_for (same observations used by legacy scoring)
        |
        +--> FindingSchema.unified_assessment  (per entity)
        +--> ScanResults.unified_assessment    (bounded rollup)
        +--> URL evaluation shadow envelope   (additive)
        |
        v
frontend: DossierPane "Unified Assessment" tab / DomainAiPanel shadow card
```

Fail-closed behaviour: absent or incomplete engine interface yields `status = UNAVAILABLE` with a reason such as `unified_assessment_engine_unavailable` or `engine_error:<class>`; no value is inferred. `UnifiedAssessmentEnvelope` fields are optional/defaulted so historical payloads deserialize without migration.

## 4. Eligibility and exclusion

The full observation-family eligibility matrix is in `docs/intelligence/DIE_10_RISK_ASSESSMENT_HANDOFF.md §2`. Excluded from any risk experiment: fabricated visual values, unavailable OCR, unsupported temporal comparator kinds, timeout-as-removal, unattributed provider rows, expired/prohibited evidence, research-only discovery data and unvalidated maliciousness conclusions. Structural similarity remains supporting evidence only; perceptual hashing is not a standalone detector.

## 5. Provenance, policy version and calibration status

The envelope carries policy version, calibration status, per-dimension labels, rule/group identifiers, eligible/excluded/unavailable evidence, contradictions, explanation and restrictions. No numeric probability or score is present in the envelope. The browser displays the explicit shadow/uncalibrated label, provenance rows (policy version, calibration status, limitations) and a note that the legacy score/tier is unchanged. Missing backend values render as `UNAVAILABLE — no value supplied by the backend` rather than a safe or benign value.

## 6. Persistence and retrieval

No new migration or table is introduced by DIE-10. The envelope is persisted with the scan/finding payload and retrieved through the existing tenant-authorized `/api/scan/{scan_id}/results` route; the export path preserves durable context. Foreign tenants receive 403/404 from the same authorization path.

## 7. Browser validation

`tests/test_die10_browser_e2e.py` runs real FastAPI + Vite React + Playwright Chromium against the db_safety-verified disposable loopback PostgreSQL with controlled local fixtures. It records each step as PASS or UNAVAILABLE (with exact blocker) in `docs/intelligence/benchmarks/artifacts/die10_browser_e2e.json` and `die10_production_validation.json`. See `docs/validation/DIE_10_IMPLEMENTATION_REPORT.md` for the results summary.

## 8. DIE-11 handoff (campaign evidence — no campaign implemented)

DIE-10 does **not** implement campaigns, monitoring, alerting or connector dispatch. The following constraints are handed to DIE-11:

1. **Eligible campaign evidence only.** A campaign may use only observation families admitted by the DIE-10 eligibility matrix with lineage intact: attributed DNS/RDAP outcomes (authoritative negatives only), live-versus-CT-separated TLS, field-separated infrastructure with conflict records, URL-scoped passive behavioral evidence, and DIE-09/09C reconciled change outcomes. Excluded: fabricated visual values, unavailable OCR, unsupported comparator kinds, timeout-as-removal, `INCOMPLETE_LINEAGE`/`TENANT_MISMATCH` rows, stale/expired/denied-permission evidence, WhoisDS research-only NRD and unvalidated maliciousness strings.
2. **Canonical entity relationships.** Group by canonical entity identity (DIE-03 Identity, PSL/IDNA/UTS#39 versioned), stable observation identity digests and tenant scope. Do not equate a lexical permutation, a shared IP/ASN, a shared certificate or a favicon with the same entity or with common control. Reference-version mismatch is `INCOMPARABLE`.
3. **Correlation groups.** Use the conservative correlation output (shared-upstream-aware, contradiction-preserving) and retain group IDs in the envelope. Correlation is supporting context, never a verdict or a score.
4. **Shared infrastructure limits.** Co-location, CDN termination, shared certificates/SANs, registrar/reseller patterns and common hosting are **not** common control. `relationship_level = strong_evidence_of_common_control` must not be produced from infrastructure-only edges; conflicted values require adjudication, never averaging.
5. **Independent evidence requirements.** A campaign escalation requires independent observations (distinct upstream sources, distinct capture times, distinct observation groups) and owner-authoritative inventory confirmation. `NO_THREAT_VERDICT`, reputation no-match, timeout and shared-upstream duplicates are not independent support. 0 independent threat labels remain; precision/recall stay UNKNOWN.
6. **Restrictions on common-control conclusions.** No campaign finding may state common control, ownership, maliciousness or a takedown conclusion from association alone. Verified-owned/authorized domains are never auto-flagged; independent compromise is preserved but still requires attribution. All DIE-11 outputs remain shadow/experimental until G3-B/C/G4, independent labels and an owner-promotion decision exist.
