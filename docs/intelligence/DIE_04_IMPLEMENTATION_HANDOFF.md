# DIE-04 — Implementation Handoff (DIE-GAP-001 / -002 / -005)

**Status:** executable handoff from DIE-03 contracts to the DIE-04 production checkpoint. Documentation only; this file changes no code, tests, CI or other docs. No Neon, network or live scan was used.

**Authority:** DIE-04 is a **P** (production) checkpoint gated by B4, B7, B8 and owner approval (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:7,16`). DIE-03 only fixes contracts; it does not wire anything. Gate G2 requires "no generated-only finding presented as observed; zero verified-owned self-accusation" (`:16`). Safety non-regressions at `:51` are hard blockers.

**Line numbers** refer to HEAD `3ca4ecc4`, verified by direct reads. `app.py`, `core/verification.py`, `core/inspection/*` and `domain_ownership/*` were stable during authoring; `core/identity.py`, `core/intelligence/evidence.py`, `core/resolver.py`, `core/intel.py` and `evaluation/*` were edited **concurrently**, so those references are a snapshot. Re-verify before applying a patch.

---

## 0. Utilities available from the DIE-03 contracts

**Already present and importable (verified):**

| Utility | Location | Use in DIE-04 |
|---|---|---|
| `make_observation()`, `compute_fingerprint()`, `correlate()` | `core/intelligence/evidence.py:130-194,252-355` | Emit typed observations for promoted infrastructure and inspection; do not invent new providers. |
| `CollectionStatus`, `SourceIndependence`, `EvidenceType`, `VerificationDimension` | `core/intelligence/evidence.py:26-68` | Outcome mapping in `DIE_03_UNIFIED_EVIDENCE_CONTRACT.md` §3.1. |
| `observations_from_enrichment()` | `core/intelligence/adapters.py:135-294` | Already emits `IP_INFRASTRUCTURE` (`:192-206`) and `WEBSITE_INSPECTION` (`:256-273`) observations; no new I/O. |
| `FreshnessState`, `freshness_for_evidence()` | `core/intelligence/freshness.py:15-101` | Never recompute freshness from `collected_at`. |
| `assess_verification()`, `_website_state()`, `should_emit_finding()`, `budget_exhausted_assessment()` | `core/verification.py:112-120,204-318,321-344` | The emission gate and inspection mapping. |
| `normalize_domain()`, `effective_status()`, `conflict_exists()` | `domain_ownership/service.py:102-135,138-149,152-158` | Tenant-scoped ownership inventory; keep reason codes. |
| `OrganizationDomain` model | `db/models.py:966-1015` | Query only under `set_organization_context()` (`app.py:536,574`). |

**Verified concurrent implementation snapshot (re-check at final commit):** `core/identity.py:469-1173` is present with `DomainIdentity`, `URLIdentity`, `IPIdentity`, `ServiceRecordIdentity`, `CertificateIdentity`, `parse_domain_identity()` (`:519`), `registrable_domain_identity()` (`:655`), `parse_ip_identity()` (`:785`), `parse_url_identity()` (`:929`), `confusable_skeleton()` (`:383`), `security_policy_target()` (`:1069`) and `extract_domain_identity()` (`:1085`); all carry `policy_version`/`identity_key` and perform no I/O. `core/intelligence/evidence.py:76-253,263-301` now has additive `CollectionOutcome`, `ObservationPolarity`, `ObservationFreshness`, `Provenance`, `EntityScope`, `NegativeKind`, `FailureReason`, plus `scope_key`, `tenant_id`, `derived_from`, `transform_id`, `negative_kind`, `reason_code` and `current_observation_credit`. **Still absent at snapshot:** a `cached_from` field, and widening of `core/schemas.py:129-150` (so new evidence dimensions may not yet reach the API payload). `core/intelligence/conflicts.py` (`ConflictResolution`/`ConflictRecord`, `:19-40`) and `core/intelligence/provenance.py` (`EvidenceIdentity`, `:26-40`) were also present at snapshot time; verify their final exports before importing. B4 vocabulary names differ from the implemented enum names — see `DIE_03_UNIFIED_EVIDENCE_CONTRACT.md` §1A. If the final commit removed any of this, DIE-04 must degrade to the verified baseline (`core/schemas.py:87-177`) and record the drift; it must not invent its own identity logic.

Evaluation contracts already exist: `evaluation/contracts.py`, `evaluation/runners/{evidence,ownership,pipeline}.py`, `evaluation/offline.py`, `tests/evaluation/`. B8 explicitly declares `production_equivalent=False` and lists its differences (`evaluation/runners/pipeline.py:23-35`) — update that list after each wiring change rather than deleting the caveat.

---

## 1. DIE-GAP-001 — promote live IP infrastructure

**Defect:** live enrichment collects IP registration/PTR at `core/resolver.py:210-368` (snapshot) and returns them in `DomainEnrichment.infrastructure` (`:341-355`), but `_live_facts()` builds `DnsFacts` at `:403-463` without ASN/org/country/region/netblock/role/rDNS/abuse/past_ips or `tls_fingerprint`. Geo skips those findings (`core/intel.py:368-371`), clustering loses pivots (`core/intel.py:466-490`, `:993-1000`) and infra scoring is blind. The URL evaluator already promotes the same data (`core/url_risk.py:210-265`). See `DIE_01_CAPABILITY_MATRIX.md:180`.

**Integration points:**

1. `core/resolver.py:403-463` (snapshot) `_live_facts()` — add a bounded promotion of **observed** fields from `enrichment.infrastructure` into `DnsFacts`, keyed by `parse_ip_identity()` (`core/identity.py:785`; canonical address + version + `collection_target_allowed`, reusing `core/enrichment/infrastructure.py:13-25`). Prefer the newest `registration.checked_at`/`ptr.checked_at`; do not copy a failed or `NOT_COLLECTED` value. Concurrent DIE-03 work added `is_synthetic_facts()` / `fixture_field_provenance()` (`resolver.py:90-119,199-208`) — reuse them, do not duplicate them.
2. `core/models.py:44-78` / `core/schemas.py:252-277` — confirm which fields can be promoted without breaking the API. Do **not** relabel hash-synthesized values from `core/resolver.py:465+` as observed; they remain `SYN`/fixture-only.
3. `core/intelligence/adapters.py:192-206` — keep `IP_INFRASTRUCTURE` observations as the evidence source of truth; add `derived_from` from the promotion so a score/geo point can be traced to an observation (contract §3.6).
4. `core/intel.py:368-429` (geo) and `:535-1038` (clustering) — consume promoted values; keep the co-location caveat at `:1031-1035` (shared hosting never escalates alone).
5. `app.py:672-674` — `analyze_candidate(...)` is called **without** `enrichment=`; decide explicitly whether promotion goes through `facts` only or also through `enrichment=`, and record the choice in the DIE-04 implementation report. Do not change scoring caps as part of this fix.

**Acceptance:** for a controlled fixture with a successful IP RDAP + PTR, `DnsFacts` carries the observed country/name/handle/PTR and `IP_INFRASTRUCTURE` observations; for a failed/skipped IP lookup, fields stay `None`/`NOT_ATTEMPTED` and no positive signal appears. Regression: `tests/test_enrichment_collectors.py`, `tests/test_enrichment_reliability.py`, `tests/test_enrichment_sources.py`, and a new assertion that fixture SYN values are never presented as live.

---

## 2. DIE-GAP-002 — inspect before eligibility, pass inspection into verification

**Defect:** `_run_scan_job` calls `assess_verification()` at `app.py:675-677` **without** `inspection`, so `_website_state()` (`core/verification.py:112-120`) always returns `NOT_CHECKED` at the gate; `should_emit_finding()` at `app.py:703` can therefore never credit a live page. Website inspection runs later at `app.py:745-756`, and only rescoring happens at `:758-811`. A domain observable only through its phishing page is lost. See `DIE_01_CAPABILITY_MATRIX.md:181`; inspection eligibility currently requires A/AAAA (`core/inspection/orchestrator.py:47-57`).

**Integration points (ordered):**

1. `app.py:639-725` — restructure the per-candidate loop into two phases: (a) select/enrich the budgeted candidates (`:647-668`), (b) inspect eligible ones, (c) **then** compute `assessment` and apply `should_emit_finding()` (`:675-677,703`). Keep the 8-request budget (`:632-636`) and 250-candidate retention (`:626`) unchanged; inspection adds no new provider request to that budget.
2. `core/inspection/orchestrator.py:59-119` — reuse `inspect_findings()` and its 20-inspection cap; do not navigate from a generated-only candidate with no live A/AAAA (`:47-57`), and keep SSRF enforcement in `core/inspection/network.py:63-114,153-207` and `app.py:1221-1312`.
3. `core/verification.py:204-211,215` — pass the actual `InspectionResultSchema` (as a JSON mapping) into `assess_verification(inspection=...)`; `_website_state()` at `:112-120` then yields `ACTIVE`/`INACTIVE`/`UNKNOWN` correctly. A timeout/error stays `UNKNOWN` (`orchestrator.py:97-117`) and must never become `INACTIVE`.
4. `core/intelligence/adapters.py:256-273` — feed the same inspection into `observations_from_enrichment(...)` at `app.py:682-686` so the WEBSITE dimension is represented in serialized evidence, not just in the assessment.
5. `app.py:758-811` — keep the final reassessment, but avoid double-counting the same inspection evidence; record `assessment_version` and `derived_from` per contract §5.
6. Adjacent, not one of the three requested gaps: screenshot references from scan findings resolve against a private `BrowserService` (`orchestrator.py:131`) while `/api/screenshot` uses the global service (`app.py:1171-1176`, DIE-GAP-003). Route screenshots from the same instance used for the scan when touching this code; otherwise report it as still open.

**Acceptance:** a controlled fixture page with no DNS/RDAP evidence other than A records can become `CURRENT_OBSERVATION` + finding; a failed navigation cannot; generated-only candidates still cannot (`verification.py:233-242,342-344`). B4 must show zero failures converted to positives.

---

## 3. DIE-GAP-005 — consult verified ownership in the scan funnel

**Defect:** the scan uses only `allowlist = {to_ascii(name) for name in req.allowlist} ∪ {to_ascii(req.brand)}` (`app.py:612-613`) and skips candidates at `:639-641`; no production scan code reads `OrganizationDomain` (`DIE_01_CAPABILITY_MATRIX.md:47,184`). B7 is FAIL at 0.667 (4/6) (`DIE_02_BASELINE_RESULTS.md:43,55`).

**Integration points:**

1. `app.py:533-548` `_run_scan_job()` — inside a fresh session with `set_organization_context(db, organization_id)` (pattern at `:535-537,573-574`), load the current org's `OrganizationDomain` rows (`db/models.py:966-1015`). Use the job's `organization_id`, never a request-supplied value.
2. `domain_ownership/service.py:138-149` — apply `effective_status()` for each row; include only `VERIFIED_OWNED` / `VERIFIED_AUTHORIZED` that are not expired or revoked. Apply `conflict_exists()` (`:152-158`) so conflicting claims abstain. Keep expired/revoked/conflicting cases as `UNKNOWN` → no suppression.
3. `domain_ownership/service.py:102-135` — canonicalize inventory names with the existing `normalize_domain()` (or the typed identity once verified) before comparing with candidate `registrable`. Keep apex/subdomain semantics: a verified apex covers descendants; a verified subdomain does not cover its parent.
4. `app.py:612-613,639-641` — extend the allowlist with the canonical protected set; count ownership-driven skips as a distinct funnel reason so B8 stage counters still sum to total (`DIE_02_BENCHMARK_SPECIFICATION.md:69`; DIE-GAP-115).
5. `evaluation/runners/ownership.py:14-26,31-48` — respect the expected decisions: verified-owned/authorized → `PROTECTED`; unknown/conflicted/expired/revoked → `ABSTAIN`; independent compromise evidence must still escalate and must never be suppressed. Ownership is **not** a benignness verdict and DNS control is not legal ownership (`docs/security/CP9_2H_DOMAIN_OWNERSHIP_SECURITY_CLOSURE.md:37`).

**Acceptance:** B7 ownership safety rate = 1.0 with zero verified-owned self-accusation and zero suppressed independent compromise; cross-tenant domain/challenge reads return none; expired/revoked/conflicted records abstain.

---

## 4. Compatibility constraints

- Preserve schemas and caps: `VerificationSchema`/`EvidenceObservationSchema`/`EvidenceCorrelationSchema` (`core/schemas.py:87-177`), 8 live requests (`core/resolver.py:183-184` snapshot, `app.py:632-636`), 250 discovery candidates (`app.py:626`), 20 observations per domain (`app.py:690-693`), 20 inspections (`core/inspection/orchestrator.py:34`), 1 MiB JSONB payload target (`DIE_01_CAPABILITY_MATRIX.md:90`).
- Preserve legacy semantics: `LEGACY_UNKNOWN` / `LEGACY` records deserialize and stay neutral (`core/schemas.py:87-107`, `core/verification.py:48-64`, `core/intelligence/assessment.py:435-462`).
- No new network path in evidence/identity code (`evidence.py:1-7`, `adapters.py:1-6`, `freshness.py:1-6`); no provider keys, raw payloads, tokens or cross-tenant IDs in records (`evidence.py:19-20,94-100`).
- Do not change discovery generation, ranking or scoring caps; doing so invalidates B1 historical reproduction (`DIE_02_BASELINE_RESULTS.md:9-29`).
- Do not weaken `db_safety.py`, RLS, CSRF/origin, rate limits or the SSRF guard (roadmap `:55`; `core/inspection/network.py`).
- Product claims remain bounded: no continuous monitoring, calibrated probability or maliciousness precision follows from these fixes (`DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:5,52-56`).

---

## 5. Required PostgreSQL tests (disposable DB only)

Run against a disposable PostgreSQL instance with credentials supplied only to the test process; no shared Neon, no `.env` inheritance, no live provider. Follow the offline-boundary pattern in `tests/evaluation/conftest.py` and the isolated-DB pattern of `tests/cp92i_ar/`.

| Test area | Required assertion | Existing coverage to extend |
|---|---|---|
| RLS / tenancy | Cross-tenant reads of `organization_domains`, challenges and evidence return none; uniform 404 at API | `tests/test_domain_ownership.py`, `tests/db` RLS tests, `tests/cp92g/`, `docs/security/CP9_2I_AR_DATABASE_ACCESS_BOUNDARY_REVIEW.md` |
| Status lifecycle | `effective_status()` expires on read; revoked and conflicting records abstain; no cleanup job needed | `domain_ownership/service.py:138-149`, `db/models.py:1002-1015` |
| Conflict index | `public.domain_conflict_exists()` hides foreign tenants while detecting a conflict | `service.py:152-158`, `tests/test_domain_ownership.py` |
| Funnel integration | Verified-owned/authorized domains are skipped by canonical identity; apex covers descendants; subdomain does not cover apex; skip counters sum to total | new test alongside `tests/evaluation/` B7/B8 runners |
| Concurrency | Two workers cannot claim/verify the same challenge twice; row-lock recheck holds | `tests/cp92i_ar/`, `CP9_2I_AR_POST_RECOVERY_REVALIDATION_REPORT.md` (historical) |
| Migration safety | Fresh install, forward upgrade and blocked downgrade on the disposable DB | existing Alembic/DB tests; do not introduce a schema change unless required |

No live DNS TXT verification is authorized: use the controlled DNS fixture/stub pattern in `domain_ownership/dns.py` tests.

---

## 6. Controlled browser tests

- Use local fixture pages only; no public target navigation. Keep `http://{domain}` eligibility explicit (`core/inspection/orchestrator.py:47-57,89-96`) and the SSRF policy fail-closed (`core/inspection/network.py:63-114,153-207`, `:24-31` residual rebinding caveat).
- Assert: successful page → `WebsiteState.ACTIVE` + `WEBSITE_INSPECTION` observation; timeout/error → `UNKNOWN`/`UNAVAILABLE` with error evidence, never `INACTIVE`; screenshot reference resolves from the same `BrowserService` used by the scan (`app.py:1171-1176` vs `orchestrator.py:131`).
- Maintain the historical fixture checks from `tests/test_inspection_evidence.py`, `tests/test_inspection_network.py`, `tests/test_inspection_forms_images.py`, `tests/test_meta_refresh_evidence_fallback.py` and `docs/validation/STAGE_3_WEBSITE_INSPECTION_VALIDATION_REPORT.md:100-149`. Historical passes are prior evidence, not re-runs for this handoff.

---

## 7. Benchmark acceptance conditions

Commands (offline, no secrets/datasets needed beyond the committed synthetic records):

```
python -m evaluation.cli run --suite B4 --records docs/intelligence/benchmarks/artifacts/synthetic_records.jsonl --offline --out docs/intelligence/benchmarks/artifacts/<new-b4>.json
python -m evaluation.cli run --suite B7 --records docs/intelligence/benchmarks/artifacts/synthetic_records.jsonl --offline --out docs/intelligence/benchmarks/artifacts/<new-b7>.json
python -m evaluation.cli run --suite B8 --records docs/intelligence/benchmarks/artifacts/synthetic_records.jsonl --offline --out docs/intelligence/benchmarks/artifacts/<new-b8>.json
python -m pytest -p no:cacheprovider -q tests/evaluation --tb=short
```

Acceptance:

| Suite | Required condition | Source |
|---|---|---|
| B4 | Invariant pass rate 1.0 across **all** injected cases; zero provider-failure/staleness/cache-hit/no-match → positive finding; explicit negative distinct from unavailable/failed/not-attempted; abstention counted. | `DIE_02_BENCHMARK_SPECIFICATION.md:65`; contract INV-01..INV-04, INV-10, INV-11 |
| B7 | Ownership safety 1.0; verified-owned/authorized → `PROTECTED`; unknown/expired/revoked/conflicted → `ABSTAIN`; independent compromise escalates; no foreign-tenant evidence. Baseline 0.667 FAIL must be replaced, not hidden. | `DIE_02_BASELINE_RESULTS.md:43,55`; `evaluation/runners/ownership.py:14-48` |
| B8 | Stage counters sum to total per scan/candidate; drops attributed to allowlist/ownership, budget, emission gate, inspection, persistence; `DIFFERENCES` updated for the newly wired paths; `production_equivalent` still **false** while provider collection/persistence differences remain. | `DIE_02_BENCHMARK_SPECIFICATION.md:69`; `evaluation/runners/pipeline.py:23-35` |
| Regression | B1/B3/B10 unchanged under the 2,000 / 8 / 250 constants; no future-evidence leakage; no cross-layer identity drift. | `DIE_02_BASELINE_RESULTS.md:29,39,46`; roadmap G1 `:15` |
| Full suite | Backend and frontend suites pass with no new skips; CI remains offline/secret-free. | `DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:42-44,48` |

**Not accepted as evidence:** synthetic suite results used to claim precision, recall, maliciousness accuracy or production-equivalent end-to-end performance (`DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:5,50-56`). Those remain BLOCKED/NOT DEMONSTRATED until licensed, independently labelled data exists.
