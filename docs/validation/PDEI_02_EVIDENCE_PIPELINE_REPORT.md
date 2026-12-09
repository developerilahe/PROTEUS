# PROTEUS — PDEI-02: Evidence Pipeline Integration and Completeness Report

**Date:** 2026-12-09 (UTC)
**Repository:** `C:\Users\hm\Desktop\PROTEUS`
**Branch / HEAD:** `main` @ `c8f0c6658cb585e147c11369835b9a80fadfe50c`
**Total External Spend:** \$0.00 (0 live provider requests; 100% controlled fixtures + disposable local PostgreSQL)
**Disposable Database:** Docker container `proteus-die11-test` (`127.0.0.1:55434`, DB `proteus`, Alembic `0024_nullable_investigation`, `db_safety.py` Mode B verified)

---

## 1. Files Created or Modified (PDEI-02)

All pre-existing uncommitted DDI and PDEI-01 files in `C:\Users\hm\Desktop\PROTEUS` were preserved untouched (no `git reset`, `checkout`, `clean`, `pull`, or `rebase`).

### Modified
- `docs/validation/PDEI_01_PROVIDER_OPERATIONAL_REPORT.md` — Corrected PDEI-01 reporting inconsistencies (7 distinct providers returning HTTP 200 vs 6 intelligence responses + 1 auth-only OTX 200; typo fix; independent `EXPECTED_SCAN_BUDGET = 40.0` reference).
- `core/enrichment/infrastructure.py` — Added `continent_code` to `ProviderIpLabels`; unwrapped IP-keyed `provider_labels` in `infrastructure_facts_view` and `project_infrastructure`; emitted 1 complete IPinfo observation even when native IP infrastructure is absent; preserved `observed_at=None` with `uncertainty=("NO_OBSERVATION_TIME",)` and structured `comparison_parameters`.
- `core/providers/enforcement.py` — Fixed `_capability_for` to resolve source-qualified WhoisJSON endpoints (`whoisjson:whois`, `whoisjson:nslookup`, `whoisjson:ssl_cert_check`) while retaining all policy denials (`EXPORT`, `REPORT_GENERATION`, `EXTERNAL_AI`, `INCOMPLETE_LINEAGE`, experimental/blocked providers).
- `core/intelligence/adapters.py` — Unified IPinfo normalization through `project_infrastructure` (eliminating duplicate/partial `ipinfo:lite` rows); preserved all supported WhoisJSON registration metadata, `license_ref`, `attribution`, `data_use_restrictions`, `comparison_parameters`, `uncertainty`, and `registration_created_at` in `RDAP_REGISTRATION` normalization and `observation_temporal_view`.
- `core/resolver.py` — Added scan-scoped `_provider_label_cache` in `DynamicResolver._apply_progressive` so shared IPs across candidates in one scan reuse already-collected provider labels without burning duplicate `provider_requests` budget and starving later/higher-ranked findings.
- `core/schemas.py` — Added backwards-compatible optional fields to `EvidenceObservationSchema`, `DnsFactsSchema` (`provider_*`), and `DurableEvidenceRecordSchema` (`value`, `provider_id`, `upstream_source`, `source`, `data_provenance`, `freshness`, `observation_freshness`, `collection_outcome`, `polarity`, `comparison_parameters`, `uncertainty`).
- `persistence/service.py` — Fixed `_normalize_durable_row`, `prepare_durable_evidence`, and `_history_item` to unwrap `payload["normalized"]`, preserve `observed_at=None` when `source_observed_at_known is False` (preventing fabrication from `collected_at`), preserve `status`/`domain`/`data_provenance`, and return full normalized evidence fields from durable history APIs.
- `app.py` — Constructed per-request `IpinfoProviderEnricher` in `_build_provider_enricher`/`_build_progressive_resolver` (default-off unless explicitly enabled + authorized + quota-available); populated explicit `provider_*` fields in `_to_dns_facts_schema`; prioritized attributed/registration/infrastructure records in `_durable_records_from_findings`; fixed `historical_intelligence.timeline` dict attribute access bug.
- `frontend/src/types/proteus-api.ts` — Added optional `provider_*` fields on `DnsFactsDto` and `collection_outcome`, `observation_freshness`, `provenance`, `comparison_parameters`, `uncertainty` on `EvidenceObservationDto`.
- `frontend/src/lib/presentation.ts` — Added `formatEvidenceProvenanceBadge`; preserved `provenance: <value>` contract in `observationRows`; surfaced WhoisJSON registration metadata & IPinfo provider fields in `buildIntelligenceCategories` while keeping explicit `NOT COLLECTED` markers.
- `frontend/src/components/workbench/DossierPane.tsx` — Rendered `Normalized Intelligence Evidence & Provenance` (categories, attribution notice, scope note) in `Server & DNS` tab; rendered durable observation values, sources, provenance/freshness badges, `observed_at` vs `observation time unknown`, `registration_created_at`, and `license_ref` in `History` tab.
- `tests/test_intelligence_adapters_ipinfo.py` — Updated unit expectations to verify single complete IPinfo observation without duplication.

### Created
- `experiments/hcd/evidence_normalization.py` — Offline-only response-normalization compatibility layer for WhoisFreaks, DNSniffer, AbuseIPDB, Pulsedive, and OTX (`EXPERIMENTAL_ONLY`, `NO_PERSISTENCE`, `NO_CUSTOMER_DISPLAY`, `NO_THREAT_VERDICT`), keeping URLhaus `BLOCKED` and WhoisDS `REPLAY_ONLY`.
- `tests/test_pdei02_evidence_pipeline.py` — Offline end-to-end tests covering WhoisJSON + IPinfo normalization, enforcement, durable roundtrip, experimental provider compatibility & policy denial, and scan-scoped shared-IP label reuse.
- `scripts/audit/pdei02_evidence_completeness.py` — Reproducible BEFORE/AFTER completeness and disposable PostgreSQL end-to-end validation harness.
- `scripts/audit/pdei02_browser_dossier.py` — Playwright browser validation script driving the live local Vite frontend and FastAPI backend.
- `docs/validation/pdei02/preflight.json` — Repository preflight snapshot.
- `docs/validation/pdei02/before_after_completeness.json` — Measured BEFORE/AFTER completeness and persistence verification artifact.
- `docs/validation/pdei02/browser_dossier_validation.json` — Browser dossier validation results (17/17 checks passed).
- `docs/validation/pdei02/pdei02_landing.png`, `pdei02_dossier_overview.png`, `pdei02_dossier_server_dns.png`, `pdei02_dossier_provenance.png`, `pdei02_dossier_history.png` — Live local UI verification screenshots.
- `docs/validation/PDEI_02_EVIDENCE_PIPELINE_REPORT.md` — This report.

*(Note: Re-running `tests/test_die07c_browser_e2e.py` in Mode B also refreshed `docs/intelligence/benchmarks/artifacts/die07c_browser_e2e.json` and its three PNGs to `PASSED`.)*

---

## 2. Corrected Provider Operational Matrix

Verified directly from `docs/validation/pdei01/controlled_validation.json` and `controlled_validation_followup.json` with zero additional live requests:
- **7 distinct providers** returned HTTP 200 across the PDEI-01 controlled validation + follow-up.
- **6 distinct providers** returned validated intelligence responses (`WhoisJSON`, `IPinfo`, `WhoisFreaks`, `DNSniffer`, `AbuseIPDB`, `Pulsedive`).
- **1 provider** (`OTX`) returned HTTP 200 only on account/auth validation (`count=0`, 0 parsed observations; intelligence endpoint not yet validated).

| Provider | Policy Tier | PDEI-01 HTTP 200 Scope | Intelligence Validated? | PDEI-02 Pipeline Status | Sink / Activation Policy |
|---|---|---|---|---|---|
| **WhoisJSON** | Production (conditional) | WHOIS lookup HTTP 200 | Yes | Full end-to-end production pipeline + durable Postgres + API + dossier | Default-off; commercial SaaS/dashboard allowed with attribution/GDPR duties; `EXPORT`/`EXTERNAL_AI` denied |
| **IPinfo (Lite)** | Production (conditional) | Lite IP lookup HTTP 200 | Yes | Full end-to-end production pipeline + durable Postgres + API + dossier | Default-off; CC BY-SA 4.0 attribution required; `observed_at=None` preserved (never fabricated) |
| **WhoisFreaks** | Experimental | Separate usage/auth 200 + WHOIS 200 | Yes | Offline schema normalization verified (`RDAP_REGISTRATION`, `HISTORICAL` supported) | `EXPERIMENTAL_ONLY`; denied at durable persistence & customer display |
| **DNSniffer** | Experimental | CT/domain lookup HTTP 200 | Yes | Offline schema normalization verified (`CERTIFICATE_OBSERVATION`) | `EXPERIMENTAL_ONLY`; denied at durable persistence & customer display |
| **AbuseIPDB** | Experimental | IP check HTTP 200 | Yes | Offline schema normalization verified (`THREAT_REPORT`) | `EXPERIMENTAL_ONLY`; denied at durable persistence & customer display |
| **Pulsedive** | Experimental | Indicator lookup HTTP 200 | Yes | Offline schema normalization verified (`THREAT_REPORT`) | `EXPERIMENTAL_ONLY`; denied at durable persistence & customer display |
| **OTX** | Experimental | Auth/account check HTTP 200 only | **No** (0 observations) | Offline schema normalization verified (`THREAT_REPORT`; empty auth payload yields `[]`) | `EXPERIMENTAL_ONLY`; denied at durable persistence & customer display |
| **URLhaus** | Blocked | 0 live requests | No | Remains **BLOCKED** pending account & commercial usage eligibility | Blocked |
| **WhoisDS** | Replay-only | 0 live requests | No (local archive only) | Remains **REPLAY_ONLY** | Denied at production persistence/display |

---

## 3. Before / After Evidence Completeness Measurements

Measured using identical controlled fixtures (`WHOIS_FIXTURE` with 13 supported fields + 1 GDPR PII `contacts` field; `IPINFO_FIXTURE` with 13 supported fields + 1 non-Lite `city` field) via `scripts/audit/pdei02_evidence_completeness.py` (`docs/validation/pdei02/before_after_completeness.json`):

| Metric | WhoisJSON BEFORE | WhoisJSON AFTER | IPinfo Lite BEFORE | IPinfo Lite AFTER |
|---|---|---|---|---|
| Supported evidence fields supplied | 13 | 13 | 13 | 13 |
| Fields normalized (native infra present) | 2 / 13 | **13 / 13** | 12 / 13 | **13 / 13** |
| Fields normalized (native infra absent) | N/A | N/A | 0 / 13 | **13 / 13** |
| Fields dropped by defect | 11 | **0** | 1 (or 13 without native infra) | **0** |
| Fields intentionally discarded (policy/PII) | `contacts` (GDPR PII; `redaction_signal=True`) | `contacts` (GDPR PII; `redaction_signal=True`) | `city` (non-Lite schema filter) | `city` (non-Lite schema filter) |
| Durable observations persisted | 0 (`INCOMPLETE_LINEAGE`) | **1** (`denied=0`) | 1 (fabricated `observed_at` on readback) | **1** (`observed_at=None` preserved) |
| Durable API schema fields exposed | 17 (missing `value`, `provider_id`, `data_provenance`) | **28** | 17 | **28** |
| Duplicate observations prevented on replay | — | Yes (19 rows before & after replay) | — | Yes (19 rows before & after replay) |
| Missing/unavailable evidence represented honestly | — | Yes (`ERROR`/`INCONCLUSIVE`, 0 fabricated negatives) | — | Yes (`observed_at=None`, `NOT COLLECTED`) |
| Dossier displays normalized evidence & provenance | No | **Yes** | No | **Yes** |
| Processing errors | 0 | **0** | 0 | **0** |

---

## 4. Demonstrated Defects and Implemented Corrections

1. **WhoisJSON durable persistence denied (`INCOMPLETE_LINEAGE` / `UNKNOWN_PROVIDER`)**: `_capability_for` in `core/providers/enforcement.py` did not recognize source-qualified `whoisjson:whois`, and `core/intelligence/adapters.py` dropped WhoisJSON `license_ref`/`attribution`/11 registration fields. **Fix**: Recognized `whoisjson:*` endpoints in `_capability_for` and retained full registration metadata + provenance/license/attribution in `_registration_value_and_metadata`.
2. **IPinfo `continent_code` dropped & all 13 fields lost without native IP infrastructure**: `core/enrichment/infrastructure.py` omitted `continent_code`, failed to unwrap IP-keyed `provider_labels` in `infrastructure_facts_view`, and skipped IPinfo projection when `primary is None`. **Fix**: Added `continent_code`, unwrapped IP-keyed `provider_labels`, and emitted 1 authoritative observation per IP with `comparison_parameters` and `uncertainty=("NO_OBSERVATION_TIME",)`.
3. **IPinfo observation duplication in `adapters.py`**: Pre-existing `_provider_label_ip_observations` emitted 5 duplicate unlabeled rows alongside `project_infrastructure`. **Fix**: Consolidated IPinfo normalization through `project_infrastructure`.
4. **Durable store fabricated `observed_at` from `collected_at` and hid `value`/`provider_id`/`data_provenance`**: `persistence/service.py` fell back `observed_at` to `source_observed_at` (DB NOT NULL `collected_at`) on readback, overwrote collection `status` with DB `ACTIVE`, set `data_provenance` to `"unknown"`, and omitted `value`/`provider_id`/`upstream_source`/`freshness` from `_history_item` & `DurableEvidenceRecordSchema`. **Fix**: Added `source_observed_at_known` tracking, unwrapped `payload["normalized"]`, preserved `observed_at=None`, and returned full normalized fields in durable API responses.
5. **Per-request IPinfo enricher wiring & durable observation truncation/timeline bug in `app.py`**: `_build_progressive_resolver` did not construct per-request `IpinfoProviderEnricher`; `_durable_records_from_findings` truncated at `[:4]` in arbitrary hex fingerprint order; `historical_intelligence.timeline` used `getattr` on a `dict`. **Fix**: Wired per-request enricher (inert by default), prioritized attributed/registration/infrastructure records up to `cap`, and fixed dict access in timeline serialization.
6. **Scan-scoped shared-IP provider budget starvation (`core/resolver.py`)**: When >4 candidates in one scan resolved to the same IP (e.g., `8.8.8.8`), `DynamicResolver._apply_progressive` charged `BudgetLedger.record("provider_requests")` on every candidate, exhausting `max_provider_requests=4` on 1 IP and starving later-enriched higher-scoring findings (exposed by `test_die07c_browser_e2e`). **Fix**: Added scan-scoped `_provider_label_cache` on `DynamicResolver` so repeated IPs within one scan reuse already-collected labels with zero additional provider requests or budget burn.
7. **Dossier did not display normalized evidence or durable observation values/provenance**: Updated `DossierPane.tsx` and `presentation.ts` to render normalized categories, attribution, scope note, provenance/freshness badges, and explicit `NOT COLLECTED` / `observation time unknown` labels while preserving all existing views.

---

## 5. Disposable PostgreSQL Persistence & API Validation

Executed via `scripts/audit/pdei02_evidence_completeness.py` against `proteus-die11-test` (`127.0.0.1:55434`, Alembic `0024_nullable_investigation`):
- Isolated synthetic org (`8efef046-1b56-4320-9c97-75092d53d959`) created via normal `/api/auth/register` + `/api/organizations` workflows.
- Scan `089789f1-294f-485e-88c7-73fb9535abdf` (`pdei02demo54d1751e2c.example`) completed through `POST /api/scan` → `GET /api/scan/{id}/results` → `GET /api/evidence/investigation/{id}` → `GET /api/evidence/domain/{domain}/history`.
- **All 8 persistence checks verified `true`**:
  - `observation_creation`: `true` (20 accepted, 0 denied)
  - `investigation_association`: `true`
  - `organization_isolation`: `true` (foreign org receives HTTP 404 on `/api/scan/{id}/results` and `investigation_not_authorized` with 0 durable records on `/api/evidence/investigation/{id}`)
  - `deduplication`: `true` (19 durable rows before & after exact replay)
  - `historical_timestamp_retention`: `true` (`registration_created_at="1995-08-14T04:00:00Z"` distinct from `observed_at`/`collected_at`; IPinfo `observed_at=None` preserved)
  - `evidence_retrieval`: `true`
  - `persistence_after_restart`: `true` (verified via fresh `TestClient` app lifespan)
  - `unavailable_evidence_behavior`: `true` (scan `d1e192ab-9b3d-474a-9056-c6b42208e86c` timeouts remain `ERROR`/`INCONCLUSIVE` with 0 fabricated negatives)

---

## 6. Local Frontend & Investigation Dossier Validation

Executed via `scripts/audit/pdei02_browser_dossier.py` against local Vite (`127.0.0.1:5179`) + local FastAPI (`127.0.0.1:8788`) backed by disposable PostgreSQL (`127.0.0.1:55434`):
- **17 / 17 browser checks passed** (`docs/validation/pdei02/browser_dossier_validation.json`):
  - Original landing page & wordmark animation preserved (`pdei02_landing.png`).
  - Overview tab displays Registrar (`IANA`), Infrastructure (`AS15169 · Google LLC · US`), A records (`8.8.8.8`), and normalized evidence count (`pdei02_dossier_overview.png`).
  - Server & DNS tab displays WhoisJSON + IPinfo normalized fields, `CC BY-SA 4.0` & `WhoisJSON` attribution, `PROVIDER_REPORTED`, `observation time unknown`, and explicit `NOT COLLECTED` labels (`pdei02_dossier_server_dns.png`, `pdei02_dossier_provenance.png`).
  - History tab displays persisted durable observations with full values, `whoisjson:whois+RDAP:controlled`, `ipinfo:lite`, `registered 1995-08-14T04:00:00Z`, `observation time unknown`, and `PROVIDER_REPORTED` (`pdei02_dossier_history.png`).
  - Threat Map (`/threat-map`) and Monitoring (`/monitoring`) routes verified intact.

---

## 7. Regression Test Results

- **Backend Mode B suite (34 test modules, including `test_die07c_browser_e2e`, `test_die09_integration`, `test_pdei02_evidence_pipeline`, providers, normalization, persistence, assessment, HCD experimental)**: **`479 passed, 18 skipped, 0 failed, 0 errors`** (the 18 skips are `test_provider_accounting_db.py` [9] and `test_die07c_accounting_clean.py` [9] gated on separate sync-accounting / `DIE07C_*` env vars).
- **DDI evaluation suite (`tests/evaluation`, `test_phreshphish_*`, `test_historical_runner.py`)**: **`243 passed, 0 failed`**.
- **Frontend unit tests (`npm test`) & TypeScript check (`npx tsc --noEmit`)**: **`159 passed, 0 failed`**, **0 TypeScript errors**.
- **Timeout regression check (`tests/test_enrichment_reliability.py`)**: Independent literal `EXPECTED_SCAN_BUDGET = 40.0` and behavioral clock-expiry test verified passing.

---

## 8. Remaining Blockers

- **URLhaus** remains blocked until account registration and commercial usage eligibility are resolved.
- **OTX** intelligence-endpoint payload validation remains pending (PDEI-01 returned HTTP 200 only on account/auth validation with 0 observations); offline normalization compatibility is implemented and unit-tested.
- **WhoisDS** remains replay-only per policy.
- **Global production provider activation** remains intentionally disabled (`PROTEUS_ENABLE_IPINFO` / `PROTEUS_ENABLE_WHOISJSON_WHOIS` default off) per PDEI-02 constraints until separate production activation approval and durable provider-quota configuration are completed.
