# Stage 5 Checkpoint 3 — React API Compatibility Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3`
**Scope:** frontend API contract adaptation only
**Status:** checkpoint 3 implementation complete for the documented scope; **not full integration testing**.

No Python backend code, schemas, scoring, confidence, impact, or clustering logic was modified. No previous report or Stage 4 working-tree change was modified. Nothing was staged, committed, or pushed.

---

## 1. Backend contract sources inspected

- `core/schemas.py` — `ScanRequest`, `ScanResponse`, `ScanProgress`, `ScanResults`, `FindingSchema`, `DnsFactsSchema`, `InspectionResultSchema`, `ClusterSchema`.
- `app.py` — `/api/scan`, `/api/scan/{id}/status`, `/api/scan/{id}/results`, CSV/JSON exports, MISP, takedown, screenshots.
- `core/exporters.py` — CSV columns/values, JSON finding/cluster structures, `past_ips`, MISP/takedown generators.
- `core/analysis/confidence.py` / `impact.py` / `risk.py` — confidence/impact/risk field meanings.
- Actual API snapshot from an offline fixture scan:

```
scan response keys: message, scan_id, status
progress keys: current_step, domains_processed, domains_total, error,
  findings_so_far, progress_pct, scan_id, started_at, status, updated_at
results keys: brand, clusters, completed_at, findings, generated, geo,
  impact, inspect_websites, online_enrich, scan_id, scan_pass, tiers
finding keys: brand, business_impact, candidate, confidence_factors,
  confidence_level, confidence_missing, confidence_score, dna, drift,
  drift_data, facts, initial_score, initial_signals, initial_tier,
  inspection, mutation_type, osint, osint_matrix, score, score_capped,
  signal_total, signals, similarity_pct, status, tier, timeline
facts keys: a_records, aaaa_records, abuse_contact, asn, asn_org, country,
  created_days_ago, dmarc, dns_status, infra_role, mx_records, netblock,
  ns_records, observed_at, past_ips, rdns, region, registrar, source, spf,
  tls_fingerprint, tls_issuer, tls_not_after, tls_not_before,
  tls_observed_at, tls_sans, tls_subject
cluster keys: asn, bridges, caveat, cohesion, confidence, core_confidence,
  cores, country, data_source, edges, evidence, highest_severity, ip, ips,
  members, org, pivot, relationship_level, role, threats
statuses observed: FIXTURE, UNRESOLVED
CSV header includes: dns_status, observed_at, tls_observed_at,
  confidence_factors, confidence_missing, impact_level,
  impact_harm_categories, impact_financial, impact_reputation,
  initial_score, initial_tier, facts_source, score_capped
JSON top-level keys: brand, clusters, count, findings
```

The API does **not** emit a top-level finding `domain`, `facts.is_live`, `facts.is_mail_enabled`, or a per-finding `enrichment` object.

---

## 2. Compatibility matrix

| Contract area | Current backend | Previous frontend expectation | Required change | Affected files/components |
|---|---|---|---|---|
| Finding status | `LIVE INFRA`, `FIXTURE`, `DRIFT DETECTED`, `UNRESOLVED` | `SAFE`, `PRECRIME` plus old statuses | Removed `SAFE`/`PRECRIME`; added `FIXTURE`; filters/labels/history updated | `types/proteus-api.ts`, `lib/presentation.ts`, `lib/filter.ts`, `ProteusWorkbench`, `DossierPane`, `shared.tsx`, CSS |
| Top-level domain | absent; `candidate.domain` is authoritative | `FindingDto.domain` required | Normalization derives `domain` from `candidate.domain` without inventing data | `api/normalize.ts`, `ProteusWorkbench` |
| Facts | `source`, `dns_status`, `observed_at`, `tls_observed_at`, all DNS/TLS fields | `is_live`/`is_mail_enabled`; no freshness fields | Removed nonexistent fields; added current fields; live state derived from status/facts | `types`, `shared.tsx`, `DossierPane` |
| Confidence | `confidence_score`, `_level`, `_factors`, `_missing` | absent | DTO + dossier confidence card; factors/missing shown; no invented value | `types`, `DossierPane` |
| Business impact | per-finding `business_impact`; aggregate `ScanResults.impact` | aggregate-style `impact` only | Added per-finding DTO/card; aggregate shown separately in dashboard; null = “not calculated” | `types`, `DossierPane`, `ProteusWorkbench` |
| Initial/final assessment | `initial_score`, `initial_tier`, `initial_signals` | absent | DTO + initial→final display when different; initial signals preserved but not yet rendered | `types`, `DossierPane` |
| Cluster model | `ip`, `ips`, members/classes, confidence/core_confidence, relationship_level, cores, bridges, cohesion, evidence, edges, provenance, data_source | simplified IP/members/confidence | Full DTO; cluster card now shows cores, bridges, cohesion, edges, provenance, data source, member class/confidence | `types`, `ProteusWorkbench`, `DossierPane` |
| Threat intel | confidence factors/missing; signals with `provenance`; `osint` | per-finding `enrichment.reputation` lookup object | Removed nonexistent enrichment path; added evidence summary that distinguishes match/no-match/unavailable/stale/unknown | `types`, `shared.tsx`, `DossierPane`, `ProteusWorkbench` |
| Inspection | `inspection` with title/final URL/forms/redirects/errors/screenshots | absent | DTO + dossier inspection section; opaque screenshot references linked through `/api/screenshot/{scan_id}/{ref}` | `types`, `DossierPane` |
| Scan lifecycle | `pending/running/complete/failed`; `started_at`, `updated_at` | similar but `max_candidates` request field | Removed unsupported `max_candidates`; added progress timestamps to DTO; preserves real polling/terminal states | `types`, `api/normalize.ts`, `ProteusWorkbench` |
| Scan request | brand, scan_pass, online_enrich, inspect_websites, allowlist | sent `max_candidates` | `buildScanRequest` emits only current fields; inspection toggle added | `api/normalize.ts`, `ProteusWorkbench` |
| Exports/takedown | CSV/JSON/MISP/takedown endpoints; current channel enum | links present | Links retained; request/status behavior unchanged; no “submitted” claim | `ProteusWorkbench`, `DossierPane`, `TakedownModal` |
| Freshness/TLS | `observed_at` vs `tls_observed_at` vs validity | absent | DTO + fresh/stale/unknown/unavailable/fixture labels; validity shown separately | `types`, `lib/presentation.ts`, `DossierPane` |

---

## 3. Files changed

- `frontend/src/types/proteus-api.ts` — rewritten to the current FastAPI contract.
- `frontend/src/api/normalize.ts` — current request builder, result normalization (`domain` from candidate), lifecycle helpers.
- `frontend/src/lib/presentation.ts` — current status/risk labels, live detection, DNS/TLS freshness, threat-intel evidence classification.
- `frontend/src/lib/filter.ts` — current filter modes (ALL/ELEVATED/LIVE/DRIFT/FIXTURE/LOW) and search.
- `frontend/src/components/workbench/shared.tsx` — removed legacy enrichment helpers; re-exports current labels; retained display utilities.
- `frontend/src/components/workbench/DossierPane.tsx` — confidence/impact, DNS/TLS freshness, facts, inspection/screenshots, timeline, threat intel, current cluster actions; removed PRECRIME/SAFE/enrichment logic.
- `frontend/src/components/ProteusWorkbench.tsx` — normalization, current filters, current request, inspect toggle, current cluster cards, aggregate impact summary, removal of early-warning/precrime UI.
- `frontend/src/proteus/workbench.css` — `tier-LOW`; removed legacy precrime badge rule.
- `frontend/src/proteus/scenario-data.js`, `.d.ts`, `scene3d.js` — internal `PreCrime` naming renamed to Early Warning; no API status assumption.
- `frontend/tests/contract.test.mjs` — 12 focused contract tests.
- `frontend/package.json` — `npm test` script (checkpoint 2 dependency adaptation retained).
- `frontend/README.md` — checkpoint 3 status.

No `core/*.py`, `app.py`, `tests/*.py`, or previous validation report was changed.

---

## 4. Legacy assumptions removed

- `FindingStatus` no longer contains `PRECRIME` or `SAFE`.
- No `precrime` field, early-warning filter, history early-warning card, or precrime CSS remains.
- No `is_live`/`is_mail_enabled` assumptions; live state derives from current status/facts.
- No `DomainEnrichment`/`enrichment` consumption; the current API does not provide it.
- No `max_candidates` request field; the current backend has no such field.
- No per-finding “safe” classification; low tier is labeled “Low,” not “Safe.”
- 3D scenario internal `preCrimeScore` names renamed; no API/status claim.

---

## 5. Current fields supported

- Current finding statuses, including `FIXTURE`.
- Risk score/tier separately from confidence.
- Confidence score/level/factors/missing.
- Per-finding `business_impact` and separate aggregate `impact`.
- Initial/final score/tier; initial signals preserved in DTO.
- DNS status, `observed_at`, `tls_observed_at`, and TLS validity dates separately.
- Fixture/current/stale/unknown/unavailable/future freshness labels (client-side, conservative; no “current” claim for missing/invalid/future timestamps).
- Cluster `ips`, members/classes/confidence, `cores`, `bridges`, `cohesion`, `evidence`, `edges`, `provenance`, `data_source`, `relationship_level`, `core_confidence`, caveat.
- Inspection title/final URL/form/redirect counts, errors, opaque screenshot references.
- Threat-intel evidence as match/no-match/unavailable/stale/unknown; no clean result for unavailable.
- CSV/JSON download links, MISP/takedown links, takedown preparation wording.
- Asynchronous scan polling; pending/running/complete/failed; no completion assumption from POST.
- Optional request toggles for live enrichment and website inspection.

---

## 6. Current fields not yet represented in the UI

| Field(s) | Disposition |
|---|---|
| `initial_signals` | Preserved in DTO; initial score/tier shown; full initial signal list not rendered yet. |
| `cluster.pivot`, `highest_severity`, `membership_strength`, `membership_evidence` | Preserved in DTO; cluster card shows relationship level, cores, bridges, cohesion, member class/confidence, evidence, and all edges. These secondary subfields are deferred. |
| `inspection.metadata`, `visible_text`, image details, form field details, redirect hop URLs | Preserved in DTO; UI shows title, final URL, counts, errors, screenshot references. Detailed evidence rendering deferred to parity checkpoint. |
| `osint.live_enrich_requested`, `osint.source` | Preserved in DTO; not displayed separately. |
| `dna.basis`/`synthetic`, `drift_data.basis`/`synthetic` | Preserved; timeline synthetic flags shown; DNA/drift basis not separately displayed. |
| `facts.region` | Preserved; netblock, rDNS, ASN, country, role, abuse contact shown. |
| `ScanProgress.started_at`/`updated_at` | Preserved in DTO; progress strip shows step/counts only. |
| `allowlist` | Current API supports it; no frontend control was added (no fabricated allowlist). |

These are documented omissions, not silent field drops.

---

## 7. Tests

Command:

```text
node --test frontend/tests/contract.test.mjs
```

Result: **12 tests passed, 0 failed, 0 skipped** (≈0.09 s).

Coverage:

1. Normalizes current API findings; derives `domain` from `candidate.domain`; preserves status/confidence/impact/initial/facts/inspection.
2. Preserves cluster `ips`, cores, bridges, cohesion, edges, provenance, members, data source.
3. Missing/null confidence, impact, facts, initial fields remain null; no invented values.
4. Status/risk labels contain no `SAFE`/`PRECRIME`.
5. `FIXTURE` is not treated as live.
6. DNS freshness distinguishes fixture/unavailable/unknown/stale/observed/NXDOMAIN.
7. TLS observation time is separated from validity metadata; missing/stale observed time handled.
8. Threat-intel match/no-match/unavailable/stale/unknown.
9. Filters cover FIXTURE/LIVE/DRIFT/LOW and contain no obsolete modes.
10. Scan request contains only current FastAPI fields (no `max_candidates`).
11. Scan lifecycle helpers match current states.
12. Static source scan confirms no obsolete PRECRIME/SAFE/legacy-enrichment assumptions.

Backend contract snapshot was also captured directly from the live FastAPI app (keys/status/confidence/impact/CSV header above).

---

## 8. Remaining risks / limitations

- **TypeScript typecheck and production build were not run** because `frontend/node_modules` is not installed. The task permits reporting a dependency plan before installation; no install was performed in this checkpoint. Component compilation/type errors are therefore not yet compiler-verified.
- **Vite proxy and FastAPI static serving are not configured** (checkpoint 4/5).
- **No browser parity/Playwright testing** of the React UI yet (checkpoint 6).
- Some current fields are preserved in DTOs but not yet rendered (see §6).
- The 3D briefing still presents an “Early Warning” narrative; it is a demonstration scenario, not API status, and internal PreCrime names were removed. It is not real-world evidence.
- The frontend has no UI control for `allowlist`; current request leaves it empty.
- The aggregate impact is displayed as modeled aggregate, not per-finding; per-finding impact is in the dossier.

### Proposed dependency/test plan (not executed)

```text
cd frontend
npm install                 # React/Vite/Tailwind/lucide/three etc. from package.json
npm run lint                # tsc --noEmit
npm run build               # Vite production build
npm test                    # contract tests
```

Then checkpoint 4 (Vite proxy), checkpoint 5 (FastAPI static serving/`/legacy`), and checkpoint 6 (browser parity).

---

## 9. Confirmation

- Backend code, schemas, scoring, confidence, impact, and clustering were **not modified**.
- Existing Stage 4 working-tree changes (`core/intel.py`, `tests/test_stage4_remediation.py`, two Stage 4 reports) and all previous validation reports were **not modified**.
- No dependencies were installed, staged, committed, or pushed.
- No Vite proxy, FastAPI serving, or route switch was configured.
- The original downloaded frontend remains unchanged.
- Checkpoint 3 stops here; checkpoint 4 requires review and explicit authorization.
