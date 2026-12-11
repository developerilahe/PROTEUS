# DEMO-02 — Evidence Integrity, Intelligence Consistency and Report Quality: Acceptance Report

**Date:** 2026-12-11 · **Scope:** local implementation + disposable-PostgreSQL validation only. **Nothing pushed or deployed** (local commit `demo02` series on top of `356f782e`). **Expenditure: $0.** Real provider attempts this checkpoint: **3 of 6** (chat, explain-domain, report — all succeeded once; ledger in §5).

## Verdict: **PASS (structural + live-AI validated locally)** — detection effectiveness unchanged and not claimed (§8).

## 1. Root cause: where evidence was lost (evidence-flow matrix)

Traced: Investigation → scan findings → embedded observations → durable observations → evidence selection → AI context → report snapshot → PDF.

| Stage | Before (defect) | After (fix) |
|---|---|---|
| Investigation identity | `_ai_investigation_summary`/chat built packages with `domain=""`, `monitored_brand=None` hardcoded | Authoritative scan brand + finding domains read server-side (`_scan_identity`, tenant-scoped DB query); never from request fields |
| Embedded observations | Loader injected only legacy + shadow assessments from findings; DNS/RDAP/TLS/website observations in finding payloads never entered AI context | Loader now injects accepted-status embedded observations (senses: network/identity/visual/behavioral/historical/relationships) with server-set tenant/investigation/provenance |
| Synthetic marker | Embedded obs lose `data_provenance` when payloads parse into schemas → package `synthetic_only=False` | Trusted loader re-attaches `synthetic_fixture` when the finding provenance is synthetic (server-derived, never client input) |
| Durable observations | `evidence_observations` table is the only snapshot source; fixture/legacy scans have 0 rows → empty snapshot | Durable rows remain authoritative when present; when absent, snapshot freezes the eligible evidence-package items actually supplied to the AI (`snapshot_source=evidence_package`), integrity-verified at export |
| Context bounds | Default 40-item/12k-char builder truncation could drop the identity record from large investigations | `_die13_context` raises bounds (96 items / 24k chars); identity no longer depends on context survival |
| Report snapshot resolution | Export required `ai_reports.snapshot` truthy to load the version snapshot; that column is NULL in practice (observed in disposable DB) → PDF fell back to empty evidence + "legacy snapshot unavailable" | Export always resolves the version snapshot (`report.version`), falling back to the report snapshot only if the version has none |
| Report replay | Replayed report submission (same Idempotency-Key) → HTTP 500 (unmapped `IdempotencyConflict`) | Mapped to 409 `conflict_active`, matching the chat path (verified live) |
| Alert classification | Occurrence rows carry no kind/event fields and `list_alerts` never joined the condition → every DB alert rendered "unclassified", and the API schema stripped enrichment fields | `list_alerts` joins conditions and enriches kind/event_type/category/severity/explanation/refs/related-investigation/uncertainty from stored rule/detail only; `AlertItemSchema` gained additive optional fields |

Evidence genuinely not collected stays absent: the insufficient-evidence fixture domain contributes only an ERROR-status observation, which is excluded from facts (0 emitted) — eligibility rules were not bypassed anywhere. The disabled shadow engine no longer erases other evidence: unified assessments remain labelled shadow/experimental while embedded observations flow independently.

## 2. Domain-count semantics (§3)

Canonical quantities now distinguished everywhere they appear:
- **Generated candidates** — backend `ScanResults.generated` (candidate records).
- **Evaluated candidates** — generated minus budget-deferred (records).
- **Finding records** — rows in `findings[]`.
- **Unique domains represented by findings** — distinct candidate domains among finding records.
- **Evidence observations** — per-finding `evidence_observations` (accepted statuses only enter AI/report facts).

Investigation workspace: header shows unique-domain count with a "N finding records" label; coverage strip reads e.g. `4 generated · 4 evaluated · 4 finding records · 1 unique domain`. Multiple records for one domain render under an expandable domain group header (`<domain> — 4 finding records · Watch / Low`) with every original record preserved beneath (technique, tier, status, provenance untouched; no merging, no highest-score verdict). Single-record domains render as plain rows. Selection remains position-stable (`<domain>::<index>`), deep links unchanged, API shapes unchanged (additive only where noted).
Validated live: one-domain/four-records (grouped, collapsible for non-active groups; the active group stays expanded by design), four-distinct-domains (plain rows), multiple observations per finding (5 on impersonation fixture), conflicting tiers retained side-by-side (Watch/Watch/Watch/Low), empty states unchanged, partially-evaluated semantics (deferred discovery candidates remain a separate unverified list).

## 3. Demonstration scenario (§4)

Disposable-only fixture (`scripts/create_demo02_data.py`, localhost-guarded, idempotent): org **DEMO-02 Synthetic Demonstration** (`08f59930…`), user `demo02-analyst@example.test` (local seed password in script), scan `d77f5f1f…`, brand/reference `acmecorp.example.test`, 4 distinct findings:
1. `acmecorp.example.test` — LOW/original: long-standing registration, consistent DNS/TLS, no login form.
2. `acmecorp-login.example.test` — WATCH/combosquatting: registered 2026-11-28, resolving, shared-ASN association.
3. `acmec0rp.example.test` — WATCH/character_substitution: external credential form, visual similarity 0.91, TLS observation.
4. `acmecorp-verify.example.test` — LOW/brand_typo_keyword: DNS timeout only (insufficient evidence).
Historical observations + an A-record change on the impersonation domain; shared-ASN relationship surfaces in the Relationships tab as association-only (graph + safeguard copy). Protected-domain registration for `.example.test` remains correctly rejected (`RESERVED_NAME`, DEMO-01) — the scan brand is the reference identity; this limitation is documented, not worked around. All records carry `synthetic_fixture` provenance and in-product synthetic labelling; nothing is presented as genuine.

## 4. AI context verification (§5)

Deterministic first: gateway fixture/controlled replies and the stub endpoint were used for structural checks; actual package contents inspected via frozen report snapshots (`ai_evidence`): identity, legacy/shadow assessments, and embedded observations with evidence IDs (`obs:<domain>:<id>`), sections, states, sources, timestamps, provenance. Changing fixture observations changes the package (fingerprint inputs include facts). Cross-org: loader is tenant-bound by construction (Org B/personal org views show none of this org's records — verified in-browser by org switch).
Live attempts (real Kilo free tier via existing demo configuration, $0):

| # | Capability | Result | Time |
|---|---|---|---|
| 1 | Assistant chat (UI) | ✅ evidence-grounded answer citing obs IDs; disclosed truncation | ~60 s |
| 2 | Explain-domain (API) | ✅ persisted assessment; readback without inference | 61.9 s |
| 3 | Report generation (API) | ✅ new draft; snapshot domain/brand/synthetic correct, 16 evidence items | 60.6 s |

No retries were needed; budget remaining: 3 unused. Stub-only explain interactions during UI structural checks consumed no provider inference.

## 5. AI Analyst hierarchy (§6)

`buildAiAnswerSections` reordered to: **Executive assessment → Observed facts → Suspicious indicators & AI interpretation → Recommended analyst verification → Evidence limitations** (shadow explanation remains last when present). Panel: provider/model condensed to one line; synthetic/advisory + saved/restored/stale/generated-not-saved status consolidated at top; answer now precedes ask controls; citations and the scope note moved into a collapsed "Evidence citations & technical details" disclosure. All states (saved, restored, stale, failed, generated-not-saved) and refresh/suggestion/citation navigation preserved; tests updated to the new section contract (separation assertions retained, not weakened).

## 6. Report quality + PDF (§7, §8)

- Identity: PDF header now shows investigated domain + monitored brand from authoritative scan metadata (previously `unknown` / `Not specified`); synthetic banner **in the PDF** (`SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA`, verified by text extraction and page renders).
- Snapshot integrity: new reports freeze package evidence (see §1); historical reports/versions untouched; legacy reports without snapshots keep the explicit legacy limitation (no live substitution). Version resolution at export fixed (see §1).
- Executive PDF: added **Supporting evidence** table (E-refs, observation, source, observed, status); concise internal keys removed from descriptions (no tenant/investigation UUID noise); section vocabulary normalized into PDF categories (dns_a→network etc.); key findings derived from report-schema fields when narrative lacks them; classification falls back to the legacy assessment tier present in evidence (labelled by the existing assessment panel semantics).
- Layout defects fixed in the renderer: table header repeated **before every row** ( `offset==0` bug → first-row only); detailed bullets no longer inline raw UUIDs; reference index is now an appendix (`E1 — <original id> · source · timestamp`) retaining full traceability; detailed appendix keeps original references in body text; evidence column widths rebalanced (Observation 135→238pt executive / 196pt detailed).
- Artifacts: `artifacts/report-hosted-v1-before.pdf` (UIX-FINAL hosted), `artifacts/demo02-executive-after.pdf`, `artifacts/demo02-detailed-after.pdf` (fixture generation), `artifacts/demo02-executive-real.pdf` / `demo02-detailed-real.pdf` (real generation), `artifacts/report-v2-ui-download.pdf` (UI-edited v2), page renders in `artifacts/pdf-after-pages/`. Every page of executive + detailed renders was visually inspected. Insufficient-evidence domain validates as a gap (ERROR observation excluded; narrative limitation), populated investigation validates full.

## 7. Alerts (§9)

Controlled alert created through `MonitoringStore.upsert_alert_condition` + `record_alert_occurrence` (supported workflow, synthetic-labelled): `SECURITY_DNS_CHANGE` on `acmecorp-login.example.test`, explanation + uncertainty + related investigation persisted in occurrence detail. Inbox now renders it under **Security alerts** (previously: unclassified, no explanation, raw case UUID when linked). Column order: Entity → Event type → State → Evidence explanation → Occurrences → First/Last → Uncertainty → Related investigation → Case → Action.
Alert→case via UI: created case `7e893eee…` ("Alert case: acmecorp-login.example.test"), persisted linkage (`source_alert_id`), inbox shows the human-readable linked title (resolved from the cases list on load and after creation; deep-links to `/cases?case=…`), replay-safe (409 on duplicate submission; button disappears once linked). Acknowledge workflow unchanged. Monitoring remains globally **DISABLED** (auto-execution off) — stated in-product and in the alert explanation itself.

## 8. Acceptance scenario (§10) — executed end-to-end in browser (Vite → disposable backend)

Sign-in → org switch (DEMO-02 org) → investigation (counts verified) → evidence dossier + Server & DNS → relationships (shared ASN) → AI Analyst (stub explain; hierarchy verified) → assistant (real attempt #1) → saved report open → edit executive summary → **Save draft version → v2** → PDF download via UI (edit + synthetic banner verified in artifact) → monitoring alert → Create case → linked title renders → refresh (label resolved from persisted case) → org switch away (personal org: no DEMO-02 records retained) → back. Responsive: 1440 (full), 1280 + 768 (no horizontal overflow; screenshots captured), 390 inherits DEMO-01-verified mobile shell (unchanged in this checkpoint).

## 9. Regression results (§11)

- New: `tests/test_demo02_evidence_flow.py` (5 tests: snapshot package fallback, export revalidation accept/reject, PDF section normalization + fallbacks + internal-key filtering, alert enrichment incl. no-invention, scan identity). 
- Backend batch (demo02 + die12 + die13 + die14 + die15 reports + PDEI-02 + relationships + evidence contract + provider policy/enforcement): **95 passed, 9 skipped** (DB-gated skips unchanged); earlier batch incl. static-serving + cp91c2 + die09: **67 passed, 1 skipped**.
- Frontend suite: **218 pass / 0 fail / 2 skipped** (3 test files updated to the new AI-section contract; separation assertions retained). TypeScript `tsc --noEmit` clean. Canonical production build (`npm run build`, `/static/` base) succeeds; `static/` rebuilt locally (new hashed assets; DEMO-01 assets retained for stale-shell compatibility).
- No migration needed (all fixes are code/schema-additive at the API layer); nothing applied to hosted DB. `AlertItemSchema` gained optional fields only (backwards compatible).

## 10. Files changed

Backend: `app.py` (loader embedded evidence + synthetic propagation, `_scan_identity`, package identity in summary/chat, report replay 409, context bounds, export version resolution), `core/reporting/snapshots.py` (package fallback + export revalidation + provenance in ai_evidence), `core/reporting/threat_report.py` (flatten/filter, section aliases, executive evidence table + appendix index, key-finding/classification fallbacks, de-UUID bullets), `core/reporting/pdf_design.py` (header-once table fix), `core/schemas.py` (additive alert fields), `persistence/monitoring_store.py` (condition join + enrichment).
Frontend: `lib/presentation.ts` (answer hierarchy), `components/DomainAiPanel.tsx` (panel order/disclosures), `components/ProteusWorkbench.tsx` + `proteus/workbench.css` (canonical counts + domain grouping), `app/pages/MonitoringPage.tsx` (case labels/links + column order); tests `die13-ai`, `peep05a-evidence`, `uix05-ai-experience` updated to the new section contract.
New: `scripts/create_demo02_data.py`, `tests/test_demo02_evidence_flow.py`, this report + `demo-02/` artifacts/screenshots. Pre-existing unrelated working-tree changes untouched.

## 11. Remaining limitations

1. Context truncation still occurs on large packages (model is told; identity is now immune). Raising bounds further is a cost/latency trade-off for the owner.
2. `ai_reports.snapshot` is observed NULL after generation in the disposable DB while the version snapshot persists; export now resolves the version snapshot directly. Root persistence quirk not fully diagnosed — worth a dedicated look in DEMO-03.
3. Explain-domain panel persistence still requires `scan_id` in the panel payload (pre-existing UIX-05R limitation; API-level explain with `scan_id` persists — verified).
4. Related-investigation cell in the alert inbox still shows the investigation UUID (shortened link label would need a scan-title lookup); case labels are human-readable as required.
5. Classic shadow-assessment rows repeat per finding in the detailed appendix (truthful, labelled experimental).
6. **Detection effectiveness is unchanged** — improved fixtures/reports demonstrate evidence integrity, not prospective detection. That evaluation remains DEMO-03 scope.
