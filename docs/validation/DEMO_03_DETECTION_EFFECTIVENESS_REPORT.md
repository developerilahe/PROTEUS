# DEMO-03 — Detection Effectiveness, Intelligence Coverage and Evaluation: Report

**Date:** 2026-12-11 · **Baseline:** `7e2fa5e8` (DEMO-02 local) · **Expenditure: $0** · No push/deploy, no production DB writes, no external collection, no live website visits. Real provider inferences this checkpoint: **0** (all evaluation offline; DEMO-02's 3 real attempts stand from that checkpoint).

## Verdict: **PARTIAL**

Reproducible evaluation was executed against controlled ground truth, all DEMO-02 correctness residuals were closed, and one scoring defect was corrected with regression tests. However, **detection effectiveness is unchanged** (before/after frozen metrics identical), and prospective effectiveness remains **NOT EVALUABLE** on the available datasets for the exact reasons in §4. Per §13, that is a PARTIAL, not a PASS.

## 1. DEMO-02 residuals closed (§2)

| Residual | Finding | Fix |
|---|---|---|
| Mixed snapshots | `capture()` used durable rows only when present, silently discarding eligible embedded/package evidence; duplicates across sources possible | Merge durable + package items, deduplicated by evidence ID and embedded observation ID/fingerprint; durable stays authoritative (`snapshot_source` recorded per item). Unit-tested (`test_capture_merges_durable_and_package_without_duplicates`) |
| Classification semantics | DEMO-02 fallback took the **highest** legacy tier — arbitrary reduction of conflicting assessments | Fallback now: single distinct legacy tier → that tier; multiple distinct tiers → **`MIXED`** (verified in live PDF: `REPORTED CLASSIFICATION / MIXED`); none → UNDETERMINED. Unit-tested |
| Legacy assessments dropped | Loader guard `hasattr(legacy, "to_dict")` is False for pydantic `ThreatAssessmentSchema` → **every** legacy assessment was silently excluded from AI context and snapshots (found via missing legacy items in snapshot) | `_legacy_assessment_data()` handles `model_dump`/`to_dict`/mapping; unit-tested with the real schema. Live effect: snapshot evidence 16 → 20 items |
| Evaluation counters | Workspace conflated unresolved vs unavailable; frontend already distinguished generated/evaluated/findings/unique domains (DEMO-02) | Coverage chips now split **unresolved** (authoritative NON_RESOLVING) from **unavailable** (UNKNOWN/timeout — attempted, not collected). Outcome chips computed over distinct-domain representatives |
| `ai_reports.snapshot` NULL | **Persistence defect, diagnosed by reproduction:** the generation path called `db.refresh(report)` before commit without flushing; refresh expires attributes and discards the pending snapshot assignment (verified in isolation: no-refresh and flush-then-refresh persist; refresh alone loses it). Version snapshots persisted because they were inserted as new rows | `await db.flush()` before refresh in `_ai_investigation_summary`. Verified live: new report's `ai_reports.snapshot` is now persisted (brand + 16–20 evidence items). No second source of truth introduced — version snapshot remains canonical for historical versions; report snapshot mirrors the latest by existing design |
| Report replay | Replayed report generation → HTTP 500 (unmapped `IdempotencyConflict`) | Mapped to 409, matching chat (verified live) |
| Alert investigation label | Raw UUID in inbox | Resolved to authoritative scan brand via scans list, rendered as `/scan/<id>` link (fallback short label); verified in browser. 390px retest: no overflow |

## 2. Frozen evaluation: before/after (§3, §9)

Harness: `evaluation/demo03_eval.py` (offline, deterministic; machine-readable outputs in `evaluation-baseline.json` / `evaluation-after.json`). Pipeline per brand: `generate(rank_by_similarity)` → `VerificationScheduler` → `analyze_candidate` → `assess_verification` → `should_emit_finding`, with controlled stub facts/enrichment per fixture class. **Prediction contract:** emitted finding. **Labels are fixture classes**, not real phishing labels: positives = impersonation-pattern domain WITH supporting evidence; negatives = brand-similar candidate WITH legitimate evidence (established registration, DMARC/SPF); insufficient = timeout only (excluded from precision/recall denominators, reported as abstention).

| Brand / mode | Positives (total/gen/eval/emitted) | Generation cov. | Recall e2e | Recall (evaluated) | Negatives FP/spec (evaluated) | Insufficient abstained |
|---|---|---|---|---|---|---|
| acmecorp.com, budget-8 | 8 / 8 / 0 / 0 | 100% | 0.0 | n/a (0 evaluated) | 0/5 eval → n/a | 2/2 (1 deferred, 1 not generated) |
| acmecorp.com, unlimited | 8 / 8 / 8 / 8 | 100% | 1.0 | 1.0 | 5 FP, specificity 0.0 | 2/2 |
| pashabank.az, budget-8 | 6 / 5 / 0 / 0 | 83% | 0.0 | n/a | 0/4 eval → n/a | 2/2 |
| pashabank.az, unlimited | 6 / 5 / 5 / 5 | 83% | 0.83 | 1.0 | 4 FP, specificity 0.0 | 2/2 |

Before/after on the identical frozen suite: **brand metrics byte-identical** (verified programmatically; runtimes ~45 ms/brand). Exclusions: `acmecorp-alerts.com`, `pashabank-alerts.az`, `pasksabank.az` are not generated by the permutation generator (generation-stage loss, counted above). Runtime excludes generation (~45 ms/brand total).

**Reading of these numbers (no efficacy claim):**
- Generation coverage is high on these hand-built pattern lists (13/14) — this is *candidate generation*, not phishing detection recall.
- The binding constraint is again DIE-GAP-111: with the production 8-request budget, **0 of 13 generated labeled domains are ever evaluated** (top-8 similarity slots are homoglyph variants). Coverage lost to deferral = 100% of evaluated-label recall in budget mode; coverage lost to unavailable evidence = 0 emitted from insufficient class (correct abstention).
- In unlimited mode the pipeline emits every evidence-backed candidate — positives and hard negatives alike — because tiers are name-pattern triage priorities (technique baseline + similarity + live-DNS signals), not legitimacy verdicts. Established age/DMARC/SPF contribute no negative credit. This is documented triage semantics, and re-weighting them from fixture labels would be tuning to assumed ground truth (the fixture "negatives" are only *labelled* legitimate by construction; attackers can mimic age/DMARC). **No scoring-weight change was made on that basis.** Precision figures above (0.62 / 0.56 evaluated) describe this fixture contract only and must not be quoted as field precision.

## 3. Confirmed defect corrected (§6)

**Conflicting threat intelligence contributed positive risk signals.** Probe (before): `conflicting=True` + blocklist → `blocklist_confirmed_hit +18`, tier **CRITICAL (76)**, while verification simultaneously flagged `CONFLICTING`/`contradictory=True`. After fix (`extract_threat_intel_signals` returns no signals for conflicting intel): tier HIGH (58) from name/DNS signals only, contradiction still flagged. Non-conflicting blocklist path unchanged (+18, CRITICAL). Regression test: `test_conflicting_threat_intel_adds_no_risk_signals`. Stale-intel handling was already correct (no signals); confidence no-match bonus (DIE-GAP-219) was already fixed in prior work and re-verified by suites. Duplicate-evidence double counting: correlation dedups by fingerprint (existing tests); snapshot merge now dedups cross-source. Visual/DNA signals already exclude hash-derived values. Shared-infrastructure ≠ ownership already enforced by relationship caps (re-verified, §5).

## 4. Dataset integration (§5) — inventory and evaluability

All three datasets are present locally; SHA-256 verified (PhreshPhish JSONL `e470206d…` and parquet `9ae7908b…` match the DDI-02 manifest exactly):

| Dataset | Present | Size / records | Compatibility verdict |
|---|---|---|---|
| LegitPhish V2 (`datasets/ddi01/legitphish_v2.csv`) | ✅ sha `8685e790…` | 101,219 rows, ClassLabel 0:63,680 / 1:37,535 (+3 malformed) | **NOT EVALUABLE** for PROTEUS detection: generic URL lexical features; no monitored-brand/target-brand fields, no DNS/RDAP/TLS evidence. Forcing it in would measure a URL classifier PROTEUS is not. |
| PhiUSIIL V2 (`datasets/ddi01/phiusiil_v2.csv`) | ✅ sha `a236549c…` | 235,795 rows | **NOT EVALUABLE**: same reason — URL-feature dataset without brand-scoped ground truth or evidence dimensions. |
| PhreshPhish test shard 0000 (held-out **test** partition) | ✅ | 1,000 records (453 phish / 547 benign), CC BY 4.0 per manifest | **NOT EVALUABLE for generation coverage or precision/FPR:** targets are brand *names* (`google`, `trezor`; 0 of 157 targets are domain-like) with no brand→domain mapping in-data, and the brand-conditioned eligible population contains **0 benign records** (all 547 benign lack target → abstain). Adapter eligibility verified by running it: 453 eligible / 547 abstained. Supported: offline ingestion, normalization, eligibility/abstention behaviour — all already covered by existing adapter tests. **The held-out partition was not tuned against** (not used for any threshold/weight decision). |

Exact missing prerequisites for a meaningful effectiveness evaluation: (1) a labeled dataset with monitored-brand **domains** (not names), (2) benign records **with** brand context (matched hard negatives), (3) recorded evidence dimensions (DNS/RDAP/TLS) or an accepted offline-evidence contract, (4) separation of dev vs held-out partitions. None of the three available datasets satisfies (1)+(2).

## 5. Provider readiness (§7)

Credential presence rechecked by name only (`.env.tmp`): all eight named keys present/non-blank except `URLHAUS_AUTH_KEY` (blank); no enable flags set. No live calls made this checkpoint; "verified access" below is PDEI-01 historical evidence (2026-12-09), not current liveness. Contract suites re-run green: **188 passed** (providers + WhoisJSON/IPinfo production + policy/enforcement/accounting + enrichment).

| Provider | Adapter | Auth | Evidence types | Verified access (PDEI-01) | Free-tier limits | License / eligibility | Contract tests | Normalized → canonical | Provenance/timestamps survive | Missing/malformed/rate-limit handling | Configured | Active |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| WhoisJSON | production | Bearer token | RDAP, DNS, cert | live 200 + normalization | 1,000/mo, 20 rpm | Conditional (attribution, GDPR; no export/external-AI) | ✅ | ✅ full pipeline | ✅ | ✅ suites | ✅ key present | ❌ default-off |
| IPinfo Lite | production | Bearer token | ASN/org/country | live 200 | Lite unlimited | CC BY-SA, attribution | ✅ | ✅ full pipeline | ✅ (`observed_at=None` preserved) | ✅ suites | ✅ token present | ❌ default-off |
| WhoisFreaks | experimental | API key (query) | RDAP, historical DNS, reverse WHOIS | live usage + WHOIS 200 | 500 one-time credits | Deferred/UNRESOLVED | ✅ (experimental clients) | ⚠️ offline normalization only | ✅ in fixtures | ✅ suites | ✅ key present | ❌ |
| DNSniffer | experimental | Bearer / keyless public | domain index, DNS | live 200 (public + auth) | keyless public unmetered per docs | Customer rights UNRESOLVED | ✅ | ⚠️ offline only | ✅ in fixtures | ✅ suites | ✅ key present | ❌ |
| AbuseIPDB | HCD op only | Key header | abuse score/reports | live 200 | 1,000/day free | UNRESOLVED terms | ✅ HCD transport | ⚠️ offline only | ✅ in fixtures | ✅ suites | ✅ key present | ❌ (no prod adapter) |
| Pulsedive | HCD op only | key param | indicator risk | live 200, 1 obs | 50/day, 500/mo | No prod policy entry | ✅ HCD | ⚠️ offline only | ✅ in fixtures | ✅ suites | ✅ key present | ❌ |
| AlienVault OTX | HCD op only | X-OTX-API-KEY | pulses (unused) | **auth-only 200, 0 obs** | free key | UNRESOLVED | ✅ HCD transport | ⚠️ offline only | — | ✅ suites | ✅ key present | ❌ |
| abuse.ch / URLhaus | reputation path | Auth-Key | malware URL host | **never called** | fair-use community | RESTRICTED (commercial needs paid agreement) | ✅ fixtures | ❌ blocked | — | ✅ suites | ⚠️ key blank | ❌ blocked |

Implemented ≠ tested ≠ configured ≠ eligible ≠ active: only WhoisJSON/IPinfo are production-eligible (and still default-off pending an owner activation decision). No provider was activated.

## 6. Historical intelligence & relationships (§8)

Existing suites re-run: DIE-09 integration/change-detection + relationship engine/persistence + temporal — **77 passed, 9 skipped** (DB-gated). Covered scenarios: genuine change vs no-change between observations, missing history (explicit gaps), conflicting observations preserved separately, shared infrastructure capped at context-only association, multi-observation association, stale/unavailable handling. Live DEMO-02 relationships tab re-verified in DEMO-02 (shared-ASN graph with safeguard copy); AI/report paths do not promote associations to common-control claims (context marks relationships as derived associations; report template carries the same caution).

## 7. DEMO-02 integration (§10)

Disposable stack re-verified after all changes: DEMO-02 investigation opens with canonical counts; grouping (1-domain/4-records and 4-distinct-domains) intact; alert inbox shows brand-labelled investigation link; 390px no overflow. Deterministic fixture/stub providers used for structural checks; no new live inference required or consumed.

## 8. Regression results (§11)

- Backend: demo02-flow (8) + static-serving + `tests/evaluation` — **216 passed, 16 skipped**; scoring/confidence batch (die13/die14/die15/pdei02/relationships/evidence-contract/provider policy+enforcement) — **95 passed, 9 skipped**; provider contracts **188 passed**; historical/relationship **77 passed, 9 skipped**. Earlier §2 batches: 67 passed/1 skipped. All skips are pre-existing DB/env-gated suites (not weakened, not hidden).
- Frontend: **218 pass / 0 fail / 2 skipped**; `tsc --noEmit` clean; canonical production build green; `static/` rebuilt locally (DEMO-01 protections intact; both old and new hashed assets retained for stale-shell compatibility).
- No full-backend-suite claim is made beyond the suites listed.

## 9. Files changed

`app.py` (snapshot flush-before-refresh, mixed snapshot source comment alignment via snapshots.py, legacy-assessment loader fix + `_legacy_assessment_data`, `_scan_identity` already DEMO-02), `core/reporting/snapshots.py` (durable+package merge with dedup), `core/reporting/threat_report.py` (MIXED classification), `core/analysis/risk.py` (conflicting-intel signals), `core/schemas.py` (already DEMO-02), `frontend/src/components/ProteusWorkbench.tsx` (unresolved/unavailable split), `frontend/src/app/pages/MonitoringPage.tsx` (investigation labels), `evaluation/demo03_eval.py` (new harness), `tests/test_demo02_evidence_flow.py` (+3 tests), `static/` rebuilt, this report + `docs/validation/demo-03/` artifacts. Committed locally only; **not pushed**.

## 10. Owner decisions required

1. **Verification budget (DIE-GAP-111):** production online scans evaluate 8 of ~300 candidates, all top-similarity homoglyphs. Measured impact: 0/13 labeled fixture domains evaluated. Options (separate decision, not taken here): raise budget, or fund ranking-signal work validated on a proper brand-mapped benchmark.
2. **Provider activation:** WhoisJSON/IPinfo are eligible-but-off; activation needs quota/attribution configuration sign-off.
3. **Evaluation dataset:** commissioning/acquiring a brand-domain-mapped dataset with benign-with-target records and recorded evidence dimensions is the prerequisite for any prospective effectiveness claim.
4. `ai_reports.snapshot` dual-write (report + version) is now consistent; removing the report-level mirror is an optional simplification for a later checkpoint.

**Total expenditure: $0.** Stopping for owner review; DEMO-04 not begun.
