# DEMO-04 FINAL — Hosted Release and Presentation Acceptance: Report

**Date:** 2026-12-11 · **Deployed application revision:** `ab8f6d1a8f761636fe75060687f3155e94e4fe4c` (pushed to `origin/main`; Render auto-deployed; bundle `index-Dksna8Dl.js` / `index-Doge1Eno.css` SHA-256 verified identical to release artifacts) · **Database:** migration head `0025_ai_domain_assessments` (unchanged; verified server-side) · **Expenditure: $0** · **Provider inferences this checkpoint: 4** (3 hosted live-AI + 1 local chat during accounting verification; budget 6).

## Verdicts

| Dimension | Verdict |
|---|---|
| Engineering acceptance | **PASS** |
| Hosted presentation readiness | **PASS** (with documented browser-auth limitation, §5) |
| Live AI readiness | **PASS** (Org A demo configuration; new org correctly disabled) |
| Live intelligence readiness | **NOT ESTABLISHED** (no intelligence provider activated or probed) |
| Detection effectiveness | **NOT EVALUABLE** (unchanged) |
| Commercial readiness | **NOT READY** — owner decisions pending (§8) |

## 1. Pre-release corrections (§3) — implemented and tested

- **Report scope consistency:** investigation-wide report prompts now see evidence ordered round-robin across domains (legitimate reference domain no longer monopolizes the visible context); detailed-mode empty-category wording changed from "was collected" to snapshot-scoped language so truncated-out evidence is never claimed absent from the investigation. Context-truncation counts recorded in snapshot and disclosed in PDF limitations (distinct from not-collected).
- **Evidence references:** recommendation citations require domain identity match (parsed from evidence IDs/facts) plus type relevance (registration→identity, DNS→network, TLS→certificate, visual→visual, reputation→threat); token overlap alone no longer establishes relevance; no citation is invented when nothing relevant exists ("General guidance"). The evidence index now includes every label cited by narrative **or** recommendations, with original IDs + provenance.
- **Chat accounting:** root cause found — `get_ai_ledger` used `async for … break` over `get_db_session`, leaking the async generator whose finalizer raced session close against in-progress commits (`IllegalStateChangeError`, lost local finalize). Converted to a yield dependency that closes the db generator deterministically in `finally`. Verified: subsequent chat finalized cleanly (log free of IllegalStateChange; attempt rows present). Residual: the one pre-fix local chat attempt has no finalized attempt row (response and conversation persistence unaffected) — recorded honestly, hosted ledger rows are complete.
- Regression tests added in `tests/test_demo04_corrections.py` (sentence repair, appendix resolution, per-action relevance, truncation disclosure/storage, execution-kind discrimination), all passing.

## 2. Preflight (§4)

- Commit chain verified: `356f782e` (DEMO-01) → DEMO-02 `7e2fa5e8` → DEMO-03 `fdbe06c1` → DEMO-03A `1061729d`+`1adee305` → DEMO-03B `ef017be8`+`6cf865b2` → DEMO-03C `e25295d7` → DEMO-04 `e6df7ea3` → final correction `ab8f6d1a`. (The DEMO-04 report's baseline references were consistent with this chain.)
- Secrets scan over the push diff: only pattern-regex/false-positive hits; no credentials, env files, or session artifacts. Unrelated owner WIP remains uncommitted and untouched.
- Hosted DB confirmed at `0025_ai_domain_assessments` (Neon read). Fresh backup branch created pre-deploy: `demo04-final-backup-pre-release` (`br-damp-sea-bgsploua`, parent LSN `0/331E020`). The older pre-0025 UIX-FINAL backup was **not** used as a routine rollback (app rollback = redeploy prior commit; DB unchanged by this release).
- Migration lifecycle: unchanged files since UIX-FINAL's full validation (clean install, upgrade, downgrade/re-upgrade on disposable PG). A fresh-DB re-run this checkpoint is blocked by local cluster role grants (migration 0022 SECURITY DEFINER function) — documented; no migration was needed or applied for this release.
- Regressions: backend batches **175 passed** (final) + 303 passed (DEMO-03C batch incl. provider sinks after local plugin install); frontend **218 pass / 0 fail / 2 skipped**; `tsc --noEmit` clean; canonical build green; `static/` synced from the canonical build (asset hashes recorded in §3).

## 3. Deployment (§5)

Render auto-deployed `ab8f6d1a` within ~1 minute of push. Verified server-side: JS `index-Dksna8Dl.js` 200 `text/javascript` 2,911,684 B, SHA-256 `cfd00363…` **identical** to release artifact; CSS `index-Doge1Eno.css` 200 `text/css` 301,323 B, SHA `44c6069e…` identical; missing asset → 404 JSON (never SPA HTML); `/health/live` 200. Rollback if needed: redeploy `ef017be8` (previous app revision) — database requires no rollback (schema unchanged).

## 4. Hosted demonstration scenario (§6)

New isolated organisation **DEMO-04 Synthetic Demonstration (hosted)** (`44f7aabc…`, slug `demo04-synthetic-hosted`), created via the supported organisations API by the demo account:
- Scan `de404000…404` (brand `acmecorp.example.test`): 5 distinct findings — legitimate LOW (established reg + DMARC), combosquat WATCH, substitution WATCH (external form + visual), timeout LOW (insufficient), conflicting-reputation WATCH (two fixture feeds disagree). Historical observations embedded across timestamps; shared-ASN facts surface as association-only relationships.
- Alert: synthetic `SECURITY_DNS_CHANGE` condition + occurrence recorded for the demo org (labelled synthetic in its explanation; auto-execution remains disabled).
- Case: created via supported API from the alert (`b45494d7…`, OPEN, `source_alert_id` persisted).
- Watchlist: created via monitoring API (ACTIVE, `automatic_execution_enabled=false`).
- Protected-domain registration for the reserved `.test` reference domain remains correctly rejected (`RESERVED_NAME`, DEMO-01) — documented limitation; the scan brand is the reference identity. Durable-history timeline honestly empty for fixture orgs (embedded history surfaces in dossier/AI context).

## 5. Hosted live AI (§7) — 3 attempts on allowlisted Org A (+1 local chat during accounting verification = 4 total this checkpoint)

| # | Capability | Result | Time | Persistence |
|---|---|---|---|---|
| H1 | AI Analyst explain (Org A) | ✅ 200, `execution: provider`, `assessment_persisted: true` | 73.0 s | Readback returns same assessment incl. execution provenance |
| H2 | Assistant chat | ✅ 200, `execution: provider` | 15.2 s | Conversation persisted |
| H3 | Report generation | ✅ 200, new draft `9c6f0727…` | 40.9 s | Snapshot persisted (domain/brand/synthetic, 25 items on local equivalent); PDF exported |

New-org explain correctly refused pre-provider (`403 organization_ai_disabled`, zero inference consumed) because the hosted demo allowlist names only the original demo organisations — a configuration limitation, not a code defect. Saved outputs reopen without inference (verified DEMO-02/03B + readbacks here). Every PDF page rendered and inspected (`pdf-page-*.png`): synthetic banner on all pages, WATCH classification, resolved appendix metadata, no malformed sentences. Usage ledger reconciled for Org A attempts (provider/model/status/durations; cost_source `unavailable`, $0).

## 6. Hosted browser acceptance (§8)

Fresh cache-busted loads of the deployed bundle (new JS decoded at full 2,911,684 bytes):
- ✅ Landing + 3D canvas + briefing scroll (desktop + 390px, no overflow) — screenshots.
- ✅ Login page renders; auth-gated routes redirect correctly.
- ✅ URL Check (`POST /api/inspect-url`, controlled `example.com`) and Mail Shield (`POST /api/mail-shield/audit`, `example.com`) return structured 200 results.
- ⚠️ **Authenticated browser pages not re-verified in-browser this checkpoint:** the automation profile's session was revoked by the DEMO-01 rotation, the session cookie is HttpOnly (cannot be injected via available browser tools), and the rotated password must not be typed into transcripts. All authenticated workflows were instead verified through the deployed API with the same session machinery (scan results incl. counters, alerts, case creation, watchlist, AI trio, PDF export, persistence readbacks) plus DEMO-02/03B browser passes over identical code paths. This is a harness limitation, not an application failure; the owner can close it in one manual sign-in.
- Console capture remains unavailable in this harness; no failed page/API loads were observed.

## 7. Evaluation limitations (preserved verbatim, §7 of brief)

Unlimited coverage **117/120**; budget-8 coverage **2/120**; budget-8 held-out coverage **0/40**; elevated priority among negative-class scenarios **15/35**; historical/prospective effectiveness **NOT EVALUABLE**. Candidate emission is not phishing detection accuracy.

## 8. Remaining limitations & roadmap

Owner decisions: (1) WhoisJSON/IPinfo activation (rights/attribution/quota prerequisites in DEMO-04 report §4); (2) verification budget/ranking investment (DIE-GAP-111 — the measured binding constraint); (3) commissioning a brand-mapped evaluation dataset. Engineering residuals: `ai_reports.snapshot` dual-write mirror (consistent; optional simplification), panel explain persistence depends on `scan_id` wiring (verified present), local-only migration-lifecycle re-run blocked by cluster grants (hosted already at head), chat ledger row for one pre-fix local attempt (documented in §1).

## 9. Deliverables & expenditure

`docs/validation/demo-04-final/`: this report, updated runbook, hosted executive PDF + page renders, hosted screenshots (landing desktop/mobile, briefing). Exact deployed revision `ab8f6d1a`; CI status still unqueryable from this environment (private repo, no `gh`) — not claimed. **Total expenditure: $0.** Stopping here; no DEMO-05 started.
