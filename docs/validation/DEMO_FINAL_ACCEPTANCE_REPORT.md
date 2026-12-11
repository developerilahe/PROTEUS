# DEMO-FINAL — Detection Quality, Intelligence and Functional Demonstration: Acceptance Report

**Date:** 2026-12-11 · **Baseline verified:** HEAD `2926f84c` (UIX-FINAL reports/runbook), migration head `0025` (disposable DB + hosted `alembic_version` from UIX-FINAL). Working tree retained 213 pre-existing unrelated entries, untouched; all DEMO-FINAL changes are the explicitly listed files below.
**Expenditure: $0.** New provider inference attempts this checkpoint: **0** (saved genuine UIX-FINAL hosted outputs reused; readbacks only).

## Verdict: **PARTIAL — hosted presentation is currently blocked; detection effectiveness has NOT improved**

Blocking defect found and fixed locally (not deployed, per §14 owner-review rule): the hosted application currently renders a **blank page for every visitor** (§2). Everything else in the demonstration workflow is verified working on the identical bundle served correctly locally, and on the hosted backend via API.

## 1. Hosted blank page — root cause, fix, evidence (§3)

- Fresh browser loads: `GET /` 200 (1,405 bytes) → browser requests `/assets/index-BGIImfw8.js` → **server returns `index.html` (1,405 bytes, `text/html`)** instead of the 2,907,950-byte JS bundle. A module script receiving HTML does not execute; `#root` stays empty. This is **not** a browser-cache issue (earlier UIX-FINAL suspicion was wrong; server-side GET proves it).
- Why: pre-UIX deploys built the frontend with base `/static/` (`static/index.html` at `b3b42a95` referenced `/static/assets/index-DheVcHvB.js`) matching the backend's only mount `app.mount("/static", …)`. The UIX-FINAL rebuild used Vite's default base `/assets/…`, which no mount serves; the SPA fallback (`app.py` `spa_fallback`) then returned the shell HTML for asset paths.
- Fix (local, validated, **not deployed**): (1) rebuilt with `vite build --base=/static/`, synced `frontend/dist` → `static/` (bundle hashes unchanged, only the base prefix differs); (2) defence-in-depth in `app.py`: also mount `/assets` when the directory exists and return JSON 404 (never SPA HTML) for `assets/` fallbacks; (3) new regression suite `tests/test_static_asset_serving.py` (3 tests: shell refs exist on disk, refs are served as JS/CSS not HTML, missing asset paths 404) — RED before, GREEN after.
- Local proof: disposable-backed backend serves `GET /static/assets/index-BGIImfw8.js` → `200, 2,907,950 bytes, text/javascript`; landing renders in Firefox (`docs/validation/demo-final/hosted-blank-fix-local-landing-1440.png`).
- **Deployment of this fix awaits owner review (§14).** Until then the hosted site is blank; API/health remain fully functional (health 200, all API readbacks below succeeded).

## 2. Detection pipeline evaluation (§4, §8) — measured, no effectiveness claim

Controlled offline measurements (`docs/validation/demo-final/detection-funnel.json`; generation ≈40–50 ms/brand):

| Brand | Generated | Valid ASCII | Distinct domains | Distinct registrable | Budget-exhausted (cap 8) |
|---|---:|---:|---:|---:|---:|
| example.com | 298 | 298 | 298 | 298 | 290 |
| pashabank.az | 333 | 333 | 333 | 333 | 325 |
| acmecorp.com | 309 | 309 | 309 | 309 | 301 |
| acme-updates.example.test | 384 | 384 | 384 | 34 | 376 |

- **No normalization/dedup defect found:** every generated candidate is valid ASCII; generator output is already domain-unique (`deduplicate_candidates` is a no-op on it); scheduler duplicate collapsing works (tested).
- **Eligibility semantics verified correct:** with controlled stub facts — resolving/NXDOMAIN-proven candidates are eligible and emitted; **timeout/unknown-evidence candidates: 0 emitted** (unavailable evidence is never converted to a finding). Heuristic signals alone never emit (`should_emit_finding` requires eligibility).
- **The binding constraint is the 8-request verification budget vs similarity ranking**, already registered as DIE-GAP-111: on the controlled `acmecorp.com` ground-truth list (20 hand-listed abuse-style domains), generation coverage is **14/20 (70%)**, but covered domains rank 15–272 by similarity; the top-8 similarity picks are eight homoglyph variants, so **budget-window GT emission is 0/14 in online mode** (offline/unlimited mode emits all 14 covered). Combosquatting keywords (login/secure/verify/billing) sit at ranks 228–272.
- **No scheduler change shipped:** an offline technique round-robin allocation was measured and also selects **0/14** GT domains within budget 8 (even-stride sampling selects 1/14) — not a demonstrated improvement, and changing priority order would contradict the pinned priority-preserving scheduler contract (`test_scheduler_is_deterministic_and_priority_preserving`). Raising the budget or adding a non-similarity ranking signal is a product decision for the owner, not a silent tuning change. **Detection effectiveness is therefore explicitly unchanged by DEMO-FINAL.**
- Metrics reported are candidate-coverage and funnel counts only. No precision/recall claim is made: the hand-listed GT measures *generation* coverage of known-style domains, not prospective discovery, and no incompatible generic phishing-URL datasets were reused (per prior DDI conclusions, PhreshPhish/generic URL sets cannot demonstrate prospective domain discovery and were not re-run).

## 3. Intelligence provider matrix (§5) — reused PDEI-01/02 evidence, credentials checked by name

Presence (name + length only, values never printed): in local `.env.tmp` all of `WHOISFREAKS_API_KEY`, `WHOISJSON_API_KEY`, `IPINFO_TOKEN`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `PULSEDIVE_API_KEY`, `DNSNIFFER_API_KEY`, `OTX_API_KEY`, `KILO_API_KEY`, `GEMINI_API_KEY` are present/non-blank; `URLHAUS_AUTH_KEY` present but blank; no `PROTEUS_ENABLE_*` flag set. Hosted `.env.local` holds none of these (Render env is the hosted source; AI runs via demo mode).

| Provider | Adapter | Operational evidence | Policy / production eligibility |
|---|---|---|---|
| WhoisJSON | production (`core/providers/whoisjson.py`) | PDEI-01 live 200 + normalization validated; PDEI-02 full pipeline | Conditional: collect/persist/display allowed with attribution + GDPR duties; export/external-AI denied; **default-off** |
| IPinfo Lite | production (`core/providers/ipinfo.py`) | PDEI-01 live 200; PDEI-02 full pipeline | Permitted with CC BY-SA attribution; default-off; `observed_at=None` preserved |
| WhoisFreaks | experimental | Live auth + WHOIS 200 (PDEI-01) | Deferred: offline normalization only; denied persist/display |
| DNSniffer | experimental | Live public + authenticated 200 | Conditional-use unresolved: denied persist/display/export |
| AbuseIPDB | HCD operation only | Live check 200 | Unresolved terms: denied persist/display |
| Pulsedive | HCD operation only | Live explore 200, 1 observation | No production adapter/policy entry: denied |
| AlienVault OTX | HCD operation only | Auth-only 200, **0 observations** (intelligence endpoint never validated) | Unresolved: denied |
| abuse.ch / URLhaus | reputation path | **0 live requests ever** | Restricted: commercial eligibility unresolved → fixture-only |
| WhoisDS | replay parsers | Archive only | Replay-only: denied |

Distinction preserved throughout: a credential returning HTTP 200 is *operational*, not a *production integration*. No provider was activated, no enable flag set, no unrestricted collection performed this checkpoint.

## 4. Evidence pipeline and relationships (§6, §7)

- PDEI-02 fixes remain in place and green: WhoisJSON 13/13 fields normalized + persisted (was 2/13, lineage-denied), IPinfo 13/13 with/without native infra, `observed_at` never fabricated, tenant isolation, replay dedup. Re-verified this checkpoint via `test_pdei02_evidence_pipeline`, `test_whoisjson_production`, `test_ipinfo_production`, `test_die09_change_detection` (subset of the 135-test backend run, §6).
- Relationship safeguards probed directly: shared-IP/ASN observation → `CONTEXT_ONLY` / `SHARED_RESOURCE_NO_COMMON_CONTROL` (no common-ownership inference); DNS-resolution observation → eligible only as `DISTINCTIVE_TECHNICAL_ASSOCIATION` with `ASSOCIATION_ELIGIBLE_NO_VERDICT`; timeout → `UNAVAILABLE` (`NO_NEGATIVE_CONVERSION`); fixture provenance → `INELIGIBLE`. Unavailable evidence stays unavailable; historical ≠ current.

## 5. Demonstration organisation (§9, §10)

**Hosted “Demo Analyst Org A”** (`8264782d…`, account `demo-analyst-a@example.test`, password not recorded here) is the presentation org; additions made this checkpoint via supported API workflows only, all records remaining honestly labelled synthetic-fixture:

- Persisted investigation `96aedad4…` (acme-updates.example.test, **4 findings, tiers WATCH×3+LOW×1** after UIX-FINAL reconciliation), 9 embedded observations.
- **AI Analyst:** genuine assessment generated in UIX-FINAL (31.4 s), persisted; readback this checkpoint returns the same answer with no inference. **Assistant:** genuine 2-turn conversation (UIX-FINAL, 12.5 s); readback verified. **Report:** genuine drafts incl. `8d35c563…` v1 (UIX-FINAL, 70.6 s); PDF artifact `report-hosted-v1-uiXfinal.pdf` carries brand title + synthetic banner (text-verified in UIX-FINAL).
- **Cases:** pre-existing UIX-04 linked case `50b8126e…` (OPEN) + new DEMO-FINAL case `09210706…` (OPEN, `source_investigation_id=96aedad4…`).
- **Monitoring:** watchlist `6c87821a…` created (entity `acme-updates.example.test`, ACTIVE, `automatic_execution_enabled=false` — global auto-execution remains off; say so). Alerts inbox legitimately empty on hosted.
- **Protected domain:** registration of `acme-updates.example.test` **rejected `RESERVED_NAME`** — correctly, since `.test` is an RFC-reserved TLD. The Assets empty-state guidance is the honest hosted story; a real registrant domain would be needed for a verified protected asset. (Monitoring authorization above is an analyst assertion inside the synthetic demo org, explicitly not ownership proof.)
- **Controlled alert → case (disposable local stack):** labelled synthetic alert fixture `8f8975f3…` exists in the alert inbox; the linked case `0a2ff505…` (“Alert case: acme-updates.example.test”, `source_alert_id` persisted) was created in UIX-FINAL; replay this checkpoint correctly returns `409 duplicate_case_request`. Local demo survives backend restart (same disposable PostgreSQL cluster, head `0025`).

## 6. Regression results (§11)

- Backend (WSL, disposable PG running): static-serving (3), cp91c2 intelligence/scheduler, relationship engine, PDEI-02 pipeline, WhoisJSON/IPinfo production, provider policy/enforcement, DIE-09 change detection → **135 passed**; DIE-12 monitoring integration + DIE-14 cases + DIE-13 closure → **20 passed, 10 skipped** (DB-gated skips unchanged). No tests weakened; one test added.
- Frontend: **218 pass / 0 fail / 2 skipped** (pre-existing proxy-live skips); `tsc --noEmit` (project) exit 0; production build exit 0 (rebuilt with `/static/` base, §1).
- CI status remains **not queryable from this environment** (private repo, no `gh` CLI/token; §3 gap carried from UIX-FINAL, unchanged). Local equivalents of the CI commands all pass.

## 7. Remaining blockers / decisions for the owner

1. **Deploy the asset-serving fix** (`app.py` mount + rebuilt `static/index.html`, commit-ready locally, deliberately unpushed per §14). Until deployed, the hosted UI is blank for everyone; APIs and data are unaffected. This is the sole blocker to a hosted live presentation.
2. Detection recall in online scans is bounded by the 8-request budget + similarity ranking (DIE-GAP-111). Options requiring an owner decision: raise the verification budget, or fund a ranking-signal improvement validated on a proper prospective benchmark. No change was made because neither measured alternative improved budget-window coverage.
3. URLhaus commercial eligibility and OTX intelligence-endpoint validation remain unresolved (unchanged from PDEI-01/02); WhoisFreaks/DNSniffer/AbuseIPDB/Pulsedive remain experimental-only at customer sinks.
4. Protected-asset verification cannot be demonstrated on `.example.test` (reserved name correctly rejected); needs a domain the presenter controls DNS for.

**Files changed this checkpoint (local, unpushed):** `app.py` (asset mount + fallback guard), `static/index.html` (rebuilt base), `tests/test_static_asset_serving.py` (new), `docs/validation/DEMO_FINAL_*` + `docs/validation/demo-final/` artifacts. No other code touched; no owner WIP disturbed.
