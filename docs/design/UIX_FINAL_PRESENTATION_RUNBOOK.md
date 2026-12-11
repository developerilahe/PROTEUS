# PROTEUS — Presentation Runbook (UIX-FINAL)

**Hosted application:** https://proteus-vo4g.onrender.com
**Demo account:** `demo-analyst-a@example.test` (password owner-held; not recorded in maintained documentation — rotated 2026-12-11 under DEMO-01, see `docs/validation/DEMO_01_HOSTED_RECOVERY_REPORT.md`)
**Golden-path investigation:** *acme-updates.example.test* (Scan workspace — synthetic fixture evidence, labelled as such throughout the UI)

> Honesty rules for presenters: synthetic records are labelled in-product ("Synthetic fixture evidence", PDF banner). Never present them as real detected phishing. PROTEUS monitors approved/protected scope only — do not claim internet-wide discovery. AI output is always advisory analysis, never a verdict.

## 0. Warm-up (2 minutes before presenting)
- Hard-refresh once (Cmd/Ctrl+Shift+R) if the shell looks like the old top-bar layout - long-lived browser caches can hold the pre-release bundle briefly after a deploy. (Correction, DEMO-01 2026-12-11: the blank page seen during UIX-FINAL acceptance was a server asset-routing defect, not cache; it is fixed and deployed. A stale shell after a future deploy is still resolved by hard-refresh.)
- Sign in, confirm the left sidebar shell and **Demo Analyst Org A** in the organization switcher (top of sidebar).
- AI calls on the free demo tier typically take **30–90 seconds** (occasionally longer). Start any live generation early; saved results are the fallback (below).

## 1. Dashboard (Overview) — ~2 min
- Attention cards: open cases, unread alerts, monitored entities, monitoring state (currently DISABLED globally — say so plainly).
- **New scan** form: explaining target-domain entry (use acme-updates.example.test as the example; do not run a live scan unless intended — it performs real DNS/RDAP checks).
- Priority findings → click through to the investigation. Investigation activity (14-day bars). Recent investigations/reports.

## 2. Investigation & evidence — ~4 min
- Findings rail: candidate domains with technique/tier; note identical-looking rows are distinct finding records (position-stable selection).
- Dossier tabs: Overview (fact grid, collapsed "Legacy scoring detail") → Evidence (Assessment / Server & DNS / Brand Check sub-tabs; provenance + freshness per observation; synthetic chip) → Domain history (durable observations, change summary) → Relationships (graph + list) → Actions & Links (takedown, MISP, exports).
- Threat Map tab for the geographic/shared-server view. Deliberately separate: generated candidates vs evaluated findings vs observed infrastructure vs confirmed evidence (badges/wording in UI).

## 3. AI Analyst — ~2 min (saved fallback ready)
- Open **AI Analyst** tab. A previously generated assessment is **restored instantly** with its "Saved assessment · provider · date" line — present that first.
- Then click **Refresh AI Analysis** (or a suggested question) to show live generation (~1 min). Walk the sections: Observed facts → AI interpretation (executive assessment & suspicious indicators) → Recommended analyst verification → Evidence limitations → Authorized evidence citations (click a citation to jump to its detail).
- Emphasize: facts vs interpretation separation; AI output is never presented as a verdict.

## 4. AI Assistant — ~2 min
- Top-bar **AI assistant** button (single entry point). The restored conversation appears immediately; send one question (e.g. a suggested chip on an empty conversation, or "What should an analyst verify next?").
- Point out: context label (investigation + short id), slow-response hint after 20s, citations under answers, Escape to close, expand toggle. Conversations persist per investigation across refreshes.

## 5. Reports — ~2 min
- Report tab: open the saved report (brand title; stored UUID title shown secondarily), walk narrative fields + limitations, edit the executive summary → **Save draft version** (version increments).
- **Download selected PDF**: executive mode; the PDF carries the brand title, version, and synthetic banner. Report generation (when shown live) takes ~1–2 minutes on the free tier — saved reports are the fallback.

## 6. Assets, Cases, Monitoring, Alerts — ~3 min
- **Assets**: protected domains + monitored entities with ownership/monitoring/investigation counts; open one asset's detail (verification facts, monitoring state, linked investigations/cases, actions). The demo org currently has no registered protected domains — the empty state with its guidance is itself the honest demo here; point to Organization → Protected assets for registration/verification.
- **Cases**: queue with status/priority chips; **Create case** (optionally linked to an investigation); open the pre-linked verification case to show linked-investigation navigation. Alert-to-case: in the Alert inbox, "Create case" on an alert row (alerts appear when monitoring runs; inbox may legitimately be empty).
- **Monitoring**: status banner (currently DISABLED globally — controls correctly unavailable), entities table with collapsed Configuration details, quota/history disclosures, alert inbox with category filter + only-new toggle.

## 7. Organization management — ~1 min
- Sidebar org switcher (personal vs shared); Organization page tabs: Overview (rename/role), Protected assets (domain registration + DNS verification), Members & invitations, Configuration (AI settings — single authoritative availability line, provider/model allowlists, write-only credential, usage summary; integrations disabled by default).

## Fallbacks if live AI is slow
Saved assessment (AI Analyst tab), restored conversation (assistant), and saved report v2 (Report tab) are all genuine persisted outputs from earlier live runs — label them as previously generated when presenting ("generated earlier today"), and only claim live generation for runs executed in the room. All three capabilities were verified live on the hosted deployment for UIX-FINAL (see final report ledger).

## Close
Restate scope honestly: approved-scope monitoring, evidence-labelled findings, analyst-controlled actions, AI advisory only. No internet-wide discovery claim, no commercial-effectiveness claim.
