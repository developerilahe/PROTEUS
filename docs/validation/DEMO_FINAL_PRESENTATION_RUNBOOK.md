# PROTEUS — DEMO-FINAL Presentation Runbook (7–10 minutes)

**Prerequisite (read first):** the hosted site is blank until the asset-serving fix in `DEMO_FINAL_ACCEPTANCE_REPORT.md` §1 is deployed with owner approval. If the owner has approved and deployed it, verify once before presenting: hard-refresh shows the landing page (not blank), sidebar shell after sign-in. If not yet deployed, present from the **offline fallback** (§8) — do not claim the hosted UI is live.

**Account / organisation:** `demo-analyst-a@example.test` (password held by the owner; not printed here) · organisation **Demo Analyst Org A**.
**Golden investigation:** `96aedad4-e25d-44bd-a52e-e32155244346` — brand `acme-updates.example.test`, 4 findings (WATCH×3 + LOW×1, all the same registrable domain with different techniques — say this plainly; identical-looking rows are distinct finding records). All evidence is **synthetic fixture**, labelled in-product and in the PDF. Never present it as real detected phishing.

## 1. Dashboard / Overview (~1 min)
Attention cards, priority findings (click through to the investigation), 14-day activity. Note monitoring state: components available, automatic execution **off** — the watchlist below is configured but does not auto-run.

## 2. Investigation & evidence (~2 min)
Findings rail → open the first finding. Dossier: **Overview** (fact grid; collapsed legacy scoring) → **Evidence** (Assessment / Server & DNS / Brand Check; provenance + freshness per observation; synthetic chip) → **Domain history** (durable observations) → **Relationships** (only evidence-backed edges; shared-IP is shown as context, never common ownership) → **Threat Map** tab. Explain the separation: generated candidates ≠ evaluated findings ≠ observed infrastructure ≠ confirmed evidence.

## 3. AI Analyst (~1.5 min, saved output — label it as previously generated)
Open **AI Analyst**: the saved assessment restores instantly with provider/model/date (genuine, generated during UIX-FINAL acceptance on the hosted deployment; reopening uses no inference). Walk: observed facts → AI interpretation → recommended verification → evidence limitations → citations. If time and owner approval allow a live refresh (~30–90 s), do it here and only here; otherwise stay on the saved output and say so.

## 4. AI Assistant (~1 min, saved conversation)
Top-bar **AI assistant**: restored 2-turn conversation appears immediately; answers carry citations and the investigation context label. A live question is optional (same timing caveat); the saved conversation is the fallback and must be described as previously generated.

## 5. Report + PDF (~1.5 min)
**Report** tab → open report `8d35c563…` (v1, genuine UIX-FINAL generation) or `e7951950…` (v2). Show narrative + limitations, edit executive summary → Save draft version. **Download selected PDF** (executive): brand title, version, synthetic banner. Offline copy: `docs/validation/demo-final/report-hosted-v1-uiXfinal.pdf`.

## 6. Cases, Assets, Monitoring (~2 min)
- **Cases:** DEMO-FINAL case `09210706…` (OPEN, linked to this investigation) and the UIX-04 case `50b8126e…`. Alert→case was demonstrated on the controlled disposable stack (synthetic alert `8f8975f3…` → case `0a2ff505…`, replay-safe 409) — describe it as a controlled-fixture demonstration, not a hosted alert (hosted inbox is legitimately empty).
- **Assets:** demo org has **no verified protected domains** — registration of the `.test` name is correctly rejected (`RESERVED_NAME`). Walk the empty-state guidance; this is the honest story.
- **Monitoring:** watchlist item `6c87821a…` (entity `acme-updates.example.test`, ACTIVE, interval 3600 s, `automatic_execution_enabled=false`). Monitoring authorization here is an analyst assertion in a synthetic org, not ownership proof (see Assets).

## 7. Close (~0.5 min)
Approved-scope monitoring only; evidence-labelled findings; analyst-controlled actions; AI advisory, never a verdict. Detection-effectiveness honesty line: *generation coverage on the controlled fixture is 70%, but the online 8-request verification budget bounds what a live scan can emit — effectiveness improvement is not claimed* (see acceptance report §2).

## 8. Offline fallback (use if hosted is blank/slow)
`docs/validation/demo-final/`: `hosted-blank-fix-local-landing-1440.png`, `local-dashboard-1440.png`, `report-hosted-v1-uiXfinal.pdf`, `detection-funnel.json`. Present saved AI outputs explicitly as **previously generated** (UIX-FINAL, hosted), never as live results.

## Recovery
- Cold start: wait for `/health/live` 200 (Render free tier; ~1 min), hard-refresh once (the pre-fix blank page was a server asset defect, not cache — after the fix deploys, a normal load works).
- Provider slow/unavailable: use saved assessment/conversation/report above; bounds and hints are truthful at every stage.
- Wrong organisation selected: use the sidebar org switcher → Demo Analyst Org A.
