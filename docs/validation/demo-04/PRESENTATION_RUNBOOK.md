# PROTEUS — DEMO-04 Presentation Runbook (5–7 minutes)

**Hosted application:** https://proteus-vo4g.onrender.com (present only after the DEMO-04 release is approved and deployed; until then present from the local disposable stack / screenshots in `docs/validation/demo-04/`).
**Account:** `demo-analyst-a@example.test` — password is owner-held (rotated DEMO-01; stored only in the owner's local credential file, never printed here).
**Organisation:** Demo Analyst Org A. **Investigation:** `96aedad4-e25d-44bd-a52e-e32155244346` (`acme-updates.example.test`, synthetic fixture evidence). A richer 5-domain synthetic scenario exists on the local disposable stack (org `08f59930…`, scan `d77f5f1f…`) for development rehearsal.

> Honesty rules: synthetic records are labelled in-product and in PDFs — never present them as real phishing. PROTEUS monitors approved scope only. AI output is advisory analysis, never a verdict. Tier labels (LOW/WATCH/HIGH) are investigation priorities, not confirmed maliciousness.

## 0. Warm-up (before the audience)
- Hard-refresh once if the shell looks stale; confirm the left sidebar shell and **Demo Analyst Org A** in the organisation switcher.
- Live AI on the free demo tier takes ~30–90 s. Start generation early or use saved outputs (labelled as previously generated).

## 1. Dashboard (~1 min)
Attention cards, priority findings (4 records, tiers WATCH×3+LOW×1 — on the hosted fixture all four describe one domain; say so), investigation activity, recent reports. Monitoring state: components available, automatic execution **off** — say so plainly.

## 2. Investigation & evidence (~2 min)
Findings rail → dossier tabs: Overview (fact grid) → Evidence (Assessment / Server & DNS / Brand Check; provenance + freshness per observation; synthetic chip) → Domain history → Relationships (association-only; shared infrastructure never implies common control) → Threat Map. Emphasise generated candidates ≠ evaluated findings ≠ observed infrastructure ≠ confirmed evidence.

## 3. AI Analyst (~1 min)
Saved assessment restores instantly ("reopened without new inference" — genuine, generated during acceptance). Walk: executive assessment → observed facts → suspicious indicators → recommended verification → limitations → citations. Optional live refresh if time permits; label saved output as previously generated.

## 4. Assistant (~1 min)
Restored investigation-scoped conversation with citations. Optional live question (slow-response hint after 20 s; Escape closes).

## 5. Report + PDF (~1 min)
Open saved report (brand title; stored UUID shown secondarily), edit executive summary → Save draft version, **Download selected PDF** (executive; brand title, MIXED classification where assessments conflict, synthetic banner, evidence appendix with E-refs). Offline copy: `live-report-executive.pdf` in this directory.

## 6. Cases, Monitoring, Assets (~1.5 min)
Cases queue (DEMO-FINAL case linked to the investigation); Alert inbox (hosted: legitimately empty — the controlled alert→case flow was demonstrated on the disposable stack with a labelled synthetic SECURITY_DNS_CHANGE alert); Assets (protected-domain registration honestly rejects reserved `.test` names; monitored entity listed with global monitoring DISABLED).

## 7. Close (~0.5 min)
Approved-scope monitoring, evidence-labelled findings, analyst-controlled actions, AI advisory only. Evaluation honesty line: *unlimited offline coverage 117/120, production budget-8 coverage 2/120, held-out budget-8 0/40 — effectiveness is not claimed; the verification budget is the known constraint* (see DEMO-03B/C reports).

## Recovery
- Cold start: wait ~1 min for health, hard-refresh once.
- AI slow/unavailable: saved assessment, restored conversation, saved report are genuine persisted outputs — label them previously generated.
- Wrong organisation: sidebar switcher → Demo Analyst Org A.
