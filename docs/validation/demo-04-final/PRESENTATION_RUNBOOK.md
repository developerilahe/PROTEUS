# PROTEUS — Final Presentation Runbook (6 minutes, hosted)

**Hosted:** https://proteus-vo4g.onrender.com · **Account:** `demo-analyst-a@example.test` (password owner-held, rotated DEMO-01 — never printed here)
**Presentation organisation:** **DEMO-04 Synthetic Demonstration (hosted)** — explicitly synthetic, created for this capstone. Org A (Demo Analyst Org A) holds the previously generated genuine AI outputs used as fallbacks.

> Honesty rules throughout: synthetic fixture records are labelled in-product and in PDFs. Never call them real detected phishing. Tiers are investigation priorities, not verdicts. AI output is advisory analysis. Monitoring automatic execution is OFF.

## 0. Warm-up
Hard-refresh once if the shell looks stale. Sign in, switch organisation (sidebar) to **DEMO-04 Synthetic Demonstration (hosted)**.

## 1. Purpose + landing (45 s)
Open the landing page briefly: Three.js specimen header, interactive briefing scroll. One line: "PROTEUS flags lookalike domains for brands you protect, with evidence-labelled findings and analyst-controlled actions."

## 2. Dashboard (45 s)
Overview: open cases, monitored entities (watchlist configured, global monitoring DISABLED — say so), priority findings.

## 3. Investigation & evidence (90 s)
Investigations → open `acmecorp.example.test` scan (5 distinct domains):
- `acmecorp.example.test` LOW — legitimate reference (established registration, DMARC).
- `acmecorp-login.example.test` WATCH — combosquat, recent registration.
- `acmec0rp.example.test` WATCH — substitution + external form + visual similarity (fixture).
- `acmecorp-verify.example.test` LOW — timeout only: insufficient evidence, correctly not emitted as a finding of concern.
- `acmec0rp-support.example.test` WATCH — conflicting fixture reputation feeds (both visible in dossier provenance).
Evidence tab → Server & DNS; Domain history (honest empty durable timeline for fixtures); Relationships (shared ASN = association only, never common control). Counts: 5 generated · 5 evaluated · 5 finding records · 5 unique domains.

## 4. AI Analyst & Assistant (90 s, saved outputs)
Switch organisation to **Demo Analyst Org A** (sidebar). Open its investigation (`96aedad4…`):
- AI Analyst: saved assessment restores instantly ("reopened without new inference" — genuine provider output from acceptance, execution=provider). Walk executive → observed facts → indicators → recommendations → limitations → citations.
- AI assistant: restored conversation with citations. (New-org AI is disabled by configuration — the panel says so honestly; Org A is the allowlisted demo org.)
Optional live refresh only if time permits (~30–70 s); otherwise stay on saved outputs and label them previously generated.

## 5. Report & PDF (45 s)
Report tab (Org A investigation) → open saved report → Download selected PDF (executive): brand title, WATCH classification for that fixture set, synthetic banner, evidence appendix with E-refs → original IDs. Offline copy: `hosted-live-report-executive.pdf`.

## 6. Monitoring, alerts, cases (45 s)
Back in DEMO-04 org → Monitoring: watchlist ACTIVE (auto-execution off), alert inbox shows the synthetic `SECURITY_DNS_CHANGE` alert (labelled synthetic in its explanation) → linked case title → Cases page shows `DEMO-04 hosted synthetic alert case` (OPEN). Assets: monitored entity listed; protected-domain registration honestly rejects reserved `.test` names.

## 7. Close (30 s)
Approved-scope monitoring only; evidence-labelled findings; analyst-controlled actions; AI advisory only. Honest limits: offline unlimited coverage 117/120, production budget-8 coverage 2/120 (held-out 0/40) — a known verification-budget constraint, not a detection-accuracy claim.

## Offline fallback
`docs/validation/demo-04-final/`: final PDF + page renders, hosted screenshots (landing, investigation, evidence, AI, alert inbox), this runbook. Present saved AI outputs as previously generated, never as live.

## Recovery
Cold start: wait ~1 min + hard-refresh. AI slow: saved outputs above. Wrong org: sidebar switcher. Provider down: saved outputs remain genuine.
