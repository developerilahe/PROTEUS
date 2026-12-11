# PIC-09 — Remaining Blockers and Roadmap Classification

For each limitation: root cause · external prerequisite · implementation
work (if any) · evidence needed · blocks capstone? · blocks pilot? ·
blocks commercial effectiveness claim?

1. **No independent brand-mapped legitimate population** — root: source
   datasets lack benign brand context (verified PIC-03/09). Prereq:
   licensed dataset with brand-mapped negatives. Work: adapter/manifest
   only. Evidence: frozen independent evaluation. Blocks capstone: **No**
   (capstone is engineering-complete) · pilot: **Yes for effectiveness
   claims** · commercial claim: **Yes**.
2. **Live provider readiness not established** — root: offline-only policy
   + $0. Prereq: owner authorization + attribution/GDPR decisions (PIC-04
   prerequisites). Work: bounded live contract check. Evidence: fresh
   live-validated contract run. Blocks capstone: No · pilot: **Yes** ·
   commercial: **Yes** (for provider-backed features).
3. **Phish360/visual licensing** — root: no license on official page.
   Prereq: publisher terms. Work: acquisition + visual population.
   Evidence: independent visual evaluation. Blocks capstone: No ·
   pilot: Yes (visual claims) · commercial: Yes (visual claims).
4. **Independent brand attribution not in production** — root: PEEP FV1
   was research code. Prereq: (3) + owner decision to promote. Work:
   attribution integration behind evidence gates. Evidence: frozen
   independent attribution eval (no label leakage). Blocks capstone: No ·
   pilot: Yes (attribution claims) · commercial: Yes.
5. **Operational monitoring disabled** — root: policy/safety. Prereq:
   hosted environment + quotas + owner enablement. Work: ops runbook +
   capacity validation. Evidence: bounded pilot telemetry. Blocks
   capstone: No · pilot: **Yes** · commercial: Yes.
6. **Human evaluation not performed** — root: no reviewers engaged.
   Prereq: 5–10 authorized reviewers. Work: none (package ready PIC-09).
   Evidence: rubric-scored reviews. Blocks capstone: No ·
   pilot: recommended · commercial: recommended.
7. **Hosted historical fixture ingestion** (PIC-05 residual) — separate
   release task; blocks demo-history claims only.
8. **Pre-existing `test_frontend_dossier` stale contract** (`static/app.js`
   retired in 8c5cc30c) — test maintenance; blocks nothing.
9. **`test_ai_rate_limit` failures fixed in PIC-09** (stale doubles) — closed.
10. **Equal-timestamp temporal conflicts / missing-timestamp ordering** in
    temporal engine comparisons — follow-up correctness work; PIC-09
    covers AI-context ordering edges.
