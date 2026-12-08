# PROTEUS — Final Operational Roadmap

**Date:** 2026-12-08  
**Status:** PROPOSED — this document authorizes nothing. Each milestone requires explicit owner approval before execution.  
**Precondition:** [PROTEUS_MASTER_ROADMAP_CLOSURE_REPORT.md](PROTEUS_MASTER_ROADMAP_CLOSURE_REPORT.md) — ENGINEERING ROADMAP COMPLETE WITH LIMITATIONS.

## 1. Purpose and boundary

The original CP/DIE/PEEP engineering roadmap is closed with limitations. The remaining work is operational validation, empirical effectiveness, human evaluation and commercial discovery. This roadmap sequences that work into four milestones without reopening engineering scope or duplicating existing capability.

**Explicitly out of scope unless separately authorized:** new detection features, new AI capabilities/providers, scoring changes, new migrations, paid services, shared Neon/Railway access, production deployment, new empirical research on sealed datasets, and any claim that controlled validation equals live/real-world effectiveness.

## 2. Sequence overview

| Order | Milestone | Depends on | Primary outcome |
|---|---|---|---|
| 1 | FINAL-01 — Live Operational Verification | Owner approval, provider keys/quotas, $0 budget | Evidence of live AI/provider compatibility and known failure modes |
| 1 (parallel) | FINAL-02 — Deployment and Operational Readiness | Owner Go/No-Go, separate DB project, secrets, domain | A reproducible hosted demonstration environment |
| 2 | FINAL-03 — Human Evaluation and Customer Discovery | FINAL-02 (for realistic workflow), prepared PEEP-05F package | Practitioner feedback and commercial assumptions |
| 3 | FINAL-04 — Capstone Presentation | FINAL-01/02/03 evidence | Final demo, deck, business model, honest limitations |

FINAL-01 and FINAL-02 may run in parallel because they use different environments. FINAL-03 should not claim hosted-workflow findings before FINAL-02 exists, but interview-only work may start earlier. FINAL-04 is last because it must present measured evidence, not intentions.

## 3. FINAL-01 — Live Operational Verification

### Objective

Establish, with a bounded and auditable request budget, whether the post-hardening application works against current live AI and intelligence providers, and what the actual free-tier limitations are.

### Why now

PEEP-06 validated the application with a deterministic controlled provider and made **zero** live inference requests. Post-hardening live AI compatibility is recorded as PENDING. Controlled fixtures do not prove provider availability, authentication, model naming, rate limits or response-shape compatibility.

### Minimum scope

1. **AI compatibility smoke:** the owner-approved bounded four-attempt smoke against the designated free provider/model, covering investigation analysis, AI report creation and one assistant turn. Record request count, HTTP status, latency, error class and whether the response passed existing validation.
2. **Provider availability probes:** one bounded, read-only probe per enabled intelligence adapter (DNS, RDAP/WHOIS, TLS, IPinfo, WhoisJSON as applicable), respecting provider terms and free-tier caps.
3. **Demo-path check:** run the PEEP-06 demonstration runbook against the live-capable configuration and record which steps use live vs controlled data.
4. **Failure-mode ledger:** for every unavailable provider, record the explicit unavailable state shown to the user. No fallback may present unknown as safe.

### Prerequisites (owner)

- Written approval for the exact request budget and provider/model.
- Credentials available server-side only; no key in Git, logs or browser.
- Confirmation that spend remains `$0.00` (free tier or owner-funded, explicitly stated).
- A disposable environment; no shared Neon/production writes.

### Acceptance criteria

- A committed ledger with exact request counts, outcomes and spend.
- Every success is reproducible from the recorded configuration; every failure is classified.
- No unapproved provider is activated and no paid fallback is used.
- The demonstration runbook states, per step, whether live or controlled evidence is shown.

### Not authorized by this document

Live inference, provider activation, account creation, purchases, or any production traffic.

## 4. FINAL-02 — Deployment and Operational Readiness

### Objective

Stand up a reproducible hosted demonstration environment that preserves the security and tenancy properties validated locally, without claiming production scale.

### Why now

CP7 is READY WITH LIMITATIONS, CP8 is PREPARED and CP9.2I Gate B1 is PASS, but no staging infrastructure exists and Gate B has not been authorized. A local-only demo is fragile for a capstone presentation.

### Minimum scope

1. **Owner Go/No-Go:** resolve B-01–B-15 in `docs/operations/CP9_2I_GATE_B_OWNER_APPROVAL_PACKAGE.md`, including the named operator and change window.
2. **Separate database:** a dedicated project/branch, never the shared development database; restricted `proteus_app`, migration-owner role, migration head `0023_demo_pool_function_owner`.
3. **Secrets and configuration:** HTTPS origins, secure cookies, rate-limit secret, AI keys (only if FINAL-01 approves), domain-verification HMAC key, mailer policy. Values live in the platform secret store.
4. **Deploy:** one process/worker (the application is not multi-worker validated), health checks, static frontend, Chromium sandbox verification.
5. **Smoke suite:** registration/login, organization isolation, scan, evidence, AI (live or controlled as approved), report/PDF, export, monitoring, restart, and one foreign-tenant denial.
6. **Operational runbook:** startup, migration, backup/restore, rollback, key rotation, incident contacts and known limitations.

### Prerequisites (owner)

- Explicit Gate B authorization and infrastructure budget approval.
- Domain/DNS control if live ownership verification is in scope.
- Data-retention and AI data-handling decisions.
- Acceptance that this is a demonstration environment, not a production SLA.

### Acceptance criteria

- A reachable HTTPS staging URL with health endpoints green.
- Migration/RLS verification and restore/rollback rehearsal recorded.
- The PEEP-06 runbook executes end-to-end in the hosted environment.
- No secret is exposed; cross-tenant denial and CSRF/auth checks pass.
- A written limitations page accompanies the environment.

### Not authorized by this document

Any deployment, cloud resource, DNS change, shared-database migration or production traffic.

## 5. FINAL-03 — Human Evaluation and Customer Discovery

### Objective

Measure whether practitioners find the workflow useful and what they would actually adopt, using the already-prepared PEEP-05F package rather than inventing a new study.

### Why now

PEEP-05F prepared a frozen 12-case corpus, 54/54 resolving citations, a browser replay and an analysis script, but had **zero** human participants. Human operational effectiveness remains PENDING.

### Minimum scope

1. Recruit approximately **5–10** relevant cybersecurity practitioners (SOC analyst, brand protection, threat intelligence or incident response).
2. Run the prepared evaluation package: task completion, time-to-decision, report-preparation effort, citation trust, confusion points and adoption intent.
3. Conduct short semi-structured interviews covering current pain, alternatives, buying triggers and objections.
4. Record consent and anonymize participants; do not collect customer data or live threat data.
5. Analyze with the prepared script; report negatives and abstentions, not only successes.

### Prerequisites (owner)

- Participant access and any required consent/ethics approval.
- Agreement on what may be recorded and retained.
- No live customer data; synthetic/controlled cases only unless separately authorized.

### Acceptance criteria

- Completed sessions with a documented denominator (invited, participated, excluded).
- Predeclared metrics reported with uncertainty; no fabricated productivity claim.
- A findings memo separating observed feedback, interpretation and commercial assumptions.
- A decision on whether CP13-style bulk triage/FP suppression is worth implementing.

### Not authorized by this document

Participant contact, recording, incentives or publication.

## 6. FINAL-04 — Capstone Presentation

### Objective

Deliver a defensible final demonstration and business narrative that accurately separates implemented capability, controlled validation, empirical effectiveness and commercial readiness.

### Minimum scope

1. **Live/controlled demo:** use the FINAL-02 environment and PEEP-06 runbook; state per step whether evidence is live or controlled.
2. **Pitch deck:** problem, user, workflow, architecture, differentiation, evidence, limitations, roadmap.
3. **Business model:** pricing hypothesis, unit-cost assumptions, provider/licensing dependencies, go-to-market and risks.
4. **Competitive positioning:** compare against brand-protection, phishing-takedown and SOC tooling without overstating SIEM/SOAR integration.
5. **Evidence pack:** PEEP-06 report, closure matrix, remaining-requirements register, demo PDFs/screenshots and CI result.
6. **Honest limitations slide:** no independent real-world precision/recall; AI quality provisional; human study results as measured; no commercial readiness claim.

### Prerequisites

- FINAL-01/02 evidence available.
- FINAL-03 findings available, or an explicit statement that human results are pending.
- Owner review of every external claim.

### Acceptance criteria

- A rehearsed end-to-end demo with an offline contingency.
- Every quantitative claim traceable to a committed artifact.
- Limitations disclosed without euphemism.
- No slide claims production readiness, enterprise certification or measured detection accuracy that the evidence does not support.

### Not authorized by this document

External publication, investor/customer distribution or public deployment.

## 7. Decision gates

| Gate | Question | If NO |
|---|---|---|
| G-F1 | Did the live smoke stay within the approved budget and produce interpretable results? | Record the limitation; demo controlled only; do not retry without approval |
| G-F2 | Did Gate B security/migration/restore checks pass? | Do not expose the environment; fix the specific blocker |
| G-F3 | Did at least 5 practitioners complete the protocol? | Report human effectiveness as PENDING; do not extrapolate |
| G-F4 | Is every claim traceable to evidence? | Remove or qualify the claim before presenting |

## 8. What must not change

- Do not reopen sealed PEEP-03/04 datasets or rerun model evaluation to chase a better number.
- Do not convert controlled fixtures into live claims.
- Do not mark G3-B/G3-C/G4 passed without licensed sources and independent labels.
- Do not promote DIE-06 production discovery without the defined gates.
- Do not rewrite historical reports or hide failed evaluations.
- Do not add features to make the demo look more complete.

## 9. Recommended immediate next checkpoint

**FINAL-01 — Live Operational Verification**, limited to the owner-approved four-attempt AI smoke plus read-only provider availability probes. It is the smallest step that reduces the largest remaining uncertainty (whether the hardened AI path works live) without infrastructure or commercial commitments.

FINAL-02 can be prepared in parallel (owner approvals, secret inventory, migration rehearsal plan) but must not deploy until authorized.
