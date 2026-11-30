# DIE-14 — Analyst Investigation Lifecycle and Case Management

**Decision:** implemented with controlled validation; no gate pass, promotion, external response or deployment. Baseline `73c46d484d043255800e1cf73fc411655a8ed134`.

The case workspace stores references to existing PROTEUS intelligence and never creates a parallel investigation engine, ticketing system, scoring policy or autonomous response capability. All provider interactions are deterministic local fixtures; no live external AI or provider request was made.

## 1. Remediation of accumulated integration gaps

### Five Mode B failures

| Test | Before | Root cause | Correction | After |
|---|---|---|---|---|
| `test_die07c_browser_e2e` | strict-mode `.ai-result-card` collision; later missing "Collected Intelligence (by source)" block | Harness defect: a bare class selector became ambiguous after DIE-13 added cards; the React panel no longer rendered the collected-intelligence card | Test locators scoped by heading; collected-intelligence card restored in the UI with Source provenance / IP infrastructure / Registration from persisted observations; `--bypass-lock` | PASS (artifact 16/16) |
| `test_die08_browser_e2e` | `reference_attribution_visible` and `refresh_preserves_persisted_visual_evidence` gaps | Harness defect: fixture registered `ReferenceProfile(tenant_id='die08-e2e-tenant')` while the app selects references by the real authenticated organization id | Fixture discovers the real personal org through login/organizations and registers the profile for that tenant; `app.state` seams restored via MonkeyPatch | PASS (artifact 13/13) |
| `test_shutdown_leaves_no_orphan_browser_processes` | full-suite-only orphan process failures | Harness attribution defect: snapshot included browser descendants owned by earlier fixtures | Snapshot pre-existing PIDs before `start()`; assert liveness only for newly launched descendants | PASS |
| `test_visual_config_flags_default_off_and_are_explicit` | flags read enabled only in full-suite order | DIE-08 fixture permanently assigned `app.state.visual_config` / `reference_registry` | MonkeyPatch teardown restores defaults; defaults still asserted false | PASS |
| `test_finding_dto_conversion_attaches_evidence_without_synthetic_values` | behavioral reason drifted to `not_collected` only in full-suite order | Same leaked enabled `VisualConfig` enabled behavioral analysis without inspection | Same teardown correction; no assertion changed | PASS |

Ordered five-node verification: **5 passed in 41.38 s**. The reconciliation artifact records the full Mode B result (2,578 passed / 45 skipped / 12 failed / 10 errors) with the remaining failures outside the owned scope (artifact/hash drift, concurrent migration/env errors, concurrent browser E2E) recorded as real blockers; **unexplained failures in owned scope: 0**.

CI passed while Mode B failed because CI runs a fresh Mode A checkout with no database env and no browser runtime; those paths are skipped there. No test was deleted, weakened or skipped, and no historical artifact was rewritten. Evidence: `die14_modeb_reconciliation.json`.

### Relationship and scheduler closure

`die14_closure.json` status `COMPLETE`: provenance 12/12; all 8 DIE-11 relationship assertions PASS, including related-entity display (11 graph nodes, 4 entity items, cluster versions), historical cluster update and stable identity version, using genuinely collected controlled observations (2 scans, 15 edges, 30 evidence rows, no synthetic promotion). Monitoring 10/10 PASS, including the previously unavailable `investigation_execution`: the real internal scheduler claimed a durable job, reserved quota, executed the investigation engine, persisted evidence and alerts, with fencing and idempotency across investigation, evidence, accounting and alert commits. No public scheduler-execution endpoint.

### DIE-13 browser closure

The two unavailable DIE-13 assertions were `relationship_explanation` (no populated backend readback) and `report_draft_ui` (no report control). The relationship store/API fix above plus the UI readback renderer close the first; an explicit always-available, editable, LOCAL-ONLY report draft closes the second. DIE-14 browser E2E reports 21 checks PASS, 0 FAIL, 0 UNAVAILABLE.

## 2. Case management and lifecycle

A new additive migration `0016_analyst_cases` (down revision `0015_monitoring`) creates five tenant-scoped tables with FORCE RLS, tenant-aware composite foreign keys, restricted grants, indexes and a non-definer version/identity guard trigger. Upgrade → downgrade → re-upgrade verified on verified disposable PostgreSQL; final head `0016_analyst_cases`.

Cases carry stable id/organization, title, description, creator, assignee, status, priority, disposition, justification, version and timestamps, with links to investigations, alerts, findings, entities and evidence. Roles owner/admin/member/viewer have explicit action grants; membership is re-read on every call, so revocation immediately denies access and assigned-user actions. Workflow status, priority, security disposition, alert acknowledgement, condition resolution and authoritative assessment remain strictly separate. Transitions OPEN → TRIAGING → INVESTIGATING → AWAITING_EVIDENCE → RESOLVED → CLOSED allow justified alternatives, escalation and reopening. Stronger dispositions require justification and available evidence IDs. No authoritative assessment is ever written by case activity.

Evidence links store references only; permissions, retention and availability are rechecked on retrieval, and expired/deleted evidence becomes explicitly unavailable with a reason. Comments and tasks are bounded. Append-oriented activity history records actor, timestamp, old→new state, assignment, linkage, decisions, reopening and resolution reasons; the application role has no DELETE on history and cannot write sensitive comment text to logs.

## 3. Case-specific AI, concurrency and audit

`core/ai_context.py` accepts an authorized `case_id`; comments and notes are tagged untrusted, never in the citation pool. Five operations (`case_summary`, `case_progress`, `case_missing_information`, `case_tasks`, `case_report_draft`) reuse the DIE-13 contract, validation, forbidden-claim guards, prompt-injection protections and CP5 accounting. Recommendations are advisory; no AI output mutates case state, assignments, tasks, evidence links, alert resolution or assessments. Report drafts are editable, `submitted=false`, `distributed=false`.

Idempotent alert-to-case creation and optimistic `WHERE version = :expected` updates prevent duplicate concurrent cases and stale overwrites. `tests/test_die14_cases.py`: 9 passed including migration, RLS/cross-tenant denial, roles/revocation, lifecycle, disposition evidence, idempotency/concurrency, expiry and activity integrity.

## 4. Validation

Controlled evaluation (`die14_controlled_evaluation.json`, frozen `SYNTHETIC_CONTROLLED`): schema 16/16, citations 9/9, mechanical consistency 3/3, unsupported rejection 6/6, permission leakage 0/3, accounting 16/16, frozen invariants 16/16, abstention 8/21, injection containment 5/5, concurrency 1/1, validation matrix 14/14, case seam coverage 9/9. Deterministic fixtures prove application behavior only.

Performance (`die14_performance.json`): 16 cases, context 800–1,901 chars (mean 1,282), 200–476 estimated tokens (mean 321), processing mean 0.706 ms, total wall 359.246 ms, 0 context-budget violations.

Real browser E2E (FastAPI + Vite/React + Playwright Chromium + db_safety-verified disposable PostgreSQL + controlled fixtures): **12/12 workflow steps PASS**, 21 checks PASS, 0 FAIL, 0 UNAVAILABLE — case creation, duplicate rejection, assignment, genuine evidence link plus prohibited-link rejection, comments/tasks, justified disposition, escalate/resolve/close/reopen, activity history, restart recovery, foreign-tenant denial, stale-update rejection, AI summary with citations, zero JS errors and zero successful external/live-AI requests.

Backend Mode A and Mode B, mandatory DB tests, frontend tests (149 passed / 0 failed / 2 skipped), TypeScript, lint and build results are recorded by the parent in the final owner response with the final SHA and CI.

## 5. Boundaries and DIE-15 handoff

No live provider, new provider, Neon, external notification, takedown, SOC delivery, billing, new scoring weight, unified promotion or deployment. No real-world analyst productivity claim. DIE-15 handoff: case reports, alert notifications, delivery accounting, SOC integrations and evidence restrictions. Final local/remote SHA and CI are recorded by the parent.
