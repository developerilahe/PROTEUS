# Neon Migration Follow-Up Register

**Date:** 2026-11-24  
**Source:** `NEON_GATE_4A_DATA_MIGRATION_EXECUTION_REPORT.md`, `NEON_GATE_4B_CUTOVER_PREFLIGHT_REPORT.md`, `NEON_GATE_4B_CUTOVER_EXECUTION_REPORT.md`, `NEON_POST_CUTOVER_STABILIZATION_REPORT.md`  
**Status:** Open. No item below is closed by Neon migration closure. Do not silently close any limitation.

| ID | Title | Severity / priority | Status |
|---|---|---|---|
| C-001 | Writer isolation | PROCEDURAL / HIGH | OPEN |
| C-002 | Data comparison coverage | VERIFICATION LIMITATION / MEDIUM | OPEN |
| C-003 | Missing quota HTTP administration endpoint | PRODUCT / CP5 SCOPE / MEDIUM | OPEN - ACCEPTED LIMITATION (CP5.3 closure); LATER CHECKPOINT |
| C-004 | Quota update audit boundary | SECURITY / DESIGN LIMITATION / MEDIUM | OPEN - ACCEPTED DESIGN LIMITATION (CP5.3 closure) |
| C-005 | Helper PUBLIC EXECUTE permissions | SECURITY HARDENING / LOW | OPEN |
| C-006 | Sensitive backups in temporary storage | OPERATIONAL / SECURITY / HIGH | OPEN |
| C-007 | Local PostgreSQL retirement | OPERATIONAL / MEDIUM | OPEN |
| F-001 | Missing/invalid quota configuration response contract | MEDIUM | OPEN - ACCEPTED LIMITATION (CP5.3 closure) |
| F-002 | Retry idempotency / duplicate retry quota consumption | LOW (CP5.3 scope) / MEDIUM (CP5.4) | OPEN - CP5.4 DEPENDENCY (CP5.3 closure); RESOLVED VIA CP5.4 IMPLEMENTATION |

## L-001 — No HTTP-level test for 409 response body

- **Description:** The CP5.4 independent acceptance review retained a LOW-severity finding that the 409 conflict response body (HTTP layer) was not directly covered by an HTTP-level test; the behavior was verified at the ledger level.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Non-blocking.
- **Responsible future checkpoint:** CP5.6 (API hardening) / CP5.8 (final verification).
- **Required closure evidence:** HTTP-level 409 conflict body test (ledger-level test exists; HTTP mapping in `app.py` returns `exc.detail`).
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).
- **Closure criteria:** Owner-accepted; no further action required for CP5.4 acceptance.

## L-002 — Same-key-different-payload conservative contract

- **Description:** Same key reused with a different payload is treated as the same idempotency key identity; 409 conflict/no side effects while active/unresolved; no payload fingerprint stored.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Spec-compatible conservative clarification; no payload fingerprinting introduced.
- **Responsible future checkpoint:** Owner decision / CP5.6 API hardening (potential payload-fingerprint contract change).
- **Required closure evidence:** Confirmed by independent review; conservative contract accepted.
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).

## L-003 — G8 case 17 deterministic active boundary

- **Description:** G8 case 17 (expiry equality boundary) was tested via a deterministic active boundary (`expires_at = clock_timestamp() + 5 seconds`) rather than microtiming-exact equality; the SQL predicate `expires_at >= clock_timestamp()` is correct.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Non-blocking.
- **Responsible future checkpoint:** CP5.8 (final verification) if microtiming-exact equality testing is desired.
- **Required closure evidence:** SQL predicate verified; test deterministic by design.
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).

## L-004 — G8 case 19 cleanup race simulation

- **Description:** G8 case 19 cleanup/reservation race was exercised via a SQL DELETE simulating cleanup; the actual `cleanup_ai_idempotency_records` function predicate was audited for parity with the same T1–T6 allowlist.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Non-blocking.
- **Responsible future checkpoint:** CP5.4 cleanup integration / CP5.8 (final verification).
- **Required closure evidence:** Reservation wins or fail-closed; no unsafe state; predicate parity audited.
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).

## L-005 — Reservation fn-owner role inventory deviation

- **Description:** The CP5.4 reservation function `reserve_ai_idempotency_key` was added to the existing `proteus_cp5_idempotency_fn_owner` role; the spec role inventory listed only `cleanup_ai_idempotency_records` for that role. Grants are scoped and minimal.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Non-blocking.
- **Responsible future checkpoint:** CP5.6/CP5.8 (spec/role inventory reconciliation).
- **Required closure evidence:** Verified function owner, grants, RLS policies, EXECUTE scope; minimal scoping confirmed.
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).

## L-006 — Idempotency observability metrics

- **Description:** No dedicated idempotency outcome metrics were added; conflict/reuse outcomes are observable via logs.
- **Severity:** LOW.
- **Acceptance disposition:** **ACCEPTED AT CP5.4 CLOSURE** (owner-accepted, 2026-11-24). Non-blocking.
- **Responsible future checkpoint:** CP5.8 (observability integration).
- **Required closure evidence:** Log-based observability confirmed (`ai_idempotency_conflict`, etc.).
- **Current status:** OPEN - ACCEPTED (CP5.4 closure).

## C-001 — Writer isolation

- **Description:** Writer isolation was observed from the executing workstation during Gate 4B/post-cutover checks; it was not enforced through a distributed lock or cross-developer coordination mechanism.
- **Evidence:** Gate 4B preflight/execution/stabilization reports: zero active non-idle sessions observed; no FastAPI/uvicorn process observed; local 55432 had 0 external connections during smoke. Single-workstation observation only.
- **Severity / operational priority:** PROCEDURAL / HIGH.
- **Proposed owner / ownership role:** Dev lead / platform owner; all developers working against shared Neon dev.
- **Recommended action:** Establish and document team-wide development database usage rules: who may run app/writers against Neon, how to announce freeze windows, how to verify no active writers, and how to prevent conflicting local/Neon writes.
- **Current status:** OPEN.
- **Closure criteria:** Documented team rule/runbook approved by owner; evidence of communication/process (not just single-machine observation) for shared-dev operations.

## C-002 — Data comparison coverage

- **Description:** Source/destination synchronization was verified through counts and primary-key MD5 inventories. Full-row content hashing was not performed.
- **Evidence:** Gate 4A integrity comparisons (counts/IDs/FK/orphans, scan_findings ID md5); Gate 4B final sync used counts + per-table PK MD5 inventories; stabilization report records limitation.
- **Severity / operational priority:** VERIFICATION LIMITATION / MEDIUM.
- **Proposed owner / ownership role:** Migration owner / DB maintainer.
- **Recommended action:** Retain as a verification limitation; determine whether further comparison is justified (full-row hash or targeted column checksums) for the preserved backup/source, especially before any destructive local retirement.
- **Current status:** OPEN.
- **Closure criteria:** Owner-approved decision recorded: either (a) additional full-row/column comparison completed with evidence, or (b) limitation explicitly accepted with rationale and no further comparison required.

## C-003 — Missing quota HTTP administration endpoint

- **Description:** The current API surface does not expose the planned quota administration endpoint.
- **Evidence:** Gate 4A B-002 / Gate 4B carried condition / stabilization C-003; CP5.3 implementation report notes no admin endpoint or subscription workflow introduced; CP5.3 independent review confirms admin/usage/quota endpoints are CP5.6/§7.5/§11 scope, not CP5.3 acceptance gate.
- **Severity / operational priority:** PRODUCT / CP5 SCOPE / MEDIUM.
- **Owner acceptance:** Explicitly accepted by owner on 2026-11-24 as nonblocking CP5.3 limitation; not a CP5.3 acceptance blocker.
- **Proposed owner / ownership role:** CP5 backend/API product owner.
- **Recommended action:** Reconcile with the approved CP5 implementation scope and remaining roadmap (CP5.6/API hardening or later approved checkpoint). Do not implement during migration closure.
- **Current status:** OPEN - ACCEPTED LIMITATION (CP5.3 closure); LATER CHECKPOINT.
- **Closure criteria:** Approved CP5 checkpoint delivers quota admin HTTP endpoint with authz/RLS/audit/tests, or owner explicitly defers/removes from MVP scope with documented decision.

## C-004 — Quota update audit boundary

- **Description:** Certain owner/admin direct database quota updates remain permitted under the existing design and can bypass API-level audit recording. This is not a tenant-isolation defect.
- **Evidence:** Gate 4A B-003 / stabilization C-004; CP5.3/0006 design allows controlled owner/admin DB quota updates; no API audit trail for direct DB path; CP5.3 review confirms RLS still applies.
- **Severity / operational priority:** SECURITY / DESIGN LIMITATION / MEDIUM.
- **Owner acceptance:** Explicitly accepted by owner on 2026-11-24 as existing security-design limitation for CP5.3 closure.
- **Proposed owner / ownership role:** CP5 security/backend owner.
- **Recommended action:** Retain as a documented security/design limitation for later review. If admin HTTP endpoint is added, ensure audit trail; for direct DB path, document controlled procedure and compensating audit.
- **Current status:** OPEN - ACCEPTED DESIGN LIMITATION (CP5.3 closure).
- **Closure criteria:** Owner-approved control in place: audited admin API path and/or documented/technical control for direct DB quota updates, with evidence.

## C-005 — Helper PUBLIC EXECUTE permissions

- **Description:** Previously observed helper function PUBLIC EXECUTE permissions remain.
- **Evidence:** Gate 4A B-004 / Gate 4B carried / stabilization C-005; prior CP5/Neon reports noted helper PUBLIC EXECUTE.
- **Severity / operational priority:** SECURITY HARDENING / LOW.
- **Proposed owner / ownership role:** DB/security owner.
- **Recommended action:** Inventory the exact functions and assess whether revocation is required. Do not revoke privileges during this closure task.
- **Current status:** OPEN.
- **Closure criteria:** Function inventory documented; each PUBLIC EXECUTE either revoked with regression verification or explicitly accepted with rationale.

## C-006 — Sensitive backups in temporary storage

- **Description:** Gate 4A and Gate 4B dumps and the environment recovery backup remain outside the repository in temporary directories.
- **Evidence:** Gate 4A dump `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4a\proteus_cp1_test_gate4a_20261124-132651.dump` (SHA256 `4829B22E4F1648C80528B07AC599D0D762A91DDB7C2846EC969BFCF553EE6F46`); Gate 4B dump `C:\Users\hm\AppData\Local\Temp\opencode\neon-gate4b\proteus_cp1_test_gate4b_20261124-140124.dump` (SHA256 `4B192D8FF565477E4E1FDC77AE48C688A6A1DBB57D144022D08868AAE7045294`); env backup `C:\Users\hm\AppData\Local\Temp\opencode\gate4b_env_backup.env` (SHA256 `E87C062A917977B3CB94F682FE756C7B7ECE43ED120E4A7E2B1F88B80FC15040`).
- **Severity / operational priority:** OPERATIONAL / SECURITY / HIGH.
- **Proposed owner / ownership role:** Owner / platform security.
- **Recommended action:** Recommend durable, access-controlled storage and a retention policy. Do not move, delete, or expose the backups without separate authorization.
- **Current status:** OPEN.
- **Closure criteria:** Owner-authorized relocation to secure access-controlled storage with retention policy; checksums re-verified after move; temp copies removed only with explicit authorization.

## C-007 — Local PostgreSQL retirement

- **Description:** The old PostgreSQL 16 database remains preserved.
- **Evidence:** `proteus-cp1-postgres` 127.0.0.1:55432/proteus_cp1_test preserved through Gate 4A/4B/stabilization; no deletion/retirement performed.
- **Severity / operational priority:** OPERATIONAL / MEDIUM.
- **Proposed owner / ownership role:** Owner / dev lead.
- **Recommended action:** Establish future retirement criteria requiring explicit owner approval. Do not stop, delete, or retire the local database.
- **Current status:** OPEN.
- **Closure criteria:** Explicit owner approval recorded; pre-retirement backup/checksum verified in durable storage; local container/volume retired per approved procedure; no active dependency remains.


## F-001 — Missing/invalid quota configuration response contract

- **Description:** Quota configuration failure is fail-closed and prevents provider calls, but HTTP response is mapped to generic `503 AI accounting is unavailable` rather than an explicit `quota_configuration_missing` contract detail.
- **Evidence:** `persistence/ai_usage.py` raises `AccountingError("quota_configuration_missing")` for missing/over-cap precheck; DB function may return `quota_configuration_missing`; `app.py` maps `AccountingError` to 503 generic detail. CP5.3 independent review F-001.
- **Severity / operational priority:** MEDIUM.
- **Owner acceptance:** Explicitly accepted by owner on 2026-11-24 as nonblocking CP5.3 limitation.
- **Proposed owner / ownership role:** CP5 backend/API owner.
- **Recommended action:** Keep fail-closed behavior. In a future narrowly scoped authorized change, map known config-status accounting failures to an explicit owner-approved contract (or document permanent generic 503) without leaking internals.
- **Current status:** OPEN - ACCEPTED LIMITATION (CP5.3 closure).
- **Closure criteria:** Owner-approved contract mapping implemented/tested, or owner explicitly accepts permanent generic 503 with documented rationale.

## F-002 — Retry idempotency / duplicate retry quota consumption

- **Description:** Separate retries can consume quota independently because CP5.4 idempotency reservation/reuse is not implemented. This is a CP5.4 scope item, not a CP5.3 defect.
- **Evidence:** CP5.3 independent review F-002; `persistence/ai_usage.py` has no idempotency key reservation; spec §30 CP5.4 / §3.9.1 define required behavior.
- **Severity / operational priority:** LOW within CP5.3 scope; MEDIUM for CP5.4 readiness.
- **Owner acceptance:** Explicitly accepted by owner on 2026-11-24 for CP5.3 closure; carried forward as CP5.4 dependency.
- **Proposed owner / ownership role:** CP5.4 implementation owner.
- **Recommended action:** Implement CP5.4 per approved spec after separate owner authorization; do not mark resolved until behavior is implemented and verified.
- **Current status:** OPEN - CP5.4 DEPENDENCY (CP5.3 closure).
- **Closure criteria:** CP5.4 implemented and verified per spec/G8-G10; duplicate retries/duplicate concurrent requests behave per approved idempotency semantics with no unauthorized quota/provider side effects.
