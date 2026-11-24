# CP5 Final Design Clarification Report

**Date:** 2026-11-23
**Mode:** DESIGN AND DOCUMENTATION ONLY — no implementation, no SQL execution, no database changes.
**Final classification:** **A — READY FOR OWNER APPROVAL** (owner approval still required; this task does not authorize implementation).

## 1. Baseline repository evidence (verified, not assumed)

| Fact | Evidence |
|---|---|
| Branch `main`, HEAD `bc245cd06d1a372671845616279dc95bcb2e400f`; initial `git status`: only untracked CP5 docs | `git branch/rev-parse/status` |
| Migration head `0005_persistent_intelligence`; chain 0001→0005 | `migrations/versions/*.py` revision lines |
| Roles created by container `POSTGRES_USER` (superuser); `proteus_owner` has LOGIN only — **no CREATEROLE**; `proteus_app` gets default DML on new tables; CREATE on `public` owner-only | `deploy/dev/init/01_roles.sh:16–30` |
| `organization_memberships`: RLS **ENABLEd, not FORCEd**; `memberships_select` = `user_id=current_user_id() OR (organization_id=current_organization_id() AND is_active_organization_member(...))`; helper is SECURITY DEFINER owned by migration owner with pinned `search_path=pg_catalog, public` | `0004_tenancy.py:262–296, 365–376` |
| CP4 precedent: some tables ENABLE-not-FORCE so owner definers bypass; CP5 chose FORCE-everywhere + separate owners | `0005_persistent_intelligence.py:362–367, 570–641` |
| Transaction-local context via `set_config(..., true)` | `tenancy/db_context.py:16–29` |
| Engine: connect timeout only; **no statement_timeout**; session context rolls back on exception | `db/engine.py:47–100` |
| Env-only DB config; separate app/migration URLs | `db/config.py` |
| CP5 docs read in full before editing (architecture, spec, readiness report, ledger) | this session |

## 2. Seven-issue resolution table

| # | Issue | Original ambiguity | Final decision | Sections changed | PostgreSQL reasoning |
|---|---|---|---|---|---|
| 1 | Operator recovery under FORCE RLS | Spec said recovery runs "with `proteus_owner` tooling", but FORCE RLS applies to the table owner too and no owner policy permits terminal UPDATE — recovery was impossible as written | New audited definer `recover_ai_usage_event` owned by NOLOGIN `proteus_cp5_recovery_fn_owner`; EXECUTE only to new `proteus_operator` LOGIN role (not app, not maint, not PUBLIC); RLS UPDATE policy USING states 4/6, WITH CHECK finalized succeeded/failed only; function SQL enforces identity, durable attempt evidence, approved transitions, and writes `ai_usage_recovery_audit` (operator, timestamp, reason, evidence ref, before/after) in the same tx; no BYPASSRLS anywhere | Spec §28.1, §28.4, §5.3.3, §10.1.0, §10.3, §13; arch §4, §8, checklist | FORCE RLS binds owners; a NOLOGIN definer owner with an explicit narrow policy is the only way to permit controlled terminal writes without BYPASSRLS; policy shape alone blocks arbitrary terminal modification |
| 2 | Quota function membership visibility | Unclear whether `proteus_cp5_quota_fn_owner` could read memberships under RLS | Verified: memberships is ENABLE-not-FORCE and the existing permissive `memberships_select` already exposes the current user's rows when tx-local context is set (definer inherits caller settings). **No new policy needed**; grant `SELECT(organization_id,user_id,role,status)` to the fn owner; active-status/role/org-match checks are function-SQL; rejection table + tests specified | Spec §7.3 (new block), §10.3 privileges, G5/G21 | RLS applies to non-owner roles regardless of FORCE; permissive policies union; definer runs with caller's transaction-local GUCs |
| 3 | Idempotency insertion order vs FK | Reservation precedes event insert; unclear if an FK would fail | Verified §3.9 defines **no FK** on `request_id`/`previous_request_id`. Decision documented: keep no-FK (immediate FK would fail both insert and reuse paths; deferred FK adds commit-time failure mode without safety benefit — atomicity + N5 missing-event quarantine already cover it). Only attempts composite FK and tenant FKs exist. Lock order, atomicity, retries, COMMIT-only success unchanged | Spec §3.9 (new decision block), §27.1 note, G8 | FK checks are immediate by default; DEFERRABLE INITIALLY DEFERRED would defer to COMMIT but is unnecessary given same-tx atomicity |
| 4 | Role provisioning / migration privileges | Assumed `proteus_owner` could create roles/transfer ownership | Verified: no CREATEROLE; ownership ≠ CREATEROLE; ownership transfer requires membership in target role. Two-phase strategy: privileged bootstrap (POSTGRES_USER/superuser or CREATEROLE admin) creates `proteus_maint`, `proteus_operator`, five NOLOGIN owners and grants owner-role memberships to `proteus_owner`; Alembic 0006 (as `proteus_owner`) creates objects and transfers function ownership via those memberships; identity-per-operation table; upgrade-from-0005 path; bootstrap is a deployment artifact, not Alembic | Spec §13.1 (new), §13 step 2, §30 CP5.1, G1/G4; arch §8, §10, checklist | CREATE ROLE requires CREATEROLE/superuser; ALTER ... OWNER TO requires membership in the new owning role |
| 5 | RLS policies vs definer predicates | Policies described as enforcing function parameters/staleness/T1–T6 — impossible for RLS | New §10.1.5 enforcement-layer table assigns every guarantee to RLS (exact expressions) or function SQL; corrected reconcile policy (org + pending/admitted USING, terminal-target WITH CHECK; staleness = function SQL) and cleanup policies (org scope only; T1–T6/expiry = function SQL, single-source per §3.9.1); attempts/events/counters/recovery policies given precise logic | Spec §10.1.5 (new), §10.1.1, §10.1.2, §10.1.4, G22 | RLS predicates see columns/GUCs/subqueries, never function locals; permissive-policy union; NOLOGIN owners prevent direct SQL |
| 6 | Emergency rate-limiter fallback consistency | §8.4 "no fallback" vs CP5.5 rollback "emergency flag" | Normal mode: never automatic fallback, fail closed. Emergency local mode defined as separate owner-authorized mode: flag `PROTEUS_RATE_LIMIT_EMERGENCY_LOCAL` + restart, loud startup log + persistent gauge + ops change record, communicated per-instance multiplication downgrade, disable by unset+restart, restoration verified by shared-counter check; affects rate-limit layer only | Spec §8.4, §17 item 8, §30 CP5.5, §26 rule 6, G13/G24; arch §7, checklist | No PG semantics involved; operational policy made non-contradictory |
| 7 | HMAC secret validation | "Startup verifies >= 32 bytes entropy" — entropy is not measurable | Startup validates decoded **byte length** >= 32 and rejects placeholders; randomness guaranteed by generation procedure (`openssl rand -hex 32` / `secrets.token_hex(32)`); env/secret-manager storage; rotation procedure restated | Spec §8.2, §26 rule 5, G26 | Programs can check length, not entropy; CSPRNG generation is the guarantee |

## 3. Additional consistency findings and fixes

- **Idempotency key format** now defined (8–128 printable ASCII, UUIDv4 recommended, hash-only storage, 400 on invalid) — Spec §3.9, arch §6, G19.
- **AI creation roles** explicit: owner/admin/member allowed, viewer 403 — Spec §11.3, arch §9, G18 (matches `db/models.py` role enum).
- **Downgrade data loss** explicitly enumerated (all CP5 data classes; backup required) — Spec §13 rollback, arch §10.
- **Recovery audit table** added to policy matrix and migration/roadmap — Spec §10.1.0, §13, §30.
- **Role counts/names** synchronized (five NOLOGIN owners + maint + operator) across arch/spec; no `proteus_owner tooling` recovery references remain; no "entropy" validation claims remain (verified by grep).
- **Config contract completeness**: §26 now covers emergency flag, hard-cap defaults, secret length; all §15 variables accounted for.
- Lock order, admission rollback invariant, multi-tier rollback, window guards, attempt evidence/state transitions, recovery-vs-reconciliation distinction: re-checked, consistent.
- All 26 gates remain testable; amended in place (G1,G3,G4,G5,G8,G13,G16,G18,G19,G21,G22,G24,G26) — no gate removed.

## 4. Exact files modified

| File | Change | SHA-256 (after) |
|---|---|---|
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` | Clarification updates (revision row, §4, §6, §7, §8, §9, §10, checklist) | `d12e3a1a489d8723bedf7809e7597649a83b04fb9b98c5c7c4abba37d46b249d` |
| `docs/architecture/CP5_IMPLEMENTATION_SPEC.md` | Issue 1–7 resolutions + consistency fixes (§3.9, §5.3.3, §7.3, §8.2, §8.4, §10.1.x, §10.3, §11.3, §13/13.1, §17, §26–§28, §30, §31) | `ff0df6bea3e756dc5809650a12a9771737607ec8d2d806a480f51464d2d11c57` |
| `docs/validation/CP5_FINAL_IMPLEMENTATION_READINESS_REPORT.md` | Updated to reflect clarification pass (hashes, risks, status) | see ledger |
| `docs/validation/CP5_FINAL_CHANGE_LEDGER.md` | Clarification entries appended | see ledger |
| `docs/validation/CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md` | Created (this report) | — |

Historical Rev3–Rev8 reports/ledger preserved untouched.

## 5. Remaining risks

1. **Execution-dependent guarantees:** all PG16 RLS/locking/concurrency/privilege behavior is statically reasoned; gates G1–G26 must be executed during implementation. No tests were run in this task.
2. **Bootstrap dependency:** deployment must provide a privileged identity (superuser/CREATEROLE) for one-time provisioning; defined in §13.1, owner must approve the operational approach.
3. **Emergency mode** is a deliberate, audited security downgrade available only by explicit owner/ops action; policy approval required.
4. **Recovery cross-org scope:** the recovery owner's policy is state-restricted but not org-restricted (support use case); narrowness relies on NOLOGIN ownership + single-event function scope + audit. Owner accepts this model at approval.

## 6. Outstanding owner decisions

Role/bootstrap provisioning approval; operator-recovery model and audit retention; emergency-mode policy; breaking AI auth change; quota defaults; timeout retune (12 s); idempotency key optionality/TTL; fixed-window + multi-tier trade-offs; derived-only MVP accounting. (Checklist in architecture doc.)

## 7. Final readiness recommendation

**A — READY FOR OWNER APPROVAL.** All seven issues have explicit, repository-verified resolutions; no contradictory security/transaction requirements remain in the updated sections; architecture and spec agree; gates are testable. Remaining items are owner approval decisions and future implementation gates, not design ambiguities. **Do not begin CP5.1; wait for explicit owner approval.**

## 8. Confirmations

No application code, migrations, frontend, configuration, dependencies, or infrastructure changed. No SQL executed against any database; no roles/privileges/tables/policies altered. No destructive Git operations; pre-existing working tree preserved (only CP5 documentation files added/modified). No tests executed or claimed passed.