# CP5 Final Closure — Concise Change Ledger

**Date:** 2026-11-23 · **Status:** DESIGN ONLY — PENDING OWNER APPROVAL · **Decision:** READY FOR OWNER APPROVAL (owner sign-off still required)

## Hashes

| Artifact | Before | After |
|---|---|---|
| `docs/architecture/CP5_AI_USAGE_QUOTAS_RATE_LIMITING_DESIGN.md` | `6b431cd5a0922eb299f6ac3a1ea20097c75c210df2af8c76b1694f89cb92acb9` (Rev8, 1730 lines) | `c0f8d6b4ef483fbdc17bc627cd83cd4761d8ab87712fdf1435c57ff614c449d1` (architecture, 122 lines) |
| `docs/architecture/CP5_IMPLEMENTATION_SPEC.md` | (new) | `602050345c48e2846c020b38bc77d8261650299a8b4111be67cbd83528fb09fa` (1817 lines) |

## Structural changes

1. Design doc rewritten as a 12-section architecture document; detailed contracts moved **verbatim** into `CP5_IMPLEMENTATION_SPEC.md` (sections 3–18 keep original numbers; historical cross-references remain valid). Review history stays in `docs/validation/`.
2. New spec sections: §8.6 (multi-tier atomicity + rate-limit definers), §26 (configuration contract), §27 (transaction boundaries, lock order, bounded retries), §28 (terminal immutability, durable evidence, recovery), §29 (observability), §30 (roadmap CP5.1–CP5.8), §31 (gates G1–G26).

## Design decisions changed/added (with evidence)

| Change | Evidence |
|---|---|
| Roles corrected to deployed `proteus_owner`/`proteus_app`; trusted schema = controlled `public` (no new schema); all definer `search_path=pg_catalog, public` | `deploy/dev/init/01_roles.sh` |
| Maintenance identity decided: `proteus_maint` LOGIN role only; Option 2 app-role fallback rejected; tenant vs maintenance function categories | Spec §10.3 |
| Rate-limit counters: app direct DML revoked; `consume_rate_limit` + `cleanup_rate_limit_counters` definers; multi-tier one-tx with full rollback on rejection | Spec §8.6, §3.7, §10.2 |
| Migration 0006: explicit REVOKEs of CP1 default-privilege DML; idempotent quota backfill; role creation | `01_roles.sh:27–30`; Spec §13 |
| Attempt UPDATE contradiction fixed: request-owner `started`→terminal lifecycle UPDATE allowed; DELETE denied | Spec §10.1.0, §10.1.2 |
| Terminal usage events DB-enforced immutable for runtime roles; 4→3 recovery and 6→3/5 reclassification = operator-reviewed `proteus_owner` procedures; durable evidence = committed terminal attempt row | Spec §28, §5.3.3 |
| Bounded ≤3 fresh-transaction retries on `40001`/`40P01`; reservation success only after COMMIT; global lock order documented (no cycle) | Spec §27 |
| Single startup-validated configuration contract; derived 26 s deadline < 28 s frontend abort; legacy timeout var rejected | Spec §26; frontend components verified |
| Observability: low-cardinality metrics vs access-controlled logs; denial-HTTP / denial-persisted / persistence-failure series | Spec §29 |
| Maintenance `statement_timeout`/`idle_in_transaction_session_timeout` required (none configured today) | `db/engine.py`; Spec §15, G25 |

## Confirmations

- Only the four documentation files listed in the readiness report changed/created. Zero tracked files modified; no code/migration/frontend/config/infra changes; no SQL executed; no Git destructive operations; pre-existing working tree preserved.
- No tests executed or claimed passed. All gates are future implementation requirements.

---

## Final clarification pass (2026-11-23) — appended entries

**Updated hashes:** architecture `d12e3a1a489d8723bedf7809e7597649a83b04fb9b98c5c7c4abba37d46b249d`; spec `ff0df6bea3e756dc5809650a12a9771737607ec8d2d806a480f51464d2d11c57`. New report: `docs/validation/CP5_FINAL_DESIGN_CLARIFICATION_REPORT.md`. Readiness report §3/§10 updated.

| Change | Sections |
|---|---|
| Issue 1: operator-recovery definer `recover_ai_usage_event` + `proteus_operator` + `proteus_cp5_recovery_fn_owner` + `ai_usage_recovery_audit`; FORCE-RLS-compatible narrow policy; removed impossible "proteus_owner tooling" recovery wording | Spec §28.1, §28.4, §5.3.3, §10.1.0, §10.3, §13; arch §4, §8, checklist |
| Issue 2: membership visibility verified (0004 ENABLE-not-FORCE + existing permissive policy); column SELECT grant; rejection table + tests | Spec §7.3, §10.3, G5/G21 |
| Issue 3: `request_id` intentionally no FK; ordering safe; deferred-FK alternative rejected with rationale | Spec §3.9, §27.1, G8 |
| Issue 4: bootstrap provisioning (CREATEROLE identity) separated from Alembic; ownership-transfer memberships; identity-per-operation table; upgrade path | Spec §13.1, §13, §30 CP5.1, G1/G4; arch §8, §10 |
| Issue 5: enforcement-layer table; corrected reconcile/cleanup policy descriptions (no parameter-dependent RLS claims) | Spec §10.1.5, §10.1.1, §10.1.2, §10.1.4, G22 |
| Issue 6: emergency local mode defined (flag+restart+gauge+audit+restore); normal mode never falls back | Spec §8.4, §17.8, §30 CP5.5, §26, G13/G24; arch §7 |
| Issue 7: HMAC byte-length validation vs CSPRNG generation; rotation/storage | Spec §8.2, §26, G26 |
| Consistency: key format (8–128 ASCII, UUIDv4, hash-only, 400); AI creation roles (viewer 403); downgrade data loss enumerated; recovery audit in matrix/migration/roadmap; role counts synchronized; gates amended in place (26 retained) | Spec §3.9, §11.3, §13, §10.1.0, §31; arch §6, §9, §10 |

Confirmations unchanged: documentation-only; no SQL/DB/code/migration/frontend/infra changes; no destructive Git operations; working tree preserved; no tests executed. Classification: **A — READY FOR OWNER APPROVAL**.