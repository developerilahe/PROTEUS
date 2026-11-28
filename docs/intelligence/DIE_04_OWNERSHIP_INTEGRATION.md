# DIE-04 — Ownership Integration

**Status:** documentation only; no database, Neon, DNS TXT or live scan was performed by this document. Line numbers below are working-tree reads at the original verification time (HEAD `8e4d1b0e` plus concurrent edits); the **PENDING** markers in the body are historical-at-authoring. **Status reconciliation (DIE-05A closure):** at committed HEAD `e32f720c019bdd5eac931f70b4b96ea9b166913d` the helper is imported and called by the scan funnel (`app.py:36,643,781`) and B7 was re-run (PASS 6/6 original, 13/13 expanded) in `docs/intelligence/benchmarks/artifacts/die04_benchmark_results.json`. Only the owner-signed inventory and safety review remain **PENDING owner supply**; the "Final integration status (DIE-04)" section below is authoritative.

## 1. Relationship semantics

`OrganizationDomain` (`db/models.py:966-1015`) stores one normalized ASCII name per tenant (`UniqueConstraint(organization_id, normalized_domain)`, `:1009-1011`) with `scope ∈ {apex, subdomain}` (`:979-981,1002-1003`) and `verification_status ∈ {VERIFIED_OWNED, VERIFIED_AUTHORIZED, VERIFIED_NOT_OWNED, UNKNOWN, CONFLICTED}` (`:982-984,1004-1008`). `normalize_domain()` returns `(ascii_name, "apex"|"subdomain")` and preserves reason codes (`domain_ownership/service.py:102-135`). DNS TXT control yields `VERIFIED_OWNED` (`service.py:342-358`); `VERIFIED_AUTHORIZED` is an independently recorded authorization relationship, not a lexical guess.

Ownership is a **relationship**, not a benignness verdict and not legal ownership: DNS control is not ownership (`docs/security/CP9_2H_DOMAIN_OWNERSHIP_SECURITY_CLOSURE.md:37`); identity is not authorization (`DIE_03_CANONICAL_ENTITY_IDENTITY.md:102`). The helper (committed at `e32f720c`) states the same rule: verified ownership "is an *adjustment to one accusation class*, not an allowlist" (`domain_ownership/integration.py:18-19`).

## 2. Authorization boundaries and exact scope

- All ownership tables are `ENABLE + FORCE ROW LEVEL SECURITY` with tenant policies keyed by `public.current_organization_id()` (`migrations/versions/0011_domain_ownership.py:162-186`). `proteus_app` has no `DELETE` on domains/challenges and no `UPDATE/DELETE` on evidence/audit (`:182-186`). The claim index is deliberately non-RLS and reachable only through definer functions that return a boolean (`migrations/versions/0011_domain_ownership.py:188-247`).
- Scan jobs obtain their tenant context from the job argument (`app.py:535-537,573-575`); a request-supplied organization id must never select inventory rows. The helper enforces a UUID job id (`integration.py:196-197`) and rechecks `row.organization_id == organization_id` defensively (`:227,244-245`).
- Scope (historical PENDING wiring, resolved at `e32f720c`): `_covers()` requires two valid canonical identities; exact host always matches (`:143-144`); an apex covers descendants only when the verified host equals its ICANN registrable domain and the candidate shares that registrable domain (`:148-158`); a verified subdomain matches only itself (`:145-147`). Conflicts rank above `VERIFIED_NOT_OWNED`, protected, stale and unknown (`:113-117,242-300`).

## 3. Expiry, revocation and conflict

- `effective_status()` demotes protected statuses with missing or passed `verification_expires_at` to `UNKNOWN` on read — no cleanup job (`:138-149`). `revoke()` sets status `UNKNOWN`, clears method/verified/expiry, stamps `revoked_at` and cancels pending challenges (`:410-433`).
- A successful verification registers a claim; a foreign verified claim flips the row to `CONFLICTED` and appends conflict evidence/audit (`:363-391`). `conflict_exists()` calls `public.domain_conflict_exists()` and reveals only a boolean (`:152-158`; migration `:225-247`).
- Helper behaviour: expired/revoked protected rows become `STALE → UNKNOWN` (`integration.py:250,269-278`), conflicted rows are `CONFLICTED` even if also expired/revoked (`:254-258`), and `ownership_adjustment()` returns reason codes `CONFLICT_ABSTAIN`, `EXPIRED_OWNERSHIP`, `REVOKED_OWNERSHIP`, `OUT_OF_SCOPE`, `NO_EVIDENCE`, `UNKNOWN_EVIDENCE_STATE` (`:339-354`). Any load failure yields `available=False`, empty decisions, `unavailable_reason="LOOKUP_FAILED"` (`:308-316`) — an availability gap is not ownership and must not suppress.

## 4. Client allowlist distinction

The only production allowlist is `{to_ascii(n) for n in req.allowlist} ∪ {to_ascii(req.brand)}` (`app.py:612-613`) applied at `:639-641`. It is an explicitly supplied protection list. The verified-ownership set must be loaded from the tenant's RLS-scoped inventory and kept distinct for funnel accounting (`DIE_04_IMPLEMENTATION_HANDOFF.md:68-76`). Ownership **must not** be treated as a global benign list: the helper only suppresses an `UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION` accusation within verified scope (`integration.py:326,336,339-340`), and never an independent compromise.

## 5. Compromised owned assets and B7

`evaluation/runners/ownership.py:45-59` classifies independent compromise from observable state, a positive threat label, a labelled source and a non-generated source id; `:165-168` states the suppression rule. A verified-owned asset with independent compromise must **escalate** (`:65`, `:82-83`, `:134-135`). Reserved siblings, stale/revoked/conflicted inventory, cross-tenant evidence and self-accusation are scored separately (`:69-96,110-125`).

**B7 results:** verified baseline is **FAIL, 0.667 (4/6)** because ownership was unwired (`DIE_02_BASELINE_RESULTS.md:43,55`; `DIE_03_IMPLEMENTATION_REPORT.md:38`). The earlier "no post-integration B7 result / **PENDING**" statement is superseded: `die04_benchmark_results.json` records **PASS 6/6 original and 13/13 expanded controlled cases** using the real `ownership_adjustment` helper (pure helper only — `load_ownership_context` was not called and no DB-backed RLS result is claimed; see `DIE_05A_OWNERSHIP_EVIDENCE_MATRIX.md`). Owner-signed inventory and safety review remain **PENDING** (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:16,28`).

## 6. Lifecycle and concurrency

Challenge TTL 24 h, `MAX_ATTEMPTS = 3`, verification lifetime 90 days (`domain_ownership/service.py:27-38`). `issue_challenge` prevents concurrent active challenges (`:198-236`); tokens are 32 random bytes, stored only as HMAC digests with active/previous key rotation (`:29,48-99,213-217`). `verify()` uses a conditional `UPDATE ... RETURNING` to claim one attempt (`:266-283`), commits before the 3 s external TXT lookup and restores RLS settings (`:292-301`), then rechecks the challenge under `with_for_update()` so rotation/revocation during the lookup invalidates it (`:316-330`). `rotate_challenge()` cancels the pending challenge and issues a new one (`:394-407`). Concurrency regression tests remain required (`DIE_04_IMPLEMENTATION_HANDOFF.md:97-102`); none were executed for this document.

## 7. Verification status and privacy notes

Static source review only. The batch conflict query calls the same definer function for many domains in one bounded statement and returns booleans only (`integration.py:161-178`); the helper's catch-all deliberately avoids leaking exception detail (`:308-316`). Cross-tenant reads must still be proven with disposable-DB RLS tests (`DIE_04_IMPLEMENTATION_HANDOFF.md:93-104`); those were **not** run here. No public target DNS TXT verification is authorized — use the controlled DNS stub pattern (`DIE_04_IMPLEMENTATION_HANDOFF.md:104`).


## Final integration status (DIE-04)

The scan job calls `load_ownership_context()` once with the job's authorized organization id under org context. `ownership_adjustment()` suppresses only unsupported external self-impersonation inside verified scope; independently corroborated compromise is preserved, while context-only inspection signals (generic login/credential/payment form, brand content, external form destination) never become `INDEPENDENT_COMPROMISE` and a lookup failure never creates maliciousness. B7 improved from 4/6 baseline to 6/6 original cases and 13/13 expanded corpus using the real pure helper; no hardcoded expected outputs and no DB-backed claim. Reconciled at committed HEAD `e32f720c019bdd5eac931f70b4b96ea9b166913d`.
