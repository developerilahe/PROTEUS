# PROTEUS — CP4 Security Closure Review

**Date:** 2026-11-22
**Scope:** CP4 RLS exceptions (`scans`, `url_inspections`), all three SECURITY DEFINER maintenance functions, and application-role privileges.
**Mode:** Read-only review. No application code, migration, role, grant, policy, function, frontend, or database state was modified. No CP5 work started. No Git commit/push/reset/stash.
**Verdict:** **SECURITY REVIEW — PASS WITH HARDENING RECOMMENDATIONS**
**CP4 classification:** Retains **CP4 — PASS WITH LIMITATIONS**; no user-exploitable cross-tenant or privilege-escalation weakness was found. Hardening is recommended before multi-worker deployment or any expansion of database login roles.

---

## 1. Executive summary

The two RLS exceptions are **technically necessary under the current ownership model**, not an accidental omission:

- `proteus_cp1_owner` owns all CP4 tables and all maintenance functions.
- The application role is not the owner, is not a member of the owner role, has no `BYPASSRLS`, and cannot `CREATE`.
- The three maintenance functions execute as `proteus_cp1_owner` (`SECURITY DEFINER`), so the owner's normal RLS bypass applies **only because** `scans` and `url_inspections` are ENABLEd but not FORCEd.
- If FORCE were enabled on those two tables, the same owner identity would be subject to policies that require `app.current_organization_id` and an active membership; the maintenance functions set neither, and cannot enumerate organizations because `organizations` is FORCEd. The functions would become no-ops. Reaching them would require giving the owning role `BYPASSRLS` (superuser-created and broader), or using a separate owner-credential maintenance connection.

The exception is narrow but real: **the application role can execute three cross-tenant maintenance operations**. No HTTP route exposes these functions or their parameters, and no authenticated user can select an organization/scan/cutoff. The only practical exploitation path is compromise of the application process/DB credentials. Under that model the application role is already trusted to set organization context and read/write tenant tables, so the functions do not cross a new trust boundary for ordinary users; they do increase the blast radius of a compromised application credential.

Findings:

- No authenticated-user path to invoke any maintenance function.
- No SQL injection or user-controlled parameter reaches them.
- `recover_interrupted_scans` can fail running scans across tenants **if called with application credentials**; it protects terminal states and is idempotent.
- `list_queued_scans` exposes only queued scan UUIDs and organization UUIDs, bounded to 100.
- `cleanup_url_inspections` can delete URL history across tenants; cutoff is not user-controlled, but the function accepts any cutoff at or before `now()` and the configured retention minimum is 1 day. Under application-credential compromise this is an over-deletion capability.
- The app role has only SELECT/INSERT/UPDATE/DELETE (`arwd`) on CP4 tables — no TRUNCATE/REFERENCES/TRIGGER — and no ownership.
- Maintenance EXECUTE grants are limited in the live database to the owner and app role (PUBLIC revoked), but the migration grant loop grants to **all non-superuser login roles**, an unnecessary breadth in future environments.
- `is_active_organization_member` retains default PUBLIC EXECUTE (boolean membership oracle); low impact, worth tightening.

No **material, user-exploitable** tenant-isolation or privilege-escalation vulnerability was demonstrated. The arrangement is acceptable for CP4's single-process, trusted-application deployment, subject to the hardening recommendations in §12.

---

## 2. Exact database role and ownership matrix

Verified with `pg_roles`, `pg_class`, `pg_namespace`, `pg_proc`.

| Identity / object | Owner / value | Evidence |
|---|---|---|
| `proteus_cp1_owner` | non-superuser, `rolbypassrls=false`, `rolcreaterole=false`, `rolcreatedb=false`, login | role query |
| `proteus_cp1_app` | non-superuser, `rolbypassrls=false`, no CREATEROLE/CREATEDB, login | role query |
| `public` schema | owned by `proteus_cp1_owner`; `PUBLIC` USAGE; app USAGE; app **no CREATE** | `pg_namespace` |
| `scans` | owner `proteus_cp1_owner` | `pg_class.relowner` |
| `scan_findings` | owner `proteus_cp1_owner` | same |
| `scan_clusters` | owner `proteus_cp1_owner` | same |
| `scan_summaries` | owner `proteus_cp1_owner` | same |
| `url_inspections` | owner `proteus_cp1_owner` | same |
| `recover_interrupted_scans` | owner `proteus_cp1_owner`, SECURITY DEFINER | `pg_proc` |
| `list_queued_scans` | owner `proteus_cp1_owner`, SECURITY DEFINER | `pg_proc` |
| `cleanup_url_inspections` | owner `proteus_cp1_owner`, SECURITY DEFINER | `pg_proc` |
| `is_active_organization_member` | owner `proteus_cp1_owner`, SECURITY DEFINER | `pg_proc` |
| App role membership | **not** a member of `proteus_cp1_owner` (`pg_has_role = false`) | role query |
| App role table ownership | none of the CP4 tables | `relowner` |

Identity distinction requested by the review:

- **Table owner:** `proteus_cp1_owner`; owns the data and is the migration role.
- **Migration role:** same role (`proteus_cp1_owner`), used by Alembic; not used by request traffic.
- **Application role:** `proteus_cp1_app`, used by the SQLAlchemy engine for all requests/workers.
- **SECURITY DEFINER function owner:** `proteus_cp1_owner` for all four definer functions.
- **Function execution privilege:** owner always; app role explicitly granted EXECUTE on the three maintenance functions; PUBLIC revoked. `is_active_organization_member` retains default PUBLIC EXECUTE.
- **RLS policy evaluation identity:** the **current executing role**. For app requests that is `proteus_cp1_app`; inside a SECURITY DEFINER call it is `proteus_cp1_owner`.
- **FORCE RLS:** makes the table owner subject to policies instead of bypassing them.
- **BYPASSRLS:** neither runtime role has it.

The app role cannot become the owner (`pg_has_role(app, owner, 'MEMBER') = false`), cannot create objects in `public`, and does not own the tables or functions.

---

## 3. RLS policy and FORCE status matrix

| Table | ENABLE | FORCE | Policy roles | App role subject? | Owner/function subject? |
|---|---|---|---|---|---|
| `scans` | yes | **no** | `{public}` | yes | no (owner bypass) |
| `scan_findings` | yes | yes | `{public}` | yes | yes |
| `scan_clusters` | yes | yes | `{public}` | yes | yes |
| `scan_summaries` | yes | yes | `{public}` | yes | yes |
| `url_inspections` | yes | **no** | `{public}` | yes | no (owner bypass) |

Policies (all `polroles={public}`; policies have no separate owner — they are part of the table owned by `proteus_cp1_owner`):

- `scans`: SELECT = organization context + active membership, **or** active-membership listing; INSERT = context + creator + membership; UPDATE = context + membership (user context null permitted for workers).
- Result tables and URL inspections: every command = organization context + active membership when a user context exists; context only when user context is null (worker).
- No DELETE policy on `scans`; child DELETE policies exist but are not exposed.

Consequences:

1. App requests are always subject to these policies.
2. The owner/definer path bypasses them on `scans`/`url_inspections` only because FORCE is off.
3. With no context, app queries return zero rows (verified live: scans/findings/urls = 0).
4. The exception does not weaken result tables; those remain FORCEd.

---

## 4. Maintenance-function security matrix

| Function | Owner | SECURITY DEFINER | search_path | EXECUTE ACL | PUBLIC revoked | Inputs | Dynamic SQL | Returns | Cross-tenant |
|---|---|---|---|---|---|---|---|---|---|
| `recover_interrupted_scans(text,int)` | owner | yes | `pg_catalog, public` | owner + app | yes | worker text, grace 0–86400 | none | affected count | yes, all orgs |
| `list_queued_scans(int)` | owner | yes | `pg_catalog, public` | owner + app | yes | limit 1–100 | none | scan_id, organization_id | yes, all orgs |
| `cleanup_url_inspections(timestamptz,int)` | owner | yes | `pg_catalog, public` | owner + app | yes | cutoff ≤ now, batch 1–1000 | none | deleted count | yes, all orgs |
| `is_active_organization_member(uuid,uuid)` (supporting) | owner | yes | `pg_catalog, public` | **PUBLIC default** (no explicit ACL) | **no** | org id, user id | none | boolean | yes, predicate only |

Live ACL evidence:

```
cleanup_url_inspections  owner=proteus_cp1_owner secdef=true
  acl={proteus_cp1_owner=X/..., proteus_cp1_app=X/...}
  proconfig={"search_path=pg_catalog, public"}
list_queued_scans        owner=proteus_cp1_owner secdef=true
  acl={proteus_cp1_owner=X/..., proteus_cp1_app=X/...}
recover_interrupted_scans owner=proteus_cp1_owner secdef=true
  acl={proteus_cp1_owner=X/..., proteus_cp1_app=X/...}
is_active_organization_member owner=proteus_cp1_owner secdef=true
  acl=NULL  -- PostgreSQL default: PUBLIC EXECUTE
```

The definer owner owns every CP4 table and therefore has full table rights in principle. The review does not treat that as an app capability: application callers can invoke only the exact bodies above, and the app role cannot alter functions, change ownership, or grant itself the owner role. None of the functions performs dynamic SQL or accepts a table/column/SQL fragment. Each executes inside the caller's transaction, so the service layer controls commit/rollback.

---

## 5. Application-role privilege matrix

Measured with `has_table_privilege`/`has_function_privilege`/`pg_has_role`:

| Capability | App role |
|---|---|
| Superuser | no |
| BYPASSRLS | no |
| CREATEROLE / CREATEDB | no |
| Member of table/function owner | no |
| Owns CP4 tables/functions | no |
| Schema USAGE | yes |
| Schema CREATE | **no** |
| SELECT/INSERT/UPDATE/DELETE on all five CP4 tables | yes (`arwd`) |
| TRUNCATE / REFERENCES / TRIGGER | **no** |
| EXECUTE maintenance functions | yes (three) |
| EXECUTE `is_active_organization_member` | yes (PUBLIC default) |
| Alter table RLS / alter function / change ownership | no (not owner; not verified by DDL execution) |

Exact ACL on each CP4 table: `{owner=arwdDxt/owner, app=arwd/owner}` — the app has no `D` (TRUNCATE), `x` (REFERENCES), or `t` (TRIGGER).

The app role’s four DML grants are required for normal scan/URL operation, and RLS still constrains rows by context/membership. The maintenance EXECUTE grants are the extra capability reviewed below.

---

## 6. Function-by-function analysis

### Function A — `recover_interrupted_scans(p_current_worker text, p_grace_seconds int)`

Definition (live catalog):

```sql
UPDATE public.scans
SET status='failed', failure_code='interrupted',
    failure_message='Scan interrupted by a server restart. Start a new scan.',
    completed_at=now(), updated_at=now(),
    lease_expires_at=NULL, worker_id=NULL
WHERE status='running'
  AND (worker_id IS DISTINCT FROM p_current_worker
       OR lease_expires_at < now() - make_interval(secs => p_grace_seconds));
```

- **Owner/identity:** owner; definer; owner bypasses RLS on `scans` because FORCE is off.
- **Scope:** all organizations, all running scans matching the condition. No org or scan parameter.
- **Terminal safety:** `WHERE status='running'` prevents overwriting completed/failed/cancelled.
- **Interruption truth:** On startup, the previous worker ID is no longer live, so all old running scans are genuinely interrupted under the documented single-process model. Lease expiry also catches stalled workers.
- **Boundary manipulation:** a caller with app credentials can choose `p_current_worker` (to spare one worker) and grace (0–86400). No HTTP user can.
- **Idempotence:** second call matches no rows; returns 0.
- **Cross-tenant effect:** yes by design; unauthorized user access: not exposed.
- **Multi-process hazard:** if a second app process starts while another is live, it treats the other worker as interrupted and fails its scans. CP4 explicitly supports one process only; this is a documented operational limitation, not a user-facing vulnerability.
- **Error behavior:** invalid grace raises; fixed message/code, no payload leak.

**Verdict:** correct for the approved single-process recovery model; cross-tenant DoS capability exists only for an app-credential holder.

### Function B — `list_queued_scans(p_limit int)`

Definition: returns `scan_id, organization_id` from `scans WHERE status='queued' ORDER BY created_at LIMIT p_limit`.

- **Data minimization:** no brand, config, findings, creator, failure, or token data.
- **Bounds:** limit 1–100; DB status index used.
- **Tenant scope:** global queue by design (startup must reschedule all orgs). No API route.
- **Determinism:** `created_at` only; ties can reorder. Not a security issue; add `id` tie-breaker for determinism if desired.
- **Repeated calls:** bounded result size; unlimited call count possible only with app credentials. No HTTP path.
- **Exposure:** organization UUIDs are tenant identifiers; an app-credential holder could enumerate queued IDs. Already trusted with all tenant data.

**Verdict:** minimal and appropriate; cross-tenant metadata limited to IDs.

### Function C — `cleanup_url_inspections(p_cutoff timestamptz, p_batch int)`

Definition: bounded `DELETE` of `url_inspections` with `created_at < cutoff`, ordered by `created_at`, limit `p_batch`.

- **Bounds:** batch 1–1000; cutoff required and cannot be in the future.
- **Retention safety:** **does not enforce a minimum age.** A caller can pass `now() - 1 second` and delete almost all URL history, cross-tenant. The application always computes `now - PROTEUS_URL_INSPECTION_RETENTION_DAYS` (default 180; config allows 1–3650), so HTTP users cannot choose it.
- **Org scope:** global by design; approved retention.
- **Referential integrity:** `url_inspections` has no child tables; deletion safe.
- **Concurrency/retry:** CTE + `DELETE ... USING` is bounded and idempotent; concurrent calls may split the batch but cannot skip undeleted rows permanently; repeat runs continue.
- **Active operations:** URL rows are inserted only after evaluation completes, so no in-flight record is deleted.
- **Logging:** count and cutoff date only, no URLs on success.

**Verdict:** safe under normal application control; over-deletion is a hardening concern for app-credential compromise or retention misconfiguration.

### Supporting function — `is_active_organization_member(uuid,uuid)`

- SECURITY DEFINER, owner, fixed search_path, boolean only, no rows.
- PUBLIC EXECUTE by default; any database login can test whether a supplied user UUID is an active member of a supplied organization UUID. UUIDs are not exposed by the API; low impact. This grant is unnecessary for roles other than the app.

---

## 7. Tenant-isolation attack scenario results

| # | Scenario | Preconditions | Behavior / result | Impact | Evidence |
|---|---|---|---|---|---|
| 1 | User A calls maintenance with org B's id | An HTTP route or SQL access | No route accepts an org id; functions have no org parameter. App SQL requires app credentials. | No user attack | OpenAPI paths contain no maintenance route; grep shows only startup/service calls |
| 2 | A recovers B's interrupted scan | Same | Recovery is global; no scan/org parameter. A user cannot invoke; app credential can fail all running scans. | DoS only if app compromised | Function definition; call sites |
| 3 | A retrieves B's queued metadata | Same | Only app-role EXECUTE; returns scan_id + org_id only; no brand/results. No HTTP route. | ID disclosure under app compromise | Function definition; ACL |
| 4 | A triggers cleanup with aggressive cutoff | Same | No user cutoff; app computes retention (180 d default). App credential can pass recent cutoff and delete history. | Data loss under app compromise | Call site `persistence/service.py:526-548`; function definition |
| 5 | Request without organization context | Normal app request/bug | App-role queries see zero tenant rows; maintenance bypass is limited to its control operations. | No tenant data exposed to user | Live app-role counts = 0; policy definitions |
| 6 | Membership revoked mid-request | In-flight authorized request | Context remains transaction-local, but CP4 policies re-check `is_active_organization_member` per statement when a user context exists. Already-executed statements may complete; no cached authorization. | Standard race/TOCTOU; no escalation | Policy expressions; READ COMMITTED behavior |
| 7 | Repeated/concurrent function calls | App credentials or concurrent URL requests | Recovery idempotent; cleanup bounded/idempotent; listing bounded; claims conditional. Cleanup throttle is a process-local timestamp without a lock, so concurrent requests can both run a bounded batch. | No corruption; extra bounded work | Function bodies; tests; service code |
| 8 | Compromised application session calls all functions | App/DB credential compromise | Can fail all running scans, enumerate queued scan/org IDs, delete URL history. The role can already set context GUCs and read/write all tenant tables. | Trusted-app compromise blast radius, not a user escalation | Privilege/ACL evidence |

No scenario was demonstrated in which an **authenticated application user** directly causes cross-tenant reads, writes, recovery, or cleanup.

---

## 8. Evidence from actual SQL definitions and grants

Key catalog results (full commands in §9):

```
proteus_cp1_owner  super=false bypass=false createrole=false createdb=false login=true
proteus_cp1_app    super=false bypass=false createrole=false createdb=false login=true

scans              owner=proteus_cp1_owner rls=true force=false
scan_findings      owner=proteus_cp1_owner rls=true force=true
scan_clusters      owner=proteus_cp1_owner rls=true force=true
scan_summaries     owner=proteus_cp1_owner rls=true force=true
url_inspections    owner=proteus_cp1_owner rls=true force=false

app: schema USAGE=true CREATE=false; member_of_owner=false
app: table DML true, TRUNCATE/REFERENCES/TRIGGER false, owns false
app: EXECUTE recover/list/cleanup/helper true; owns false

maintenance ACL: owner=X, app=X; PUBLIC revoked
helper ACL: NULL (PUBLIC default EXECUTE)
```

Policy expressions verify that app requests require context plus active membership (or membership-visible scans), and that FORCEd tables are not owner-bypassed. The FORCE block in `migrations/versions/0005_persistent_intelligence.py` (lines ~361–367) explicitly documents the exception; the three functions are defined at lines ~565–670 and revoke PUBLIC at ~677–685.

Runtime read-only checks as the real app role:

```
current_user = proteus_cp1_app; row_security = on
scans no context = 0; scan_findings no context = 0; url_inspections no context = 0
SELECT * FROM public.list_queued_scans(10); -> 0 rows (EXECUTE works)
```

OpenAPI: 30 paths, **no** maintenance/recovery/cleanup route. All maintenance calls are in `app.py` lifespan and `persistence/service.py`; the only request-path call is the throttled URL-retention cleanup after a successful inspection.

---

## 9. Verification commands and actual outputs

All commands were read-only; no destructive maintenance function was executed.

```sql
SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolcanlogin, rolinherit
FROM pg_roles WHERE rolname IN ('proteus_cp1_owner','proteus_cp1_app','postgres');

SELECT c.relname, pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity, c.relacl
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='public' AND c.relname IN (...);

SELECT tablename, policyname, cmd, roles, qual, with_check FROM pg_policies ...

SELECT p.proname, pg_get_userbyid(p.proowner), p.prosecdef, p.provolatile,
       p.proacl, p.proconfig, pg_get_function_identity_arguments(p.oid)
FROM pg_proc p ...;

SELECT has_schema_privilege('proteus_cp1_app','public','USAGE'),
       has_schema_privilege('proteus_cp1_app','public','CREATE'),
       pg_has_role('proteus_cp1_app','proteus_cp1_owner','MEMBER');

SELECT has_table_privilege('proteus_cp1_app', c.oid, 'SELECT'), ... 'TRUNCATE', ...
FROM pg_class c ...;

SELECT p.proname, has_function_privilege('proteus_cp1_app', p.oid, 'EXECUTE'),
       pg_get_userbyid(p.proowner)='proteus_cp1_app'
FROM pg_proc p ...;

SELECT pg_get_functiondef(...) for each function;

-- as proteus_cp1_app
SELECT current_user, current_setting('row_security');
SELECT count(*) FROM scans; ...;
SELECT * FROM public.list_queued_scans(10);
```

Actual outputs are reproduced in §2–§5. The database contained no tenant rows during this review, so no cross-tenant row-visibility experiment was performed.

Application call-site trace:

- `app.py:162` — startup recovery (`recover_on_startup`, worker ID, limit 100).
- `app.py:167` — startup URL cleanup (`force=True`).
- `app.py:1043` — URL cleanup after a successful inspection (throttled).
- `persistence/service.py:552-570` — recovery/list calls; `worker_id` is the process boot ID, limit 100.
- `persistence/service.py:526-548` — cleanup; cutoff = `now - PROTEUS_URL_INSPECTION_RETENTION_DAYS`, batch from config.
- No route or request parameter supplies any of these arguments.

---

## 10. Unverified assumptions and tests requiring authorization

The following were **not executed** because they require data/DDL/privilege changes or destructive maintenance; they are not reported as passed:

1. **FORCE-on-scans/url test on a disposable clone:** set `FORCE ROW LEVEL SECURITY` on `scans` and `url_inspections`, call the three functions with no context, and confirm they cannot see/update rows. Would prove the exception is required and quantify the failure mode. Requires DDL/data in an isolated environment.
2. **Seeded cross-tenant row test:** create organization A/B scans, findings, clusters, summaries, URL inspections, then query as the app role with A context/no context/wrong context. The CP4 test suite previously exercised equivalent assertions, but this review did not re-run mutating tests due the read-only restriction.
3. **App-role `SET ROLE proteus_cp1_owner`:** expected to fail (role membership false); not executed because it changes session role.
4. **App-role attempt to `CREATE OR REPLACE FUNCTION`/`ALTER TABLE ... DISABLE RLS`:** expected to fail (not owner, no CREATE); not executed because it is DDL.
5. **Recovery cross-tenant effect:** create synthetic running scans in two orgs and call `recover_interrupted_scans` with a mismatched worker. Would demonstrate the app-credential cross-tenant DoS; requires data mutation and a disposable database.
6. **Aggressive cleanup deletion:** create URL inspections and call `cleanup_url_inspections(now()-1s, batch)`. Would demonstrate over-deletion by an app-credential holder; requires data mutation.
7. **Multi-process startup hazard:** start two app instances against one DB and observe the second marking the first’s scans failed. Requires an isolated deployment and data.

The catalog/policy/ACL evidence above is verified; the conclusions that depend on PostgreSQL owner-bypass and READ COMMITTED semantics are documented as semantic inferences, not destructive test results.

---

## 11. Identified vulnerabilities and severity

| ID | Finding | Severity | User-exploitable? | Notes |
|---|---|---|---|---|
| H-1 | Migration grants maintenance EXECUTE to **all non-superuser login roles**, not only the runtime role | Low | No | Current DB has only owner/app; future roles inherit broad maintenance capability. Tighten grants. |
| H-2 | `cleanup_url_inspections` accepts any cutoff ≤ now; config allows retention down to 1 day | Medium **under app compromise/misconfiguration** | No | An app-credential holder can delete recent URL history across tenants. Normal HTTP callers cannot choose cutoff. Add minimum-age/clamp. |
| H-3 | Recovery fails **all** running scans from other workers; second app process can fail the first’s scans | Medium operational **under multi-process/misconfiguration** | No | CP4 claims single-process only. Use lease-only/live-worker registry if multi-process is ever enabled. |
| H-4 | `is_active_organization_member` has default PUBLIC EXECUTE | Low | No | Boolean membership oracle for arbitrary UUID pairs; UUIDs not API-exposed. Revoke PUBLIC/grant app. |
| H-5 | Queued listing ordering uses `created_at` only | Informational | No | Add `id` tie-breaker for deterministic startup order. |
| H-6 | App role can execute cross-tenant maintenance functions | Necessary; trust-boundary note | No, not without app compromise | The app role already sets tenant GUCs and has full tenant DML; RLS is not a malicious-app boundary. |

**No High/Critical finding** and no demonstrated authenticated-user cross-tenant access or privilege escalation. The RLS exceptions do not expose result payloads to the app role’s normal policy path; they only enable the three control operations.

---

## 12. Minimum recommended remediation

No architecture change is required for CP4’s current single-process, trusted-application scope. The smallest hardening steps, in order:

1. **Restrict EXECUTE explicitly:** revoke PUBLIC and grant only the runtime role on the three maintenance functions (the migration currently loops over all non-superuser logins). Also revoke PUBLIC on `is_active_organization_member` and grant it to the app role (policies continue to work).
2. **Clamp retention inside the function:** replace the raw cutoff parameter with a retention-days parameter, or add a minimum-age guard (e.g., cutoff must be at least the approved retention/90 days before `now()`). Keep the batch bound. This makes aggressive deletion impossible even with application SQL access.
3. **Deterministic queue ordering:** `ORDER BY created_at, id`.
4. **Multi-process safety (only if multi-worker is approved):** make recovery lease-based/live-worker-aware, or run recovery/cleanup through a dedicated maintenance process/role. Do **not** enable FORCE on `scans`/`url_inspections` without one of these; it would make maintenance no-ops unless the owner gets `BYPASSRLS` (broader and superuser-controlled).
5. **Document the trust boundary:** the security model assumes the application DB credentials are trusted; RLS protects against request-level IDOR/bugs, not a compromised app process. If that assumption changes, use a dedicated maintenance role/credential and a stricter recovery protocol.

Alternatives considered:

- **FORCE all five + BYPASSRLS role:** stronger owner separation but requires superuser-created BYPASSRLS and a new credential; broader privilege than the current owner bypass. Not the smallest fix.
- **FORCE all five + owner maintenance connection:** owner is still subject under FORCE; would require `NO FORCE`/`BYPASSRLS` or a maintenance role, so it does not remove the exception.
- **Non-RLS queue/control table:** still exposes cross-tenant IDs and adds a table/privilege surface; not clearly better.
- **Dedicated maintenance service:** best isolation if the threat model includes app compromise, but operationally larger and requires explicit approval; not required now.

---

## 13. Impact on CP4 acceptance

CP4 can retain **`CP4 — PASS WITH LIMITATIONS`**:

- The maintenance functions are the minimum practical mechanism under CP1’s non-owner app role and non-superuser owner.
- The RLS exceptions are technically necessary for those functions; result tables remain FORCEd.
- No authenticated user can call the functions or influence their cross-tenant parameters.
- App-role DML remains RLS-constrained; app role owns nothing, has no BYPASSRLS, no CREATE, no TRUNCATE.
- The identified issues are hardening/operational risks (app-credential blast radius, multi-process recovery, retention cutoff breadth), not demonstrated user-facing tenant isolation failures.

**Required before CP5?** No blocking remediation is required for the current single-process scope. H-1/H-2/H-4 should be addressed before production hardening or any multi-worker work; H-3 must be addressed before enabling more than one application process. CP5 must not rely on the maintenance functions as a tenant boundary.

---

## 14. Final security verdict

**SECURITY REVIEW — PASS WITH HARDENING RECOMMENDATIONS**

The RLS exceptions are genuine PostgreSQL ownership consequences, not an unreviewed bypass. The functions are narrow, owner-scoped, search-path pinned, PUBLIC-revoked (except the boolean membership helper), validated, and not reachable by authenticated users. No material cross-tenant or privilege-escalation vulnerability was found for ordinary users. Unnecessary EXECUTE breadth, cleanup cutoff flexibility, and multi-process recovery semantics are documented hardening items.

**CP4 retains `PASS WITH LIMITATIONS`.** No code, migration, role, grant, policy, function, frontend, or database state was changed by this review; only this report was created.
