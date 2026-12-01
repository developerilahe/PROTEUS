# DIE-09 — Artifact Retention and Tenant Security Report

**Status:** security documentation deliverable. No code, test, CI, acquisition, provider activation, deployment, human annotation or gate-pass change is made by this report. **Date:** 2026-11-29. **Baseline:** `c24d68e8e87cc42ed8f6eff4ef75ffb440e3067f`; final SHA/tests/CI are verified by the parent session on the final integrated SHA (`docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §1`).

## 1. Scope and verdict

Reviewed: migration `0013_durable_evidence`, `core/artifacts/storage.py`, `persistence/durable_models.py`, `core/temporal/`, the DIE-09 change-detection tests, frontend DTO/presentation and history tests, and the DIE-08 handoff/security boundary.

**Verdict: IMPLEMENTED — CONTROLLED / TENANT-ISOLATED; NO GATE PASS.** DIE-09 adds durable, tenant-scoped artifact metadata and a content-addressed byte backend with explicit lifecycle states. It does not create production deployment, shared/replicated storage, live provider access, empirical detection effectiveness or a retention SLA inherited from a source licence. Empirical discovery/detection gaps and G3-B/C/G4 remain **OPEN / NOT PASSED**.

## 2. Tenant isolation and data boundary

| Control | Observed implementation | Residual boundary |
|---|---|---|
| Row-level security | All five new tables use `ENABLE` **and** `FORCE ROW LEVEL SECURITY`; owner policy is maintenance-only; `proteus_app` has tenant-predicated SELECT/INSERT policies via `public.current_organization_id()`. | FORCE RLS applies to the owner too; correctness still depends on correctly set transaction-local tenant context. |
| Composite tenant foreign keys | Observations reference `scans(id, organization_id)` and `intel_artifacts(artifact_id, organization_id)`; versions reference `reference_profiles(profile_id, organization_id)`. | Cross-tenant references are refused by the composite key, not by application good will. |
| Narrow grants | Application role receives `SELECT, INSERT` on all five tables plus column-level UPDATE only for lifecycle columns; **no DELETE grant**; `reference_versions` has no application UPDATE grant. | Mutations of payload, digests, identities and approved versions are not possible through the app role. |
| Opaque identifiers | `ArtifactDescriptor` exposes only `artifact_id`, `sha256`, `media_type`, `byte_length`, `purpose` — no path. Frontend `opaqueReferenceId` withholds path-like/URL-like values as `WITHHELD — opaque reference only`. | Raw paths, tenant identifiers and storage URLs are not rendered; 403/404 authorization semantics of the existing screenshot endpoint remain the gate. |
| Tenant-scoped dedup | `artifact_id = uuid.uuid5(namespace, tenant_hex:sha256)` and unique `(organization_id, sha256)`; identical bytes are stored once **within** a tenant and never shared across tenants. | A caller cannot learn whether another tenant has the same bytes; no cross-tenant blob reuse or resolution. |
| Byte validation | `put()` writes atomically (temp file, fsync, `os.replace`, best-effort directory fsync where the OS permits); `get()` validates sidecar digest, hex64 form, byte length and recomputed SHA-256, returning `None` on corruption; corrupt/interrupted sidecars are repaired on the next `put()`. | Windows cannot `fsync` a directory, so directory durability is best-effort; committed bytes are still fsynced and atomically renamed. |
| Durability limit | Process restart on the same host/durable mount is the supported target. Container replacement, ephemeral volumes, volume re-creation and host loss are **NOT MEASURED / NOT PROTECTED**; deployments needing that guarantee must mount a persistent volume at the configured root. | PostgreSQL metadata alone cannot recover bytes that were never durably mounted. No multi-replica, shared-storage or production-deployment claim. |

## 3. Retention and deletion safeguards

- `intel_artifacts.retention_status ∈ {ACTIVE, PENDING_DELETE, DELETED}` with `retention_until` and `deleted_at`; observations use `lifecycle_status ∈ {ACTIVE, RETIRED}` with the same retention columns. The application role can only mutate these lifecycle columns — it cannot rewrite payloads or digests.
- `retention_events` records `mode ∈ {DRY_RUN, APPLY}`, `action`, `target_type`, `target_id`, `reason_code`, `detail`, `dry_run`, `affected_count` and `actor_user_id`. `DurableEvidenceStore.retention_dry_run()` and `retention_apply()` default to **180 days** for both observations and artifacts (bounded batches, maximum 1,000), so a Dry-run enumerates exactly what an Apply would affect and both write auditable events.
- Deletion safeguards: candidates are tenant-scoped and older than the cutoff, and an artifact referenced by any **ACTIVE** observation is excluded by a `NOT EXISTS` check; Apply retires observations to `RETIRED`, marks artifacts `PENDING_DELETE` in the database, removes bytes through the storage abstraction's `delete()` (content + sidecar), then marks metadata `DELETED` and records the actor. `FOR UPDATE … SKIP LOCKED` bounds concurrent sweeps, and the observation→artifact FK is `RESTRICT`, so a referenced artifact cannot be removed before retirement. No unlogged purge path exists.
- **Source-obligation carve-out:** DIE-05D's one-day NRD limits, WhoisDS retention-window inconsistency (OD-D1), `NO REDISTRIBUTION` on raw feeds and unresolved customer display/persistent-derived rights are **not** resolved by DIE-09. DIE-09 retention governs PROTEUS-stored artifacts and observations; it does not grant a licence to redistribute raw source data or to publish derived customer findings.
- No raw provider body, credential, key path or secret is stored in the new schema; provenance and restriction JSONB travel with the data.

## 4. Provider-policy sink enforcement

DIE-09 does not create a new egress path. Historical observations remain subject to the existing type/policy sink registry: display, export, derived-intelligence, report and external-AI call sites require an admissible lineage cell, and `INCOMPLETE_LINEAGE` / `TENANT_MISMATCH` denials apply to stored rows exactly as to fresh calls. Reference versions carry `source`, `permission`, `asset_metadata`, `provenance`, `restrictions` and `content_fingerprint`; selection is tenant-scoped to the highest approved version, and a denied/expired permission yields `UNAVAILABLE`/`STALE` rather than a fallback to another tenant or an older unauthorized asset. The change engine carries `NO_THREAT_VERDICT` verbatim and adds no score, verdict or risk field. **All provider flags remain default-off; 0 live requests by this delivery.**

## 5. Capability-specific security verdicts

| Capability | Verdict | Boundary |
|---|---|---|
| Artifact byte integrity | **IMPLEMENTED — CONTROLLED** | SHA-256 identity, sidecar validation, atomic write; exact digest is identity, never similarity or risk. |
| Tenant isolation | **IMPLEMENTED — CONTROLLED** | FORCE RLS, tenant-composite FKs, tenant-keyed uuid5 identity; replica behaviour NOT MEASURED. |
| Immutable reference versions | **IMPLEMENTED — CONTROLLED** | Positive integer versions, `IMMUTABLE`/`SUPERSEDED`, no app UPDATE on versions; superseding changes profile pointer only. |
| Temporal change outcomes | **IMPLEMENTED — CONTROLLED** | Eight explicit outcomes, semantic normalization, authoritative-only removals, idempotent, no verdict/score field. |
| Retention/deletion | **IMPLEMENTED — CONTROLLED; SOURCE OBLIGATIONS OPEN** | Lifecycle states and audited DRY_RUN/APPLY events; WhoisDS/display/derived rights unresolved (OD-D1 etc.). |
| Cross-restart artifact resolution | **STORE CAPABILITY CONTROLLED; APP PATH INCOMPLETE — SEE IMPLEMENTATION REPORT §§4–5** | Store-level atomic writes and digest validation are implemented; `app.py` now supplies authorized screenshot bytes and the screenshot endpoint resolves durable artifacts first; end-to-end results are controlled/PARTIAL because the validation scan produced no screenshot fixture. Same host/durable mount only; host replacement and replica NOT MEASURED. |
| Real-world detection / calibration | **NOT MEASURED** | Controlled synthetic/local comparisons only; 0 independent labels; no gate pass. |

## 6. Non-authorization

Nothing here authorizes account creation, agreement acceptance, API calls, sample downloads, credit consumption, purchases, deployment, Neon access, label authoring, production discovery integration, new scoring weights or a gate pass. DIE-05D remains FURTHER RESEARCH ONLY; DIE-06 production promotion remains DEFERRED.

## 7. Evidence inventory

`migrations/versions/0013_durable_evidence.py`, `core/artifacts/storage.py`, `persistence/durable_models.py`, `core/temporal/` and `tests/test_die09_change_detection.py`, frontend history DTO/presentation/tests, `docs/architecture/DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md`, `docs/intelligence/DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md`, `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md`, and the preserved `DIE_08_WEBSITE_INTELLIGENCE_SECURITY_REPORT.md` follow-up register.
