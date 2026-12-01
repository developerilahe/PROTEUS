# DIE-09 — Durable Evidence Architecture

**Baseline:** `c24d68e8e87cc42ed8f6eff4ef75ffb440e3067f` (owner prefix `c24d68e8…`; verified with `git rev-parse HEAD` at the start of this documentation track).
**Status:** architecture and status record. This document creates no code, test, CI, acquisition, provider activation, human annotation or gate pass.
**Date:** 2026-11-29.
**Final SHA / tests / CI:** verified by the parent session on the final integrated SHA; exact values are recorded in the parent's final owner response (see `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §1`). This track neither creates nor re-derives commits.

DIE-09 is the durable-evidence checkpoint after DIE-08 visual/behavioural work. Its subject is **stored, tenant-scoped evidence and deterministic temporal comparison**: screenshots and derived observations must remain resolvable after a process restart, references must be immutable and versioned, and "change" must be an explicit, explainable outcome rather than a raw JSON diff. It is **not** continuous monitoring (DIE-11/12), does not pass a gate, and does not close an empirical or detection-effectiveness gap.

## 1. Authoritative scope and boundaries

| Boundary | DIE-09 position | Evidence |
|---|---|---|
| Owner sequence | DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16 after DIE-08. | `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3i`; historical §2 row keeps its older “watchlist/stored diff” wording, now owned by DIE-12. |
| DIE-08 handoff | Durable screenshots, content-addressed dedup, reference version history, retention, temporal visual changes and cross-restart availability. | `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md §6`. |
| Gates | No gate passed. G3-B/C/G4 remain NOT PASSED; DIE-06 production promotion remains DEFERRED. | `DIE_01_GAP_REGISTER.md` DIE-08/DIE-09 annotations. |
| Empirical claims | No independent labels, no licensed source, no field validation, no prior-probability or scoring-weight change. | `DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md`. |
| Provider activation | None. All provider flags remain default-off; 0 live requests by this delivery. | `DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md`. |

## 2. Storage architecture decision

### 2.1 Split: PostgreSQL metadata, durable local filesystem bytes

The adopted design keeps **two distinct planes**:

- **PostgreSQL (metadata plane):** tenant ownership, opaque artifact identifiers, digests, byte/dimension metadata, provenance/restriction JSONB, retention lifecycle columns, observation identities, reference profiles and immutable versions, and retention events. PostgreSQL never stores raw capture bytes.
- **Durable local filesystem behind a storage abstraction (byte plane):** content-addressed artifact bytes. The abstraction is the only path by which bytes are written, verified and read; callers receive opaque reference identifiers, never filesystem paths or URLs.

This split is stated in the migration itself: `migrations/versions/0013_durable_evidence.py` opens with “PostgreSQL stores only metadata and opaque identifiers. Artifact bytes live in a local, content-addressed filesystem backend behind a storage abstraction; no raw filesystem path is exposed through this schema or any API built on it.” The `intel_artifacts.storage_key` column is bounded to 255 characters and constrained with the other metadata, not used as a public locator.

### 2.2 Durability claims — exact limits

| Claim | Status | Meaning |
|---|---|---|
| Process restart (same host, same durable filesystem mount) | **STORE CAPABILITY IMPLEMENTED — END-TO-END APP WIRING INCOMPLETE** | The store writes bytes durably and validates them on retrieval; `persistence/service.py` persists artifacts only when explicit `data` bytes are supplied. `app.py` now hands authorized screenshot bytes to the durable pipeline and resolves durable artifacts before the process-local fallback, so a normal scan can produce a durably resolvable screenshot. Any restart evidence must be read for whether it exercises the store directly or the app path (`DIE_09_IMPLEMENTATION_REPORT.md §4`). |
| Host replacement / replica failover | **NOT MEASURED — DO NOT CLAIM** | The local filesystem is not a shared/replicated object store. A different host without the same durable mount cannot resolve bytes from metadata alone. No multi-replica, shared-storage or host-loss durability is claimed by local tests. |
| Neon / external deployment | **NOT PERFORMED** | No deployment, no external endpoint, no production installation was created by DIE-09. |

The distinction is deliberate: restart durability is a property of a process losing in-memory state while the host and its local durable storage persist; host replacement additionally loses that storage. DIE-09 measures **store-level cross-process byte retrieval** in a controlled local run and does **not** establish end-to-end scan-screenshot restart durability (final restart artifact `PARTIAL` with verified investigation persistence; see `DIE_09_IMPLEMENTATION_REPORT.md §4`). It explicitly does not prove host replacement either.

## 3. Migration revision and schema invariants

**Revision:** `0013_durable_evidence`; `down_revision = "0012_provider_accounting"`; file `migrations/versions/0013_durable_evidence.py`. It is additive: five new tables, no rewrite of historical observations.

| Table | Role | Key invariants observed in source |
|---|---|---|
| `intel_artifacts` | Content-addressed byte metadata | `sha256` constrained to 64 lowercase hex; `byte_length`/dimensions non-negative; `retention_status ∈ {ACTIVE, PENDING_DELETE, DELETED}`; unique `(organization_id, artifact_id)` and `(organization_id, sha256)`. The **tenant-scoped unique digest is the dedup identity**. |
| `evidence_observations` | Append-only observation rows | `content_fingerprint` and `identity_digest` are hex64; distinct `source_observed_at`, `collected_at`, `ingested_at`; four algorithm/transformation/reference/schema version columns; `payload` JSONB; `lifecycle_status ∈ {ACTIVE, RETIRED}`; composite FK to `scans(id, organization_id)` and to `intel_artifacts(artifact_id, organization_id)` with `RESTRICT` on the artifact. Unique `(organization_id, identity_digest)`. |
| `reference_profiles` | Tenant brand/profile | Unique `(organization_id, brand, source)`; `status ∈ {ACTIVE, SUPERSEDED, ARCHIVED}`; `current_version_id`; permission/limitation metadata in JSONB. |
| `reference_versions` | Immutable version rows | `version > 0`; `status ∈ {IMMUTABLE, SUPERSEDED}`; unique `(organization_id, profile_id, version)`; `content_fingerprint` hex64; provenance, permission and artifact references carried with the row. |
| `retention_events` | Audit trail | `mode ∈ {DRY_RUN, APPLY}`; `actor_user_id`; `reason_code`, `dry_run`, `affected_count`, `detail` JSONB. Every Apply is preceded by an auditable Dry-run path. |

**RLS / grants:** all five tables have `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`; an owner policy exists for maintenance only, and the application role `proteus_app` gets tenant-predicated SELECT/INSERT policies using `public.current_organization_id()`. UPDATE is granted only on narrow lifecycle columns — `retention_status/retention_until/deleted_at/updated_at` on artifacts, `lifecycle_status/retention_until/deleted_at/updated_at` on observations, and `status/current_version_id/updated_at` on profiles. **No application DELETE grant exists**, and `reference_versions` has no application UPDATE grant at all, so an approved version cannot be silently rewritten. Composite tenant-aware foreign keys prevent cross-tenant references. The downgrade is reversible on disposable databases only and drops the five tables with their policies and grants.

## 4. Dedup: exact SHA-256 identity vs perceptual comparison

| Hash class | Role in DIE-09 | Not used for |
|---|---|---|
| **Exact artifact SHA-256** | **Byte identity and dedup only.** `intel_artifacts.sha256` is a 64-hex digest; `(organization_id, sha256)` is unique, so identical bytes from one tenant are stored once. Retrieval validates byte length/digest and preserves 403/404 authorization behaviour. | Never interpreted as similarity, legitimacy, maliciousness or risk. |
| `content_fingerprint` / `identity_digest` (hex64) | Stable, tenant-scoped identity of an observation's contents and of a comparison row; enables idempotent re-ingest without duplicate histories (`DIE-GAP-231`). | Not a scoring input. |
| Perceptual hashes (DIE-08 dhash/ahash/phash) | Comparison helpers from the controlled visual engine, reported with per-method algorithm identity and explicit `UNAVAILABLE`/`BLOCKED`/`FAILED` states. | **Never** used as artifact identity, dedup key, permanent observation key or a production detector; DIE-08's controlled similarity is explicitly not real-world phishing detection. |

The rule is: **exact SHA-256 decides “is this the same byte object?”; perceptual methods only describe “how do two already-identified captures compare?”** and even that comparison is a controlled, credit-free observation. Dedup is **tenant-scoped**: uniqueness is `(organization_id, sha256)`, so two tenants with identical bytes each retain their own metadata, permissions and lifecycle; no cross-tenant blob sharing or cross-tenant resolution is implied or permitted.

## 5. Immutable reference versions and temporal semantics

- A reference profile is selected within its tenant by brand/source; each new approved intake creates a new `reference_versions` row with a positive integer `version`, `IMMUTABLE` status, its own `content_fingerprint`, asset metadata, permission and provenance. Superseding a version changes `reference_profiles.current_version_id`, not the old bytes or the old row.
- The change engine treats a difference in reference version (or algorithm/capture/preprocessing version) as `INCOMPARABLE`, not as a visual change — see `DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md §3`.
- Temporal ordering separates **PROTEUS investigation / first-seen / last-seen times** from **source-reported times**; unavailable, expired, stale and conflicted observations are never rendered as removals or proof of safety.

## 6. Provider-policy sink enforcement

DIE-09 reuses the existing policy-sink boundary; it does not weaken or bypass it. Stored historical observations remain subject to the typed downstream sinks for display/export/derived-intelligence/report/external-AI: a provider-attributed value with incomplete lineage or a tenant mismatch is denied at the sink regardless of whether it came from a live call or a stored row. Approval metadata (`permission`, `license_ref`, provenance, restrictions) travels with reference versions and artifact metadata; a denied or expired permission yields `UNAVAILABLE`/`STALE`, never a silent fallback or cross-tenant reference. No provider flag is enabled and no live request is made by this checkpoint.

## 7. What DIE-09 does not change

- No scoring weight, tier, confidence or budget is changed; `NO_THREAT_VERDICT` and `NO_SCORING_CREDIT` semantics are preserved.
- No historical observation is rewritten when an identity key or reference version changes; new rows and versions are appended.
- No continuous monitoring, scheduling, alerting, external write or automatic remediation is introduced.
- No raw source feed redistribution, no acquisition and no human annotation is created.
- **Incomplete capability, reported separately:** the durable byte backend and metadata schema are implemented, but the scan application path still supplies screenshot references as process-local metadata only. The finding-level `historical_intelligence` projection is now populated as a bounded current-outcome summary, not a full multi-investigation history view; stored history is served by the `/api/durable/*` routes. Both limits are tracked in `DIE_09_IMPLEMENTATION_REPORT.md §5` and are not silently treated as delivered.

## 8. Evidence inventory

- Migration: `migrations/versions/0013_durable_evidence.py` (revision `0013_durable_evidence`, down-revision `0012_provider_accounting`).
- Change engine: `core/temporal/` and `tests/test_die09_change_detection.py` (kinds, outcomes, normalization, idempotency and no-verdict assertions).
- Frontend read-only historical views: `frontend/src/types/proteus-api.ts`, `frontend/src/lib/presentation.ts`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/tests/die09-history.test.mjs`.
- Measured storage/performance, restart and browser-E2E artifacts: `docs/intelligence/benchmarks/artifacts/` and `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §4`; labels and denominators are stated in each artifact, and local/controlled results are not extrapolated.
- Cross-references: `DIE_08_VISUAL_BEHAVIORAL_ARCHITECTURE.md §6`, `DIE_09_TEMPORAL_INTELLIGENCE_AND_CHANGE_DETECTION.md`, `DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3i`.
