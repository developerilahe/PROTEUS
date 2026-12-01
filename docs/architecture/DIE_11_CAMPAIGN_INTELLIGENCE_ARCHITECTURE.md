# DIE-11 — Campaign Intelligence / Relationship Architecture

**Status:** controlled, additive, shadow/experimental implementation. This document creates no scoring weight, threshold, probability, campaign detection rate, attacker attribution, provider activation, live request, acquisition or deployment. **Date:** 2026-11-30. **Implementation baseline:** `1a67d8325236488085beb1c623d63bd6a653e803`. The final integrated SHA, full test suite and CI result are verified by the parent session on the final integrated SHA and are recorded in the parent's final owner response; they are not asserted here.

**Immediate order after DIE-11: DIE-12 → DIE-13–16.** G3-B, G3-C and G4 remain NOT PASSED; DIE-06 production promotion remains DEFERRED. No continuous monitoring is implemented by DIE-11.

## 1. Boundary and the four claim levels

DIE-11 consumes only evidence admitted by the DIE-10 eligibility matrix with lineage intact. It runs an offline, deterministic relationship engine whose output is `enforcement = SHADOW_EXPERIMENTAL`, `algorithm_version = die11-relationships-v1`. Nothing in this checkpoint feeds a finding gate, legacy score, tier, takedown rule or promotion decision.

The system deliberately separates four levels that must never be collapsed in prose, UI, export or AI context:

| Level | Where it appears | What it is | What it is **not** |
|---|---|---|---|
| 1. Observed technical relationship | Typed edge (`RelationshipEdge`), e.g. `RESOLVES_TO`, `PRESENTS_CERTIFICATE`, `USES_NAMESERVER` | A source-attributed observation that two canonical/resource nodes were seen in a defined relation, with observation IDs and time window | Ownership, common control, maliciousness |
| 2. Derived association | `Strength` category plus a cluster in `infrastructure`, `visual_asset` or `behavioral` category | A bounded, explainable association over admissible evidence, with restrictions and correlation groups | A verdict or a probability; a measure of real-world co-operation |
| 3. Corroborated investigation cluster | `CORROBORATED_INVESTIGATION` cluster category (≥2 independent correlation groups and at least `CORROBORATED_ASSOCIATION` edge) | An analyst-work-ordering association built from independently sourced observations | An independently documented campaign or a finding of common control |
| 4. Independently documented campaign | `INDEPENDENTLY_DOCUMENTED_CAMPAIGN` category, reachable only via a `DOCUMENTED_RELATIONSHIP` edge whose lineage (`documented_by`, `provider_record_id`, `attribution`) is verified | A claim carried by **supplied independent documentation**, not inferred from infrastructure or similarity | A conclusion produced by clustering; an attribution of the actor; a measured campaign detection rate |

DIE-11 created no independent campaign documentation, no independent threat label and no campaign detection measurement. Controlled relationship correctness is **not** real-world campaign attribution accuracy.

## 2. Clustering-path inventory

| Path | Files | Role in DIE-11 |
|---|---|---|
| Legacy (pre-existing, unwired) | `core/analysis/correlation.py`, `core/analysis/clustering.py` | `build_correlation_index` / `cluster_campaigns` with hard-coded weights (SHARED_IP 40, NS 25, TLS 35, ASN 10), `CAMP-###` IDs derived from a mutable payload and infrastructure-only union membership. Retained but **not promoted**, not used by DIE-11 decisions, and explicitly not a source of new weights. DIE-GAP-314/315 remain the reason this path is not authoritative. |
| DIE-11 engine (new, offline) | `core/relationships/{contract,taxonomy,eligibility,correlation,graph,cluster,engine}.py` | Gate → correlate → type → bound → cluster. No I/O, no network, no provider, no score. |
| Frozen benchmark reference (new) | `scripts/eval/die11_benchmark.py` + frozen artifacts | Deterministic comparator (`die11-relationship-policy-v1`) over controlled cases. **Not the live engine**: `backend_status = AVAILABLE_ADAPTER_NOT_COUPLED`, `cross_check = NOT_RUN`. |
| Persistence / read API (new) | `migrations/versions/0014_relationship_intelligence.py`, `persistence/relationship_models.py`, `persistence/relationship_store.py`, `persistence/routes.py` | Tenant-scoped append/version/read surfaces only; no automated dispatch. |
| Presentation (new) | `frontend/src/components/workbench/DossierPane.tsx`, `frontend/src/lib/presentation.ts`, `frontend/src/types/proteus-api.ts` | Additive Relationships tab with graph and table fallback; never a decision input. |

## 3. Entity model and stable identity

`core/relationships/contract.py` defines 17 `EntityKind` values: `DOMAIN`, `HOST`, `IP`, `ASN`, `CERTIFICATE`, `SAN`, `NAMESERVER`, `MAILSERVER`, `FAVICON`, `ASSET`, `DOM_SIGNATURE`, `OCR_TEXT`, `URL`, `DESTINATION`, `CANONICAL_ENTITY`, `RESOURCE`.

- `EntityRef` identity is `tenant_id | kind | canonical value | canonical_scope`. Values are normalised (lowercase, single trailing dot removed); `source` and `provenance` are deliberately **excluded** from identity, so the same resource observed by two providers is one node.
- Edges use a stable `edge_id` digest over tenant + source key + target key + relationship type + direction. Mutable evidence, strength and timestamps never change edge identity.
- Clusters use a `cluster_id` digest plus a positive `version`, `previous_version`, `lineage`, `created_at`/`updated_at` and a status in `PROVISIONAL`/`ACTIVE`/`SUPERSEDED`/`HISTORICAL`. Identity survives membership change.
- `core/relationships/graph.py` builds tenant-local resource adjacency with explicit degree/prevalence, never an entity-to-entity clique through a shared resource. A lexical permutation, shared IP/ASN, shared certificate/SAN or favicon is **not** an entity identity. Reference-version mismatch remains `INCOMPARABLE` (ineligible), per DIE-03/DIE-10 handoff.

## 4. Relationship taxonomy, eligibility and strength

14 `RelationshipType` values are defined in `core/relationships/taxonomy.py`: `RESOLVES_TO`, `USES_NAMESERVER`, `USES_MAILSERVER`, `ROUTED_VIA_ASN`, `PRESENTS_CERTIFICATE`, `LISTED_IN_CERTIFICATE`, `SHARES_EXACT_ASSET`, `SHARES_SIMILAR_ASSET`, `SHARES_FAVICON`, `STRUCTURAL_RESEMBLANCE`, `REDIRECTS_TO`, `FORM_REFERENCES_DESTINATION`, `TEMPORALLY_ASSOCIATED`, `DOCUMENTED_RELATIONSHIP`. Each has descriptive semantics (category, ceiling, direction, hub-proneness, `shared_control_forbidden`, `support_only`, `requires_overlap`) — no numeric weight.

`Strength` is a qualitative, ordered category: `CONTEXTUAL_ASSOCIATION` < `LIMITED_ASSOCIATION` < `CORROBORATED_ASSOCIATION` < `DISTINCTIVE_TECHNICAL_ASSOCIATION` < `INDEPENDENTLY_DOCUMENTED_RELATIONSHIP`, plus `UNKNOWN_OR_CONFLICTED`. `bounded_strength()` takes the **weakest** applicable ceiling; it never adds, averages or promotes.

`core/relationships/eligibility.py` reuses DIE-10 principles: one observation is admitted to a *use*, never to a verdict. Outcomes are `ELIGIBLE`, `BRAND_ONLY`, `CONTEXT_ONLY`, `HISTORICAL_ONLY`, `INELIGIBLE`, `UNAVAILABLE`, each with a strength ceiling. Exclusions carry reason codes for entity/scope mismatch, tenant mismatch, failure-not-negative, bad/incomplete provenance, prohibited data use, denied/expired permission, stale/expired freshness, unsupported or version-incompatible comparators, OCR-unavailable, visual-supporting-only, shared-resource-only, ownership-context-only, temporal-non-overlap, and incomplete independent-abuse/documentation lineage. Fixture, synthetic, generated-hypothesis, caller-supplied and research-only values are never promoted to live relationship claims.

Explicit forbidden claims are enumerated in `taxonomy.py::FORBIDDEN_CLAIMS` (for example `SHARED_IP_IS_NOT_COMMON_CONTROL`, `CDN_TERMINATION_IS_NOT_OWNERSHIP`, `TENANT_LOCAL_FREQUENCY_IS_NOT_GLOBAL_RARITY`, `CLUSTER_SIZE_IS_NOT_IMPACT`, `MEMBERSHIP_DOES_NOT_INHERIT_A_THREAT_VERDICT`, `TIMEOUT_IS_NOT_AUTHORITATIVE_REMOVAL`, `NO_THREAT_VERDICT_IS_NOT_A_BENIGN_LABEL`).

## 5. Shared-infrastructure and correlation safeguards

- `core/relationships/correlation.py` collapses duplicate/co-captured evidence into deterministic `CorrelationGroup`s keyed by source group, fingerprint, certificate (including SAN-of-cert), capture/resource group, lineage (repeated historical persistence), derived-from and source+entity signature. Each group contributes **at most one** evidence unit (`CONTRIBUTION_PER_GROUP = 1`). Contradictions (opposing polarity for the same signal/entity) are preserved as pairs; they are never averaged or merged away.
- Corroboration requires **≥2 independent upstream groups**, a baseline strength of at least `LIMITED_ASSOCIATION`, and a relationship semantics ceiling of at least `CORROBORATED_ASSOCIATION`; it advances strength by at most one category, bounded by the semantics ceiling. Shared-upstream duplicates and repeated history persistence do not count as independent support.
- `core/relationships/graph.py`: structural hub thresholds are `HUB_DEGREE_THRESHOLD = 6` and `HUB_PREVALENCE_THRESHOLD = 6` (the frozen benchmark authors an 8-degree hub case); neighbour traversal is capped at `MAX_NEIGHBORS = 16` and cluster membership at `MAX_CLUSTER_MEMBERS = 64`. Hub-prone relationship types and any hub-flagged resource are forced to `CONTEXTUAL_ASSOCIATION` with `SHARED_RESOURCE_NO_COMMON_CONTROL` and `TENANT_LOCAL_FREQUENCY_ONLY`.
- `core/relationships/cluster.py` excludes hub-prone, requires-overlap, shared-resource-restricted, non-overlapping-temporal, conflicted and non-`OBSERVED` edges from union. A single low-strength edge (`WEAK_BRIDGE_RANK = 1`) cannot join two groups that already contain ≥2 members. No all-pairs explosion: edges derive from the inverted resource index, not the entity cross product.
- Cluster category is assigned conservatively: `INDEPENDENTLY_DOCUMENTED_CAMPAIGN` only with a verified `DOCUMENTED_RELATIONSHIP` edge; `CORROBORATED_INVESTIGATION` only with ≥2 correlation groups and at least `CORROBORATED_ASSOCIATION`; otherwise the dominant non-campaign category.

## 6. Temporal rules, stable clusters and merge/split

Edges carry `first_observed_at`, `last_observed_at`, `valid_from` and `valid_to`. `HISTORICAL_ONLY` observations produce `EdgeStatus.HISTORICAL` edges capped at `LIMITED_ASSOCIATION`. Non-overlapping validity windows add `NON_OVERLAPPING_TEMPORAL_EVIDENCE`, force `HISTORICAL` status and cap strength; `TEMPORALLY_ASSOCIATED` requires overlap. A timeout/failure is `UNAVAILABLE`, never an authoritative removal. Historical observations are retained, not rewritten.

Cluster identity resolution (`_resolve_identity`) matches a new group to a prior cluster at Jaccard membership overlap ≥ `MIN_OVERLAP = 0.5`. The unchanged anchor keeps `cluster_id` and increments `version` on membership/edge change or merge; a split takes a new digest ID with `SPLIT_FROM` lineage. Merges record `MERGED` lineage for every parent; membership changes record `MEMBERSHIP_CHANGED`. Each parent may be inherited by only one child and deterministic collision re-digesting retains both lineages. `recompute()` re-clusters the last `observe()` edges against supplied prior clusters while preserving edge identities.

## 7. Ownership safety, persistence and RLS

Verified ownership is admitted only as `CONTEXT_ONLY` with `OWNERSHIP_CONTEXT_ONLY_NOT_UNAUTHORIZED`; verified-owned/authorised domains are never auto-flagged. Cross-tenant observations are ineligible at the gate and denied again at the database boundary.

Migration `0014_relationship_intelligence` adds five tables — `relationship_edges`, `relationship_evidence`, `relationship_clusters`, `cluster_versions`, `cluster_members` — with composite tenant foreign keys, FORCE ROW LEVEL SECURITY on all five, narrow app `INSERT`/`SELECT` plus column-scoped `UPDATE` grants, no application `DELETE`, tenant-keyed stable UUIDs, uniqueness on edge/cluster identity digests, and retention/lifecycle columns. Evidence references point to DIE-09 observation digests/artifact IDs; raw bodies and secrets are not copied into relationship rows. The store provides idempotent `put_edges`, versioned `put_cluster`, tenant-scoped reads, `cluster_changes`, `recompute` and `retention_dry_run`.

## 8. API, export and frontend

Eight tenant-authenticated read routes are added under `/api/relationships`: entity relationships, investigation clusters, cluster detail/members/evidence/versions/changes, and graph. The integration flow reuses already-collected `observations_by_domain` and DIE-10 URL-evaluation records — no new collection, expansion scan or budget change — through the real `RelationshipEngine` and `RelationshipStore`. Reads are capped (graph ≤100, others ≤200; offset ≤1000; cursor pagination on store-backed reads), ordered deterministically, and a generic graph query route (`POST /api/relationships/graph/query`) returns 404. Response models are additive and bounded; no caller-supplied relationship payload, no provider call, no alert/ticket/webhook dispatch. Only persisted server-generated explanations (`source = SERVER_GENERATED`) from authorised edges may enter the AI prompt; forged caller data is dropped and no new external AI call is made.

The frontend adds a Relationships tab (`DossierPane`) with a deterministic graph layout, an equivalent table/list fallback, type filters, hub hiding, historical-vs-current toggle and explicit `UNAVAILABLE`/`NONE_RECORDED` wording. The DTO fields are optional so historical payloads deserialize without migration.

**Verified integration limitation:** in the final real-application browser run, the eight routes were discovered in OpenAPI (61 paths) but `relationship_dto_in_schema = false`, `relationship_envelopes = 0`, `edge_count = 0`; the scan did not produce a relationship envelope, so eight relationship-specific browser steps are `UNAVAILABLE`. The UI code, API routes and read-back paths exist; end-to-end population of the finding-facing envelope from a real scan is **not demonstrated**.

## 9. DIE-10 follow-up outcomes

The DIE-10 §8 handoff is implemented: eligible campaign evidence only; canonical entity relationships; conservative correlation groups retained as context; shared infrastructure explicitly not common control; independent evidence requirements; and restrictions on common-control conclusions. Legacy score/tier/gates and takedown advice remain authoritative. Zero new weights, thresholds, probabilities or policy promotions; `calibration_status` remains blocked pending independent labels. DIE-10's controlled benchmark comparator remains uncoupled from the live engine; the same honest boundary is preserved here (`cross_check = NOT_RUN`).

A bounded DIE-10 follow-up diagnosed the earlier authorized-export read timeout without rewriting DIE-10's reports: nested screenshot reference timestamps were left as `datetime` objects by Python-mode serialization, and an undrained uvicorn stdout pipe amplified the resulting JSON 500 into apparent timeouts on all routes. The fix uses JSON-mode projection plus a narrow deterministic JSON default that still raises on unknown objects; no timeout was extended. Controlled HTTP probe: JSON 200 / CSV 200 / takedown 200 / health 200; the DIE-10 export step is recorded as PASS at HTTP level in `die11_export_validation.json` while the committed DIE-10 artifact files retain their historical UNAVAILABLE report. Three legacy defects (E1–E3 in `risk.py`, `scoring.py`, `impact.py`) were inspected and explicitly **not modified** — those files are outside scope, and no cluster-size-derived risk points or held-out tuning were introduced.

## 10. DIE-12 handoff and boundaries

Handed to DIE-12: stable entity and cluster identities with versions/lineage; historical observations and change events (`cluster_changes`, version records); idempotent investigation execution (`put_edges`/`put_cluster` identity semantics); resource limits (hub thresholds, neighbour cap, membership cap, bounded API lists); ownership/permission boundaries (eligibility gate, RLS, restricted evidence); and monitoring prerequisites (persisted edges, clusters, versions, evidence references and read routes).

**No continuous monitoring, watchlist, scheduler, alert, acknowledgement, deduped notification or connector is implemented.** Empirical discovery/detection gaps remain OPEN; precision/recall remain UNKNOWN with 0 independent threat labels; no attacker attribution, common-control probability or campaign detection rate is produced. See `DIE_11_CONTROLLED_RELATIONSHIP_BENCHMARK.md`, `DIE_11_RELATIONSHIP_SECURITY_AND_ATTRIBUTION_BOUNDARIES.md` and `DIE_11_IMPLEMENTATION_REPORT.md`.
