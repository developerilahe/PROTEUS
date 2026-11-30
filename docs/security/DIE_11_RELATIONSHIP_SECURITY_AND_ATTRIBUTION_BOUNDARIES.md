# DIE-11 — Relationship Security and Attribution Boundaries

**Status:** controlled, additive, shadow/experimental implementation; no gate pass, no campaign attribution, no monitoring, no live request and no deployment. **Date:** 2026-11-30. Baseline `1a67d8325236488085beb1c623d63bd6a653e803`; final integrated SHA, full suite and CI are verified by the parent session on the final integrated SHA.

## 1. Threat model and non-goals

DIE-11 must not convert shared infrastructure, lexical similarity or tenant-local frequency into a claim about a common operator, ownership, maliciousness or a takedown. It must not allow cross-tenant observation, caller-supplied relationship data or provider-restricted evidence to become a persisted or exported relationship claim. It must not create a scheduler, alert, connector or notification path.

`core/relationships/taxonomy.py::FORBIDDEN_CLAIMS` makes these limits machine-readable, including `SHARED_IP_IS_NOT_COMMON_CONTROL`, `SHARED_ASN_IS_NOT_COMMON_CONTROL`, `CDN_TERMINATION_IS_NOT_OWNERSHIP`, `SHARED_CERTIFICATE_OR_LARGE_SAN_IS_NOT_OWNERSHIP`, `COMMON_NAMESERVER_OR_MAILSERVER_IS_NOT_COMMON_CONTROL`, `GENERIC_FAVICON_OR_FRAMEWORK_IS_NOT_DISTINCTIVE`, `IDP_PAYMENT_OR_GENERIC_LOGIN_IS_NOT_DISTINCTIVE`, `TENANT_LOCAL_FREQUENCY_IS_NOT_GLOBAL_RARITY`, `CLUSTER_SIZE_IS_NOT_IMPACT`, `MEMBERSHIP_DOES_NOT_INHERIT_A_THREAT_VERDICT`, `NON_OVERLAPPING_TIME_IS_NOT_CO_LOCATION`, `TIMEOUT_IS_NOT_AUTHORITATIVE_REMOVAL`, `UNKNOWN_OWNERSHIP_IS_NOT_UNAUTHORIZED`, `RESEMBLANCE_IS_NOT_OWNERSHIP_OR_AUTHORIZATION`, `NO_THREAT_VERDICT_IS_NOT_A_BENIGN_LABEL`.

## 2. Eligibility and fail-closed behaviour

`core/relationships/eligibility.py` admits an observation to a *use*, never to a verdict. Denials carry reason codes: entity/scope mismatch, `TENANT_MISMATCH`, failure-not-negative and `TIMEOUT_IS_NOT_REMOVAL`, bad or incomplete provenance (`FIXTURE`, `GENERATED_HYPOTHESIS`, `CALLER_SUPPLIED`, `INCOMPLETE_LINEAGE`, `INCOMPLETE_DERIVATION_LINEAGE`), prohibited data use (`NO_REDISTRIBUTION`, `RESEARCH_ONLY`, customer-display/derived-use prohibitions), denied/expired permission, `STALE`/`EXPIRED` freshness, unsupported or version-incompatible comparator (`INCOMPARABLE_REFERENCE_VERSION`), `OCR_UNAVAILABLE`, visual-supporting-only, shared-resource-only, ownership-context-only, and incomplete independent-abuse/documentation lineage. Research-only WhoisDS NRD is excluded by `RESEARCH_ONLY`.

Correlation prevents strength inflation: each upstream/capture/lineage/derived group contributes one unit; shared-upstream duplicates and repeated historical persistence are not corroboration; contradictions are preserved as pairs and force `UNKNOWN_OR_CONFLICTED`. Only ≥2 *independent* groups can advance strength one category, and never above the relationship semantics ceiling.

## 3. Resource and graph abuse limits

- Shared resources are explicit nodes; the index does not create entity-to-entity cliques through a common IP/ASN/certificate/nameserver/favicon.
- Hub-prone types and hub-flagged resources are forced to `CONTEXTUAL_ASSOCIATION` with `SHARED_RESOURCE_NO_COMMON_CONTROL` and `TENANT_LOCAL_FREQUENCY_ONLY`.
- Bounds: `MAX_NEIGHBORS = 16`, `MAX_CLUSTER_MEMBERS = 64`, `HUB_DEGREE_THRESHOLD = 6`, `HUB_PREVALENCE_THRESHOLD = 6`; benchmark hub cases 38 and weak-bridge cases 2 produced **0 hub edges and 0 weak-bridge merges at C6**.
- Weak low-strength edges cannot join two already-formed (≥2-member) groups; hub-prone/overlap-required/shared-resource/non-overlapping edges are excluded from union entirely.
- Read routes are bounded and paginated; no unrestricted graph query exists (`test_no_unrestricted_graph_query_route`).

## 4. Ownership and permission safety

Verified ownership is admitted only as `CONTEXT_ONLY` with `OWNERSHIP_CONTEXT_ONLY_NOT_UNAUTHORIZED`; verified-owned/authorised domains are never auto-flagged. Cross-tenant evidence is rejected at the gate and again at the database boundary. In the real-application browser run, foreign-tenant results access returned **404** and `owner_dto_in_foreign_response = false`, so no owner relationship DTO leaked. Compromise is preserved as evidence but still requires attribution; no ownership, authorisation or maliciousness conclusion follows from membership.

## 5. Persistence, RLS and retention

Migration `0014_relationship_intelligence` (down-revision `0013_durable_evidence`) adds five tables — `relationship_edges`, `relationship_evidence`, `relationship_clusters`, `cluster_versions`, `cluster_members` — all with `FORCE ROW LEVEL SECURITY`, tenant-composite foreign keys to `organizations`, `scans`, DIE-09 `intel_artifacts` and `evidence_observations`, tenant-keyed stable UUIDs, and unique identity digests for idempotent writes. App role receives `INSERT`/`SELECT` and narrow column-level `UPDATE` only; **no `DELETE`**, no update of identity digest or raw payload; no secret/body columns. Lifecycle, `retention_until` and soft-delete columns support controlled retention. Historical observations are appended, never rewritten; cluster versions are immutable records with lineage.

Controlled validation (`die11_migration_rls.json`, disposable loopback PostgreSQL with `die07b-disposable-marker`, non-Neon): upgrade, downgrade to `0013_durable_evidence` and re-upgrade to head all `PASS`; five tables absent after downgrade and present after upgrade/reupgrade; 14 composite FKs, 31 named indexes, RLS enabled+forced with four policies on each of five tables; restriction checks `app_has_delete = false`, `app_can_update_digest = false`, `app_can_update_payload = false`, no secret/body columns; `python -m pytest -q tests/test_relationship_persistence.py` **8 passed**, overall **PASS**. Replica/multi-worker and host-loss behaviour remain NOT MEASURED.

## 6. API, export, AI and frontend boundaries

Eight tenant-authenticated read routes (`/api/relationships/...`) return bounded response models (graph ≤100, others ≤200, offset ≤1000, cursor pagination); `POST /api/relationships/graph/query` returns 404. Only persisted server-generated explanations from authorised edges may reach the AI prompt; forged caller relationship data is dropped. Ownership context-only signals and provider-policy sinks remain enforced on persisted evidence, and only artifact references (no raw bodies or paths) are stored. The frontend Relationships tab renders an additive graph/table view with explicit `UNAVAILABLE`/`NONE_RECORDED` states, hub hiding and historical-vs-current labelling; no displayed association feeds a gate, tier, score or takedown action.

Export validation in the final real-application run: authenticated `/api/export/json` returned **200** with 120,408 bytes and `provenance_label_present = true`; `/api/export/csv` returned **200** with 7,289 bytes but `provenance_label_present = false`; `/api/takedown/{domain}` returned **422** with 80 bytes. `sensitive_token_hits = []`. Therefore provenance survival is asserted **for the JSON export only**; the CSV/takedown responses were bounded and token-free but did not show a provenance label, so no provenance claim is made for them.

`die11_export_validation.json` (`COMPLETE_CONTROLLED`) additionally records the root cause of DIE-10's earlier export timeout and its bounded repair: nested screenshot timestamp serialization raised a JSON `TypeError`, and an undrained uvicorn stdout pipe made all routes appear to time out. JSON-mode projection and a narrow JSON default (which still raises on unknown objects) fixed it without extending timeouts. A controlled HTTP probe returned JSON 200 / CSV 200 / takedown 200 / health 200, with 0 live requests, 0 provider activations, 0 scoring changes and 0 new external AI calls. The DIE-10 browser export check is recorded as PASS at HTTP level with provenance and shadow markers and no token hits, while the committed DIE-10 artifacts retain their historical UNAVAILABLE report. No DIE-10 weight, threshold, tier or gate was changed.

## 7. Browser E2E boundary (from `die11_browser_e2e.json`)

Real FastAPI + React + Playwright Chromium against the db_safety-verified disposable loopback PostgreSQL with controlled local fixtures: **PARTIAL — 12 PASS / 8 UNAVAILABLE / 0 FAIL**. PASS evidence includes real login, investigation and screenshot flow, 6 findings / 6 durable observations, JSON export with provenance, tenant denial, refresh preservation and no successful external request (7 external requests aborted, 0 external responses, 0 live provider requests, 0 mocked fetches, no Neon). All eight relationship-specific steps — distinct shared-relationship investigation, related-entity display, explanation, evidence references, shared-infrastructure safeguards, CDN hard negative, historical cluster update, stable identity version — are `UNAVAILABLE`: real scan results carried `relationship_envelopes = 0`, `edge_count = 0` and `relationship_dto_in_schema = false`, even though eight relationship API paths were discovered in OpenAPI. No browser evidence of an end-to-end populated relationship UI is claimed.

## 8. Attribution boundary and DIE-12 handoff

An observed technical relationship, a derived association, a corroborated investigation cluster and an independently documented campaign remain four distinct levels (see `DIE_11_CAMPAIGN_INTELLIGENCE_ARCHITECTURE.md §1`). No common-control probability, attacker attribution, campaign detection rate or new weight/policy promotion is produced. Empirical and discovery gaps stay OPEN; 0 independent threat labels, precision/recall UNKNOWN.

Handoff to DIE-12: stable entity/cluster identities with versions and lineage; historical observations and cluster change events; idempotent investigation execution; resource limits; ownership/permission boundaries; and monitoring prerequisites. **No continuous monitoring is implemented.**
