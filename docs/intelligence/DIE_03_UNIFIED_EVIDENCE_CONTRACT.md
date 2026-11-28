# DIE-03 — Unified Evidence Contract

**Status:** target contract; documentation only. No code/test/CI changes. No Neon, network or live scan was used.

**Evidence convention:** **CURRENT** = verified by reading the cited line at HEAD `3ca4ecc4`; **TARGET** = required contract. A concurrent DIE-03 implementation appeared during authoring; §1A records a verified snapshot of the additive evidence dimensions. Where snapshot and target differ, the difference is named explicitly — neither is silently treated as fixed. Re-verify at the final commit.

**Related:** `DIE_03_CANONICAL_ENTITY_IDENTITY.md` (identity keys), `DIE_03_PROVIDER_CONFORMANCE_MATRIX.md` (per-provider mapping), `DIE_02_BENCHMARK_SPECIFICATION.md:65` (B4), `DIE_02_BASELINE_RESULTS.md:40-46`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:15,49-51`.

---

## 1. Current implementation inventory (verified)

| Concern | CURRENT implementation | Limitation |
|---|---|---|
| Record type | frozen dataclass `EvidenceObservation` with 18 fields (`core/intelligence/evidence.py:70-93`) | No separate `outcome`, `scope` or lineage-of-collection fields. |
| Vocabulary | `EvidenceType` (9 values, `:26-37`), `VerificationDimension` (5, `:39-45`), `CollectionStatus` (8, `:47-56`), `SourceIndependence` (4, `:58-63`), `ContradictionKind` (2, `:65-68`) | `NOT_ATTEMPTED` / explicit `UNAVAILABLE` / `HISTORICAL_OBSERVATION` are B4 evaluation labels (`evaluation/runners/evidence.py:29-49`), not `CollectionStatus` members. |
| Polarity | `EvidencePolarity` in `core/verification.py:57-65` (`POSITIVE/NEGATIVE/INCONCLUSIVE/GENERATED_ONLY/LEGACY`) | One field is asked to carry existence semantics and legacy fallback. |
| Freshness | `FreshnessState` and per-type TTLs in `core/intelligence/freshness.py:15-36,51-101`; `observed_at` only (`:60-65`) | Stored as a free-form string on observations (`evidence.py:92`); CT is always `HISTORICAL` (`:99`). |
| Provenance | `provider_id`, `upstream_source`, `request_id`, `reliability`, `raw_ref` (`evidence.py:76-89`); source required (`:99-100`) | `raw_ref` is opaque and capped; no chain of cached/original records. |
| Dedup / conflicts | `compute_fingerprint()` (`:130-146`), `make_observation()` (`:149-194`), `correlate()` (`:252-355`) | Fingerprint dedup keeps one record and only counts duplicates (`:267-279`); collection lineage of collapsed records is lost. |
| Translation | `core/intelligence/adapters.py:53-126,135-294`; no I/O (`:1-6`) | Some evidence types have no adapter (TXT/SPF/DMARC, CNAME/SOA/RCODE/TTL); fixture facts produce `LEGACY` polarity (`:277-293`). |
| API persistence | `EvidenceObservationSchema`, `EvidenceCorrelationSchema` (`core/schemas.py:129-177`); 20-observation deterministic cap (`app.py:690-693`) | Serialization is a direct field mirror; adding fields requires a compatibility decision. |

## 1A. Concurrent implementation snapshot (verified, not frozen)

Read during authoring while another agent was still editing `core/intelligence/evidence.py`. These are additive fields with conservative defaults; legacy `EvidenceObservationSchema` records still deserialize.

| Contract dimension | Verified implementation |
|---|---|
| Outcome | `CollectionOutcome{SUCCESS_WITH_VALUE, SUCCESS_WITHOUT_VALUE, FAILED, UNAVAILABLE, NOT_ATTEMPTED, POLICY_BLOCKED, UNSUPPORTED}` (`evidence.py:76-86`); legacy `CollectionStatus` retained at `:51-60`; mapping helper `:173-185`. |
| Polarity | `ObservationPolarity{POSITIVE, NEGATIVE, INCONCLUSIVE, NOT_APPLICABLE}` (`:88-95`), distinct from legacy `EvidencePolarity`; mapping `:187-195`. |
| Freshness | `ObservationFreshness{CURRENT, STALE, HISTORICAL, UNKNOWN, NOT_APPLICABLE}` (`:97-105`); contract reducer `:197-206`; finer states remain in `freshness.py`. |
| Provenance | `Provenance{DIRECT_OBSERVATION, PROVIDER_REPORTED, DERIVED, INFERRED, GENERATED_HYPOTHESIS, FIXTURE, SYNTHETIC_DISPLAY, LEGACY_UNKNOWN}` (`:107-118`). |
| Scope | `EntityScope{DOMAIN, REGISTRABLE_DOMAIN, URL, HOST, IP_ADDRESS, UNKNOWN}` (`:120-129`) plus `scope_key`, `tenant_id`, `provider_record_id`, `available_at` (`:239-243`). |
| Lineage / negatives | `derived_from`, `input_scope`, `transform_id`, `transformation_version`, `derived_at`, `negative_kind`, `reason_code` (`:244-250`); transforms registry `:163-171`; `current_observation_credit` flag `:251-253`. |
| Serialization | `EvidenceObservation.to_dict()` includes all new fields (`:263-301`); `core/schemas.py:129-150` has **not** yet been widened at snapshot time, so API payloads may still drop them — verify before claiming end-to-end evidence exposure. |

**Vocabulary drift to reconcile:** B4 uses `OBSERVED`/`EXPLICIT_NEGATIVE`/`UNAVAILABLE`/`FAILED`/`NOT_ATTEMPTED` (`evaluation/runners/evidence.py:29-49` at pre-edit HEAD). The implementation encodes an authoritative negative as outcome `SUCCESS_WITHOUT_VALUE` **plus** `NegativeKind` (`NXDOMAIN/NODATA/REGISTRY_NO_RECORD/REPUTATION_NO_MATCH`, `:131-138`), not as a standalone `EXPLICIT_NEGATIVE` outcome. DIE-04/B4 assertions must test the pair, not assume a same-named enum. `conflicts.py` and `provenance.py` (referenced under `TYPE_CHECKING` at `:18-19`) were also present at snapshot time: `core/intelligence/conflicts.py:1-40` defines `ConflictResolution`/`ConflictRecord` and imports `same_scope`/`usable_evidence` from `provenance.py`; `core/intelligence/provenance.py:1-40` defines `EvidenceIdentity` and provider-outcome mapping with no I/O or scoring. Verify their final exports before relying on them.

## 2. Target schema (field-by-field)

`observation` is one **immutable** record. All fields are JSON scalars or tuples so replay is byte-stable.

| Group | Field | Type / values | Status |
|---|---|---|---|
| Identity | `observation_id` | str, digest of identity + collection act | CURRENT (`evidence.py:172-174`); TARGET: include `identity_version` and tenant/scan scope in the digest inputs |
| Identity | `entity_id`, `entity_kind`, `identity_version` | typed identity key from `DIE_03_CANONICAL_ENTITY_IDENTITY.md` §2 | PARTIAL at snapshot: `identity_key` + `policy_version` exist (`core/identity.py:512-516`), but observation records do not yet carry them |
| Identity | `domain`, `evidence_type`, `dimension` | normalized A-label; `EvidenceType`; `VerificationDimension` | CURRENT (`evidence.py:72-74`) |
| **Outcome** | `outcome` | `OBSERVED`, `EXPLICIT_NEGATIVE`, `HISTORICAL_OBSERVATION`, `UNAVAILABLE`, `FAILED`, `NOT_ATTEMPTED`, `GENERATED_ONLY`, `UNKNOWN` | TARGET — B4 vocabulary (`evaluation/runners/evidence.py:29-49`); replaces the overloaded `CollectionStatus` as the primary axis |
| Outcome (legacy) | `status` | current `CollectionStatus` | CURRENT; retained as an input mapping (`adapters.py:53-64`) and serialized compatibility field |
| **Polarity** | `polarity` | `POSITIVE`, `NEGATIVE`, `INCONCLUSIVE`, `GENERATED_ONLY`, `LEGACY` | CURRENT (`verification.py:57-65`); must be independent of outcome (INV-01) |
| **Freshness** | `freshness` | `CURRENT/STALE/EXPIRED/HISTORICAL/FUTURE/UNKNOWN` | CURRENT value computed by `freshness.py:51-101`, stored as string (`evidence.py:92`); TARGET: typed field derived at construction, never from a provider flag |
| Freshness inputs | `observed_at`, `collected_at`, `expires_at`, `ttl_seconds`, `from_cache` | ISO-8601 UTC / int / bool | CURRENT (`evidence.py:78-80`, `adapters.py:82-105`) |
| **Provenance** | `provider_id`, `upstream_source`, `request_id`, `reliability`, `raw_ref` | str / opaque ref ≤256 chars | CURRENT (`evidence.py:76-89,94-100`) |
| **Scope** | `dimension`, `evidence_type`, `entity_id`, `subject_scope`, `tenant_id`/`scan_id` | closed enums + identity key + opaque scope IDs | PARTIAL: dimension/type/domain exist; tenant/scan scope and subject scope are TARGET |
| **Lineage** | `fingerprint`, `observation_id`, `independence`, `derived_from`, `cached_from`, `collection_attempt` | digests / `SourceIndependence` / tuple of IDs | PARTIAL (`evidence.py:84-88`, `:130-146`, `:252-305`); `derived_from`/`cached_from` are TARGET |
| Value | `value` | str ≤256 chars or `None` | CURRENT (`evidence.py:19,82,94-96`) |
| Error | `error_class`, `reason_code` | stable strings, no raw payload/token | PARTIAL (`evidence.py:87`; reason code TARGET, matches ownership style at `domain_ownership/service.py:104-135`) |
| Derived | `correlation`, `assessment`, `signals` | references to derived records, never embedded raw provider data | TARGET; see §5 |

No field may contain a raw provider body, credential, DNS TXT challenge token, screenshot path or tenant identifier from another organization (`evidence.py:1-7`; `docs/security/CP9_2G_PHASE_B_SECURITY_REVIEW.md:60`).

## 3. The six dimensions (kept separate)

### 3.1 Collection outcome — "what happened to the collection act?"

Map current `LookupResult.status` (`core/enrichment/models.py:11-17`) through `adapters.py:53-64`:

| Input | CURRENT adapter output | TARGET `outcome` |
|---|---|---|
| `FOUND` | `OBSERVED` / `POSITIVE` | `OBSERVED` (or `HISTORICAL_OBSERVATION` when the type is CT and the timestamp is old; `freshness.py:99`) |
| `NO_RECORDS` (NXDOMAIN/NODATA, RDAP registry 404, reputation no-match) | `NO_RECORD` / `NEGATIVE` | `EXPLICIT_NEGATIVE` — only when the answer is authoritative for the queried entity |
| cached result (`adapters.py:82-88`) | `CACHE_HIT` | `OBSERVED` with `cached_from` set; freshness stays tied to the original `observed_at` |
| timeout / 429 / rate limit | `TIMEOUT` / `RATE_LIMITED` / `INCONCLUSIVE` | `UNAVAILABLE` (a failure, **not** a negative answer) |
| transport/parse failure, `SOURCE_UNAVAILABLE` | `ERROR` / `INCONCLUSIVE` | `FAILED` or `UNAVAILABLE` with `reason_code`; never positive |
| budget skip (`resolver.py:187-188,240-242`; `verification.py:321-339`) | currently no observation for skipped lookups | `NOT_ATTEMPTED` with reason `BUDGET_EXHAUSTED`; eligible=False |
| not collected (`enrichment/models.py:53`, `adapters.py:79-80`) | no observation created | `NOT_ATTEMPTED`; the absence must be explainable in replay |
| generated candidate only (`verification.py:268-270`) | `GENERATED_ONLY` | `GENERATED_ONLY` |
| unknown/conflict | `UNKNOWN` (B4 `CONFLICT`) | `UNKNOWN`, with the conflict retained in correlation |

### 3.2 Polarity — "what does the answer say about existence?"

Polarity is a function of the answer, never of provider availability. `POSITIVE` = entity/attribute positively observed; `NEGATIVE` = authoritative negative (NXDOMAIN/NODATA, registry-level `no_records`, reputation no-match) and **only** that; `INCONCLUSIVE` = failure/outage/budget; `GENERATED_ONLY` = lexical hypothesis; `LEGACY` = pre-CP9.1B record (`verification.py:57-65`, `:244-266`). A negative observation supports a finding's eligibility but never proves maliciousness or current hosting (`verification.py:244-246`).

### 3.3 Freshness — "how old is the observation?"

Derived exclusively from `observed_at`, `expires_at`, TTL policy and the UTC clock (`freshness.py:51-81`). Future timestamps beyond 300 s are `FUTURE` (`:38,70-71`); expired records are `EXPIRED` (`:72-74`); CT is historical (`:99`). `collected_at` is recorded but deliberately excluded from freshness so cache hits cannot appear new (`:60-65`). TTLs are per evidence type (`:25-36`); empty answers use the 60 s override (`adapters.py:31-33,49`).

### 3.4 Provenance — "who said it and through which request?"

`provider_id` + `upstream_source` are mandatory (`evidence.py:99-100`); adapters derive them from `LookupResult.source` (`adapters.py:110-126`) or from `threat_intel["source"]` (`:230-242`). `request_id` correlates to the collection attempt; `raw_ref` is an opaque ≤256-char pointer, never the payload (`evidence.py:20,97-98`). Fixture-origin facts are labelled `fixture` and must never be presented as live (`adapters.py:275-293`; `verification.py:300-302`). Display DNA is synthetic and excluded from scoring (`DIE_01_CAPABILITY_MATRIX.md:117,189`).

### 3.5 Scope — "what entity and dimension does this describe?"

Scope = (`entity_id`, `entity_kind`, `evidence_type`, `dimension`, `subject_scope`, scan/tenant reference). `domain` alone is insufficient: `IP_INFRASTRUCTURE` observations are emitted with `domain=infrastructure.address` (`adapters.py:192-206`), i.e. an IP entity, while dimension `DNS` describes the collection axis. Keep the two distinct. `subject_scope` distinguishes apex/descendant/registrable/suffix and mirrors the ownership scope vocabulary (`domain_ownership/service.py:132-135`). Tenant/scan IDs are opaque and are never inferred from a domain string.

### 3.6 Lineage — "which upstream record and derivation produced this?"

- Upstream identity: `fingerprint` (domain + type + upstream + value + `observation_identity`, SHA-256 truncated to 32 hex chars; `evidence.py:130-146`).
- Collection identity: `observation_id` (fingerprint + `collected_at`; `:172-174`).
- Independence: conservative — shared fingerprint or upstream yields `SHARED_UPSTREAM`; independent corroboration requires a different dimension **and** different upstream; otherwise `UNKNOWN` (`:252-304`).
- TARGET additions: `cached_from` (the original `observation_id`), `derived_from` (IDs of observations feeding a derived value), `collection_attempt` (budget/request context). These make dedup lossless without duplicating payloads.

## 4. Conflicts and correlation

`correlate()` currently sorts by domain/dimension/type/fingerprint/provider/collected time, collapses duplicates by fingerprint, classifies independence, and emits `EvidencePair` records for same-dimension/same-type value or polarity conflicts (`:260-355`). Conflicts separated by more than `CONTRADICTION_WINDOW_HOURS = 24` are `TEMPORAL_EVOLUTION`, not `CONTRADICTORY` (`:21-23,318-335`).

**TARGET rules:** (1) never silently resolve a conflict by picking the newest value; (2) a temporal evolution must cite both `observed_at` values; (3) an outcome of `FAILED`/`UNAVAILABLE`/`NOT_ATTEMPTED` cannot participate in a contradiction as if it were a value; (4) `duplicates_collapsed` counts collection acts, never hides their `observation_id`s from lineage; (5) shared-upstream records cannot be counted as independent corroboration in `assess_evidence` (`core/intelligence/assessment.py:158-432`).

## 5. Derived values

A derived value (risk signal, confidence contribution, tier, cluster edge, geo point, visual skeleton, timeline entry) must carry `assessment_version` (`core/intelligence/assessment.py:19`, `ASSESSMENT_VERSION="cp91d-1"`), `derived_from` observation IDs and a class tag: `OBSERVED`, `DERIVED`, `HEURISTIC`, `SYNTHETIC`, `GENERATED_ONLY` or `LEGACY`.

- Synthetic/hash-derived display fields (`intel.py:27-46`, flagged `synthetic: True`) and fixture-generated infrastructure (`resolver.py:465+`) are `SYNTHETIC`; they are never detection evidence (`DIE_01_CORE_INTELLIGENCE_AUDIT.md:41`; `evaluation/runners/evidence.py:47`).
- Heuristic signals and similarity scores are `HEURISTIC`/`GENERATED_ONLY` and cannot satisfy `should_emit_finding()` (`verification.py:342-344`).
- No probability or calibrated confidence is implied: `ThreatAssessmentSchema` explicitly says "NOT a statistically calibrated probability" (`core/schemas.py:201-202`).
- Derived values must be recomputable from the frozen observation set plus declared version constants (roadmap DIE-09 `:31`).

## 6. Deterministic identity and dedup

1. Fingerprint inputs are normalized, lower-cased and joined with `\x1f` (`evidence.py:138-146`), so reordering provider results does not change identity. Collection time is intentionally excluded from fingerprint and included in `observation_id`.
2. TARGET: feed the canonical `entity_id` and `identity_version` into both digests; confusable skeletons and similarity scores are excluded (`DIE_03_CANONICAL_ENTITY_IDENTITY.md` §6, INV-06).
3. Serialization order is deterministic: `correlate()` produces sorted tuples and sorted count maps (`evidence.py:260-266,337-355`); `app.py:690-693` samples by sorted fingerprint for the 20-observation cap. Keep this behaviour so frozen artifacts remain reproducible.
4. Adding schema fields is a compatibility event: persisted `EvidenceObservationSchema` records (`core/schemas.py:129-150`) must still deserialize; new fields get explicit defaults and old records are `LEGACY` where semantics cannot be reconstructed.

## 7. Explicit negative semantics

| Answer | Authoritative for | Permitted inference | Forbidden inference |
|---|---|---|---|
| DNS NXDOMAIN / NODATA | queried name at `checked_at` (`dns.py:57-60`) | "no DNS answer at this time"; evidence-backed, `NEGATIVE` | "domain unregistered", "benign", "no phishing page" |
| RDAP registry 404 (`rdap.py:131`) | queried registrable domain | "registry reports no record" | "safe" or "does not exist historically" |
| RDAP bootstrap 404 (`rdap.py:120-130`) | bootstrap service only | `SOURCE_UNAVAILABLE` → `UNAVAILABLE`/`FAILED` | any negative about the domain |
| Reputation `no_records` | queried domain/host at provider | "no known report from this source" | "clean"; must not add benign confidence (current +5 at `confidence.py:141-144` is DIE-GAP-219) |
| No API key / 401/403/429/5xx (`reputation.py:117-121`, `enrichment/http.py:74-90`) | provider availability | `UNAVAILABLE`/`FAILED` | negative or positive finding |
| Budget skip (`resolver.py:187-188`) | this scan's budget | `NOT_ATTEMPTED`, `INCONCLUSIVE`, `eligible=False` (`verification.py:321-339`) | "generated only" if verification was selected but not performed, or any score |
| Website timeout/error (`orchestrator.py:97-117`) | this inspection attempt | `UNAVAILABLE`/`FAILED` with error evidence | `INACTIVE` / clean page (`verification.py:119-120`) |

## 8. Legacy compatibility

- Persisted pre-CP9.1B findings keep `ObservationClass.LEGACY_UNKNOWN`, `EvidencePolarity.LEGACY`, `WebsiteState.NOT_CHECKED`, `eligible=True` defaults (`core/schemas.py:87-107`; `verification.py:48-64`); `legacy_assessment()` zeroes the evidence-aware score (`assessment.py:435-462`; `app.py:459-462`).
- `VerificationSchema` and `EvidenceObservationSchema` are the serialization boundary (`core/schemas.py:87-177`). New dimensions are additive; consumers must tolerate missing fields.
- The 8-request budget, 250 discovery-candidate retention and 20-observation cap remain unchanged in DIE-03 (`app.py:626,632-636,690-693`; `DIE_02_BASELINE_RESULTS.md:29`); changing them would invalidate B1/B8 comparisons.
- `core/verification.py` enums and `assess_verification()` signature are preserved so B1/B8 replay keeps working (`evaluation/adapters/baseline.py`; `evaluation/runners/pipeline.py:10-21`).

## 9. Security and tenancy constraints

- No evidence layer performs I/O (`evidence.py:1-7`, `adapters.py:1-6`, `freshness.py:1-6`); no raw payload storage; no credentials in records.
- Every read of evidence is scoped to an authorized scan and organization (`app.py:1035-1067,1082-1150`); tenant checks and RLS stay authoritative (`docs/security/CP9_2I_AR_DATABASE_ACCESS_BOUNDARY_REVIEW.md`). Identity is not authorization (`DIE_03_CANONICAL_ENTITY_IDENTITY.md` §9).
- Cross-tenant evidence, another org's ownership inventory, and another tenant's conflict index must never be applied (`domain_ownership/service.py:152-158`; `evaluation/runners/ownership.py:31-48`).
- Provider failures must not become benign conclusions (roadmap `:51`); generated-only entities must not become findings (`verification.py:342-344`).
- Offline replay and evaluation remain socket-blocked and database-free (`evaluation/offline.py`, `tests/evaluation/conftest.py`; `DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:34,48`).

## 10. Fifteen mandatory invariants (DIE-03 §44)

The numbering "§44" comes from the DIE-03 work order; no separate canonical copy exists in the repository at HEAD `3ca4ecc4`. This table is the in-repository statement of those fifteen invariants and is authoritative for this checkpoint. "Current status" is honest about what is already enforced.

| ID | Invariant | Current status / enforcement point |
|---|---|---|
| INV-01 | Collection outcome and polarity are independent dimensions; `FAILED/UNAVAILABLE/NOT_ATTEMPTED` can never be `POSITIVE` or `NEGATIVE`. | IMPLEMENTED WITH NAMING DRIFT at snapshot: separate `CollectionOutcome` / `ObservationPolarity` enums (`evidence.py:76-95,233-236`); B4 must assert the mapping, not enum-name identity (§1A). |
| INV-02 | An explicit negative requires an authoritative answer for the queried entity; no-match from an unavailable provider is not a negative. | IMPLEMENTED AT SNAPSHOT via `NegativeKind` + `SUCCESS_WITHOUT_VALUE` (`evidence.py:76-86,131-138,249`); `adapters.py:53-64` still maps `NO_RECORDS→NEGATIVE`; bootstrap 404 at `rdap.py:120-131`. |
| INV-03 | A negative ("no record"/"no report") is never scored as benign cleanliness. | **VIOLATION TODAY**: no-match adds +5 confidence (`confidence.py:141-144`; DIE-GAP-219). Fix belongs to a later production change, not DIE-03 docs. |
| INV-04 | Freshness is derived from observation timestamps + TTL; a cache hit never refreshes it; future/expired/historical are distinct. | ENFORCED: `freshness.py:51-101`, `adapters.py:82-88`. |
| INV-05 | Every observation has mandatory, attributable provenance; raw payloads and secrets are never stored. | ENFORCED: `evidence.py:94-100`, `adapters.py:110-126`; `raw_ref` capped (`:19-20`). |
| INV-06 | Identity/dedup keys are deterministic, versioned and exclude confusable skeletons and similarity scores. | PARTIAL at snapshot: typed `identity_key` includes `policy_version` and excludes skeletons (`core/identity.py:512-516`), but `compute_fingerprint()` still uses legacy domain/type/upstream/value (`evidence.py:308-324`) and does not yet include `identity_version`. |
| INV-07 | Independence is conservative: shared fingerprint/upstream is `SHARED_UPSTREAM`/`UNKNOWN`, never corroboration. | ENFORCED: `evidence.py:252-304`. |
| INV-08 | Conflicts are retained and not resolved by recency; only documented time-separated differences become `TEMPORAL_EVOLUTION`. | ENFORCED: `evidence.py:306-335`, window `:21-23`. |
| INV-09 | Synthetic, fixture and generated values are labelled and never presented as observed evidence. | IMPROVING at snapshot: `Provenance.FIXTURE/SYNTHETIC_DISPLAY` (`evidence.py:107-118`), `FIXTURE_SYNTHETIC_FIELDS` / `fixture_field_provenance()` and a live-resolver containment check (`resolver.py:90-119,199-208`); fixture hash fields still exist (`:465+`). |
| INV-10 | Generated-only entities never satisfy the finding-emission gate. | ENFORCED: `verification.py:233-242,342-344`, `app.py:703`; `DIE_01_CAPABILITY_MATRIX.md:22`. |
| INV-11 | Not-attempted and budget-exhausted states are explicit, `INCONCLUSIVE`, and `eligible=False`. | PARTIAL at snapshot: `CollectionOutcome.NOT_ATTEMPTED` and `FailureReason.BUDGET_EXHAUSTED` exist (`evidence.py:76-86,140-158`), but skipped provider lookups still create no observation (`adapters.py:79-80`) and `verification.py:321-339` remains the only budget signal. |
| INV-12 | Serialization is bounded and deterministic: ≤256-char values/refs, sorted maps, fixed deterministic sample. | ENFORCED: `evidence.py:19-20,94-98`, `:260-266,337-355`, `app.py:690-693`. |
| INV-13 | Legacy persisted findings are never rewritten into observed/eligible facts; missing new fields default to legacy semantics. | ENFORCED: `core/schemas.py:87-107`, `verification.py:48-64`, `assessment.py:435-462`. |
| INV-14 | No cross-tenant evidence or authorization from identity, ownership or confusable matching. | ENFORCED IN CURRENT SCOPE: scan/tenant checks (`app.py:1035-1067`), conflict function (`service.py:152-158`); ownership is not wired into scans (DIE-GAP-005) so no new leak is introduced. |
| INV-15 | Evidence normalization, correlation and freshness perform no network I/O and no database access; replay is offline and reproducible. | ENFORCED: module docstrings (`evidence.py:1-7`, `adapters.py:1-6`, `freshness.py:1-6`), `evaluation/offline.py`, `tests/evaluation/conftest.py`. |

INV-03 is a known defect, not a DIE-03 fix claim; it is carried into the DIE-04/07 backlog with an explicit owner decision required before changing confidence.

## 11. Acceptance checks for G1

- B4 (`python -m evaluation.cli run --suite B4 ... --offline`): invariant pass rate 1.0 over **all** injected cases; zero provider-failure→positive conversions; `EXPLICIT_NEGATIVE` distinct from `UNAVAILABLE`/`FAILED`/`NOT_ATTEMPTED` (`DIE_02_BENCHMARK_SPECIFICATION.md:65`).
- B10: no future-evidence leakage; timestamps and TTL states reproducible from frozen records (`DIE_02_BASELINE_RESULTS.md:46`).
- B3: generated-only and confusable lookalikes are not counted as independent observations (`DIE_02_BASELINE_RESULTS.md:39`).
- Schema round-trip: legacy `EvidenceObservationSchema` and `VerificationSchema` JSON still deserializes; new fields default safely.
- No live collection, no Neon connection, no production detection/scoring change is authorized by these checks (`DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:5,56`).
