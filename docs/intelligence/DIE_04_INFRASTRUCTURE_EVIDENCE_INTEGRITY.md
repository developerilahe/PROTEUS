# DIE-04 — Infrastructure Evidence Integrity

**Status:** documentation only; no live collection, Neon, network or scan. Line numbers are direct reads of the working tree at verification time (HEAD `8e4d1b0e` plus concurrent edits). The verified committed baseline had no promotion; an **uncommitted helper implementation** appeared during authoring (`core/enrichment/infrastructure.py:40,61,167,240,262-319`; `core/resolver.py:438-459`; `core/intelligence/adapters.py:192-199`; `core/url_risk.py` diff). It is recorded here as **helper implemented, validation/integration PENDING**.

## 1. Collected vs preserved vs unavailable

**Collected (verified):** `DynamicResolver.lookup_enrichment` (`core/resolver.py:210-360`) deduplicates `dns.a` + `dns.aaaa` addresses (`:275-278`), runs up to 4 `lookup_ip` calls (`:184,283-295`), and stores `tuple[IpInfrastructure]` on `DomainEnrichment.infrastructure` (`:359`; model at `core/enrichment/models.py:111-122`). `lookup_ip` (`core/enrichment/infrastructure.py:13-25`) refuses non-public-unicast addresses with `NOT_COLLECTED` and otherwise calls `lookup_network_registration` and `lookup_ptr`. `IpInfrastructure` (`core/enrichment/models.py:85-90`) carries `address`, `registration: LookupResult[NetworkRegistration]` (name, handle, start/end address, country code — `:76-83`) and `ptr: LookupResult[tuple[str,...]]`. `LookupResult` invariants enforce `FOUND ⇔ data`, source presence, UTC `checked_at` and no `checked_at` on `NOT_COLLECTED` (`core/enrichment/models.py:22-50`).

**Preserved:** `observations_from_enrichment` emits one `IP_INFRASTRUCTURE` observation per registration/PTR result (`core/intelligence/adapters.py:192-206`), keyed by `infrastructure.address` (the IP is the entity, not the domain). It also emits DNS, RDAP, CT certificate and threat-report observations (`:149-254`). These are provider-independent, capped, no-raw-payload records (`core/intelligence/evidence.py:1-7,22-26`).

**Unavailable in the committed baseline:** `_live_facts` (`core/resolver.py:403-463`) built `DnsFacts` from DNS/RDAP/CT only and dropped ASN/org/country/netblock/rDNS; geo rows and clustering pivots stayed blind (`core/intel.py:386-393,427-430`). **Uncommitted helper implementation (PENDING validation):** `project_infrastructure()` (`core/enrichment/infrastructure.py:262-319`) produces a collected-only `InfrastructureProjection` (`:240-251`) with `ProjectedIp` records (`:167-238`) and IP-scoped observations; `_live_facts` now copies `asn`, `asn_org`, `country`, `netblock`, `rdns` from it (`core/resolver.py:438-459`) and `observations_from_enrichment` uses the same projection instead of its former per-result loop (`core/intelligence/adapters.py:192-199`). Explicitly still unavailable: ASN is deliberately `None` (a network handle is never an ASN, `infrastructure.py:330`), plus hosting role, abuse contact, past IPs, region and `tls_fingerprint`. Fixture-origin sources are converted to `NOT_COLLECTED` (`infrastructure.py:42-59,80-84`), so SYN values cannot be promoted.

## 2. IP registration / PTR lineage and multiple addresses

- Per-address collection is bounded by `IP_CAP = 4` and the remaining per-domain deadline (`core/resolver.py:184,283-297`); addresses beyond the cap receive `NOT_COLLECTED` "IP lookup budget reached" (`:279-281,332-344`).
- Pending futures become `LOOKUP_FAILED` "Lookup timed out" (`:322-330`); exceptions become `LOOKUP_FAILED` with the exception type as detail (`:306-319`); `wait()` cancellation and `shutdown(wait=False, cancel_futures=True)` prevent a stalled provider holding the scan (`:295-299,361-366`).
- Each address keeps its own `registration` and `ptr` status; no ASN/org is inferred. The committed adapter preserved one observation per result and per address (`adapters.py:192-206`); the uncommitted projection keeps all `addresses` and all observations but selects a single deterministic `primary` by `(version, integer address)` (`infrastructure.py:319`) for scalar values. `primary_ptr` is the lexicographically smallest collected PTR name, with all names retained (`infrastructure.py:205-209`).
- `lookup_ip` now uses `parse_ip_identity()`'s `collection_target_allowed` rather than raw `is_global` checks (`infrastructure.py:61-75`), so prohibited destinations are `NOT_COLLECTED` with a canonical address.
- Domain/URL parity is improved by the shared projection (`core/url_risk.py` diff uses `project_infrastructure`), but IP echo still filters addresses through the shared SSRF predicate (`core/url_risk.py:195-207`; `core/inspection/network.py:83-91`). Verify the final URL path before claiming full parity.

## 3. API and persistence validation

- DIE-03/04 evidence dimensions were added as **optional** fields to `EvidenceObservationSchema` (`core/schemas.py:151-169`, uncommitted at verification) and `from_observation` filters unknown keys (`:171-175`), so old payloads stay readable. If that edit is reverted, DIE-04 must degrade to the verified baseline (`core/schemas.py:129-150`) rather than invent its own schema.
- Serialized observations are truncated to 20 per domain by fingerprint (`app.py:690-693`) and correlated (`:687,694`). Persistence enforces a 1 MiB JSONB payload target with `_check_size` (`persistence/service.py:42,86-91,220-222`) and revalidates the schema on write (`:221-222`).
- No raw provider payloads, tokens or provider keys are stored in observations (`core/intelligence/evidence.py:1-7`; `raw_ref` is an opaque short reference only). No `cached_from` field was present at verification; lineage for cache hits remains a contract target (`DIE_03_UNIFIED_EVIDENCE_CONTRACT.md:56,73,102`).

## 4. Synthetic containment

- Fixture-only field synthesis is explicit: `FIXTURE_SOURCE = "OFFLINE FIXTURE"`, `LIVE_SOURCE = "LIVE PUBLIC"`, `FIXTURE_SYNTHETIC_FIELDS` for ASN/org/country/region/netblock/role/rDNS/abuse/past IPs/TLS metadata (`core/resolver.py:87-102`), `fixture_field_provenance()` (`:105-113`) and `is_synthetic_facts()` (`:116-118`).
- `DynamicResolver.resolve` blocks synthetic fallback from a live resolver (`:199-208`) and `assert_offline_safe` rejects non-opted resolvers (`:553-561`). `observations_from_enrichment` labels fixture-origin facts as `LEGACY`, never live (`adapters.py:275-293`). Benchmarks run inside `offline_boundary()` (`evaluation/offline.py:18-42`) with `assert_no_live_collection()` (`:45-48`).
- Therefore a failed or skipped IP lookup must leave the promoted fields `None`/`NOT_COLLECTED` and produce no positive signal; a fixture SYN value must never be relabelled as observed (DIE-04 handoff §1 acceptance, `DIE_04_IMPLEMENTATION_HANDOFF.md:37-43`).

## 5. TLS / CT distinction

- `enrichment.certificates` is a CT-log collection (`core/resolver.py:239`, `core/enrichment/models.py:102-109`); it is **not** a live TLS handshake. `_live_facts` labels its collection time `tls_observed_at` only when `status == FOUND` and data exists (`:419-424`), and explicitly treats `not_before` as metadata, never as observation time (`:425-437`).
- Live `tls_issuer`, `tls_sans`, `tls_not_before`, `tls_not_after` come from the newest CT certificate (`:429-437`); `tls_fingerprint` is only synthesized by `_enrich` (`:546`) and is labelled `NOT COLLECTED` / not evidence-eligible (`:92-102`). A DIE-04 promotion must not present a hash-synthesized fingerprint as a collected CT or handshake value.
- Browser inspection is a separate channel (`WEBSITE_INSPECTION`, `adapters.py:256-273`) and must not be conflated with certificate presence.

## 6. Verification status

Static source review only. No new test, benchmark, database or network execution was performed for this document. Historical evidence (not a re-run): offline synthetic B4 pass and B7 fail are recorded in `DIE_02_BASELINE_RESULTS.md:40,43`; the DIE-03 report notes B7 stays 4/6 and B8 `production_equivalent=False` (`docs/validation/DIE_03_IMPLEMENTATION_REPORT.md:38`). All DIE-04 promotion claims remain **PENDING integration and validation**.


## Final integration status (DIE-04)

`project_infrastructure()` is called from both the resolver and URL paths. Collected IP registration name/handle/range/country and PTR records survive into `DnsFacts` and IP-scoped evidence observations with lineage; unsupported ASN/geolocation/hosting/abuse/history fields remain unavailable. DIE-03 synthetic containment is enforced in live mode. Serialization uses the expanded `EvidenceObservationSchema` with explicit dimensions and legacy-safe defaults.
