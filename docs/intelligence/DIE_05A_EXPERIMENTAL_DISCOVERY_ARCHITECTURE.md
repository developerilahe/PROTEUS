# DIE-05A — Experimental Discovery Architecture (as implemented)

**Status:** documentation only. No code, test, CI, provider account, request, live scan, dataset download or Neon access was performed by this document. Every code claim below was read from the working tree on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. Concurrent implementation work is possible; **re-read the files before relying on this snapshot**. Nothing here claims real-world discovery effectiveness.

**DIE-05B Stage 1 corrections (2026-11-29, corrections only):** §§1–3 are authoring-time snapshots. Verified corrections: derived identity fields come from `core.identity`; the fixture's hardcoded `registrable_domain="example.test"` was removed and conflicting source-supplied fields are rejected while original values stay distinguishable. `DiscoveryCandidate.independently_observed` now requires validated positive, traceable and temporally eligible observations, with real-mode licence authorization; historical observations are historical only, and observed/reported/absent-from-generation/newly-introduced/previously-unseen are separate flags with no global novelty claim. The explicit verdict is `NO_THREAT_VERDICT` (`is_malicious` is a compatibility alias). Strategy and aggregate coverage now share one frozen, nonzero reference population. Accounting from executed JSON: 11 named steps (11 passing), 16 mutation cases (16 rejected). `scripts/audit/die05b_benchmarks.py` refuses to run on a dirty tree; it was not executed successfully here and no new artifact is claimed.

**Governing boundary:** DIE-05 is **E only** under Gate G3. Discovery adds *candidate entities*, never findings, and must pass the allowlist/ownership and emission gates unchanged (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:7-9,17-24`; `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`).

## 1. Implemented modules (verified reads)

| Path | Lines | What actually exists | Verification |
|---|---|---|---|
| `experiments/discovery/__init__.py` | 1 | Package docstring only: `"""Experimental independent-domain discovery engine."""` | Read in full |
| `experiments/discovery/contracts.py` | 183 | Pure experimental types: `POLICY_VERSION = "die05a-discovery-v1"`, nine enums, two frozen origin sets, and three frozen dataclasses (`DiscoveryObservation`, `BrandProfile`, `DiscoveryCandidate`). No I/O, no imports of production code, no provider calls. | Read in full |
| `experiments/discovery/source_registry.py` | 47 | Static registry: `SourceSpec` frozen dataclass and `SOURCES` dict with four declarative entries (`ct_observation`, `zone_observation`, `threat_report`, `passive_dns`) plus `get_source()`. Adapter names are **strings**, not imports. | Read in full |

The directory listing at verification contained exactly these three files. There is **no** `experiments/discovery/adapters/` package, no normalization module, no runner, no CLI, no benchmark harness, and no DIE-05A test suite under `tests/` (searches for `die05`/`die05a` found none; `discovery_source` matches belong to earlier CP9.2E/F/G frameworks).

## 2. Contract semantics actually encoded

`DiscoveryOrigin` (`contracts.py:15-24`): `GENERATED_HYPOTHESIS`, `INDEPENDENT_OBSERVATION`, `HISTORICAL_INDEPENDENT_OBSERVATION`, `EXTERNAL_THREAT_REPORT`, `KNOWN_ENTITY_ENRICHMENT`, `USER_SUPPLIED`, `GROUND_TRUTH_SUPPLIED`, `UNKNOWN_ORIGIN`, `FIXTURE`.

- `POSITIVE_ORIGINS` (`:66-70`) = independent observation, historical independent observation, external threat report.
- `NON_DISCOVERY_ORIGINS` (`:71-77`) = generated hypothesis, user/ground-truth supplied, unknown origin, known-entity enrichment. This is the mechanism that prevents a re-observation of a known domain from being counted as discovery.
- `ObservationType` (`:27-35`): `CERTIFICATE`, `ZONE_PRESENCE`, `THREAT_REPORT`, `PASSIVE_DNS`, `WEB_OBSERVATION`, `EXPLICIT_NEGATIVE`, `FAILURE`.
- `CollectionOutcome` (`:37-45`): `SUCCESS_WITH_VALUE`, `SUCCESS_WITHOUT_VALUE`, `FAILED`, `UNAVAILABLE`, `NOT_ATTEMPTED`, `POLICY_BLOCKED`, `UNSUPPORTED` — so failures are typed and cannot silently become a no-match.
- `Freshness` (`:47-53`) and `Provenance` (`:55-64`) mirror the DIE-03 vocabulary (`DIRECT_OBSERVATION`, `PROVIDER_REPORTED`, `DERIVED`, `INFERRED`, `GENERATED_HYPOTHESIS`, `FIXTURE`, `SYNTHETIC_DISPLAY`, `LEGACY_UNKNOWN`).
- `DiscoveryObservation.is_positive_observation` (`:106-114`) requires **all** of: outcome `SUCCESS_WITH_VALUE`, type not `EXPLICIT_NEGATIVE`/`FAILURE`, and origin in `POSITIVE_ORIGINS`. `can_introduce_discovery` (`:117-118`) is exactly that property.
- `DiscoveryObservation.to_dict()` (`:120-143`) preserves `source_id`, upstream/source record IDs, original/canonical entity, hostname, registrable domain, entity type, origin, observed/availability/collected timestamps, freshness, provenance, outcome, `snapshot_id`, `content_fingerprint`, `license_ref`, `transformation_version`, and `source_metadata`.
- `BrandProfile` (`:146-155`): `brand_id`, `primary_name`, `primary_domain`, aliases, approved assets, known exclusions, scripts, metadata — the intended input for frozen brand populating.
- `DiscoveryCandidate` (`:158-183`): frozen sets of origins, source IDs, source record IDs and brand IDs; relevance scores; observations tuple; `ownership_state` (default `"UNKNOWN"`); `status` (default `"OBSERVED_CANDIDATE"`).
- `DiscoveryCandidate.independently_observed` (corrected) is now derived from each observation: validated positive origin/outcome/type, provenance, identity validation, traceable source ID and record ID, domain (not URL/wildcard) scope, temporal eligibility, no ground-truth seed, and licence authorization when `mode="real"`. Origin unions remain lineage only. `discovery_classification()` separately reports observed / reported / historical / absent-from-generation / newly-introduced / previously-unseen, with an explicit `novelty_scope` denying global novelty.
- `DiscoveryCandidate.is_malicious` is retained as a boolean compatibility alias; the explicit verdict is `THREAT_VERDICT = "NO_THREAT_VERDICT"` via `threat_verdict`. Discovery never establishes maliciousness.

`SourceSpec` (`source_registry.py:7-16`): `source_id`, `category`, `adapter` (dotted path string), `discovery_capability`, `enrichment_capability`, `offline_only=True`, `license_status="UNRESOLVED"`, `note`. All four entries currently keep the default `license_status="UNRESOLVED"` and `offline_only=True`. Registry notes:
- `ct_observation` — “Broad CT snapshot observations; exact-domain lookup is enrichment only.” (`discovery_capability=True`, `enrichment_capability=True`)
- `zone_observation` — “Zone presence is not registration recency.” (`True`/`False`)
- `threat_report` — “Report scope must remain URL/hostname-specific.” (`True`/`True`)
- `passive_dns` — “Source-specific first-seen semantics; no global novelty claim.” (`True`/`True`)

## 3. Not yet implemented — PENDING (authoring-time snapshot; see corrections above)

| Item | Status | Consequence |
|---|---|---|
| `experiments.discovery.adapters.{certificate_transparency,zone_observation,threat_report,passive_dns}` referenced by `source_registry.py:22,27,32,37` | **PENDING** — modules not present at verification | Registry is declarative only; no source can be instantiated |
| Normalization from raw records into `DiscoveryObservation` | **PENDING** | No typed observations exist at runtime |
| Dedup / shared-upstream detection across sources | **PENDING** | No independence accounting; CP9.2E precedent required (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:24-26`) |
| Brand-pattern matching and relevance scoring | **PENDING** | `BrandProfile` is a container, not a matcher |
| Offline replay runner, provenance export, frozen artifacts | **PENDING** | No reproducible experiment payload exists |
| Tests (including fail-closed and no-positive-from-failure invariants) | **PENDING** | Nothing is validated for DIE-05A |
| Any live client, fetcher, API key, account or provider request | **PENDING and not authorized** | All sources are offline-only by registry default |
| Production wiring into `app.py` | **PENDING and out of scope** | No discovery injection into the scan funnel |

## 4. Intended architecture (design, not implementation)

```
frozen brand inventory (owner-supplied; BrandProfile)         [design]
        + licensed offline snapshot (CT / zone / feed / pDNS)  [design; PENDING acquisition]
                    │
                    ▼
       adapter → DiscoveryObservation (typed, provenance-bearing,
       origin/outcome/freshness/licence_ref)                    [contracts.py implemented]
                    │
                    ▼
  POSITIVE_ORIGINS + SUCCESS_WITH_VALUE + non-negative type     [contracts.py:66-70,106-114]
                    │
                    ▼
    dedup by canonical entity; shared-upstream not independent  [PENDING]
                    │
                    ▼
   DiscoveryCandidate (origins/source_ids/brand_ids/ownership)  [contracts.py implemented]
                    │
                    ├── ownership gate: PROTECTED / ABSTAIN / ESCALATE
                    │      (DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:18-20)
                    └── funnel injection: candidate entities only; allowlist and
                           emission gates unchanged (handoff :7-9)
```

**Integration points to re-verify before any future work** (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:7-9,22-24`; `DIE_04_PIPELINE_ARCHITECTURE.md:16-22`): preserve `DiscoveryCandidateSchema` provenance fields (`technique`, `rule`, `importance`, `weight`, `provenance_dict`); mark external origin distinctly from `gen:` prefixes used by the B7 independence check (`evaluation/runners/ownership.py:30,58-59`); keep caps 2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations; use `offline_boundary()` and `assert_no_live_collection()` (`evaluation/offline.py:18-48`) unless the owner explicitly authorizes a bounded provider evaluation. DIE-04 helper-level work was reported as wired in the DIE-04 completion note but must be re-read in `app.py` at implementation time (handoff :9,43-45).

## 5. Safety invariants (design constraints)

1. No provider failure, cache hit, no-match, `NOT_ATTEMPTED` or staleness may create a positive finding (`CollectionOutcome` typing; `DIE_04_IMPLEMENTATION_HANDOFF.md:131`).
2. Verified-owned/authorized → `PROTECTED`; unknown/expired/revoked/conflicted → `ABSTAIN`; independent compromise → `ESCALATE`, never suppressed (handoff :20). DNS control is not ownership.
3. Association strength is lexical context only — reserved sibling TLDs (`example.edu/.net/.org`) were measured as STRONG by label-only matching and are not owned lookalikes (`CP9_2E_PASSIVE_DISCOVERY_SPIKE_REPORT.md:20-22`).
4. Exact-domain CT lookup is enrichment; it cannot discover unknown domains (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §1`; `CP9_2F:12,35`).
5. Raw feed data must never be committed; all requests throttled; discovery disabled by default (handoff :40; roadmap :17).

## 6. Verification status of this document

- **Verified this session:** contents of the three files listed in §1; absence of an adapters package and DIE-05A tests; repository research documents cited by path and line.
- **Assumed from repository documentation, not re-executed:** production wiring status, B7/B8 results, CP9.2E single live query history.
- **Not checked / cannot be checked without authorization:** provider availability, live response shape, real coverage, latency, licensing beyond public documentation, and any empirical discovery effectiveness. The “no experiment exists” line was true at authoring time; controlled synthetic results now exist in `DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md` and are not empirical.


## Final implementation status

All planned experimental modules are now implemented under `experiments/discovery/`: contracts, source registry, bounded adapters (CT, zone, threat report, passive DNS), normalization, brand matching M1–M4, deduplication, attribution, budgets, replay, metrics, runner and comparative experiments. Earlier PENDING markers were authoring-time snapshots. The executed DIE-05A JSON records **11 named demonstration steps (11 passing)** and **16 rejected mutation cases**; the DIE-05B Stage 1 audit adds integrity tests and a clean-commit re-execution script that refused to run on this dirty tree. No production module imports experimental discovery; no provider, network or database activation exists, and no new benchmark artifact is claimed.
