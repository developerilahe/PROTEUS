# DIE-05C — Resumption Handoff (comparative independent discovery)

**Status:** resumption/handoff documentation only. No code, test, CI, account, purchase, download, live request or gate pass is created by this document. **Date:** 2026-11-29. **Current ordered position:** DIE-07C → **DIE-05C** → DIE-06 → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.

DIE-05C measures incremental coverage with independent labels and selects a source for G3-C. It is **NOT STARTED as a gated comparison**: bounded real-provider experiments exist, but there is no licensed source for the target use, no independent label set and no equal-budget labelled comparison. Nothing here closes DIE-GAP-006/237/402/406/416 or passes G3-B/C/G4.

## 1. Existing discovery capabilities

- Experimental engine: observation-level `DiscoveryCandidate` eligibility and `NO_THREAT_VERDICT` contract, typed outcomes (success / negative / unavailable / failed / not attempted / stale), provenance fields (`license_ref`, `snapshot_id`, `content_fingerprint`, `source_record_id`, `transformation_version`), M1–M4 matching with exhaustive `match_reference`, frozen hashed brand representations and a sound-superset prefilter; bounded NDJSON streaming with checkpoints, resume, cancellation and explicit `COMPLETE/INCOMPLETE/CANCELLED/FAILED`. Synthetic controlled results only: 11/11 demonstration steps, 16/16 mutations rejected, 400/400 match equivalence at 2,000 records × 16 brands. No real-world effectiveness claim.
- Declared (not licensed) source categories: `ct_observation`, `zone_observation`, `threat_report`, `passive_dns`; `nrd_sample` adapter is offline-only with `license_status=UNRESOLVED`.
- Bounded real-provider experiments: DNSniffer CT/subdomain queries, WhoisJSON seven Basic endpoints, IPinfo Lite enrichment; 1,250 source records, 1,248 unique valid canonical hostnames observed and absent from the generated population, 0 overlap, 113 matcher-relevant candidates. Raw bodies outside Git; no independent labels.
- Native DNS/RDAP/TLS plus DIE-07B opt-in progressive collection are available, default-off; they enrich known names and cannot alone discover unknown names. CP9.2E SSLMate spike was one approved unauthenticated `example.com` query returning reserved sibling TLDs — ambiguity, not discovery success.
- Production caps unchanged: 2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations. No production discovery integration exists (DIE-GAP-006, 402).

## 2. Available sources and their permission status

No source is currently authorized for production or for a gated G3-C comparison. Documented statuses (access date 2026-11-29; `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`):

| Source | Status / exact-use boundary |
|---|---|
| WhoisFreaks free daily gTLD NRD sample | Staged Stage 1 proposal: one ≤10,000-record snapshot, `$0`, no account/key; published free sample only. Product, redistribution, AI/ML and derived rights `UNRESOLVED` / `REQUIRES AGREEMENT`; T&C not reviewed in the original pass. B-14 owner decision PENDING. |
| ICANN CZDS | Stage 2 secondary only after Stage 1 scalability review; gTLD zones, per-TLD agreements, one download/TLD/24 h; derived-data redistribution UNRESOLVED; zone presence ≠ registration recency. |
| DNSniffer | Security research / threat intelligence / academic / “legitimate business purposes” permitted with conditions; scraping/harvesting prohibited; SaaS display, storage, derived data, redistribution and benchmark publication UNRESOLVED (OD-01). |
| WhoisJSON Basic | $0, 1,000 requests/month, 20/min; commercial SaaS/internal/client-dashboard use permitted with ToS, attribution, GDPR/ICANN duties; OEM/resale/raw export requires written agreement (OD-02/03). |
| IPinfo Lite | CC BY-SA 4.0 with attribution; no city/VPN/proxy fields; resale/OEM needs written consent (OD-04/05). Enrichment layer, not domain discovery. |
| WhoisFreaks API | DEFERRED — 0 credits, no account/key/agreement. |
| VirusTotal / URLhaus | RESTRICTED, research-only; no commercial activation. |
| ThreatFox / AbuseIPDB / OTX / SSLMate | UNRESOLVED; no commercial execution. |
| Google Web Risk | EXCLUDED. |
| Native DNS / RDAP / TLS | Public protocols; no provider licence, but no unknown-name discovery alone; benchmark publication needs sign-off. |

“Available” means documented and candidate only; no account, key, agreement or live request exists for any row.

## 3. DNSniffer restriction (specific)

Use is limited to **research / CT brand-conditioned observation**: 24 frozen public research brands with `UNKNOWN` ownership, `/subdomains/search` CT trigram with hard `q ≥ 3`, 28 planned queries (24 CT search + 4 `/domains`), 26 response envelopes, 4 diagnostics and 1 AUTH failure (30/30 ceiling). This is not independent validation, not an ownership claim and not a licenced production feed. Commercial display, derived intelligence, retention and redistribution rights remain **UNRESOLVED** (OD-01); raw data stays outside Git with restricted access and no reuse/redistribution; deletion status unverified; financial cost $0. No further DNSniffer request is authorized by this handoff.

## 4. Identity layers — do not conflate

- **Canonical hostname:** the 1,248 observed entities are A-label hostnames, no root dot. They are boundary-spanning observations, not registrable domains.
- **ICANN registrable domain (eTLD+1):** the unit for exact brand-domain matching under the ICANN PSL. A hostname must be reduced to this layer before any exact-match or ownership claim.
- **Private hosted-tenant identity:** hostname under a private PSL suffix where the eTLD+1 identifies a hosted platform tenant, not an independently registrable domain. A token found only in a hosted subdomain is labelled `hosted_subdomain_ambiguous` and scored **0.0** — never an exact registrable-domain or ownership match.

## 5. D0/D1/D2 limitations

- D0 `existing_lexical` over 6,990 generated entities; D1 `evidence_aware_relevance` over **250 observed entities**; D2 `combined_allocation` over 7,240 combined entities (4/8 selected slots observed-and-not-generated).
- The three arms used **different schedulers**, so the comparison is strategy-level, **not** a clean source-only ablation; it does not pass G4.
- **1,248 observed** entities are not the same population as the **250-entity D1 retention cap** (`retention_cap=250`, 8 verification slots); the cap bounds candidate retention, not source records. Raw bodies remain outside Git.
- **113 matcher-relevant candidates** (M1–M4, fingerprint `327de406…`) are not independently validated. The artifact field `independently_validated_relevance` is a misnomer: no annotator identity, adjudication rule or label set exists. 1,250 records → 1,251 emitted observations is one additional `WEB_OBSERVATION` unit with `duplicates_dropped=0`; cause UNRESOLVED, not a 1,251st source record.
- Precision, recall contribution, cost per labelled true positive, novel-brand count and false-positive burden remain **UNKNOWN**, never 0.

## 6. Independent label requirements

- Labels authored by a separate publisher/analyst, before the source pull or with frozen, inaccessible held-out data; carry `label_source`, `label_confidence`, `label_scope`, annotator identity and adjudication rule. Never derived from the acquired source, brand-string similarity or generation output.
- 20–30 owner-supplied unseen brands frozen (with generator hash, brand map, TLD/token dictionaries and partition salt) before first pull; campaign-grouped/temporal holdout; leakage report and log of every held-out inspection.
- Hard negatives: lexically matched benign lookalikes at the same threshold, reserved sibling TLDs and parked/shared-hosting controls. Discovered names remain eligible as hard negatives; absence in the feed is not a negative.
- Ownership: owner-signed authoritative inventory; `VERIFIED_OWNED`/`VERIFIED_AUTHORIZED` → `PROTECTED`, unknown/expired/revoked/conflicted → `ABSTAIN`, independent compromise → `ESCALATE`. Zero false suppression and zero auto-flagging. DNS control ≠ ownership.

## 7. Equal-budget comparison requirements

- Both arms must run at the **same** production caps: 2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations; any other budget is a named variant, not production behaviour.
- Report explicit denominators for every metric (unique discovered names, overlap, incremental recall and candidate-volume deltas, freshness distribution, provider failure/staleness, cost per unique accepted name); `UNKNOWN` is never written as 0. No positive from failure, cache, no-match, `NOT_ATTEMPTED` or staleness.
- Freeze inputs and reproduce offline from manifests with SHA-256; separate discovery candidates from enrichment; discovery never establishes maliciousness. Equal-budget labelled evidence, not D0/D1/D2 scheduler-level comparisons, is required for G3-C/G4.

## 8. Remaining discovery blockers

1. G3-B: licensed source plus exact permission cell for the intended use; all `UNRESOLVED`/`REQUIRES AGREEMENT` rights resolved in writing (OD-01…OD-08; B-01/B-03/B-08/B-14/B-15).
2. G3-C: independent label set, frozen denominators, equal-budget labelled incremental coverage; currently NO SELECTION.
3. G4: equal-budget production improvement and lineage/idempotency; DIE-06 deferred.
4. Owner acquisition decisions B-01…B-15 remain PENDING: exact URL variant, cost ceiling, window/volume, brand population, labelling party, inventory sign-off, negative sampling, freeze, retention (7-day raw TTL, 12-month normalized), security boundary, two-stage Go/No-Go.
5. Raw-data deletion proof, cost per accepted name, replica/multi-worker behaviour and production integration remain unmeasured/absent.
6. Live validation is BLOCKED — 0 requests — pending one consolidated approval (exact population, provider, purpose, retention, display/export rights) per `DIE_07C` reports. No blocked provider is active.

## 9. Evidence base

`DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md`, `DIE_05B_DISCOVERY_PERFORMANCE_REPORT.md`, `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`, `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `DIE_05C_PROVIDER_SELECTION_HANDOFF.md`, `DIE_01_GAP_REGISTER.md`, and the authoritative order in `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md` (§0).
