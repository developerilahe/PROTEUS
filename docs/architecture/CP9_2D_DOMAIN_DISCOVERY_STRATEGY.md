# CP9.2D — Domain Discovery Strategy and Candidate Efficiency

**Date:** 2026-11-27
**Scope:** architecture audit and offline experimentation. No production generator, scoring, provider, migration or deployment change.

## 1. Current discovery architecture

```
Protected brand / official domain (+ owner allowlist)
        │ normalize(), to_ascii(), registrable_domain()
        ▼
Candidate generation — core/permutations.generate()
        │ 18 techniques; per-technique cap 250; global cap 2,000
        │ rank_by_similarity=True → core/discovery/similarity.rank_candidates()
        ▼
Prioritization (discovery order only — not a risk score)
        │ VerificationScheduler (core/intelligence/orchestrator.py)
        │ 8 live requests maximum; cached observations reused first
        ▼
Verification — DynamicResolver / NoopResolver, DNS/RDAP/TLS/reputation adapters
        │ opt-in website inspection with SSRF allowlist + sandbox
        ▼
Evidence normalization — observations_from_enrichment(), correlate(), freshness
        │ provider failure → ERROR/TIMEOUT observation, never a negative result
        ▼
Assessment — assess_verification(), should_emit_finding(), analyze_candidate(),
             assess_evidence() (cp91d-1)
        ▼
FindingSchema + primary tier → persistence → REST API → React/SOC workbench
```

A separate, **not used by `/api/scan`** passive workflow exists in `core/discovery/pipeline.py::run_discovery`: permutation candidates plus optional crt.sh CT names, resolver-based classification, history comparison, and up to eight optional network checks. It demonstrates source-assisted discovery but is not wired to the evidence-aware scan path.

### Stage properties

| Stage | Inputs → outputs | Limits | Network | Cache | Failure behaviour | Boundary |
|---|---|---|---|---|---|---|
| Normalization | brand → ASCII label/TLD | domain validation | none | none | invalid input rejected | `core/normalize.py` |
| Generation | brand → ≤2,000 Candidates | 250/technique, 2,000 total | none | none | invalid candidates dropped | deterministic, offline |
| Ranking | candidates → ordered list | none | none | none | stable tie-breaks by weight, ascii | discovery priority only |
| Scheduling | ordered candidates → 8 requests | 8 live requests | none at planning | reuse evidence | `unverified_budget` recorded | verification-first |
| Verification | domains → facts/enrichment | 8 requests per live scan | DNS/RDAP/TLS/reputation (opt-in) | `EnrichmentCache`, RDAP per registrable | provider failure = inconclusive/error | allowlist, SSRF/sandbox |
| Evidence | enrichment → observations/correlation | ≤20 serialized observations | none | n/a | errors retained with class | provenance preserved |
| Assessment | evidence → tier/confidence | caps by category | none | n/a | UNDETERMINED on insufficient evidence | no confidence→probability |
| Findings | findings/discovery candidates | 250 discovery candidates retained | none | persistence | hypotheses never scored | tenant isolation |

### Key distinctions

- A candidate is a hypothesis, not a threat. Generated-only candidates are stored separately with no risk tier.
- Domain existence is evidence of existence, not maliciousness. Positive existence contributes to confidence, not risk points.
- Provider failure is not a negative observation.
- A `LIVE INFRA` status is not a malicious classification.

## 2. Discovery limitations measured in CP9.2A–CP9.2C

- CP9.2A: 44 lookalikes, production Recall@250/@2000 2.27%.
- CP9.2B: exploratory Recall@250 22.73%, Recall@2000 31.82%, but +53% candidate volume and high overfitting risk.
- CP9.2C: 410 brand-targeted independent samples (22 strict lookalikes from 1 brand), production Recall@250 0%, frozen experimental 0.24% broader / 4.55% strict, +61.4% candidate volume, paired interval touching zero.

Permutation expansion alone therefore has poor marginal yield. The dominant failure mode is that many real phishing domains are not lexical permutations of the official brand domain.

## 3. Threat-category taxonomy

| Category | Definition | Discovered by |
|---|---|---|
| A — Lexical impersonation | Typos, homoglyphs, insertions/deletions, TLD swaps, brand-token combinations | Permutations; TLD/registration intelligence |
| B — Semantic impersonation | Brand-related or credential/security words without close lexical similarity | Lure lexicons, brand-monitoring feeds, content inspection |
| C — Infrastructure-based | Shared-hosting subdomains, compromised hosts, cloud pages, redirects | CT/passive DNS/registration feeds, URL intelligence |
| D — Content-based | Logos, login forms, page titles, credential collection | Authorized browser inspection only |
| E — External intelligence | CT, passive DNS, new registrations, licensed abuse feeds | Provider integrations |

Categories overlap. Measured retained-field counts (denominators are explicit):

| Cohort | n | A | B | C | D/E |
|---|---:|---:|---:|---:|---|
| CP9.2A strict lookalikes | 44 | 44 | 2 | 0 | UNKNOWN 44 |
| CP9.2A branded registrable | 1,541 | 44 | 155 | 1 | UNKNOWN 1,541 |
| CP9.2C strict lookalikes | 22 | 22 | 0 | 0 | UNKNOWN 22 |
| CP9.2C broader brand-targeted | 410 | 22 | 55 | 0 | UNKNOWN 410 |

Content (D) and external-intelligence (E) are **NOT MEASURABLE** from the retained fields: no page content and no successful CT/passive-DNS observation were preserved. These counts must not be read as proof that D/E attacks do not exist.

## 4. Proposed source-agnostic architecture

```
DiscoverySource (permutation | CT | passive DNS | registration feed | abuse feed)
        ↓ CandidateObservation(domain, source_id, method, observed_at,
        │   collected_at, brand association, confidence, provenance, reason)
        ▼
Deduplication (exact domain + registrable + observation fingerprint)
        ▼
Prioritization (similarity, source independence, freshness, family diversity)
        ▼
VerificationScheduler (unchanged 8-request budget; reuse observations first)
        ▼
Existing evidence normalization → verification → assessment → findings
```

`CandidateObservation` is a typed experimental prototype in `tests/cp92d/source_interface.py`. Source confidence is metadata about the discovery channel, never a maliciousness probability. Provenance and timestamps are mandatory. The existing evidence schema already carries provider/source, observed/collected timestamps, polarity, status and freshness, so only a thin discovery adapter layer is needed.

## 5. Candidate-prioritization design

- Keep generation deterministic and bounded (2,000 max; per-technique caps).
- Allocate slots across technique families rather than letting the largest family dominate (CP9.2D prototype: tld 12%, letter 20%, affix 20%, token 16%, composed 32%).
- Suppress at most 6 redundant TLD variants per identical brand label using a fixed priority order.
- Rank by lexical similarity within family, then interleave families deterministically.
- Deduplicate by exact domain and registrable; preserve provenance of the first observation.
- Never use dataset labels or known-positive domains in ranking.

## 6. Provider feasibility (summary)

See `docs/research/CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md`. Cleanest evaluation-grade options: SSLMate CT Search API (explicit evaluation allowance, free tier), crt.sh (conditional: no published license, 60 req/min/IP throttle), ICANN CZDS (conditional: account + per-TLD agreement, gTLD only), RDAP (lookup, not bulk discovery), openphish.eu (explicit commercial-use wording; relationship to openphish.com Unknown). Commercial integrations (DomainTools, WhoisXMLAPI, SecurityTrails/Recorded Future, abuse.ch, APWG eCX) require negotiated terms and often prohibit product integration or ML use.

## 7. Security model

- Offline benchmarks; sockets blocked by runners; no URL navigation.
- No active scanning of generated domains; no malware or restricted data downloads.
- Existing SSRF/DNS-rebinding protections, host allowlists, IDNA validation and sandbox remain unchanged.
- Tenant isolation, evidence provenance and finding eligibility unchanged.
- No production credentials, Neon writes, migrations or deployments.

## 8. Resource/cost model

Measured offline (CP9.2D, 5 repeats × 29 brands): production generation+ranking median 147.38 ms, experimental 267.15 ms, optimized 257.07 ms; peak traced memory 2,298.7 KiB. Candidate counts for the CP9.2A strict cohort: production 3,629, experimental 5,555, optimized 4,907. Verification requests remain 8 per live scan regardless of pool size; larger pools increase prioritization work, not external requests.

## 9. MVP implementation options

**Immediate (no new providers):** adopt family allocation + TLD-variant suppression behind a benchmark flag; add brand-alias normalization with recorded provenance; expose a typed discovery-observation interface internally; use taxonomy-aware prioritization; keep verification budget and scoring untouched.

**Future (approval required):** minimal SSLMate CT Search or throttled crt.sh adapter; ICANN CZDS gTLD zone ingestion with per-TLD agreement; one licensed abuse feed with explicit product rights.

**Deferred:** passive-DNS commercial integration, content inspection of generated lookalikes, ML-based ranking, large infrastructure stack.

## 10. Recommended future architecture

Keep verification-first evidence handling as the centre of the system. Add source-assisted discovery as *observations*, not as risk labels. Prioritize by similarity, independence, freshness and family diversity, then spend the same eight verification requests on the most defensible hypotheses. Promote any generator or source change only after owner-approved independent data confirms recall gain, candidate-volume efficiency and stable benign overlap.
