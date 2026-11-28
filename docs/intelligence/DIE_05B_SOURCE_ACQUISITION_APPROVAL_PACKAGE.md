# DIE-05B — Source Acquisition Approval Package

**Status:** proposal only. Nothing is approved, requested, created, purchased, downloaded or activated. Silence is not approval; every decision below is **PENDING** until the owner records an explicit written decision. No account, agreement, MSA, trial, paid subscription, live API call, scan, Neon access or repository raw-feed commit is authorized by this document.

**Purpose:** obtain the minimum owner decisions needed to acquire one licensed discovery source for a bounded DIE-05 coverage experiment under Gate G3. Design inputs: `DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md`, `DIE_05A_EXPERIMENTAL_DISCOVERY_ARCHITECTURE.md`, `DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md`, `DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:32-40`, `DIE_02_BENCHMARK_SPECIFICATION.md:56-71,93-105`, `CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:43-49`.

## A. Decision summary

| ID | Decision | Proposed | Alternatives | Risk | Cost | Exact action requiring authorization | Status |
|---|---|---|---|---|---|---|---|
| B-01 | Primary discovery source | **ICANN CZDS gTLD zone files**, ≤10 named TLDs, local brand filter | SecurityTrails DSL ($500/mo); SSLMate Firehose ($1,000/mo); WhoisFreaks full NRD | Per-TLD approval latency, gTLD-only, redistribution terms | $0 acquisition | Create CZDS account; sign CZDS terms and each per-TLD agreement | **PENDING** |
| B-02 | Cost ceiling | **$100/month all-in** for the experiment (acquisition + storage + processing + egress); analyst time logged in hours, not monetized | $250/mo ceiling; $0 low-cost path only | Usage-based egress; paid feed creep | $0–$100/mo | Set ceiling and named budget owner; any paid tier needs B-03 | **PENDING** |
| B-03 | Paid source approval | **None by default.** Any paid feed requires a separate written decision | WhoisDS $60/mo; WhoisFreaks $200/mo; SecurityTrails $500/mo | Unreviewed product/ML clauses | quote-required/unknown | Review exact ToS/MSA before purchase | **PENDING** |
| B-04 | Observation window | **30 consecutive days**, UTC daily snapshot; frozen cutoff; no backfill | 14 days; 60 days | Seasonality/campaign drift | $0 | Approve start/end dates and cutoff | **PENDING** |
| B-05 | Data volume ceiling | ≤10 gTLD zones, **one download per TLD per 24 h**; raw staging capped at **10 GB compressed**, delete within 7 days | 5 TLDs; 20 TLDs | Storage/egress overrun | within B-02 | Approve TLD list and volume cap; stop-and-reapprove on breach | **PENDING** |
| B-06 | Brand population | **≥20 unseen brands**, frozen before first pull, owner-supplied authoritative inventory | 10 brands; 12 brands (CP9.2A size) | Degenerate brand-clustered intervals | $0 | Supply/approve brand IDs, primary domains, aliases, scripts | **PENDING** |
| B-07 | Independent labels | Separate publisher/analyst labels with `label_source`, `label_confidence`, `label_scope`; never derived from the acquired source | Reuse PhreshPhish labels only | Label leakage | $0 | Name labelling party and freeze procedure | **PENDING** |
| B-08 | Ownership inventory | Owner-signed authoritative owned/authorized list; HMAC-TXT verification where available; reserved-sibling list | Lexical-only claims (**rejected**) | False suppression / auto-flagging | $0 | Sign inventory and safety review (Gate G2) | **PENDING** |
| B-09 | Negative sampling | Lexically matched benign lookalikes + reserved sibling TLDs + parked/shared-hosting controls; no negative inferred from absence | Random benign only | Asymmetric FP measure | $0 | Approve sampling protocol and denominator | **PENDING** |
| B-10 | Leakage prevention | Freeze generator hash, brand map, TLD/token dictionaries and partition salt **before** first data pull | Authorize after inspection (**rejected**) | Invalid incremental claim | $0 | Record freeze artifacts/hashes | **PENDING** |
| B-11 | Storage / retention | Raw zones outside repo, encrypted, 7-day raw TTL; normalized observations 12 months; no Neon, no raw payload in git | 30-day normalized retention | Privacy/operational uncertainty | within B-02 | Approve retention and deletion log | **PENDING** |
| B-12 | Security boundary | Offline `offline_boundary()`/`assert_no_live_collection()`; no navigation or resolution of discovered names; unchanged SSRF/RLS gates | Bounded provider evaluation | External side effects | $0 | Confirm no live probe without separate approval | **PENDING** |
| B-13 | Success criteria | Licensing verified; incremental coverage measured with explicit denominators; zero false suppression; no positive from failure; reproducible offline | “Any names found” (**rejected**) | Overclaiming | $0 | Approve §G thresholds | **PENDING** |
| B-14 | Low-cost alternative | **WhoisFreaks free 10,000/day gTLD NRD sample** (no account, no API key) | WhoisDS $60/mo domains-only; PhishTank data | Biased 10k subset; NRD ≠ NOD | $0 (or $60/mo) | Approve fallback path and its limits | **PENDING** |
| B-15 | Go / No-Go | Separate written authorization after B-01–B-14 resolved | Remain at DIE-05A | Unauthorized activation | — | Issue Go/No-Go with named operator and window | **PENDING** |

## B. Exact access request (primary — CZDS)

1. **Account:** one named operator CZDS account; use of a corporate identity and stated lawful security-research purpose. No shared credentials.
2. **Agreements:** electronically sign CZDS terms, then request the specific per-TLD zone-file agreements for the owner-approved TLD list (proposed: `.com`, `.net`, `.org`, `.info`, `.biz`, `.xyz`, `.online`, `.site`, `.shop`, `.top` — **owner to confirm or replace**). Each TLD may approve or deny independently; record the decision per TLD.
3. **Retrieval:** at most **one download per TLD per 24 hours**, within the CZDS daily refresh window; no automated retries beyond a single bounded backoff; no distribution of raw files outside the approved storage.
4. **Scope:** gTLDs only; ccTLDs are explicitly out of scope under the ICANN bulk-access obligation. No historical zone archive is available from CZDS.
5. **Licence verification before use:** capture the signed agreement text, approved-use clause, and any redistribution language for each TLD. If a TLD's derived-data rights remain **UNRESOLVED**, that TLD is excluded from the run.
6. **Volume control:** measure the first approved download size; if aggregate compressed staging would exceed the B-05 cap, stop and return to the owner before continuing. Exact zone byte sizes are **quote-required/unknown** until measured (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §2`).

**Reason for primary:** broad registered-name enumeration at $0 acquisition with a defined lawful-use path — the only candidate that can test unknown-domain discovery without an MSA/AI prohibition. **Caveats:** approval latency, gTLD-only, one snapshot/day, no history, derived-data redistribution UNRESOLVED, and zone presence is not registration recency (`experiments/discovery/source_registry.py:25-29`).

## C. Low-cost alternative (approved-without-account path)

**WhoisFreaks free daily NRD sample.** Exact request: `GET https://files.whoisfreaks.com/v3.1/download/domainer/sample/gtld?whois=true` — 10,000 gTLD domains registered the previous day, no account, no API key, published 2026-11-29 (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §3`). Use as a replay-only snapshot: download once, hash, store outside the repo, filter locally against the frozen brand map, then apply the same gates as CZDS. Cost $0; acquisition rights for the *sample* are explicitly published, but full-feed product/redistribution rights **REQUIRE AGREEMENT**. Limits: deterministic 10k subset (biased, not full coverage), NRD only (misses dormant NOD/NOH domains), no SLA. Optional paid escalation **only with B-03**: WhoisDS NRD domains-only $60/mo or WhoisFreaks full feed $200/mo.

## D. Measurement design

| Element | Specification |
|---|---|
| Observation window | 30 consecutive UTC days; one daily snapshot; frozen analysis cutoff at window end; no backfill or post-hoc source pull |
| Brand population | ≥20 owner-supplied unseen brands (absent from CP9.2A/B/C brand lists), each with `BrandProfile` (`experiments/discovery/contracts.py:146-155`): primary domain, aliases, scripts, approved assets, known exclusions; freeze map + hash before first pull |
| Population denominator | All scoped positives in the source coverage window; report per-brand and macro averages with `numerator`, `denominator`, `undefined_reason` (`DIE_02_BENCHMARK_SPECIFICATION.md:73-85`) |
| Independent labels | Publisher/analyst labels with explicit `label_scope`, `label_source`, `label_confidence`; verified independently of the acquired source; never inferred from brand-string similarity; not an ownership claim (`DIE_02_BENCHMARK_SPECIFICATION.md:47-52`) |
| Ownership inventory | Owner-signed owned/authorized list with effective status and conflict flag; `VERIFIED_OWNED`/`VERIFIED_AUTHORIZED` → `PROTECTED`; unknown/expired/revoked/conflicted → `ABSTAIN`; independent compromise → `ESCALATE`, never suppressed; DNS control ≠ ownership (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:18-20`) |
| Negative sampling | Lexically matched benign lookalikes at the same similarity threshold, matched on TLD and registrar where possible; reserved sibling TLDs (`example.edu/.net/.org`) as explicit controls; parked/shared-hosting cases; exclude all known positives and all discovered names from negatives; absence in the feed is **not** a negative |
| Leakage prevention | Freeze generator hash, brand-reference map, TLD/token dictionaries and partition salt before first data pull; no source-derived token may enter the generator; campaign-grouped/temporal holdout splits; no inspection of held-out data before freeze; log every access; reject and restart if overlap is found (`DIE_02_BENCHMARK_SPECIFICATION.md:93-100`) |
| Comparison | Generation-only baseline vs source-added candidates at the **same** caps: 2,000 generated / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations; any other budget named as a variant, not production (`DIE_02_BENCHMARK_SPECIFICATION.md:104-116`) |
| Provenance | Every observation carries `license_ref`, `snapshot_id`, `content_fingerprint`, `upstream_source_id`, `source_record_id`, timestamps and `transformation_version` (`experiments/discovery/contracts.py:120-143`) |

## E. Storage, retention and security

- **Storage:** raw zone files / sample CSVs stored outside the repository in an owner-approved encrypted location, access-limited to the named operator; staged raw data capped at 10 GB compressed; no raw provider payload committed (handoff :40).
- **Retention:** raw snapshots deleted within **7 days** of ingestion; normalized observations and frozen manifests retained up to **12 months** in an experimental namespace; deletion actions logged; no destructive cleanup without owner approval (precedent: `CP9_2I_GATE_B_OWNER_APPROVAL_PACKAGE.md:19`).
- **Databases:** no Neon, no shared/production DB, no migration. Offline boundary rejects non-empty `NEON_*`/`PROTEUS_*` DB variables (`DIE_02_BENCHMARK_SPECIFICATION.md:41`).
- **Network:** collection is a bounded, per-TLD/per-sample fetch by one named operator with throttling; **no** navigation, DNS resolution or verification of discovered domains; no SSRF/sandbox change; no scanning. Any live provider evaluation requires a separate written authorization (handoff :24; B-12).
- **Secrets:** no API keys or credentials in the repository, artifacts or logs; free-tier/sample path has no key by design.
- **Audit:** access log for every acquisition and held-out inspection; frozen manifest with SHA-256 for each source file (`DIE_02_BENCHMARK_SPECIFICATION.md:95`).
- **Licensing:** public access is never treated as commercial rights; per-source status recorded before use (`VERIFIED PERMITTED FOR SPECIFIED USE` / `REQUIRES AGREEMENT` / `RESTRICTED` / `UNRESOLVED` / `NOT SUITABLE`).

## F. Cost model (indicative, access date 2026-11-29)

| Component | CZDS primary | Free NRD fallback | Note |
|---|---|---|---|
| Acquisition | $0 | $0 | CZDS no fee; WhoisFreaks sample explicitly free, no key |
| Storage (≤10 GB raw, 7-day TTL) | ~$5–$20/mo | <$5/mo | workload-dependent; quote-required for exact provider |
| Processing (local/offline) | $0 local CPU | $0 local CPU | no paid compute authorized |
| Egress | ~$0–$10/mo in-region | ~$0 | quote-required/unknown outside in-region processing |
| Retention (12-month normalized metadata) | ~$5–$15/mo | <$5/mo | within B-02 ceiling |
| Analyst time | logged in hours, not monetized | same | owner sets rate if monetization is required |
| **All-in ceiling** | **$100/mo** | **$0–$25/mo** | any paid feed (B-03) needs a new decision |
| **Out of scope** | SSLMate Firehose $1,000/mo; SecurityTrails DSL $500/mo | WhoisDS $60/mo; WhoisFreaks $200/mo+ | require B-01/B-03 reversal |

## G. Success criteria (Gate G3)

1. Licensing for every used source is recorded as `VERIFIED PERMITTED FOR SPECIFIED USE` for the exact use; any `UNRESOLVED` source is excluded. **Hard prerequisite.**
2. Incremental coverage is reported with explicit denominators: unique discovered names, overlap with generation, recall delta at equal 8-request/250-candidate budget, candidate-volume delta, freshness distribution, provider failure/staleness rate, and fully loaded cost per unique accepted name (handoff :40). If no licensed source is approved, report `UNKNOWN`, not 0 (`DIE_02_BENCHMARK_SPECIFICATION.md:63`).
3. Zero false suppression of owner-verified or reserved-sibling names; zero auto-flagging from lexical association; B7 non-regression (handoff :20; `DIE_02_BENCHMARK_SPECIFICATION.md:68`).
4. No positive finding created from a failure, cache hit, no-match, `NOT_ATTEMPTED`, or stale observation (`DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md:24`; architecture §2 caveat).
5. Freeze artifacts and leakage report pass: no duplicate canonical entities, no brand overlap across partitions, generator/brand-map hashes recorded before data access.
6. Experiment replays offline from frozen manifests and reproduces every published numerator/denominator; raw data absent from the repository.
7. Cost stays within the B-02 ceiling; any overrun stops the run and returns to the owner.
8. Result payload separates discovery candidates from enrichment and states that discovery never establishes maliciousness (`experiments/discovery/contracts.py:181-183`).

Failure of any item returns DIE-05B to experiment status; no production detection change and no “continuous monitoring” or discovery claim follows (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:28`).

## H. Owner decisions needed to unblock

1. Choose B-01 primary (CZDS) or B-14 fallback (free NRD sample); confirm the exact TLD list.
2. Approve the B-02 cost ceiling and B-03 no-paid-source-by-default rule.
3. Approve B-04 window, B-05 volume cap and named operator.
4. Supply B-06 brand population and B-07 independent-labelling party; confirm B-08 owner-signed inventory and safety review.
5. Approve B-09 negative sampling and B-10 freeze procedure.
6. Approve B-11 retention and B-12 security boundary.
7. Approve B-13 success criteria, then issue the separate B-15 Go/No-Go.

Nothing above is approved. No source has been activated, and no incremental coverage has been measured (`DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md §7`).
