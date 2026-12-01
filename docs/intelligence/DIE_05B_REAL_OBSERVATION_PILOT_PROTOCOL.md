# DIE-05B — Real Observation Pilot Protocol (frozen design, NOT authorized)

**Status:** protocol design only; **BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED**. No snapshot has been downloaded, no account/key created, no agreement accepted, no network scan, no dataset, no Neon and no production integration. Every execution step below is **PENDING**. This document does not itself authorize acquisition; the owner's explicit written decision plus a separate Go/No-Go is required (`DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md`). No real-world effectiveness is claimed.

**Access date / verification:** public publisher documentation was read with `webfetch` on **2026-11-29** from <https://whoisfreaks.com/products/newly-registered-domains>. Only the product documentation page was read; the sample CSV endpoint was **not** fetched, no file was downloaded, and the Terms & Conditions page (<https://whoisfreaks.com/terms>) was **not** reviewed in this pass. Source terms below are limited to what the product page actually states; anything else is `UNRESOLVED`.

## 1. Proposed primary source — exact sample

Per the existing proposal (`DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md §C`), the exact proposed request is:

```
GET https://files.whoisfreaks.com/v3.1/download/domainer/sample/gtld?whois=true
```

Publisher-page verification (2026-11-29): "Every day we publish a free list of 10,000 gTLD domains registered the previous day. No account and no API key, just download the sample CSV"; the free file is a compressed CSV available as domain-names-only or with WHOIS records (registrar, creation/expiry dates, nameservers, statuses and registrant fields where published). The page publishes both `.../gtld?whois=true` (WHOIS variant, the proposal's exact URL) and `.../gtld?whois=false` (domains-only variant). **Switching to `?whois=false` for data minimization is an explicit owner decision, not a silent change.** Full-feed prices shown on the same page are $200/mo domains-only, $400/mo with WHOIS, $600/mo cleaned WHOIS and $600/mo DNS enrichment; the full feed covers 7,851+ TLDs/SLDs twice daily. No full feed is authorized here.

**License status:** the free daily sample is explicitly published with no signup and no API key at $0 (fact verified); product/redistribution/ML terms for the full feed and the exact sample's onward-use terms are **UNRESOLVED pending owner/legal review of the linked Terms & Conditions**. This protocol does not assert commercial rights. NRD semantics: newly registered domain (registry creation date), **not** NOD/NOH first observation and not activation (`DIE_05A_DISCOVERY_SOURCE_FEASIBILITY.md §3`; `experiments/discovery/adapters/nrd_sample.py:8-16`).

**Secondary source:** ICANN CZDS gTLD zone files remain a *Stage 2* candidate, considered only after Stage 1 scalability/limits are assessed. No CZDS account or per-TLD agreement is requested by this protocol.

## 2. Acquisition limits (hard)

| Item | Limit |
|---|---|
| Snapshots | **One** snapshot only, ≤10,000 records |
| Additional snapshots | **Seven daily snapshots only with separate written authorization**; never automatic |
| Cost ceiling | **$0** — no paid tier, no account, no trial, no API key |
| Brands | **20–30** owner-supplied unseen brands, absent from CP9.2A/B/C brand lists, frozen before first pull |
| Labels | Independent publisher/analyst labels with `label_source`, `label_confidence`, `label_scope`; never derived from the acquired source |
| Timing | UTC snapshot date recorded; no backfill; frozen analysis cutoff |
| Storage | Outside Git, encrypted, named operator only; **raw retention 7 days**, normalized observations/manifests up to 12 months |
| Databases | No Neon, no shared/production DB |
| Network | No DNS resolution, no browser navigation, no verification or scanning of discovered names; offline boundary required |
| Integration | No production integration; discovery disabled by default; no scoring/budget change |

## 3. Frozen protocol (must be completed before first pull)

1. Owner supplies and signs the 20–30 brand `BrandProfile` list (primary domain, aliases, scripts, approved assets, known exclusions) and the owned/authorized inventory and safety review (Gate G2).
2. Record SHA-256 of: permutation generator, brand-reference map, TLD/token dictionaries, partition salt, matcher/policy versions (`die05b-matching-v1`, `die05b-frozen-v1` fingerprints) and this protocol. No source-derived token may enter the generator.
3. Name the independent labelling party and freeze the labelling procedure; no held-out inspection before freeze.
4. Choose the exact URL variant (`?whois=true` as proposed, or owner-approved `?whois=false`) and record it in the manifest. Any change after freeze invalidates the run.
5. Named operator, acquisition log and deletion log assigned; cost ceiling acknowledged.

## 4. Execution procedure (all PENDING)

1. **Acquire** one free sample by the named operator; record URL, access timestamp, HTTP status and byte count; do not fetch the URL more than once.
2. **Verify** SHA-256 of the raw compressed file; store outside Git; record licence status; reject the run if terms are `UNRESOLVED` for the intended use.
3. **Ingest offline** with `experiments/discovery/adapters/nrd_sample.py` (`stream_snapshot`/`parse_snapshot`, sample mode, `license_ref` unresolved until owner decision). Personal WHOIS fields are discarded by the adapter; NRD is mapped to `NEW_REGISTRATION` with `registration_time_source` recorded; no first-seen or activation claim.
4. **Transform/match** with frozen brand index (`prefilter.freeze_brands`) under production-equivalent caps (2,000 generated / 8 requests / 250 retained candidates), comparing generation-only (D0), observation-only (D1) and combined (D2) at equal budget. Use `match_reference` equivalence check before accepting optimized scores.
5. **Apply gates**: positive traceable observations only; ownership `PROTECTED`/`ABSTAIN`/`ESCALATE`; no positive from failure, cache hit, no-match, staleness or `NOT_ATTEMPTED`; discovery candidates only, never findings.
6. **Measure** with explicit denominators; annotate every observation with `license_ref`, `snapshot_id`, `content_fingerprint`, provenance and timestamps.
7. **Report** synthetic/real separation, frozen-manifest hashes, replay result and deletion confirmation. Delete raw data within **7 days**; keep normalized metadata ≤12 months.

## 5. Metrics required (all PENDING — blank is not zero)

| Metric | Denominator | Status |
|---|---|---|
| Unique discovered names | Names entering without generation after ownership/evidence gates | PENDING |
| Overlap with generation | \|discovered ∩ generated\| / \|discovered\| | PENDING |
| Incremental coverage | Observed-and-not-generated scoped positives / all scoped positives in window | PENDING |
| Recall delta at equal budget | Hits at fixed 8-request / 250-candidate budget vs generation-only | PENDING |
| Candidate-volume delta | Retained candidates with vs without source at same caps | PENDING |
| Freshness distribution / future-dated count | All observations; paired timestamps only where present | PENDING |
| Failure/staleness rate | Failed+unavailable+stale / attempted collections | PENDING |
| Ownership safety | PROTECTED / ABSTAIN / ESCALATE and false-suppression count | PENDING |
| Leakage report | Duplicate canonical entities, brand/campaign overlap across partitions | PENDING |
| Cost per unique name | All-in $0 acquisition + local processing / accepted names | PENDING |

Report `UNKNOWN`, not 0, if no licensed source is approved (`DIE_02_BENCHMARK_SPECIFICATION.md:63`).

## 6. Go / No-Go criteria

Go only if all hold: licence status verified for the exact use; every denominator reported; zero false suppression and zero auto-flagging; no positive from failure/no-match/staleness; freeze and leakage checks pass; optimized-vs-reference equivalence passes; offline replay reproduces all published numbers; raw data absent from repo and deleted on schedule; cost stays at $0. Any failure returns DIE-05B to experiment status with **no discovery claim and no production change**. Stage 2 (CZDS) requires a separate owner decision and a demonstrated need after Stage 1 limits are assessed.
