# DIE-02 — Dataset Registry and Acquisition Plan

**Status:** documentation-only research. Access date for every URL below: **2026-11-28**. No account, purchase, agreement acceptance, API key, dataset download, malicious URL navigation, provider activation, Neon or database access occurred in this track. Raw benchmark snapshots were already present locally outside the repo and were inspected read-only. No publisher terms were accepted.

## 1. Approved local snapshots (hash-verified)

Paths are outside the repository; hashes computed with `Get-FileHash -Algorithm SHA256` (read-only), and match the committed manifests in `tests/cp92a/data/baseline_results.json:59-65,284-293` and `docs/research/CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:26`.

| Dataset | Local path | Bytes | SHA-256 (uppercase) | Role |
|---|---|---:|---|---|
| Zenodo 8041387 `brands.csv` | `C:\Users\hm\AppData\Local\Temp\opencode\cp92a-data\brands.csv` | 16,951 | `038B324C03AFF3C0003C44F88A8F41E16B549DD05BC31F79604B0266AFFFAC61` | 86-brand official-domain reference |
| Zenodo 8041387 `phishing.csv` | `…\cp92a-data\phishing.csv` | 61,519,197 | `3869A4E0AD391A27E6489285BECAFCA0310EF68D207469EF8B1E4ED462CD23DC` | 5,151 publisher-labelled phishing captures |
| Zenodo 8041387 `not-phishing.csv` | `…\cp92a-data\not-phishing.csv` | 107,438,400 | `AF07EF049A1DFCCE7E76DFB891ECE2A166366C4C3FD1A92AC3AB86A4100E195B` | 5,244 publisher-labelled benign captures |
| PhreshPhish derived snapshot | `C:\Users\hm\AppData\Local\Temp\opencode\cp92c-data\independent_snapshot.json` | 232,540 | `54AB4D4B8E958FDB7B1E6DE4AF669677A3C50A59CFF776CF60048D387A929D50` | Independent evaluation subset |

Only these tabular files are approved; the 38.5 GB of page captures/ZIP archives were **not** downloaded or opened. `findings.csv` / `findings.json` at repo root are synthetic `acmecorp*` demo exports and are not ground truth (`DIE_01_CAPABILITY_MATRIX.md:196-197`).

## 2. Dataset-by-dataset audit

### 2.1 Zenodo 8041387 — "Phishing Website Dataset" (CP9.2A/B)

- **Publisher / version / date:** I Kadek Agus Ariesta Putra; Zenodo v1, DOI `10.5281/zenodo.8041387`, published 2023-07-02, modified 2023-07-03; capture window 2018-12-08 … 2023-05-08 (`docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:19`; Zenodo page below).
- **License evidence:** Zenodo record Rights section shows **Creative Commons Attribution 4.0 International**; API `metadata.license.id = cc-by-4.0`, `access_right = open` (recorded 2026-11-26; page re-read 2026-11-28). URL: <https://zenodo.org/records/8041387>. Publisher MD5s are listed per file; our SHA-256 values above supersede them for local reproduction.
- **Counts / distribution:** 10,395 raw websites (5,151 phishing / 5,244 legitimate), 86 target brands in `brands.csv`. Schema columns include `brands`, `domain`, `url`, `scan_date`, WHOIS/IP/ASN/TLS metadata and captured CSS/HTML/text (headers verified locally). After validation: 7,289 accepted (2,806 phishing / 4,483 benign); 2,007 duplicates removed, 72 invalid rejected, 45 label-conflicting registrable domains quarantined (mostly shared-hosting), 1,185 shared-hosting subdomains, 80 rows without brand mapping, 1,497 branded non-lookalikes; **44 lookalike-eligible** positives with Damerau–Levenshtein label similarity ≥0.70 (`DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:135-136,235`).
- **Negatives:** benign captures plus 201 lexically selected hard negatives; benign overlap is an investigation-workload measure, not a measured FPR (`CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:28-29`; baseline §4.1). Random/popularity-matched negatives are still absent.
- **Bias / restrictions:** 3,500 of 5,151 phishing rows are shared-hosting subdomains, not lexical lookalikes; single-source labels with no published noise estimate; brand official domains are static and not time-versioned; WHOIS/IP/TLS fields are point-in-time historical captures from the same labelled dataset (residual evidence/label source sharing); no reputation feed and no inspected-page behaviour, so maliciousness precision/recall are unmeasurable. CC BY 4.0 permits commercial reuse with attribution, but captured third-party page content (HTML/CSS/screenshots) may carry separate rights; no production ingestion is approved.
- **Classification:** ✅ scientific-evaluation suitable (frozen, licensed, reproducible). ⚠️ future commercial ingestion **not approved** pending legal review of captured content and owner sign-off. ❌ not suitable for current-2026 effectiveness or for independent validation (its brands were already used for diagnosis).

### 2.2 PhreshPhish v1.0.1 (CP9.2C)

- **Publisher / version / date:** `phreshphish` on Hugging Face, v1.0.1 (2026-02-07; v1.0.0 2025-05-14), commit `eca603e0ecd4f698f8d4d226c088659e72681239`, paper arXiv:2507.10854. URLs: <https://huggingface.co/datasets/phreshphish/phreshphish>, <https://arxiv.org/abs/2507.10854>.
- **License evidence:** HF tag `license:cc-by-4.0`; dataset card states "released under Creative Commons Attribution 4.0 International license and **should only be used for anti-phishing research**" (fetched 2026-11-26; re-read 2026-11-28). The research-only sentence is a binding use restriction beyond the bare license tag.
- **Counts / distribution:** 666,315 rows total (498,255 train = 276,729 benign / 221,526 phish; 168,060 test = 91,260 benign / 76,800 phish); 975 benchmark subsets at base rates 5e-4…5e-2; 894 publisher `target` values in the historical snapshot (card currently shows 335 classes, suggesting version/index drift). Acquired metadata-only subset: **543** brand-targeted registrable phishing domains across 17 previously unseen brands plus 811 benign domains for overlap accounting → **411 accepted** after validation/dedup → **410** after one `github.com` exclusion; strict lookalike subset **22 samples from 1 brand** (`kleinanzeigen.de`) (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:20-26`; `docs/validation/CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md:18-26`).
- **Negatives:** 811 benign domains used for overlap accounting, not as a random negative population; no validated benign label set with matched popularity.
- **Bias / restrictions:** HF dataset-viewer returned `partial: true` for filtered queries (index limited to ~5 GB), so the acquisition is a deterministic subset; `target` is publisher pipeline-derived, not an audited ownership claim; many samples are shared-hosting subdomains or non-lookalike compromised hosts; strict cohort's single brand makes brand-clustered CIs degenerate; 2024–2025 data, not 2026; no reputation or page-behaviour evidence was used. **Anti-phishing-research-only clause precludes commercial product use or ingestion.**
- **Classification:** ✅ scientific-evaluation suitable under the research-only clause. ❌ future commercial ingestion **prohibited** by publisher terms absent written permission. ❌ not suitable as a production training corpus or as a true held-out set for promotion.

### 2.3 PhishReplicant artifacts (methodological reference only)

- URLs: <https://github.com/tkoide398/PhishReplicant> (repository: `sample_data/`, `tools/phishtank`, `tools/ctlog`, `tools/editdistance`; README accessed 2026-11-28) and paper <https://arxiv.org/abs/2310.11763> / DOI `10.1145/3627106.3627111` (ACSAC 2023).
- **License evidence:** repository declares **GPL-3.0** for the code; README points to `tools/phishtank` downloading from PhishTank and `tools/ctlog` from CT logs. No separate dataset license for `sample_data` was located. The paper reports 42,311 GSDs from two months of phishing TI, 100k anchor/positive pairs, and a manually labelled set of 34,095 domains from 20 days of October 2022 TI (8,411 positives in 1,011 sets; 25,684 negatives) reviewed by security experts. Redistribution rights for those TI-derived labels are **not established**.
- **Classification:** ❌ neither: not approved as an evaluation corpus (upstream PhishTank terms ambiguous; no artifact hash; no separate data license; labelled data derived from third-party TI) and not approved for commercial ingestion (GPL-3.0 code obligations plus unresolved TI rights). Usable only as a *method* reference for clustering GSDs and for the caution that string similarity is not maliciousness proof. No artifacts were downloaded.

## 3. Documentation-based source survey (URLs, access date 2026-11-28)

Decisions are **publisher statements**, not independent audits. No agreement was accepted and no account created.

| Source | URL | Documented terms / evidence | DIE-02 decision |
|---|---|---|---|
| Zenodo 8041387 | <https://zenodo.org/records/8041387> | CC BY 4.0; open; DOI `10.5281/zenodo.8041387` | Approved evaluation; commercial ingestion needs owner/legal review |
| PhreshPhish | <https://huggingface.co/datasets/phreshphish/phreshphish> | CC BY 4.0 + "only … anti-phishing research" | Approved research evaluation; commercial ingestion prohibited |
| PhishReplicant | <https://github.com/tkoide398/PhishReplicant>, <https://arxiv.org/abs/2310.11763> | GPL-3.0 code; TI-derived labels; no separate data license | Neither (method reference only) |
| PhishTank | <https://phishtank.net/terms.php>; current terms <https://www.cisco.com/c/en/us/about/legal/cloud-and-software/end_user_license_agreement.html> | Archived OpenDNS terms: "Data" incl. API available for commercial use without charge; Site/Service/Content personal-use only; CC BY-SA 2.5 cited. Page now delegates to Cisco EULA (governing text not reviewed). API key + rate limits. | ❌ neither until owner/legal reviews the Cisco EULA; no brand ground truth; no key requested |
| OpenPhish (.com) | <https://openphish.com/terms.html> | Personal/academic use only; **no commercial security operations, threat intelligence, detection, enrichment, product development or automation without prior written consent**; no third-party redistribution; academic access 60 days | ❌ neither; written consent required; no feed downloaded |
| openphish.eu | <https://www.openphish.eu/terms> | Terms last updated Dec 2025; "API is provided free of charge for both personal and commercial use"; rate limits; community-submitted, accuracy not guaranteed. Relationship to openphish.com **UNKNOWN** | ⚠️ documentation-only; no ingestion until relationship and identity are verified |
| Tranco | <https://tranco-list.eu/> | Popularity ranking (not labels); daily list with permanent IDs; upstream: Cisco Umbrella free, Majestic CC BY 3.0, Farsight, CrUX CC BY-SA 4.0, **Cloudflare Radar CC BY-NC 4.0**; manipulable, may contain compromised domains | ⚠️ auxiliary unlabelled source only; ❌ never benign ground truth; CC BY-NC upstream blocks commercial reuse |
| SSLMate Certificate Search API (CT) | <https://sslmate.com/ct_search_api/>; ToS <https://sslmate.com/policies/tos> | "limited number of 'List Issuances for a Domain' queries per hour without an account, for personal or evaluation purposes"; Small $0: 100 single-hostname / 10 full-domain per hour, 75/min, 5/s, 15 s timeout; Medium $50/mo, Large $500/mo, firehose $1,000/mo, provisioned indexes from $100/mo/domain | ✅ bounded scientific evaluation; ⚠️ commercial ingestion requires owner-approved account, ToS review, retention and volume decision |
| crt.sh (CT) | <https://crt.sh/> | No formal license/terms page; maintainer states 60 requests/min/IP throttle (recorded in `docs/research/CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md:8-12`). Direct fetch returned HTTP 502 on 2026-11-28 | ❌ neither in this checkpoint; license UNKNOWN; no live queries |
| ICANN CZDS (zone snapshots) | <https://czds.icann.org/>, <https://czds.icann.org/terms-of-use>, <https://czds.icann.org/terms-and-conditions> | Portal for participating **gTLD** zone files; account + per-TLD agreement; "approved users … at least three months … download once per 24-hour period"; no historical data; ccTLD excluded; no price published | ⚠️ owner approval required before account or agreement; no zone file downloaded (DIE-05/G3 candidate) |
| DomainTools (domain observation) | <https://www.domaintools.com/policies/terms-of-service> (last update 2024-12-05) | Limited use for own domain acquisition/brand protection; no product integration/improvement, no external third-party investigations, no ML/AI training, no resale; enterprise ESA controls | ❌ neither for multi-brand SaaS ingestion absent Enterprise agreement |
| WhoisXMLAPI (domain observation) | <https://main.whoisxmlapi.com/terms-of-service> (last updated 2025-03-03, effective 2025-05-03) | Internal use by default; no resale/commercial product without **MSA + License & Use Exhibit**; no AI/ML training/testing/development without express written authorization; 50 req/s, 20 concurrent; single-site license | ⚠️ bounded evaluation only after owner approval; ❌ commercial ingestion without MSA/AI addendum |
| Recorded Future / SecurityTrails | <https://www.recordedfuture.com/legal/terms-of-use/7-0> | Free tiers strictly internal non-commercial security purposes; no ML/AI training set; no redistribution; §3(viii) bars publishing benchmarking results about the Service; paid terms via Order Form | ❌ neither for DIE-02 (benchmark-publication restriction alone is disqualifying) |
| URLhaus | <https://urlhaus.abuse.ch/api/> | Fair-use community API; commercial use may need paid subscription; abuse.ch terms restrict AI training; phishing submissions explicitly excluded | ❌ neither (wrong threat class; terms unresolved) |
| PhishVN v4 | <https://data.mendeley.com/datasets/b97hxbxtpd/4> | Published CSVs CC BY 4.0; gated HTML/screenshots require research-only agreement; publisher reports 12.1% positive-label noise (95% CI 7.1–20.0%); 2026 observations; brand scenarios rule-derived | ❌ neither for DIE-02 (post-cutoff observations, label noise, agreement) |

Sources previously surveyed in-repo: `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:17-32`, `CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:8-16`, `CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md:6-54`, `CP9_2E_PASSIVE_DISCOVERY_PROVIDER_EVALUATION.md:6-16`.

## 4. Three-way suitability summary

| Dataset / source | Scientific evaluation (DIE-02) | Future commercial ingestion | Neither / reason |
|---|---|---|---|
| Zenodo 8041387 | ✅ approved, frozen | ⚠️ CC BY 4.0 permits with attribution; needs legal review of captured content + owner approval | — |
| PhreshPhish v1.0.1 | ✅ approved, anti-phishing research only | ❌ prohibited by dataset card | — |
| PhishReplicant artifacts | ❌ (no artifact hash/data license; unresolved TI rights) | ❌ (GPL-3.0 code + TI rights) | ✅ neither; method reference only |
| PhishTank | ❌ (Cisco EULA unreviewed) | ❌ until legal review + key | ✅ neither now |
| OpenPhish (.com) | ❌ without written consent | ❌ explicit prohibition | ✅ neither |
| openphish.eu | ⚠️ documentation only | ⚠️ identity/relationship unknown | ✅ neither pending verification |
| Tranco | ⚠️ unlabelled auxiliary only | ❌ CC BY-NC 4.0 upstream | ✅ not a label set |
| SSLMate CT | ✅ bounded unauthenticated evaluation | ⚠️ account + ToS + owner approval | — |
| crt.sh | ❌ | ❌ | ✅ neither (license UNKNOWN) |
| ICANN CZDS | ⚠️ after owner-approved account/agreement | ⚠️ per-TLD review | ✅ neither until approved |
| DomainTools / WhoisXMLAPI / Recorded Future | ⚠️ only with signed terms | ❌ absent enterprise/MSA and AI rights | ✅ neither under current terms |
| URLhaus / PhishVN | ❌ | ❌ | ✅ neither |

## 5. CP9.2C 410 vs 411 rule — resolved

543 brand-targeted registrable phishing domains across 17 unseen brands plus 811 benign overlap records were acquired; schema validation and deduplication produced **411 accepted samples** (`tests/cp92c/data/benchmark_results.json` retains this pre-exclusion figure under `dataset.leakage`; `snapshot.py:126-148`). One *benign* domain, `github.com`, overlapped the CP9.2A benign cohort and was excluded and counted, giving **410 evaluation samples** — the denominator used in `docs/validation/CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md:18-20` and `tests/cp92d/data/benchmark_results.json` (`cp92c_broader positive_samples=410`). No positive domain overlapped CP9.2A (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:34-36`).

**Canonical DIE-02 rule:** 411 = accepted-before-overlap-exclusion; 410 = evaluation denominator after the single `github.com` benign-overlap exclusion. Record both in every payload (`accepted_records`, `excluded_overlap_count`, `evaluation_records`). Both published recursions are 0/410 and 0/411, so no metric changes, but mixing denominators weakens reproducibility (DIE-GAP-118 in `DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md:270`).

## 6. Minimum viable real-world corpus (proposal, not acquired)

Purpose: supply an independently labelled, leakage-controlled heldout cohort that can actually evaluate the roadmap's provisional targets. No data will be acquired before owner approval.

| Stratum | Minimum | Rationale |
|---|---:|---|
| Brands | ≥30 independent brands, ≥3 distinct campaigns per brand, no brand reused from CP9.2A/B development cohorts | 12 brands (CP9.2A) and 1 brand (CP9.2C strict) are too few for brand-clustered inference; ≥30 groups gives a usable cluster bootstrap and cross-brand macro average |
| Strict lookalike positives | ≥300 across those brands, with a pre-frozen ≥0.70 similarity scope and registrable-domain rule | At n=300 and observed p≈0.6, Wilson half-width ≈5.5 pp versus ≈15.6 pp at n=44; at low prevalence the 1/44 interval [0.4%,11.8%] is uninformative. ≥10 positives per brand avoids a degenerate per-brand rate |
| Non-lookalike / broader positives | ≥500 reported separately | Phishing datasets are mostly compromised hosts; mixing them into lookalike recall hides transformation failure |
| Negatives | ≥1,000 random/popularity-matched benign registrable domains **plus** ≥300 lexically selected hard negatives | Corrects the asymmetric hard-negative-only FPR of CP9.2A; popularity data must come from a legally usable, unlabelled source, never as a benign label |
| False-alert observation | ≥420 brand-days (≥30 brands × 14 days) | With 0 false high alerts in 420 brand-days, the Wilson upper bound is ≈0.9% per brand-day, enough to test the "1–2 per brand/day" target at the right denominator |
| Escalations for precision | ≥50 escalations in the highest-risk tier | At 50 escalations and p≈0.5 the Wilson half-width is ≈13 pp; precision at 0 escalations is undefined and cannot validate the ≥50% target |
| Temporal | ≥2 disjoint acquisition windows separated by ≥6 months; freeze cutoff before acquisition | Tests B10 cutoff semantics and avoids single-window campaign artefacts |

Acquisition must preserve: publisher licence evidence and version, SHA-256 per file, observation/report/dataset publication timestamps, brand and campaign IDs, and explicit `label_source`. Metadata-only records; **no page HTML, screenshots or malicious URL navigation** in DIE-02.

## 7. Exact owner acquisition asks and documented costs

Nothing below has been requested, signed or purchased. All costs are publisher-published figures as of 2026-11-28; "TBD" means not published and must not be guessed.

1. **Zenodo 8041387** — cost **USD 0** (CC BY 4.0, open). Ask: legal confirmation that tabular columns only (no captured content) are sufficient for continued scientific evaluation and whether any future commercial ingestion is permissible. No account needed.
2. **PhreshPhish** — cost **USD 0** (HF open dataset). Ask: owner/legal acknowledgement of the anti-phishing-research-only restriction; no commercial ingestion or model training. No account or download in this checkpoint.
3. **SSLMate Certificate Search API** — evaluation to date **USD 0** with one prior unauthenticated query (CP9.2E). Ask owner to approve: (a) account creation (free Small tier), (b) query volume for any future licensed-discovery spike (10 full-domain/hour free; **$50/month** Medium = 100 full-domain/hour; **$500/month** Large = 1,000/hour), (c) retention policy (normalized metadata only, no raw responses), (d) ownership/reserved-sibling allowlist, (e) ToS review. Firehose **$1,000/month** and provisioned indexes **from $100/month/domain** are documented but **not requested**.
4. **ICANN CZDS** — price **TBD/not published**. Ask owner to approve account creation and per-TLD Zone File Agreements (gTLD only; one download per 24 h; no historical data; ccTLD excluded), plus a redistribution/retention review before any zone snapshot. Relevant to DIE-05/G3, not DIE-02.
5. **PhishTank** — archived terms say Data (incl. API) is free for commercial use, but the current Cisco EULA was not reviewed. Ask owner/legal to review the Cisco EULA and decide on API key registration (cost per archived terms USD 0, unverified currently). Until then: no key, no data.
6. **OpenPhish (.com)** — **written consent required**; price TBD; no application submitted. Conditional path: academic programme (60-day access, attribution, no redistribution) only if owner approves and the use is non-commercial; otherwise do not use.
7. **WhoisXMLAPI / DomainTools / Recorded Future-SecurityTrails** — prices TBD (MSA/Enterprise/Order Form). Ask owner for a sales quote and explicit authorization to sign an MSA and AI/ML addendum before any evaluation; current terms prohibit AI training (WhoisXMLAPI §4.7, DomainTools §III(k), Recorded Future §3(vi)) and Recorded Future §3(viii) restricts publishing benchmarks. No contact opened.
8. **APWG eCrime eXchange** — annual dues **USD 1,500–15,000** documented in `docs/research/CP9_2D_DISCOVERY_SOURCE_FEASIBILITY.md:52`; membership + DSA required. Not requested; note only for future cost model.

**Blocking restrictions verified:** PhreshPhish anti-phishing-research-only; OpenPhish commercial-use prohibition; Recorded Future benchmark-publication and AI-training prohibitions; DomainTools and WhoisXMLAPI AI/ML and product-integration restrictions; Tranco CC BY-NC 4.0 upstream; crt.sh licence UNKNOWN; PhishTank governing Cisco EULA unverified. No restricted data was downloaded and no agreement was accepted in this checkpoint.
