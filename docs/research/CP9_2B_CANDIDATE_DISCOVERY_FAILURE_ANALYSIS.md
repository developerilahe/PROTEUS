# CP9.2B — Candidate Discovery Failure Analysis

**Date:** 2026-11-26
**Dataset:** Zenodo 8041387 version 1 (CC BY 4.0), DOI `10.5281/zenodo.8041387`, snapshot SHA-256 `255b3fbb4d57b183a7cc9ff4c164eb6d7dd4abd6ef6188fb01fadf789a0112bb`.
**Mode:** offline, no malicious URL visited, no production generator or scoring change.

## 1. Baseline reproduction

The CP9.2A benchmark was rerun before any implementation. All of the following matched the committed baseline exactly: source file hashes, snapshot hash, raw/accepted counts, duplicate/conflict counts, 44 lookalike-eligible positives, 1 generated positive, Recall@250 = Recall@2000 = 2.27%, and the CP9.2A tier distribution. The 0.70 eligibility threshold, brand mappings and normalization were left unchanged.

## 2. Independent trace of all 43 misses

Each miss was traced through every production stage: raw output of all 18 technique generators, DNS/IDNA validity, per-technique cap (250), deduplication, similarity ranking and the global cap (2,000).

- **0/43** were emitted by any production technique at the official TLD.
- **0/43** were lost to validity rejection, a technique cap, deduplication or the global cap.
- **12/43** would be produced by an existing technique if the same transformation were applied at the observed TLD — a composition gap, not a cap or ranking problem.
- All 43 observed domains pass `is_valid_domain`.

Therefore the misses are transformation-coverage gaps, not implementation defects or budget exhaustion. No existing technique was regressed to produce them.

## 3. Root-cause classification

| Category | Count |
|---|---:|
| 1. Existing technique implementation defect | 0 |
| 2. Existing technique cap or ranking limitation | 0 |
| 3. Missing bounded lexical transformation | 20 |
| 4. Missing bounded affix/combosquat transformation | 13 |
| 5. Missing bounded TLD substitution | 9 |
| 6. Brand-reference or dataset-mapping issue | 1 |
| 7. Outside intended permutation-generation scope | 0 |
| 8. Ambiguous or unsupported case | 0 |

Category 3 covers letter-to-letter substitutions (`microloft`, `metamdsk`), non-curated repetition/transposition patterns and multi-edit variants. Category 4 covers short alphabetic/digit affixes and unlisted geo/service tokens (`uspss`, `whatsapp4`, `microsoft-se`, `metamaskc/m/p/o`). Category 5 covers TLDs outside the fixed curated set (`cn`, `cc`, `fit`, `plus`, `vip`, `bond`, `fr`, `services`). Category 6 is `squarea.services`: the dataset brand identifier is `square` while the mapped official domain is `squareup.com`; the malicious label mutates the identifier, not the official label.

Machine-readable per-case evidence, including the full stage trace and reason for each classification, is in `tests/cp92b/data/failure_analysis.json`.

## 4. All 43 missed cases

`Cat` is the numeric root-cause category from section 3. Domains are historical indicators from the approved CC BY 4.0 snapshot; no URL was opened.

| Historical lookalike | Official domain | Dataset brand | Similarity | TLD | Cat |
|---|---|---|---:|---|---:|
| anzz.org | anz.com.au | anzbank | 0.750 | org | 4 |
| coinbasenc.com | coinbase.com | coinbase | 0.800 | com | 4 |
| coinobase.cn | coinbase.com | coinbase | 0.889 | cn | 5 |
| ebaya.shop | ebay.com | ebay | 0.800 | shop | 4 |
| ebaye.cc | ebay.com | ebay | 0.800 | cc | 5 |
| en-coinbase.cc | coinbase.com | coinbase | 0.727 | cc | 5 |
| mateamask.com | metamask.io | metamask | 0.778 | com | 3 |
| metamaesk.com | metamask.io | metamask | 0.889 | com | 3 |
| metamask.fit | metamask.io | metamask | 1.000 | fit | 5 |
| metamask.plus | metamask.io | metamask | 1.000 | plus | 5 |
| metamaskc.com | metamask.io | metamask | 0.889 | com | 4 |
| metamaskm.com | metamask.io | metamask | 0.889 | com | 4 |
| metamasko.com | metamask.io | metamask | 0.889 | com | 4 |
| metamaskp.com | metamask.io | metamask | 0.889 | com | 4 |
| metamasks.vip | metamask.io | metamask | 0.889 | vip | 5 |
| metamasl.net | metamask.io | metamask | 0.875 | net | 3 |
| metamcsk.com | metamask.io | metamask | 0.875 | com | 3 |
| metamdsk.com | metamask.io | metamask | 0.875 | com | 3 |
| metameask.com | metamask.io | metamask | 0.889 | com | 3 |
| metgadmesk.com | metamask.io | metamask | 0.700 | com | 3 |
| microloft.net | microsoft.com | microsoft | 0.889 | net | 3 |
| microsoft-se.com | microsoft.com | microsoft | 0.750 | com | 4 |
| microsoftuk.co | microsoft.com | microsoft | 0.818 | co | 4 |
| microsrcft.com | microsoft.com | microsoft | 0.800 | com | 3 |
| mlcrosoft.live | microsoft.com | microsoft | 0.889 | live | 3 |
| netflix-ca.buzz | netflix.com | netflix | 0.700 | buzz | 4 |
| paaypal.fr | paypal.com | paypal | 0.857 | fr | 5 |
| squarea.services | squareup.com | square | 0.750 | services | 6 |
| trustnftwallet.com | trustwallet.com | trustwallet | 0.786 | com | 3 |
| trusts-wallet.com | trustwallet.com | trustwallet | 0.846 | com | 3 |
| usps5.net | usps.com | usps | 0.800 | net | 4 |
| uspss.org | usps.com | usps | 0.800 | org | 4 |
| whaacapp.com | whatsapp.com | whatsapp | 0.750 | com | 3 |
| whaapp.cc | whatsapp.com | whatsapp | 0.750 | cc | 5 |
| whaisopp.com | whatsapp.com | whatsapp | 0.750 | com | 3 |
| whanlapp.top | whatsapp.com | whatsapp | 0.750 | top | 3 |
| whatsaapp.bond | whatsapp.com | whatsapp | 0.889 | bond | 5 |
| whatsapp4.com | whatsapp.com | whatsapp | 0.889 | com | 4 |
| whatsaqq.xyz | whatsapp.com | whatsapp | 0.750 | xyz | 3 |
| whatuapp.icu | whatsapp.com | whatsapp | 0.875 | icu | 3 |
| whatuiapp.top | whatsapp.com | whatsapp | 0.778 | top | 3 |
| whstsapp.org | whatsapp.com | whatsapp | 0.875 | org | 3 |
| wshatspp.com | whatsapp.com | whatsapp | 0.750 | com | 3 |

## 5. Eligibility review

The original CP9.2A cohort and all of its metrics were preserved. Independent checks found:

- Multi-label public suffixes handled for official domains: 12 official domains use two-label suffixes (`com.au`, `co.jp`, `com.br`, etc.). The production `MULTI_PART_SUFFIXES` list is incomplete for some suffixes outside this cohort (for example `com.gt`, `com.ph`), which affects brand-identifier mapping in the wider dataset but not the 44 positive cases.
- IDNA normalization: 0 of 7,289 accepted samples required U-label conversion; IDNA handling remains untested on real non-ASCII samples.
- Brand aliases: 30 brand identifiers differ from their official registrable label; one of them (`square`) affects a scoped positive.
- Shared-hosting exclusions: 1,185 phishing rows were subdomains of hosting/IPFS providers and were excluded from generation scope.
- 80 brand-labelled rows lacked an official-domain mapping; 2,007 duplicates and 45 label-conflicting registrable domains were removed by the CP9.2A schema.
- Observation window: 2018-12-08 to 2023-05-08, all before the 2023-07-02 cutoff.
- Threshold sensitivity (reported separately, not substituted for the baseline): at 0.60/0.65/0.70/0.75/0.80 the eligible counts are 65/50/44/41/29 and baseline generated counts remain 1, so recall ranges from 1.54% to 3.45%. The result is not an artefact of the 0.70 threshold.

## 6. Technique gaps and dataset limitations

The production engine composes lexical mutations only with the official TLD, and TLD substitution only with the unchanged brand label. That single architectural gap explains the largest share of misses. The curated TLD set (16 risky + 8 typo + 9 base) omits several commonly abused TLDs observed here. The ASCII substitution map is digit-only; letter-to-letter and multi-edit mutations are absent. The affix lexicons omit single-character/digit affixes and several geo/service tokens.

Dataset limitations: single-source 2023 labels, no published noise estimate, no reputation or inspected-page behaviour, no authoritative negative observations, and 44 task-scoped positives from 12 brands. All improvements measured on this cohort are exploratory.

## 7. Proposed production improvements (not implemented)

Ordered by measured failure count, subject to owner approval and independent held-out evaluation:

1. Bounded composition of existing lexical mutations with a fixed alternate-TLD set (largest structural gap).
2. Bounded letter-neighbour and two-edit lexical transformations with explicit per-technique caps.
3. Bounded single-character/digit affixes and a small general geo/service token set.
4. Expansion of the curated TLD set only with owner-approved, published abuse evidence.
5. Brand-alias normalization in dataset adapters, with aliases recorded as provenance rather than inferred from string similarity.

None of these were applied to `core/permutations.py` in this checkpoint; they exist only in `tests/cp92b/experimental_generator.py`.
