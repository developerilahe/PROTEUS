# CP9.2C — Independent Dataset Research and Approval

**Date:** 2026-11-27
**Purpose:** find a legally usable, genuinely independent dataset for validating the frozen CP9.2B candidate generator. All brand/domain data used here is untrusted metadata; no malicious page was opened and no page HTML was retained.

## 1. Candidate datasets and decisions

| Source | Evidence | Suitability | Decision |
|---|---|---|---|
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish), v1.0.1, commit `eca603e0ecd4f698f8d4d226c088659e72681239` | HF record tags `license:cc-by-4.0`, not gated; dataset card: "released under Creative Commons Attribution 4.0 International license and should only be used for anti-phishing research" (fetched 2026-11-26); paper arXiv:2507.10854 | 666,315 URL/label pairs with `target` brand, collection date and SHA-256 ID; temporal train/test split and leakage pruning; domain-level strings available | **APPROVED** for this evaluation |
| [PhishVN v4](https://data.mendeley.com/datasets/b97hxbxtpd/4) | Mendeley metadata: CC BY 4.0 for published CSVs; gated HTML/screenshots require a separate research-only agreement | Brand scenarios are *rule-derived* from URL tokens, not independently verified; publisher reports 12.1% positive-label noise (95% CI 7.1–20.0%); observations are from 2026 and include OpenPhish-derived bronze tier | **CONDITIONAL** — not used |
| [Zenodo 8041387](https://zenodo.org/records/8041387) | CC BY 4.0, already used in CP9.2A/CP9.2B | Same samples and brands already inspected; cannot serve as independent evidence | **REJECTED FOR INDEPENDENCE** (not a licensing rejection) |
| [PhishTank](https://phishtank.net/terms.php) | Archived terms ambiguous; current terms delegate to Cisco EULA | No brand ground truth; rate limits | **CONDITIONAL** — not used |
| [OpenPhish](https://openphish.com/terms.html) | Terms prohibit commercial detection/enrichment/product use and redistribution | Non-commercial feed | **RESTRICTED** — not used |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Community API fair use; commercial use may require paid tier | Submission policy excludes phishing | **RESTRICTED** — not used |
| [Tranco](https://tranco-list.eu/) | Upstream includes CC BY-NC 4.0 | No benign labels; popularity list only | **CONDITIONAL** — not used |

## 2. Approved dataset details

PhreshPhish v1.0.1 was accessed through the public Hugging Face dataset-viewer API on 2026-11-26. Only metadata fields (`url`, `label`, `target`, `date`, `sha256`) were requested; page HTML returned by the API was discarded in memory and never written to disk. The dataset viewer reports `partial: true` for filtered queries (index limited to the first ~5 GB), so the acquired records are a deterministic subset of the published test split, not the full 168k rows. This is disclosed as a sampling limitation.

- Test split totals: 91,260 benign, 76,800 phish; 894 distinct `target` values.
- Acquired: 543 brand-targeted registrable phishing domains across 17 previously unseen brands, plus 811 benign domains for overlap accounting.
- After schema validation and deduplication: 411 accepted, then 1 domain (`github.com`) excluded for overlap with the CP9.2A benign cohort → **410** evaluation samples.
- Strict lookalike subset (pre-registered 0.70 similarity threshold, identical to CP9.2A): **22** samples from **1** brand (`kleinanzeigen.de`).
- Snapshot SHA-256: `54ab4d4b8e958fdb7b1e6de4af669677a3c50a59cff776cf60048d387a929d50`; acquisition script and frozen brand-reference map are committed under `tests/cp92c/`.

## 3. Label quality

PhreshPhish labels are publisher-verified phishing/benign page labels; `target` is the brand the page impersonates according to the publisher's pipeline. It is **not** an independently audited legal ownership claim, so samples are classified as **publisher-labeled brand impersonation**, not confirmed impersonation. No brand was inferred from string similarity: brand identifiers come from the dataset and official domains come from a manually curated public reference map frozen before metrics were computed (`tests/cp92c/brand_reference.py`). The strict 0.70 similarity gate is used only to define task scope, never to assign a label.

## 4. Independence assessment

- **Brand independence:** all 17 evaluation brands are absent from the CP9.2A/CP9.2B brand list; official-domain overlap with CP9.2A is empty.
- **Domain independence:** no positive domain overlaps CP9.2A positives; one non-positive domain (`github.com`) overlapped CP9.2A benign data and was excluded and counted.
- **Synthetic-fixture independence:** no overlap with CP9.2A/CP9.2B synthetic fixtures.
- **Template/dictionary independence:** no evaluation brand token appears in the frozen CP9.2B TLD or token dictionaries; no generator rule was inspected against evaluation misses before the freeze (freeze hash verified at benchmark start).
- **Not a true held-out set:** the eligibility rule and brand reference were authored after this dataset was discovered, the strict cohort has one brand, and no second independent dataset exists. All results are exploratory rather than definitive generalization evidence.

## 5. Limitations

- The dataset viewer's partial index and one-to-four page depth per brand limit coverage; many brand-targeted samples are shared-hosting subdomains or non-lookalike compromised hosts and are excluded by the registrable-domain rule.
- Only 22 samples satisfy the strict lexical-lookalike rule, from a single brand; brand-clustered uncertainty for that cohort is therefore degenerate.
- PhreshPhish is 2024–2025 data; results do not establish current 2026 production effectiveness.
- The manual official-domain map covers the selected brands only; alias variants are not resolved.
- No reputation or page-behaviour evidence was used; this checkpoint evaluates candidate discovery only.

## 6. Conclusion

One genuinely independent, licensed dataset is approved and was evaluated. The evidence is sufficient for a bounded comparative benchmark, but not for a production-promotion decision; the small strict cohort and single brand are the dominant blockers.
