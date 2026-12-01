# CP9.2A — Real-World Dataset Research and Licensing Evaluation

**Date:** 2026-11-26
**Scope:** dataset research and license verification only. No restricted data was downloaded; no malicious URL was visited; no credential or paid API was used.

## 1. Method

Each candidate source was checked against the publisher's own terms page or API record, not against third-party summaries. The following criteria were recorded: dataset type, label basis, explicit license, access requirements, freshness, domain versus URL coverage, brand ground truth, false-positive risk, reproducibility and operational limits. Decisions:

- **APPROVED FOR EVALUATION** — explicit license permits evaluation use and the labels support at least one PROTEUS task.
- **CONDITIONAL** — usable only after registration/attribution/owner approval, or unsuitable as a label source.
- **RESTRICTED** — terms prohibit the intended use or the label class is wrong.
- **UNKNOWN** — license or ground truth could not be established; never treated as approval.

## 2. Candidate sources

| Source | Type and labels | License evidence (publisher) | Access / freshness | Coverage and brand ground truth | Decision |
|---|---|---|---|---|---|
| [Phishing Website Dataset, Zenodo 8041387](https://zenodo.org/records/8041387) | 5,151 phishing + 5,244 legitimate captured websites; each phishing row carries a JSON list of named target brands; `brands.csv` maps 86 brand identifiers to official websites | Zenodo API `metadata.license.id = cc-by-4.0`, `access_right = open`, published 2023-07-02; API record fetched 2026-11-26 | Open CSV download; scans 2018-12-08..2023-05-08; frozen version 1 with published MD5 checksums | Full URLs plus domain, `scan_date`, WHOIS, IP/ASN and TLS metadata. 1,651 phishing rows are registrable domains; 3,500 are subdomains of shared hosts (Azure blob, IPFS, etc.). Explicit brand names, but most labelled domains are abused hosts, not lexical lookalikes | **APPROVED FOR EVALUATION** |
| [PhishTank](https://phishtank.net/terms.php) | Community-verified phishing URLs | Archived terms say Data (including API) is available for commercial use without charge, but Site/Service/Content are personal-use only and CC BY-SA 2.5 is cited. Page now says current use is governed by the Cisco EULA — the governing terms were not verified | API key, rate limits, descriptive User-Agent; continuously updated | Full URLs, no protected-brand ground truth | **CONDITIONAL** — current terms unverified; no brand labels; no data downloaded |
| [OpenPhish](https://openphish.com/terms.html) | Vendor phishing feed | Terms: "not to use any part of the Services for any commercial purposes, including … security operations, threat intelligence, detection, enrichment, product development"; academic programme requires application, attribution, no third-party sharing and 60-day access | Feed/registration; continuous | Full URLs; free community feed lacks per-sample brand ground truth | **RESTRICTED** — explicit prohibition on commercial detection/evaluation; no data downloaded |
| [URLhaus](https://urlhaus.abuse.ch/api/) | abuse.ch-moderated malware-distribution URLs | Community API "available free of charge under the fair use principles"; "commercial or for-profit needs may require a paid subscription"; governed by abuse.ch Terms of Use | Free Auth-Key; dumps regenerated every 5 minutes | Full URLs/hostnames; submission policy explicitly rejects phishing ("Phishing and Phishing kits … should not be submitted") | **RESTRICTED** — wrong threat class and unresolved commercial terms; no credentials or data |
| [Tranco](https://tranco-list.eu/) | Research popularity ranking, not labels | Site attribution lists upstream sources including Cloudflare Radar under CC BY-NC 4.0 and CrUX under CC BY-SA 4.0; the aggregate's own reuse terms are not stated unambiguously | Open daily list with permanent citable IDs | Domains; no benign label; ranking can be manipulated and can include compromised domains | **CONDITIONAL** — auxiliary unlabeled source only; never used as negative ground truth |
| [PhishVN v4](https://data.mendeley.com/datasets/b97hxbxtpd/4) | Time-stamped Vietnamese phishing URLs, gold/silver/bronze tiers, rule-derived impersonation scenarios | Repository lists CC BY 4.0 for published files; gated HTML/screenshots need a research-only data-use agreement; upstream credits required | Open published CSVs, 2026-08-18 | URLs with a 21-feature schema; brand scenarios inferred from URL tokens, not independently verified | **CONDITIONAL** — observations post-date the frozen 2023 cutoff and publisher reports 12.1% positive-arm label noise; not used |

## 3. Important distinctions

1. **A phishing URL dataset is not automatically a brand-impersonation dataset.** In Zenodo 8041387 only 44 phishing rows satisfy the pre-registered lookalike scope (named brand, registrable domain, lexical similarity ≥ 0.70). The remaining labelled rows are largely compromised hosts or arbitrary abuse destinations; they are excluded from candidate-discovery recall and reported separately, rather than being silently counted as misses.
2. **A popular-domain list is not a benign label set.** Tranco ranks popularity; it neither asserts benignity nor supplies a frozen label per domain. It was not used for negative ground truth.
3. **Dataset labels are not evidence observations.** The publisher's phishing/benign class is never passed into PROTEUS scoring. It is used only to evaluate output. Feeding the label in would be label leakage.
4. **Open download is not the same as commercial clearance.** PhishTank's ambiguous current terms and abuse.ch's possible paid tier were treated as blockers rather than assumed permissions.
5. **Temporal scope.** The evaluation cutoff is the dataset publication date, 2023-07-02T00:00:00Z. All retained observations predate it. PhishVN and continuously updated feeds would violate the cutoff and were not used.

## 4. Approved dataset handling

Only three tabular CSV files from Zenodo 8041387 were downloaded (`brands.csv`, `phishing.csv`, `not-phishing.csv`, 169 MB total) into a temporary directory outside the repository. Page bodies, CSS, screenshots and archived captures were not downloaded or opened. No URL from the dataset was resolved or navigated; only domain strings and metadata columns are read. Raw data is not committed. SHA-256 checksums and a derived snapshot hash are recorded in `tests/cp92a/data/baseline_results.json` so the run can be reproduced with the same publisher files.

## 5. Limitations of the approved dataset

- Single-source labels with no published noise estimate; benign sites may have been compromised at capture time.
- 72 rows are rejected by domain-syntax validation and 45 registrable domains are quarantined as label conflicts (mostly shared-hosting suffixes). 2,007 duplicates are removed after registrable-domain normalization.
- WHOIS/IP/TLS metadata are point-in-time captures, not current observations; all are older than the cutoff and are treated as historical.
- No reputation feed observations and no inspected-page behaviour observations exist in the dataset. Consequently the evidence-aware model cannot produce behaviour/abuse points, and escalation results must not be read as general maliciousness accuracy.
- Brand official domains come from `brands.csv` and are not time-versioned; this is a static reference, not evidence that the official domain was unchanged at every capture date.
- The dataset is a 2023 snapshot. Results characterize detection against 2022–2023 abuse patterns and must not be extrapolated to current campaigns.

## 6. Decision

One source is approved: **Zenodo 8041387 (CC BY 4.0)**. It supports candidate-discovery coverage and a constrained historical verification/classification replay. All other sources are CONDITIONAL or RESTRICTED and no data from them was used. Owner approval would still be required before adding any continuously updated commercial feed or expanding the benchmark beyond these frozen tasks.
