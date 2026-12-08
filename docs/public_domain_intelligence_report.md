# Public domain intelligence acquisition and validation

The standalone public-dataset layer is implemented on `feature/public-domain-intelligence`, verified locally against `origin/main` at `36e2639`. Two free complementary feeds were validated. One ranks sites by popularity and the other records domains reported to CERT Polska. This implementation leaves the application pipeline, risk scoring, database and frontend untouched.

Source screening used provider documentation to distinguish documented availability from successful acquisition. Source rights were evaluated for the intended use rather than inferred from an accessible URL. The existing PROTEUS experimental DNSniffer and commercial provider adapters, production CT and registration discovery, and normalization and provenance components were reviewed. The new package integrates none of the paid adapters or live-provider paths.

For commands and design, see [architecture and CLI](architecture/PUBLIC_DOMAIN_INTELLIGENCE.md).

## Verified acquisitions

| Source | Acquisition UTC | Provider timestamp UTC | Stored bytes | Rows | Unique hostnames | Invalid | SHA-256 |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| [Majestic Million](https://downloads.majestic.com/majestic_million.csv) | 2026-12-03 15:20:44 | 2026-12-03 06:00:23 | 7,999,940 | 104,077 | 103,520 | 557 | `05a2a60860d9d199bfb439745fa909e4a80b3ac202de4c23c46283fb4828016c` |
| [CERT Polska](https://hole.cert.pl/domains/v2/domains.txt) | 2026-12-03 15:41:12 | 2026-12-03 15:40:07 | 2,684,852 | 127,720 | 127,720 | 0 | `5cca1edf740578e1ee0e583991ab0d517d96eaa8f3809ee1b07df2cf6c377a8b` |

Majestic served HTTP 206 for a request for the first 8,000,000 bytes. The last partial CSV row was removed and the checksum identifies the retained sample. The original run took 1.667 s. The provider publishes the dataset under CC BY 3.0 and asks for at most one download per 24 hours. The list ranks approximately one million sites by referring subnets. The sampled portion is popularity-biased. The previous registrable-domain count remains 103,048 with 472 duplicate registrable identities. The new indexer indexes hostnames, so it preserves those distinct subdomains. [Provider documentation](https://majestic.com/reports/majestic-million) · [Acquisition and cadence](https://blog.majestic.com/development/majestic-million-csv-daily/)

CERT Polska served HTTP 200. The acquisition took 1.099 s. The unauthenticated text feed is intended for automated consumption, with a five-minute refresh cadence and a six-month listing policy. The Polish terms permit commercial use. Preserve provenance and avoid implying CERT Polska endorsement. This source complements popularity coverage with provider reports focused on attacks against Polish internet users. Presence in a snapshot does not independently establish current malicious activity, and absence from a later snapshot does not imply takedown. [Source, terms and scope](https://cert.pl/lista-ostrzezen/) · [Formats and cadence](https://cert.pl/en/warning-list/)

## Source screening

Official documentation was reviewed for the sources below. Downloads were verified for Majestic and CERT Polska only. Where a current sample, dataset size, rate limit, historical access, retention or redistribution right was not verified, no permission or numerical estimate is assumed.

| Source | Access, scope and format | Decision |
| --- | --- | --- |
| [DNSniffer](https://www.dnsniffer.com/new) and [terms](https://dnsniffer.com/terms) | Daily, weekly and monthly newly detected CSV exports derived from zone files and CT, plus a stream. Acquisition and commercial redistribution rights for the intended product use were not verified. | Evaluate with explicit permission and provider-specific quotas. |
| [WhoisXML API Newly Registered Domains](https://newly-registered-domains.whoisxmlapi.com/) | Commercial registration data feeds, with sample and access information published by the provider. A reproducible free production feed, exact row count and redistribution rights were not verified. | Excluded under the $0 constraint. |
| [ICANN CZDS](https://czds.icann.org/help) and [Verisign](https://www.verisign.com/resources/zone-file/) | Account, verified profile and approval per registry. Daily bulk zone files, at most one download per TLD per 24 hours. Rights and restrictions follow the agreement for each registry. Verisign sends .com and .net requests through CZDS. | Strong broader delegation coverage after approval. No application or download was performed. |
| [Internetstiftelsen .se and .nu](https://internetstiftelsen.se/en/zone-data/) | Public AXFR zone data, CC BY 4.0, with hourly/half-hour update schedules. Check SOA before fetching and contact the operator before experiments. | Geographically useful with publication and attribution controls. No transfer was attempted. |
| [IANA root zone](https://www.iana.org/domains/root/files) | Public zone file covers TLD delegations. | A validation reference. It does not enumerate registrable domains. |
| [Common Crawl URL Index](https://www.commoncrawl.org/url-index) and [terms](https://www.commoncrawl.org/terms-of-use) | Historical crawl indexes available as URL lookup and columnar data. Third-party rights may apply. Broad scans are resource intensive and hosted compute may cost money. | Explore locally filtered crawl shards within a fixed budget. Coverage reflects crawled sites. |
| [Chromium CT log lists](https://googlechrome.github.io/CertificateTransparency/log_lists.html) and [Google CT tooling](https://github.com/google/certificate-transparency-go) | Public log metadata and per-log entry or tile APIs. Coverage is certificate issuance. Operator-specific limits and data reuse terms still need verification. | Promising first-seen hostname source once a particular log and terms are approved. |
| [Rapid7 Sonar](https://sonardata.rapid7.com/) | Global forward DNS and certificate datasets. Current portal advertises commercial access and account sign-in. | Excluded for the $0 deployment budget unless qualifying access is confirmed. |
| [Tranco](https://tranco-list.eu/) | Daily one-million-domain ZIP/CSV with archived versions. The default aggregation includes sources with different conditions, including a noncommercial ranking. | Useful research comparator. Commercial reuse of the combined ranking was not established. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Public compiled domain and URL lists. Upstream terms need to be traced independently of repository license. | Hold for provenance review. |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Community malware feed requires a free auth key and fair-use adherence. Commercial use may require paid access. Dumps update every five minutes. | Optional malware corroboration with approval. |
| [OpenPhish](https://www.openphish.com/terms.html) | Community phishing text feed is free with restrictive terms for product development, organizational operations and redistribution. | Excluded for the intended deployment. |
| [PhishTank](https://phishtank.org/developer_info.php) and [terms](https://phishtank.org/terms.php) | Hourly online-valid feeds in several compressed formats. Registration and rate limits depend on access mode. Review the API-specific terms and general terms before use. | Consider only after permissions are clarified. |

## Repository CLI demonstration

The commands below use the existing acquisitions and one later CERT Polska refresh from the official endpoint. Set `$cache` to the Codex work directory containing the samples and sidecars before running from the repository root. No candidate hostname in the results was queried or visited.

```powershell
$py = '.\.venv\Scripts\python.exe'
$module = 'core.discovery.public_datasets'
& $py -m $module import --source majestic --raw "$cache\majestic-million-prefix.csv" --metadata "$cache\majestic-million-prefix.csv.json" --snapshot "$cache\majestic-repo.sqlite"
& $py -m $module import --source cert-polska --raw "$cache\cert-polska-domains.txt" --metadata "$cache\cert-polska-domains.txt.json" --snapshot "$cache\cert-polska-repo.sqlite"
& $py -m $module search --snapshot "$cache\cert-polska-repo.sqlite" --brand paypal --exclude paypal.com --exclude paypal.me --exclude paypalobjects.com --exclude paypal-community.com --limit 3
& $py -m $module search --snapshot "$cache\majestic-repo.sqlite" --brand microsoft --exclude microsoft.com --exclude microsoft.ai --exclude microsoft365.com --exclude microsoft.de --limit 3
& $py -m $module search --snapshot "$cache\cert-polska-repo.sqlite" --brand google --exclude google.com --exclude google.co.uk --exclude google.de --exclude googleapis.com --exclude googleusercontent.com --exclude google.it --exclude google.co.id --exclude google.nl --exclude google.co.jp --limit 3
& $py -m $module search --snapshot "$cache\cert-polska-repo.sqlite" --brand kapitalbank --exclude kapitalbank.az --limit 3
& $py -m $module search --snapshot "$cache\majestic-repo.sqlite" --brand abb --exclude abb-bank.az --exclude abb.com --limit 3
& $py -m $module search --snapshot "$cache\majestic-repo.sqlite" --domain microsoft.com --exclude microsoft.ai --exclude microsoft365.com --exclude microsoft.de --limit 3
& $py -m $module acquire --source cert-polska --raw "$cache\cert-polska-refresh.txt" --snapshot "$cache\cert-polska-refresh.sqlite"
& $py -m $module compare --previous "$cache\cert-polska-repo.sqlite" --current "$cache\cert-polska-refresh.sqlite" --brand paypal --limit 2
```

The final import verification used the same arguments with output names majestic-final.sqlite and cert-polska-final.sqlite. Both imports passed with matching checksums. Each keyword ran against both snapshots at threshold 82, with the same exclusions for that brand on both datasets. The counts are total matches before the three-result display cap. This round added eight selected Google ccTLD exclusions to the exploratory pass, reducing the Majestic Google count from 243 to 235.

| Brand | Majestic count / seconds | CERT Polska count / seconds | Representative results and match rationale |
| --- | ---: | ---: | --- |
| PayPal | 3 / 1.295 | 1 / 1.587 | `paypal.de` 100 exact label on another TLD, `paypal-corp.com` 91 hyphenated label, `paypay.ne.jp` 83 edit similarity, `paypalcointrade.com` 87 prefix |
| Microsoft | 9 / 1.704 | 1 / 2.413 | `microsoft.design` 100 exact label on another TLD, `microsoft-watch.com` 91 hyphenated label, `premiummicrosoft.com` 87 suffix |
| Google | 235 / 1.326 | 8 / 1.698 | `google.ws` 100 exact label on another TLD, `google-auth-required.com` 91 hyphenated label |
| Kapital Bank | 0 / 1.869 | 0 / 2.906 | No candidates in these samples at the default threshold |
| ABB | 0 / 0.267 | 0 / 0.295 | Short-token constraints and the explicit `abb.com` exclusion suppress misleading matches |

Each Majestic search examined 103,520 hostnames and each CERT Polska search examined 127,720. The legitimate-domain input was also exercised with `microsoft.com`, scanning 103,520 hostnames and returning 9 candidates in 1.770 s. It preserved ownership exclusions and identified same-label cross-TLD matches separately. The displayed labels and scores are analyst leads. Vendor domains, community pages, unrelated organizations and same-label international domains can all appear. The CERT Polska warning signal is attributable to the provider and remains separate from PROTEUS verification.

## Historical availability and measured comparison

Majestic publishes an evolving daily export and asks for at most one download per 24 hours. An official immutable archive of comparable historical prefixes was not verified. Its advertised Historic Index is not evidence of such an archive. A third-party cache was found and not ingested. Retain authorized local daily snapshots with identical extraction scope. Ranking churn and changing row width can change membership in a fixed-byte prefix. [Majestic cadence](https://blog.majestic.com/development/majestic-million-csv-daily/) · [Third-party archive](https://github.com/wangmm001/majestic-million-cache)

CERT Polska publishes the active-domain text feed and documents a year-grouped addition/removal action log. Action history is distinct from a full snapshot. Maintain periodic local snapshots for direct comparison. A limited live refresh was performed after the provider cadence had elapsed. [CERT Polska refresh and action-log policy](https://cert.pl/en/warning-list/)

The repository CLI acquired the second CERT Polska snapshot at **2026-12-03 15:55:15 UTC**, served with **Last-Modified 15:50:07 UTC**. It contained **2,684,642 bytes and 127,710 unique valid hostnames**, with no duplicate or invalid rows. Download took **1.013 s**, indexing **12.251 s**, and the SHA-256 was `30494d782d3b75d6b5873dadd7c80cced797428ca945c89dfea5d32e76df12e1`. Compared to the independently acquired 15:40:07 snapshot, there were **0 additions, 10 removals, 127,710 unchanged hostnames and 0 new PayPal candidates** in **0.615 s**. This was a real, same-source active-list comparison. No registration, expiration or takedown inference was made.

## Measured scale

| Input | Raw bytes | SQLite bytes | Index and normalization | Search | Comparison | Process peak during build |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| Majestic cached prefix | 7,999,940 | 5,550,080 | 7.840 s | 0.098–1.702 s across five benchmark searches | 0.421 s same-snapshot check | 69,799,936 bytes |
| CERT Polska initial feed | 2,684,852 | 9,277,440 | 10.426 s | 0.122–2.464 s across five benchmark searches | 0.529 s same-snapshot check | 73,854,976 bytes |
| 1,000,000 synthetic hostnames | 24,000,000 | 73,228,288 | 101.825 s | 16.534 s for PayPal, 0 matches | 3.925 s same-snapshot check | 73,859,072 bytes |

The benchmark used the same Python process. Peak working-set figures are cumulative Windows process peaks sampled immediately after each build. CLI timings in the results table are a separate run. Acquisition times are recorded with each dataset. Normalization and insertion were timed together. Indexing throughput was approximately 13,200 hostnames/s for Majestic, 12,250/s for CERT Polska, and 9,821/s for the synthetic case.

A ten-million-row linear extrapolation from the synthetic case is about 732 MB of index storage and 240 MB of raw text. This is an estimate only. Such an input exceeds the current single-import byte budget. Sharding, a multi-brand prefilter or a persistent lookup index would be needed before using that scale regularly. Compare results from the one-million synthetic case do not represent production or feed-wide performance.

## Regression and repository scope

The deterministic package suite has **30 tests** covering download success, retries, HTTP status and rate failures, SSRF and redirect rejection, size and gzip bounds, malformed data, IDNA, PSL, deduplication, provenance, legitimate-domain exclusions, short brands, Unicode and TLD matches, bounded top results and snapshot comparison. The relevant combined suite recorded **200 passed, 1 failed, 0 skipped** after the repository database static preflight. The failure is the existing identity dataset manifest checksum. Both Git HEAD blobs match the manifest and the checkout differs only in CRLF conversion. No database connection was used.

All changes are new files in `core/discovery/public_datasets/`, the offline tests and two documentation files. Datasets, sidecars, SQLite files and synthetic benchmark data remain outside Git. No repository network operation, commit, push, merge, rebase or PR was performed.

**Suggested commit** `feat(discovery): add offline public domain intelligence snapshots`

**Suggested PR title** Add public domain dataset acquisition and offline brand discovery
