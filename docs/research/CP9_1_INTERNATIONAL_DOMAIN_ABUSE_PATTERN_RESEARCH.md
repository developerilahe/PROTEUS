# CP9.1 International Domain Abuse Pattern Research

Research conducted 2026-11-26 using publicly accessible sources. Classification: **D** = directly documented technique, **I** = inferred from published examples, **G** = general guidance, **U** = unsupported hypothesis (excluded from recommendations).

## 1. Source catalog

| # | Organization / region | Title and date | URL | Documented pattern | Class | Confidence / applicability |
|---|---|---|---|---|---|---|
| 1 | MITRE ATT&CK (US) | Acquire Infrastructure: Domains, T1583.001; last modified 18 September 2026 | https://attack.mitre.org/techniques/T1583/001 | Adversaries acquire similar domains using homoglyphs, different TLDs, typosquatting and IDNs with non-Latin scripts for phishing, drive-by compromise and C2 | D | High. Directly maps to PROTEUS permutation categories; technique is attacker acquisition, not proof a generated domain exists |
| 2 | MITRE ATT&CK (US) | Scattered Spider G1015; current entry | https://attack.mitre.org/groups/G1015 | Registered domains spoofing corporate login portals and mirroring login pages for credential harvesting | D | High. Supports `brand + login/verify` and subdomain/structural impersonation rules |
| 3 | ICANN (global) | Guidelines for the Implementation of Internationalized Domain Names, v3.0, 2011-09-02 | https://www.icann.org/resources/pages/idn-guidelines-2011-09-02-en | Defines U-label vs A-label (`xn--`), IDNA2008 uniqueness and script/language tag constraints | D | High. PROTEUS must reason about both Unicode and Punycode forms and registry policy variance |
| 4 | IETF (global) | RFC 9224, Finding the Authoritative RDAP Service, March 2022 (obsoletes RFC 7484; updated 2026-05-20) | https://datatracker.ietf.org/doc/rfc9224 | Authoritative RDAP bootstrap and service discovery; structured registration data | D | High. Supports P0 registration-state verification; not proof of maliciousness |
| 5 | UK NCSC | Good security practice for domain registrars; current collection | https://www.ncsc.gov.uk/collection/security-practice-domain-registrars | Registrars should monitor misleading registrations and counter DNS abuse (malware, botnets, phishing, pharming, spam) | D / G | Medium-high. Supports monitoring use case; aimed at registrars, not a detector specification |
| 6 | US CISA | Domain Doppelgänger service; current | https://www.cisa.gov/resources-tools/services/domain-doppelganger | Finds "evil twin" domains similar to a submitted domain, including typo squatters | D | Medium. Confirms product category; no detection details published |
| 7 | APWG (global) | Phishing Activity Trends Report Q1 2026 | https://docs.apwg.org/reports/apwg_trends_report_q1_2026.pdf | 971,181 phishing attacks in Q1 2026; social-media threats dominated by scams and impersonation; phishing targeted Telecom and SaaS/Webmail | D | Medium. Supports brand-impersonation relevance; counts come from APWG member reports, not a global census |
| 8 | APWG (global) | Phishing Activity Trends Report Q2 2026 | https://docs.apwg.org/reports/apwg_trends_report_q2_2026.pdf | Impersonation more prevalent than Q1; unauthorized logo use 14.4% of reported social threats | D | Medium. Supports continued impersonation relevance; no domain permutation frequency data |
| 9 | Szurdi et al., USENIX Security 2014 | The Long "Taile" of Typosquatting Domain Names | https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/szurdi | Comprehensive .com typo registrations; about half of lexically generated typo domains were truly typos; typo registrations estimated at 20% of .com registrations in that study | D | High for methodology warning: lexical generation alone overproduces. Population/date-specific; do not reuse the 20% figure as today's base rate |
| 10 | M³AAWG | Best Practices for Use of Look-Alike Domains for Security Purposes, Sept 2025 | https://www.m3aawg.org/sites/default/files/doc_files/best_practices_for_use_of_look-alike_domains_for_security_purposes_sept_2025.pdf | Security training look-alike domains cause confusion; monitoring look-alikes is recommended; defensive registrations have legal/operational consequences | D / G | Medium. Supports defensive monitoring but warns against careless defensive registration |
| 11 | ICANN | Statement on IDN Homograph Attacks, 2005-02-23 | https://www.icann.org/en/announcements/details/icann-statement-on-idn-homograph-attacks-and-request-for-public-comment-23-2-2005-en | Homograph spoofing predates IDN; ASCII lookalikes (1/l, 0/O) and mixed-script lookalikes; registry restrictions vary | D | Medium-high. Supports both ASCII substitutions and mixed-script rules |
| 12 | CISA | CISA Insights: Enhance Email & Web Security; current | https://www.cisa.gov/sites/default/files/publications/CISAInsights-Cyber-EnhanceEmailandWebSecurity_S508C.pdf | HTTPS/lock indicates encryption, not identity; attackers can spoof domains and host convincing phishing pages | G | Medium. Supports separating TLS validity from brand legitimacy |

No national CERT source was found that documents a unique country-specific permutation rule with sufficient specificity for implementation; regional differences are treated as unverified. We do not infer prevalence or maliciousness from country, script or language.

## 2. Pattern-to-implementation catalog

| Pattern | Sources | PROTEUS relevance | Implementation guidance |
|---|---|---|---|
| Character omission / insertion / transposition / repetition | 1, 9 | Directly supported | Keep, but require existence evidence before main findings |
| Digit-for-letter substitution (0/O, 1/l) | 1, 11 | Directly supported | Keep; high false-positive overlap with legitimate brands |
| Different TLD / typo TLD | 1, 9, 11 | Directly supported | Keep, scope to documented risky/typo TLD set; do not expand arbitrarily |
| Homoglyph / IDN mixed script | 1, 3, 11 | Directly supported | Keep, but implement full U-label/A-label normalization and registry policy awareness |
| Hyphenation and brand+service tokens | 1, 2, 8 | Directly documented for login/verification impersonation | Keep service/auth terms; limit generic geography terms pending evidence |
| Combosquatting (brand + token) | 2, 8, 10 | Directly supported | Keep auth/payment/support terms; treat other tokens as hypotheses |
| Subdomain impersonation | 1, 2 | Directly supported | Keep; already weighted higher in scoring |
| Localized / ccTLD-specific patterns | none verified | Unverified | Do not add country-specific rules yet; collect data first |
| Certificate issuance as early warning | 3, 4 (CT/RDAP context), industry practice | Inferred from public CT purpose, not a CERT-published permutation rule | P1 integration via crt.sh/Cert Spotter; treat as hypothesis requiring corroboration |
| Numeric/payment/delivery terms | 8 (brand impersonation categories), general guidance | Partially inferred | Keep limited set; measure false positives in benchmark |

## 3. Evidence constraints

- ATT&CK and APWG document attacker behavior, not the probability that any generated candidate is registered or malicious.
- The USENIX finding that roughly half of lexically generated typos were real in a specific .com study is the strongest direct evidence that generation alone is insufficient; it is not a current base rate.
- ICANN/IETF sources define representation and registry rules, not maliciousness.
- CT issuance can indicate preparation but not website activity or malicious intent.
- No source supports adding rules based solely on country or language.

## 4. Recommended research follow-ups

1. Build a licensed, labeled dataset of registered malicious/benign lookalikes and unregistered candidates.
2. Measure rule-level precision before expanding the 17 techniques.
3. Validate regional token sets with national CERT/public registry data before adding localized rules.
4. Reassess APWG/M³AAWG findings quarterly; do not hardcode percentages into scoring.
