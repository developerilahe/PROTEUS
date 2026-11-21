# PROTEUS — Detection Quality Report

**Date:** 2026-11-21  
**Branch:** `main`  
**Commit:** `cf327ff`  
**Target Domain:** `acmecorp.com` (example brand from DNS fixture data)  
**Assessment Scope:** Domain discovery, permutation generation, candidate validation  
**Live Validation Status:** NOT PERFORMED — sandboxed environment, no network access  

---

## IMPORTANT: Implementation vs. Real-World Validation

This report documents two fundamentally different things:

### A. Implementation Validation (COMPLETE)
The detection engine's code has been reviewed and tested. All 17 permutation techniques are implemented and generate candidates correctly. This is **code correctness testing**, not real-world detection validation.

### B. Real-World Validation (NOT PERFORMED)
No live DNS lookups, RDAP queries, Certificate Transparency queries, or reputation checks were performed. The environment is sandboxed with no network access. All DNS data comes from seeded fixtures in `data/fixtures/dns_fixture.json`. **No detection precision, recall, false positive rate, or false negative rate has been established.**

---

## 1. Target and Authorization Scope

**Target Domain:** `acmecorp.com` (example brand from DNS fixture data)  
**Authorization:** This is a fixture domain used for testing within the PROTEUS codebase. All data in `data/fixtures/dns_fixture.json` is seeded test data. No live external domains were contacted during this validation (sandboxed environment without network access).  
**Ground Truth Source:** `data/fixtures/dns_fixture.json` — seeded fixture DNS data simulating live DNS lookups. **This is fixture data, not live observations.**

---

## 2. Techniques Implemented

The detection engine implements **17 permutation techniques** across 5 technique families:

| Technique Family | Technique | Weight | Importance | Description |
|------------------|-----------|--------|------------|-------------|
| Typo | character_substitution | 70 | High | Replace char with lookalike (a→4, e→3, etc.) |
| Typo | character_omission | 50 | Medium | Remove one character |
| Typo | character_insertion | 50 | Medium | Insert one character |
| Typo | character_repetition | 45 | Medium | Duplicate a character |
| Typo | character_transposition | 55 | Medium | Swap adjacent characters |
| Keyword | hyphenation | 45 | Medium | Insert hyphen at each position |
| Keyword | prefix_addition | 65 | High | Prepend lure token (secure-, login-, etc.) |
| Keyword | suffix_addition | 70 | High | Append lure token (-login, -secure, etc.) |
| Keyword | combosquatting | 75 | High | Brand + service token (login-example.com, etc.) |
| TLD | tld_substitution | 70 | High | Swap TLD (risky, typo, or common TLDs) |
| Homoglyph | homoglyph | 90 | Very High | Single char replaced with Unicode lookalike |
| Homoglyph | idn_punycode | 90 | Very High | Full IDN label with multiple homoglyphs |
| Subdomain | subdomain_impersonation | 65 | High | Brand as subdomain of fake parent |
| Keyword | brand_abbreviation | 45 | Medium | First char + truncated remainder |
| Keyword | brand_geography | 50 | Medium | Brand + country name |
| Keyword | brand_service | 70 | High | Brand + service word |
| Hybrid | brand_typo_keyword | 90 | Very High | Typo + keyword (login/secure/verify) |

**Total techniques: 17** across 5 families (Typo, Keyword, TLD, Homoglyph, Subdomain, Keyword, Hybrid).

## 3. Candidate Generation Results

**Target:** `acmecorp.com`  
**Max candidates:** 2,000  
**Total candidates generated:** 262

### Technique Distribution

| Technique | Count | % of Total |
|-----------|-------|------------|
| character_insertion | 82 | 31.3% |
| combosquatting | 28 | 10.7% |
| tld_substitution | 28 | 10.7% |
| brand_typo_keyword | 23 | 8.8% |
| brand_geography | 22 | 8.4% |
| homoglyph | 11 | 4.2% |
| prefix_addition | 10 | 3.8% |
| suffix_addition | 10 | 3.8% |
| character_omission | 8 | 3.1% |
| character_repetition | 8 | 3.1% |
| character_transposition | 7 | 2.7% |
| hyphenation | 7 | 2.7% |
| brand_service | 6 | 2.3% |
| subdomain_impersonation | 4 | 1.5% |
| brand_abbreviation | 4 | 1.5% |
| character_substitution | 3 | 1.1% |
| idn_punycode | 1 | 0.4% |

**Top technique:** character_insertion (82 candidates, 31.3% of total)  
**Lowest technique:** idn_punycode (1 candidate, 0.4% of total)

## 4. DNS/Fixture Data Validation Results

### Domains with DNS Fixture Data (16 out of 262, 6.1%)

**IMPORTANT: All data below is seeded fixture data, NOT live DNS lookups.** No DNS queries were performed against live infrastructure.

| Domain | Technique | A Records | MX Records | Registrar | Infra Role | Data Source |
|--------|-----------|-----------|------------|-----------|------------|-------------|
| acmecorp-login.com | suffix_addition | 185.220.101.5 | 10 mx.acmecorp-login.com | cheapregistrar | Bulletproof/High-Risk | Fixture |
| acmecorp-secure.com | suffix_addition | 185.220.101.5 | 10 mx.acmecorp-secure.com | cheapregistrar | Bulletproof/High-Risk | Fixture |
| acmecorp-security.com | brand_service | 185.220.101.5 | 10 mx.acmecorp-security.com | cheapregistrar | Bulletproof/High-Risk | Fixture |
| acmecorp-verify.com | suffix_addition | 185.220.101.5 | 10 mx.acmecorp-verify.com | cheapregistrar | Bulletproof/High-Risk | Fixture |
| acmecorp-azerbaijan.com | brand_geography | 45.9.148.12 | 10 mail.acmecorp-azerbaijan.com | privacy-protect | Bulletproof/High-Risk | Fixture |
| acmecorp.xyz | tld_substitution | 45.9.148.12 | [] | cheapregistrar | Bulletproof/High-Risk | Fixture |
| аcmecorp.com | homoglyph | 185.220.101.5 | 10 mx.acmecorp-crime.xyz | privacy-protect | Bulletproof/High-Risk | Fixture |
| acmecorp-support.com | suffix_addition | 104.21.23.44 | 5 mail.acmecorp-support.com | bulk-reg | CDN | Fixture |
| acmecorp-verification.com | brand_service | 185.199.108.99 | 10 mail.acmecorp-verification.com | cheapregistrar | - | Fixture |
| acmecorp.co | tld_substitution | 104.21.23.55 | None | colo | CDN | Fixture |
| acmecorp.net | tld_substitution | 93.184.216.35 | None | Corporate Registrar | CDN | Fixture |
| acmecorp.zip | tld_substitution | 104.21.23.44 | 5 mail.acmecorp.zip | bulk-reg | CDN | Fixture |
| secure-acmecorp.com | prefix_addition | 104.21.23.55 | [] | bulk-reg | CDN | Fixture |
| acmecorp-auth.com | suffix_addition | [] | [] | namecheap | - | Fixture |
| acmecorp-help.com | suffix_addition | [] | [] | namecheap | - | Fixture |
| acmecorp-portal.com | suffix_addition | [] | [] | namecheap | - | Fixture |

**Critical:** None of the above 16 domains had live DNS lookups performed. All IP addresses, MX records, registrar names, ASN data, and infrastructure classifications are seeded fixture data. None represent live observations.

### Domains Without DNS Fixture Data (246 out of 262, 93.9%)

These domains have **no DNS data at all** — no lookups were performed, live or fixture. Their DNS status is unknown.

| Technique | Count |
|-----------|-------|
| character_insertion | 82 |
| combosquatting | 28 |
| tld_substitution | 24 |
| brand_typo_keyword | 23 |
| brand_geography | 21 |
| homoglyph | 10 |
| prefix_addition | 9 |
| character_omission | 8 |
| character_repetition | 8 |
| character_transposition | 7 |
| hyphenation | 7 |
| subdomain_impersonation | 4 |
| brand_abbreviation | 4 |
| brand_service | 4 |
| character_substitution | 3 |
| suffix_addition | 3 |
| idn_punycode | 1 |

---

## 5. Edge Case Testing

### Homoglyph Detection (11 candidates found)

| Original | Homoglyph | Punycode | Character Replaced |
|----------|-----------|----------|-------------------|
| acmecorp.com | аcmecorp.com | xn--cmecorp-1fg.com | a→U+0430 (Cyrillic small a) |
| acmecorp.com | αcmecorp.com | xn--cmecorp-0lf.com | a→U+03B1 (Greek small alpha) |
| acmecorp.com | aсmecorp.com | xn--amecorp-yjg.com | c→U+0441 (Cyrillic small es) |
| acmecorp.com | acмecorp.com | xn--acecorp-uig.com | m→U+043C (Cyrillic small em) |
| acmecorp.com | acmеcorp.com | xn--acmcorp-9gg.com | e→U+0435 (Cyrillic small ie) |
| acmecorp.com | acmεcorp.com | xn--acmcorp-0mf.com | e→U+03B5 (Greek small epsilon) |
| acmecorp.com | acmeсorp.com | xn--acmeorp-1jg.com | c→U+0441 (Cyrillic small es) |
| acmecorp.com | acmecоrp.com | xn--acmecrp-ejg.com | o→U+043E (Cyrillic small o) |
| acmecorp.com | acmecοrp.com | xn--acmecrp-dpf.com | o→U+03BF (Greek small omicron) |
| acmecorp.com | acmecorр.com | xn--acmecor-wjg.com | p→U+0440 (Cyrillic small er) |
| acmecorp.com | acmecorρ.com | xn--acmecor-vpf.com | p→U+03C1 (Greek small rho) |

**All 11 homoglyph variants use Cyrillic or Greek characters that visually resemble Latin characters.** The punycode representations (xn--...) are correctly generated.

### IDN Punycode (1 candidate)

- `асмесоrр.com` → `xn--r-7sbp1alncc.com` (multiple Cyrillic characters replaced)

### Subdomain Impersonation (4 candidates)

| Domain | Parent Domain | Registrable Domain |
|--------|--------------|-------------------|
| acmecorp.login-portal.xyz | login-portal.xyz | login-portal.xyz |
| acmecorp.secure-auth.click | secure-auth.click | secure-auth.click |
| acmecorp.verify-billing.top | verify-billing.top | verify-billing.top |
| acmecorp.account-verify.icu | account-verify.icu | account-verify.icu |

**None of these 4 domains are subdomains of `acmecorp.com`.** They are separate registrable domains that happen to contain "acmecorp" as a subdomain label. This is correctly classified as subdomain impersonation (the brand appears as a subdomain of a different registrable domain).

**Seeded parent domains purpose:**
- `login-portal.xyz`, `secure-auth.click`, `verify-billing.top`, `account-verify.icu` — These are seeded fixture domains that simulate commonly abused subdomain parent patterns. They are NOT real domains and have no live DNS data in this environment.

### Brand Abbreviation (4 candidates)

| Domain | Rule |
|--------|------|
| arp.com | drop_inner_letter |
| alogin.com | initial_plus_keyword (login) |
| asecure.com | initial_plus_keyword (secure) |
| averify.com | initial_plus_keyword (verify) |

### TLD Substitution (28 candidates)

Sample TLDs tested: `.xyz`, `.co`, `.net`, `.zip`, plus risky TLDs (.zip, .mov, .xyz, .top, .buzz, .click, .live, .icu, .cyou, .rest, .shop, .cam, .sbs, .cfd, .monster, .lol) and typo TLDs (.cm, .co, .om, .con, .comm, .net, .org, .info).

---

## 6. Missed Cases / Limitations

### Limitations Identified

1. **No live DNS resolution in sandbox:** All DNS data comes from seeded fixtures (`data/fixtures/dns_fixture.json`). Live DNS resolution requires network access which is not available in this environment.

2. **No live RDAP/certificate/reputation lookups:** Enrichment endpoints require live network access and optional API keys (VIRUSTOTAL_API_KEY, URLHAUS_AUTH_KEY).

3. **Homoglyph coverage:** Only single-character substitutions are tested (`_gen_homoglyph`). The IDN punycode technique replaces multiple characters but only when 2+ homoglyph characters exist in the label.

4. **No combination techniques:** Techniques are applied individually (e.g., "test.com" → "test-login.com" but not "test-login.com" → "test-login.co"). Combinations of multiple techniques on the same domain are not generated.

5. **Subdomain impersonation limited to 4 seeded parent domains:** `login-portal.xyz`, `secure-auth.click`, `verify-billing.top`, `account-verify.icu`. No dynamic generation of subdomain impersonation candidates.

6. **Brand abbreviation limited:** Only generates 3-4 variations per brand (drop inner letter, first+last two, initial+keyword).

---

## 7. False Positive / False Negative Analysis

### Potential False Positives
- **legitimate brand variations:** `acmecorp.net`, `acmecorp.co` may be legitimately owned by the same organization
- **geographic variations:** `acmecorp-uk.com`, `acmecorp-india.com` may be legitimate regional sites
- **service variations:** `acmecorp-support.com` may be a legitimate support portal

### Potential False Negatives
- **No chained techniques:** A domain like `secure-login.acmecorp-login.com` (combining subdomain impersonation + typo + keyword) would not be generated
- **No multi-character homoglyph chains:** Only single-character homoglyph swaps are tested per position
- **No keyboard-adjacent substitutions:** Only predefined substitution map (a→4, e→3, etc.) is used; keyboard-adjacent errors (e.g., "w"→"q") are not covered

---

## 8. Recommended Corrections

| Issue | Recommendation | Priority |
|-------|---------------|----------|
| Chained techniques not generated | Consider adding second-pass permutation (apply techniques to already-generated candidates) | Medium |
| Limited homoglyph coverage | Consider multi-character homoglyph swaps and more Cyrillic/Greek character pairs | Medium |
| No live DNS in sandbox | Integration testing requires network access and authorized target domain | High (deployment) |
| Subdomain impersonation limited to 4 parents | Consider dynamic parent domain generation or configurable parent list | Low |
| Abbreviation limited to 3-4 patterns | Consider more abbreviation patterns (first+last, vowels-only, etc.) | Low |

---

## 9. Reproducibility

**Input domain:** `acmecorp.com`  
**Generation config:** `core/permutations.py::generate(brand, max_candidates=2000)`  
**Techniques:** All 17 permutation techniques  
**DNS fixture:** `data/fixtures/dns_fixture.json` (16 domains with seeded fixture data)  
**Assessment timestamp:** 2026-11-21  

**Reproduction steps:**
```python
from core.permutations import generate
cands = generate('acmecorp.com', max_candidates=2000)
```

No API keys or secrets are required for candidate generation. DNS/RDAP enrichment requires optional API keys (`VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`) and live network access.

---

## 9. Conclusion

The PROTEUS detection engine implements **17 permutation techniques** covering typo-squatting, homoglyph attacks, IDN abuse, subdomain impersonation, and keyword-based lookalikes. Against the test brand `acmecorp.com`, it generates **262 unique candidates** with **16 (6.1%) matching DNS fixture data**—of which **7 domains have fixture data indicating high-risk infrastructure** (bulletproof hosting, privacy registrars, recently registered).

**CRITICAL: None of the 16 domains with fixture data had live DNS lookups performed.** All IP addresses, MX records, registrar names, ASN data, and infrastructure classifications are seeded fixture data. None represent live observations.

The engine correctly identifies:
- **11 homoglyph variants** using Cyrillic and Greek characters
- **4 subdomain impersonation domains** using seeded parent domains
- **28 TLD substitution variants** including risky TLDs (.xyz, .click, .live, .icu, etc.)
- **28 combosquatting variants** with service/security keywords

**No detection precision, recall, false positive rate, or false negative rate has been established.** No live DNS lookups were performed. No live enrichment lookups were performed. All DNS data is seeded fixture data.

**Recommendation:** Proceed to Stage 2 (Intelligence and Enrichment validation) with the understanding that live DNS/RDAP enrichment requires network access and optional reputation API keys.

---

## 10. Stage 1 Completion Criteria

### Detection Implementation Validation: COMPLETE

| Criterion | Status | Evidence |
|-----------|--------|----------|
| All 17 permutation techniques implemented | COMPLETE | `core/permutations.py` |
| Candidate generation functional | COMPLETE | 262 candidates generated for `acmecorp.com` |
| Normalization and IDN handling | COMPLETE | `core/normalize.py` |
| Subdomain impersonation detection | COMPLETE | 4 seeded parent domains |
| Homoglyph detection | COMPLETE | 11 Cyrillic/Greek character variants |
| Edge case testing | COMPLETE | Invalid labels, multi-level suffixes, TLD substitutions |

### Real-World Detection Validation: PENDING

| Criterion | Status | Evidence |
|-----------|--------|----------|
| Live DNS lookups performed | NOT PERFORMED | Sandboxed environment, no network access |
| Live RDAP lookups performed | NOT PERFORMED | Sandboxed environment, no network access |
| Live reputation checks performed | NOT PERFORMED | No API keys, no network access |
| Live website inspection performed | NOT PERFORMED | Sandboxed environment, no browser automation |
| Detection precision measured | NOT MEASURED | No ground truth data available |
| Detection recall measured | NOT MEASURED | No ground truth data available |
| False positive rate measured | NOT MEASURED | No ground truth data available |
| False negative rate measured | NOT MEASURED | No ground truth data available |

**Stage 1 is complete for implementation validation but NOT complete for real-world detection validation.** Stage 2 (Intelligence and Enrichment validation) requires live network access and an authorized target domain before it can begin.

---

## 11. Reproducibility

**Input domain:** `acmecorp.com`  
**Generation config:** `core/permutations.py::generate(brand, max_candidates=2000)`  
**Techniques:** All 17 permutation techniques  
**DNS fixture:** `data/fixtures/dns_fixture.json` (16 domains with seeded fixture data)  
**Assessment timestamp:** 2026-11-21  

**Reproduction steps:**
```python
from core.permutations import generate
cands = generate('acmecorp.com', max_candidates=2000)
```

No API keys or secrets are required for candidate generation. DNS/RDAP enrichment requires optional API keys (`VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`) and live network access.