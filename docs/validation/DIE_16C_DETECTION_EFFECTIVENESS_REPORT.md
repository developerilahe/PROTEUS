# DIE-16C — Empirical Detection Effectiveness Evaluation

Baseline: `fafd0857e09f5e6f309102d0c8f734cd91f26c79`. Decision: **EMPIRICAL
LEXICAL DETECTION EVALUATED ON URL-LEVEL EVIDENCE ONLY; FULL PRODUCT
EFFECTIVENESS NOT DEMONSTRATED**. No production scoring changed, no live AI,
no new dataset acquisition, no shared Neon, no deployment.

## 1. Verified dataset

PhreshPhish test-000.parquet (55,340,975 bytes, SHA-256
9f39da27054a910c15168032756d5869da1fd36db012e192f5b0a3ae9f842021).
Publisher: PhreshPhish (arXiv 2507.10854). License: CC BY 4.0, research use.
1,000 rows: 453 phish / 547 benign. 335 distinct target values (157 non-null
brand targets + 178 null/benign). Schema: url, label, target, date, lang, html
(truncated in preview). Only URL, domain, date, lang and target were used; HTML
was not parsed or executed. Retention: 30 days from acquisition.

## 2. Leakage audit and partitions

- No duplicate URLs found. No canonical URL collisions.
- 1,000 unique domains. No registrable-domain overlap between classes in this
  sample (all domains distinct).
- Target field is ground-truth brand for phishing (null for benign). Using it as
  a feature is leakage — flagged in E0_lexical_brand.
- No temporal split possible: single test file with mixed dates.
- No overlap with previous CP9/DIE benchmarks (different domain sets).
- Partition: single held-out test sample (no dev partition created; no threshold
  tuning performed).

## 3. Available intelligence features

Available: url, domain, url_length, num_dots, num_subdomains, has_ip, has_at,
suspicious_tld, num_hyphens, num_digits, path_len, target, date, lang.
Unavailable: DNS records, registration dates, TLS certificates, screenshots,
visual similarity, login forms, redirect chains, relationships, provider
verdicts, historical observations. PROTEUS assessment path (E1) ran with
facts=None (URL-only), producing purely lexical scores.

## 4. Results

| Config | N | TP | FP | TN | FN | Abst | Prec | Recall | F1 | Spec | FPR | BalAcc | Cov |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| E0 majority | 1000 | 0 | 0 | 547 | 453 | 0 | — | 0.0 | 0.0 | 1.0 | 0.0 | 0.5 | 1.0 |
| E0 URL length | 1000 | 134 | 364 | 183 | 319 | 0 | 0.269 | 0.296 | 0.282 | 0.335 | 0.665 | 0.315 | 1.0 |
| E0 lexical brand* | 1000 | 400 | 0 | 547 | 53 | 0 | 1.0 | 0.883 | 0.938 | 1.0 | 0.0 | 0.942 | 1.0 |
| E1 legacy assessment | 1000 | 453 | 540 | 0 | 0 | 7 | 0.456 | 1.0 | 0.627 | 0.0 | 1.0 | 0.5 | 0.993 |
| E2 unified shadow | — | — | — | — | — | — | UNSUPPORTED | — | — | — | — | — | — |
| E3 URL length ablation | 1000 | 134 | 364 | 183 | 319 | 0 | 0.269 | 0.296 | 0.282 | 0.335 | 0.665 | 0.315 | 1.0 |

*E0_lexical_brand uses the ground-truth `target` field — this is label leakage and
is NOT a valid empirical result. Reported for transparency only.

E1 (legacy assessment) classifies nearly everything as phishing (recall 1.0,
specificity 0.0, FPR 1.0) because the lexical scoring with no evidence flags
all domains as suspicious. 7 samples abstained (domain extraction failed).

E2 is UNSUPPORTED: unified shadow assessment requires DnsFacts, enrichment,
threat-intel and inspection; only URL was available.

## 5. Failure analysis

- E0 URL length: high FPR (0.665) — phishing and benign URLs have similar
  length distributions in this dataset.
- E1: catastrophic specificity (0.0) — the lexical scorer has no discriminating
  power without evidence; it flags everything.
- E0_lexical_brand: high recall (0.883) but uses ground-truth target — invalid.
- 53 false negatives in E0_lexical_brand: phishing URLs whose target brand
  token appears in the domain (e.g., `facebook.com` lookalikes with brand in
  domain). These are the hard cases.
- Abstentions (7): domains that could not be extracted from URLs.

## 6. Performance

1,000 samples processed in 0.137 s (0.137 ms/sample). No GPU, no network,
no database. Deterministic (same input → same output).

## 7. Unsupported capabilities

E2 unified shadow, visual/behavioral/infrastructure intelligence, known-brand
protection (would require leaking target into prediction), and any assessment
requiring DNS/TLS/registration evidence.

## 8. Empirical findings

- URL-level lexical signals alone provide poor discrimination (F1 ~0.28).
- The PROTEUS assessment path (E1) is not designed for URL-only classification;
  it requires evidence. With no evidence, it degenerates to "flag everything."
- The E0_lexical_brand baseline (F1 0.938) is invalid due to label leakage.
- PhreshPhish's `target` field is a high-quality brand label that would enable
  known-brand protection evaluation, but using it as a feature is circular.

## 9. Recommended future improvements

- Integrate historical DNS/TLS/registration evidence to enable E1/E2 evaluation.
- Build a known-brand protection evaluation using independently configured brand
  profiles (not ground-truth targets).
- Acquire visual/behavioral evidence for multi-modal assessment.
- Do not use target-derived features in production scoring.

## 10. Remaining blockers and DIE-16D readiness

DIE-16C provides the first empirical detection metrics on URL-level evidence.
Full product effectiveness remains NOT DEMONSTRATED. DIE-16D should focus on
acquiring historical evidence and evaluating multi-modal assessment.

---

**NEW DATASET ACQUISITIONS:** 0 (PhreshPhish already acquired in DIE-16B2)
**EXTERNAL INTELLIGENCE REQUESTS:** 0
**LIVE AI REQUESTS:** 0
**FINANCIAL EXPENDITURE:** $0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**UNIFIED POLICY PROMOTED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**DEPLOYMENT:** NO
**EMPIRICAL LEXICAL DETECTION EFFECTIVENESS:** poor (F1 0.282 on URL length, 0.627 on legacy with 0 specificity)
**FULL PRODUCT EFFECTIVENESS:** based strictly on demonstrated evidence — NOT DEMONSTRATED.

Stop after DIE-16C.