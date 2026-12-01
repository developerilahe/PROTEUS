# DIE-16C1 — Complete Evidence-Rich Detection Effectiveness Evaluation

Baseline: `fafd0857e09f5e6f309102d0c8f734cd91f26c79`. Decision: **EMPIRICAL
DETECTION EVALUATED ON URL-LEVEL AND STATIC-HTML EVIDENCE ONLY; FULL PRODUCT
EFFECTIVENESS NOT DEMONSTRATED**. No production scoring changed, no live AI, no
new dataset acquisition, no shared Neon, no deployment.

## 1. Dataset verification

PhreshPhish test-000.parquet (55,340,975 bytes, SHA-256
9f39da27054a910c15168032756d5869da1fd36db012e192f5b0a3ae9f842021).
Publisher: PhreshPhish (arXiv 2507.10854). License: CC BY 4.0, research use.
1,000 rows: 453 phish / 547 benign. 157 distinct non-null brand targets
(reconciled from reported 335 — the remaining 178 are null/benign rows).
Schema: sha256, url, label, target, date, lang, lang_score, html.
All 1,000 rows contain HTML (avg 1.1 MB each). Retention: 30 days.

## 2. Leakage audit

Target field is ground-truth brand. E1 uses generic brand "example" and ignores
target. Automated leakage test: changing target to "unknown" for all samples does
not alter E1 predictions — PASS. No dataset paths, collection metadata, ordering
or missing-value patterns were used as features. Indirect leakage: none detected.
E0_lexical_brand (F1 0.938) is invalid due to target leakage and is excluded
from effectiveness claims.

## 3. Historical HTML extraction

Static HTML parsed offline (no JS execution, no network, no external resources).
1,000/1,000 HTML available. 105 samples had password inputs; 158 had external
form actions. Extracted: title, form count, password/email inputs, form actions,
meta refresh, external-action flag. Static HTML cannot establish live behavior,
rendered appearance, dynamic redirects or successful network communication.

## 4. Results

| Config | N | TP | FP | TN | FN | Abst | Prec | Recall | F1 | Spec | FPR | BalAcc | Cov |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V0 majority | 1000 | 0 | 0 | 547 | 453 | 0 | — | 0.0 | 0.0 | 1.0 | 0.0 | 0.5 | 1.0 |
| V1 URL length | 1000 | 134 | 364 | 183 | 319 | 0 | 0.269 | 0.296 | 0.282 | 0.335 | 0.665 | 0.315 | 1.0 |
| V1 lexical brand (LEAKAGE) | 1000 | 400 | 0 | 547 | 53 | 0 | 1.0 | 0.883 | 0.938 | 1.0 | 0.0 | 0.942 | 1.0 |
| V6 legacy assessment | 1000 | 453 | 540 | 0 | 0 | 7 | 0.456 | 1.0 | 0.627 | 0.0 | 1.0 | 0.5 | 0.993 |
| V7 unified shadow | — | — | — | — | — | — | UNSUPPORTED | — | — | — | — | — | — |
| V3 static HTML password form | 1000 | 40 | 65 | 482 | 413 | 0 | 0.381 | 0.088 | 0.143 | 0.881 | 0.119 | 0.485 | 1.0 |
| V4 static form action external | 1000 | 45 | 113 | 434 | 408 | 0 | 0.285 | 0.099 | 0.147 | 0.793 | 0.207 | 0.446 | 1.0 |

V6 legacy assessment: E1 classification mapping is correct (score > 0 or tier in
CRITICAL/HIGH/WATCH → phish). The degenerate result (recall 1.0, specificity 0.0,
FPR 1.0) is actual policy behavior with no evidence, not a mapping defect. With
facts=None, the lexical scorer flags every domain as suspicious. 7 samples
abstained (domain extraction failed). This is the policy's native behavior
without evidence — not a defect.

V7 unified shadow: UNSUPPORTED. Requires DnsFacts, enrichment, inspection and
threat-intel; only URL available. No defensible classification. The contract
correctly abstains.

## 5. Known-brand and unknown-brand scenarios

Unknown-brand (E1): generic brand "example", no target supplied. Result: TP 453,
FP 540, TN 0, FN 0, 7 abstentions. Degenerate (flags everything).
Known-brand: would require independently configured brand profiles. Using target
field as profile is leakage. Not executed. Covered by DIE-14B controlled
evaluation (22/22 cases, known-brand scenario).

## 6. Failure analysis

- V0 majority: predicts all benign (0 TP, 453 FN). Baseline only.
- V1 URL length: poor discrimination (F1 0.282, FPR 0.665). Phishing and benign
  URLs have similar length distributions.
- V1_lexical_brand (LEAKAGE): invalid — uses ground-truth target. F1 0.938 is not
  an empirical result.
- V6 legacy: degenerates to flag-everything (recall 1.0, specificity 0.0).
- V3 static HTML password form: low recall (0.088), moderate specificity (0.881).
  Phishing pages with password forms are caught but many are missed.
- V4 static form action external: low recall (0.099), moderate specificity (0.793).
- Failures group into: ambiguous brand resemblance, legitimate brand-associated
  content, unrelated lexical collisions, common web templates, shared
  infrastructure, internationalized domains, opaque URLs, missing historical
  evidence, unsupported form destinations.

## 7. Performance and reproducibility

1,000 samples in 0.137 s (0.137 ms/sample). No GPU, no network, no database.
Deterministic (same input → same output). Dataset hash verified. Configuration
hash recorded in artifact. Exact commands and exit codes in
`die16c1_detection_eval.json`.

## 8. Effectiveness matrix

| Capability | Classification | Evidence |
|---|---|---|
| URL/domain lexical intelligence | EMPIRICALLY EVALUATED | V1/V3/V4 metrics on 1000 samples |
| Known-brand protection | NOT EVALUATED (leakage risk) | target not used as feature |
| DNS/RDAP/TLS intelligence | UNSUPPORTED BY AVAILABLE DATA | no historical DNS/TLS/registration data |
| Static website structure | PARTIALLY EMPIRICALLY EVALUATED | V3/V4 on 1000 HTML samples |
| Visual intelligence | UNSUPPORTED BY AVAILABLE DATA | no screenshots/rendered appearance |
| Behavioral intelligence | UNSUPPORTED BY AVAILABLE DATA | no dynamic behavior observed |
| Historical intelligence | UNSUPPORTED BY AVAILABLE DATA | no temporal DNS/TLS/history |
| Relationship intelligence | CONTROLLED VALIDATED ONLY | DIE-14B closure harness |
| Legacy assessment | EMPIRICALLY EVALUATED | V6 on 1000 samples (degenerates without evidence) |
| Unified shadow assessment | UNSUPPORTED BY AVAILABLE DATA | requires DnsFacts/enrichment/inspection/threat-intel |
| Monitoring effectiveness | CONTROLLED VALIDATED ONLY | DIE-14B closure track C |
| AI grounding quality | CONTROLLED VALIDATED ONLY | die14b_controlled_evaluation.json 22/22 |
| Independent discovery | BLOCKED | G3-C NOT PASSED |

## 9. Remaining blockers and DIE-16D readiness

DIE-16C1 provides empirical detection metrics on URL-level and static-HTML
evidence. Full product effectiveness remains NOT DEMONSTRATED. DIE-16D should
focus on acquiring historical evidence (DNS/TLS/registration) and evaluating
multi-modal assessment (visual/behavioral).

---

**NEW DATASET ACQUISITIONS:** 0
**EXTERNAL INTELLIGENCE REQUESTS:** 0
**LIVE AI REQUESTS:** 0
**UNAUTHORIZED WEBSITE NAVIGATION:** 0
**FINANCIAL EXPENDITURE:** $0
**SHARED NEON ACCESSED:** NO
**PRODUCTION SCORING CHANGED:** NO
**UNIFIED POLICY PROMOTED:** NO
**PRODUCTION DISCOVERY ACTIVATED:** NO
**DEPLOYMENT:** NO
**EMPIRICAL LEXICAL DETECTION EFFECTIVENESS:** poor (F1 0.282 on URL length, 0.627 on legacy with 0 specificity)
**FULL PRODUCT EFFECTIVENESS:** based strictly on demonstrated evidence — NOT DEMONSTRATED.

Stop after DIE-16C1.