# PEEP Blocker Register

## PEEP-05C-PDF-INTEGRITY-FIX — integrity correction complete; owner approval pending

- Artifact integrity reconciled: manifest.json and visual-review.json now describe the
  exact same 8 PDFs (37 pages). Automated artifact consistency check passes.
- Evidence-reference mapping fixed: E-labels assigned deterministically by sorted
  evidence_id; canonical id_to_ref mapping resolves narrative references.
- Contradictory technical sections fixed: renderer checks actual evidence observations
  per category, not just narrative text.
- Rich intelligence coverage completed: Scenario A demonstrates all 12 supported
  categories with substantive synthetic observations.
- Kilo replay provenance reconciled: smoke trace is source of truth for model metadata.
- PDF defects corrected: sparse pages, broken table words, empty Prompt field.
- Operational safety preflight preserved; 10 regression tests prove unsafe config rejected.
- Full backend regression: 2755 passed, 5 failed (all pre-existing/environment), 0 errors.
- Owner visual approval remains PENDING; commercial release readiness is NOT
  ESTABLISHED. See the integrity fix report for final acceptance decisions.

  `480ef0d588adef6a2a1a1416f523c68a722e0d8c`. New closure changes are committed
  and pushed; exact-SHA CI re-verification pending on the new final SHA.
- Local broad-suite collection: 2750 passed, 5 failed (all pre-existing or
  environment-related: non-superuser migration owner, pre-existing hash
  mismatches), 0 errors (down from 17). No failures introduced by reporting
  changes.
- Initial Vite browser setup accidentally used its default Railway proxy.
  Failed `/api/auth/me` requests returned 500. Hosted database effects cannot be
  established from that response. Fail-closed preflight checks added to
  `db_safety.py` (loopback frontend/backend, disposable PostgreSQL marker,
  hosted endpoint rejection) plus regression tests in `tests/test_db_safety.py`.
- Owner visual approval remains PENDING; commercial release readiness is NOT
  ESTABLISHED. See the closure report for final acceptance decisions.

## PEEP-04R-F - final bounded optimization complete; readiness remains blocked

- Visual top-1 remains 66.99%, below the 80% objective; unknown rejection is
  improved to 98.98% but cannot compensate for weak candidate ranking.
- No legitimate known-brand reference assets exist; legitimate pages have no
  brand labels, so legitimate known-brand recognition is not computable.
- All six new URL/HTML configurations miss the cross-source objectives;
  worst-source FPR remains 6.7-7.3%.
- Visual incremental value over URL+HTML is not demonstrated at equivalent
  coverage or FPR; M8's apparent gain is abstention/threshold-driven.
- No second qualified visual benchmark exists; PWD2016, CGO3 and Phish360 test
  screenshots remain sealed with zero predictions.
- No configuration is independent-acceptance-ready. PEEP-05 not started.

## PEEP-04R-C-VISUAL - visual target missed; generalization unproven

- Best visual top-1 brand identification is 67.83% (V5), below the 80% target.
- OCR reaches 68.81% top-1 but rejects 0% of unknown controls; CLIP-based
  methods reject 94-97% of controls but lose top-1 accuracy.
- Visual evidence gives a measured gain over URL-only (M5-M1 F1 +0.050 to
  +0.088) but no clear gain over URL+HTML (M7-M4 CI spans zero).
- Visual data are Phish360-only; cross-dataset visual generalization is not
  established. The evaluation population is development-exposed.
- Kaggle mirror rights permit local research only; redistribution/commercial
  use remain unresolved. No raw images are committed.
- Publisher test screenshots, PWD2016 and CGO3 remain sealed; 0 acceptance
  predictions. Visual acceptance is DEVELOPMENT_ONLY. PEEP-05 not started.

## PEEP-04R-E - no development configuration is compliant on both sources

- No G0-G6 configuration met precision >=90%, full recall >=70% and FPR <=5% on
  both development sources.
- B4's Phish360 development FPR is 26.60% despite strong PhreshPhish results
  (96.86/87.01/1.81). The Phish360 model is the mirror image.
- Source-balanced combined training improves worst-source FPR to 6.86% but still
  misses precision and FPR on PhreshPhish.
- Length capping (500-4000 chars) leaves PhreshPhish FPR at 6.1-7.6%;
  missing-HTML fallback remains weak (n=28; P 52.9%/R 64.3%/FPR 57.1%).
- B4 is retained unchanged for continuity, not declared robust. Fresh
  independent acceptance is mandatory.
- PWD2016 cohort sealed (2,200: 800 phishing / 1,400 legitimate); 0 predictions;
  visual deferred. PEEP-05 not started.

## PEEP-04R-D - selected URL+HTML model fails independent acceptance

- Phish360 publisher test, domain-qualified primary: selected precision 89.70%,
  full recall 97.49%, FPR 8.35%, F1 0.9343. FAIL (precision/FPR).
- PhreshPhish final, domain-qualified primary: selected precision 75.33%, full
  recall 64.36%, FPR 18.93%, F1 0.6941. FAIL (all objectives).
- Exact-qualified sensitivity also fails for the selected model.
- The selected model is overfit/shortcut-dependent: PhreshPhish selected
  ROC-AUC 0.8042 is below HTML-length-only AUC 0.8275; 279/488 legitimate
  password pages are false positives.
- B4 fixed 0.575 met the numerical criteria on both filtered populations but was
  not the predeclared primary; no post-hoc winner selection or promotion.
- Domain overlap materially reduced the primary populations; exact-qualified
  results are reported. CGO3 remains sealed.
- Visual acceptance DEFERRED; full multimodal NOT ESTABLISHED. PEEP-04 overall
  FAIL. A new untouched cohort is required for optimized models. PEEP-05 not
  started.

## PEEP-04R-B/C - URL/HTML objectives met internally; visual branch blocked

- Phish360 trainval: 7,977 records (3,060 phish / 4,917 legit), 7,966 usable HTML.
- Selected URL+HTML internal holdout: precision 94.72%, full recall 99.67%,
  FPR 3.46%, F1 0.971. These are internal holdout results, not publisher-test or
  independent acceptance.
- The frozen 0.575 detector transferred poorly: precision 66.93%, recall 83.33%,
  FPR 25.61%. The prior 5.70% FPR does not reproduce on Phish360.
- Visual/OCR/CLIP and joined visual fusion are NOT_COMPUTABLE: the publisher zip
  is AES-encrypted, the extracted tree has no screenshot files, and no password
  was available. Qualified visual population is 0.
- HTML-length-only AUC 0.795 and password-form AUC 0.749 are shortcut floors;
  the dataset’s separability may inflate internal URL/HTML results.
- The publisher test partition was not inspected, featurized, predicted or used;
  the combined official Parquet was filtered by opaque trainval prefix.
- Empirical PEEP-04 acceptance remains blocked pending an authorised visual copy,
  independent acceptance data, and the sealed evaluator. PEEP-04R-D/PEEP-05 are
  not started.

## PEEP-04-FINAL - acceptance remains blocked

- Calibration-selected policy reduces development FPR to5.70%, still above5%.
- Real-image diagnostic OCR/combined75% is below80%; five assistant-reviewed
  archive images do not constitute independent acceptance or qualified rights.
- R6 has no independently labelled joined population; NOT COMPUTABLE.
- Four-target public experiment produced zero captured pages.
- Run-triggered selection is not scheduled automatic discovery integration.
- Strict end-to-end30-second bounds, complete failed-request transfer accounting
  and atomic cross-process storage quota enforcement are not proven.
- Historical hosted receipt/database effects remain UNKNOWN after local review.
- Temporal/campaign and original acceptance-membership limitations persist.
- Both reserved acceptance populations remain sealed; PEEP-05 is not started.

## PEEP-04 — acceptance entry FAIL

- Primary validation precision/FPR miss objectives; stricter unselected diagnostic
  FPR is 5.009%, still above 5%.
- Independent legitimate visual gallery, benign website controls and sample-level
  URL/HTML/screenshot classification joins remain unqualified.
- Domain/simhash grouping is heuristic; temporal/campaign isolation is unproven.
- Exact initial pip transport accounting is unavailable.
- First browser login attempt used the hosted default proxy; hosted database
  access is unknown. Successful rerun used verified disposable loopback services.
- Implementation engineering CI passed on `9d2421f2`; empirical acceptance remains
  blocked and sealed.

## PEEP-03 — current authoritative blockers

- Reserved final-test membership is unrecoverable without opening sealed files;
  the documented replacement internal research split (`cgo2-internal-v1`) is
  used where an original split is unrecoverable, with its limitations disclosed.
- PhishingEval has brand-directory labels but no benign class and no per-image
  URL join; legitimate reference gallery must be independently configured.
- 91 duplicate-image groups exist in the visual archive; group-aware dedup required.
- No independently labelled dynamic/runtime or DNS/RDAP/TLS evidence for the
  historical phishing samples; no present-day HCD5 infrastructure evidence may
  be attached to them.
- Legacy authoritative policy may lack an explicit binary phishing decision;
  classification metrics are NOT COMPUTABLE for that policy unless a separately
  frozen experimental mapping is defined.
- Zero human-reviewed ground truth; 261 blinded items remain unadjudicated.

## PEEP-02-HCD4 — current authoritative blockers

- Exact HCD2 identity comparison: NOT COMPUTABLE; only probe records survive.
- Independent corroboration and human adjudication remain zero.
- Three frozen-profile brands have zero coverage; ambiguity rules preserved.
- OTX search timeout and Pulsedive 429 restrict threat-feed yield.
- Most sampled passive DNS observations are stale; no current-infrastructure claim.
- Not all providers expose finite balance evidence; universal half-balance
  preservation cannot be certified from request ceilings alone.
- Browser/delivery status: see `manifests/peep02_hcd4_acceptance.json`.
- HCD3 physical purge and fresh NRD-input gaps are closed by HCD4 implementation
  and controlled-clock verification. No promotion; stop at HCD4.

## PEEP-02-HCD3 — authoritative open blockers

- HCD2 and HCD3 are PARTIAL; no production promotion.
- Exact `cbff938b` HCD2 candidate identity snapshot is unavailable locally;
  aggregate results cannot prove new identity counts.
- Final-code browser coverage of 5–10 brands is outstanding. Earlier real Firefox
  execution covered PayPal and IBM and 13 workflow checks.
- OTX search timed out twice; alternate subscribed retrieval works but contributes
  no brand matches. No further search retries were attempted.
- WhoisDS has no verified current input. Historical 403/429 root causes remain unknown.
- Human adjudication remains zero; research effectiveness and G3-B/G3-C/G4 unproven.
- Expired local data is excluded from display; physical retention purge remains open.

All eight credentials are now present. Historical absent-key statements below
describe earlier checkpoints, not current availability. See
[HCD3 closure report](reports/PEEP_02_HCD3_FINAL_CLOSURE_REPORT.md).

## PEEP-02-HCD current interpretation

The historical table below is retained. DNSniffer public retrieval and retained
WhoisDS NRD are now qualified and exercised. Remaining blockers:

- All eight provider API keys are absent from every inspected scope; WhoisFreaks,
  WhoisJSON, OTX, Pulsedive, abuse.ch, IPinfo and AbuseIPDB live operations are
  UNAVAILABLE. Injection with verified entitlement is required.
- WhoisFreaks reverse-WHOIS credit cost and remaining balance are not verifiable
  without a key; half-balance reservation remains unexercised.
- Threat-indicator strategies H2/H4 are unavailable; no recall/precision is
  claimable against temporally incompatible historical labels.
- Demo readiness does not satisfy G3-B, G3-C or G4.

See [implementation report](reports/PEEP_02_HCD_IMPLEMENTATION_REPORT.md).

## CGO3 current interpretation

The historical table below is retained. Source acquisition is no longer absent:
two CC-BY sources and 30 official-source profiles are available. However:

- Representative independently adjudicated domain-name-abuse coverage is still
  insufficient; website phishing labels are not malicious-registration proof.
- Only 39 profiled development pairs are in frozen naming scope; validation has
  15 profiled pairs from one brand and connected-component uncertainty is weak.
- No generalizable naming pattern meets the three-brand support threshold.
- Final-test overlap is not independently reverified; campaign provenance is unknown.
- G3-B owner/source authorization, G3-C independent incremental equal-budget
  effectiveness and G4 safeguarded authorized integration remain unpassed.
- Four local artifact-integrity failures were line-ending drift, corrected without
  changing expected hashes; Backend test-package collection was corrected separately.

See [CGO3 report](reports/PEEP_02_CGO3_BRAND_INTELLIGENCE_REPORT.md) and acquisition ledger.

## Unresolved blockers

| ID | Severity | Capability | Evidence | Prevents | Required | Checkpoint |
|---|---|---|---|---|---|---|
| BLK-G3B | HIGH | Source rights | Roadmap/gap register | Commercial acceptance | Independent source-rights verification | PEEP-02 |
| BLK-G3C | HIGH | Independent discovery | 0 independent labels | Commercial acceptance | Independently labelled dataset | PEEP-02 |
| BLK-G4 | HIGH | Production discovery | G4 NOT PASSED | Commercial acceptance | Production acceptance protocol | PEEP-06 |
| BLK-QUALITY | HIGH | AI quality/effectiveness | PEEP-05B engineering acceptance PASS; live AI effectiveness PROVISIONAL - validation removes all raw failures but uncertainty handling (58.3%) and citation completeness (0/48 complete) need improvement | Commercial acceptance | Human review and exact-SHA CI verification | PEEP-05B-R |
| BLK-AI-KEY | HIGH | Live AI inference | RESOLVED - GEMINI_API_KEY configured; 89 live inference requests executed at $0 expenditure; free-tier eligibility verified | Commercial acceptance | None - resolved | PEEP-05B-R |
| BLK-CI-CONNECT | LOW | Windows CI connectivity | Local asyncpg connectivity resolved (disposable PostgreSQL 16 on 127.0.0.1:55440; DB-backed tests pass); exact-SHA Backend/Frontend/Evaluation hosted CI unverified locally; real browser testing unavailable (no Playwright) | Commercial acceptance | GitHub Actions CI on exact final SHA `e5c12468` | Future |
| BLK-DATA | MEDIUM | Benchmark datasets | No qualifying dataset acquired | PEEP-02/03 | Owner authorization for dataset acquisition | PEEP-01 |
| BLK-LABELS | MEDIUM | Independent labels | 0 human-reviewed annotations | PEEP-02/03 | Blinded annotation effort | PEEP-01/02 |
| BLK-MISP | LOW | MISP compatibility | Local structural schema only | Neither (limited claim) | Controlled MISP consumer validation | Future |
| BLK-CI-NOISE | LOW | Windows CI cleanliness | CPython/Windows GC artifact | Neither | Optional narrow test-only cleanup | Future |
| BLK-DEVOPS | LOW | Worker deployment | Explicit CLI invocation only | Commercial operational acceptance | Separate deployment authorization | PEEP-06 |
| BLK-HISTORICAL | MEDIUM | Historical evidence | No DNS/TLS/registration available for PhreshPhish | PEEP-03 | Acquire historical intelligence | PEEP-01/03 |

No engineering-acceptance blockers remain for the controlled-fixture path. Live AI inference executed (89 requests, $0). BLK-QUALITY remains for uncertainty handling (58.3%) and citation completeness (0/48 complete). All other blockers are commercial-readiness or data-availability.

## PEEP-05D - environment-blocked verification; engineering acceptance PASS

- Backend regression tests blocked locally by pre-existing `.env` with `NEON_*` variables triggering `db_safety.py` `external_neon_configuration_present` guard; environment condition, not a code defect.
- Real-browser acceptance not executed (no Playwright installed in this environment).
- Exact-SHA hosted CI verification pending on GitHub Actions against `5e2f318b6db50749f5c0b72767d0d59db462bf42`.
- No live AI inference requests (0); $0 expenditure; no shared Neon; no deployment; no production scoring change; PEEP-05E not started.
