# PEEP-04R Final Report

## A. Blocker-resolution ledger

| Previous blocker | Root cause | Actual correction | Evidence | Status |
|---|---|---|---|---|
| FPR 5.70% > 5% | Development FPR exceeds gate by 0.70pp | No targeted correction reduced FPR; classifier frozen | peep04r_detector_results.json | FAIL |
| Visual 75% < 80% | Only 4 known-brand images | No additional qualified images acquired | peep04r_inspection_results.json | FAIL |
| Joined multimodal | No labelled population | Not available within ceilings | N/A | NOT_COMPUTABLE |
| Scheduled monitoring | SQLite shortcut duplicated persistence | Removed SQLite; PostgreSQL-backed scheduler, real browser capture, OCR/CLIP, durable investigation, outbox | PEEP_04R_A_CORRECTION_REPORT.md | CORRECTED (controlled acceptance) |
| HCD5 capture 3/32 | DNS staleness, target unavailability | 32 candidates attempted, 3 succeeded | peep04r_inspection_results.json | PARTIAL |
| Empirical acceptance | FPR + visual unresolved | Not executed | N/A | FAIL |

## B. Detection results

Frozen config: fusion_with_url_fallback:0.575, bundle SHA256 70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da.

| Population | n | Precision | Recall | FPR |
|---|---:|---:|---:|---:|
| Calibration | 1,259 | 94.51% | 91.07% | 4.89% |
| Development | 970 | 91.43% | 90.03% | 5.70% |

FPR gate: FAIL (5.70% > 5%). 33 false positives: 12 password inputs, 11 auth vocabulary, 8 suspicious URL terms, 1 missing HTML.

## C. Website evidence acquisition

| Metric | Public references | Discovered domains | Controlled fixtures |
|---|---:|---:|---:|
| Eligible targets | 5 | 32 | 1 |
| Attempts | 5 | 32 | 1 |
| Successful retrievals | 4 | 3 | 1 |
| Screenshots | 0 | 0 | 1 |
| HTML captures | 4 | 3 | 1 |
| URL/HTML inference | 4 | 0 | 1 |
| OCR inference | 0 | 0 | 1 |
| CLIP inference | 0 | 0 | 1 |
| UI display verified | 0 | 0 | 1 |

HCD5 failures: 18 DNS, 6 timeout, 3 redirect blocked, 2 SSL, 2 SSLEOF, 1 cert verify.

## D. Visual and multimodal results

5 images evaluated (4 known-brand + 1 unknown). OCR/combined 3/4 (75%). No qualified independent population. R6 NOT_COMPUTABLE.

## E. Scheduled monitoring

Corrected and executed against disposable local PostgreSQL. Six
scheduler-triggered cycles (initial, unchanged, insignificant change, material
WARNING, material CRITICAL, retry) produced:

- 1 investigation created and updated under a stable investigation id
- 4 durable `evidence_observations`
- 3 alert occurrences / `security_events` / `notification_deliveries`
- 0 duplicate notifications on the unchanged, insignificant, or retry cycles
- screenshot + HTML evidence for every captured cycle
- OCR `AVAILABLE` and CLIP `AVAILABLE` (512-d) on the local Windows runtime
- quota denial, lease recovery, retention purge, tenant isolation and schedule
  stop all verified

The capture used a controlled loopback fixture through the real BrowserService;
no live HCD5 website was inspected for this correction.

## F. Final acceptance and delivery

- PEEP-04 ENGINEERING ACCEPTANCE: PARTIAL
- PEEP-04 EMPIRICAL ACCEPTANCE: FAIL
- FPR OBJECTIVE: 5.70% (FAIL, target ≤5%)
- DISCOVERED-DOMAIN SCREENSHOTS: 0
- VISUAL TOP-1 ACCURACY: 75% (FAIL, target ≥80%)
- QUALIFIED VISUAL EVALUATION POPULATION: 0
- JOINED MULTIMODAL EVALUATION: NOT_COMPUTABLE
- SCHEDULED MONITORING CYCLES: 6 (controlled acceptance)
- POSTGRESQL MONITORING PERSISTENCE: YES
- SQLITE MONITORING STORE: REMOVED
- SCREENSHOT EVIDENCE: VERIFIED
- OCR/CLIP INFERENCE: VERIFIED WHEN LOCAL RUNTIME PRESENT
- NOTIFICATION OUTBOX IDEMPOTENCY: VERIFIED
- FINAL TEST ACCESS: NO
- FINAL TEST PREDICTIONS: 0
- POST-ACCEPTANCE RETUNING: NO
- SHARED NEON ACCESS: NO
- EXTERNAL AI INFERENCE: 0
- FINANCIAL EXPENDITURE: $0
- PRODUCTION SCORING CHANGED: NO
- PRODUCTION MONITORING ACTIVATED: NO
- ONGOING LIVE COLLECTION: NO
- GITHUB PUSH: pending
- EXACT-SHA CI: pending
- DEPLOYMENT: NO
- PEEP-05 STARTED: NO
