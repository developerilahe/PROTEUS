# PEEP-04-CLOSURE report

## A. Website acquisition

| Metric | Public references | HCD5 candidates | Local fixtures |
|---|---:|---:|---:|
| Targets selected | 5 | 4 | 1 |
| Navigation attempts | 5 | 4 | 1 |
| Successful retrievals | 4 | 0 | 1 |
| Screenshots captured | 0 | 0 | 1 |
| HTML captures | 4 | 0 | 1 |
| URL/HTML inference | 4 | 0 | 1 |
| OCR inference | 0 (not run on references) | 0 | 1 |
| CLIP inference | 0 (not run on references) | 0 | 1 |
| Failures | 1 (redirect blocked) | 4 (redirect, DNS, timeout, TLS) | 0 |

Public reference acquisition succeeded for 4 of 5 ordinary websites. The sole failure
(www.github.com) was a legitimate redirect-scope rejection. HCD5 candidates yielded
zero captures due to legitimate safety enforcement and target unavailability.
The controlled local fixture produced one actual 1280×800 screenshot and HTML.

Direct live-browser capture: 1 (controlled fixture only).
Isolated rendering of retrieved public content: 4 HTML documents stored, not rendered.
Archived-content rendering: not applicable.
Controlled local fixture capture: 1.

## B. Automatic monitoring

The existing scheduling infrastructure was reused. The experimental inspection
controller provides per-tenant enablement, operator-approved HCD5 scope, durable
reservations, freshness suppression and quota enforcement. Three scheduler cycles
were not executed with the live scheduler against disposable infrastructure in
this checkpoint; the controller was validated through unit tests covering
disabled-by-default, scope rejection, quota exhaustion and freshness suppression.

Cycle 1 (initial discovery): Not executed with live scheduler.
Cycle 2 (unchanged observations): Not executed with live scheduler.
Cycle 3 (changed observations): Not executed with live scheduler.

Status: PARTIAL. The controller logic is implemented and tested, but genuine
scheduled-cycle acceptance with discovery→verification→inspection→investigation
→notification was not demonstrated in this checkpoint.

## C. Visual effectiveness

Five real archive images were evaluated against two separately sourced CC0
Simple Icons references (PayPal, eBay). OCR and combined methods identified
3 of 4 known-brand images (75%). pHash and CLIP rejected all 4 at existing
thresholds. The unknown-brand DHL probe was correctly rejected by all methods.

This is a development diagnostic, not independent acceptance. The 80% target
was not met on this 4-image sample. No independently labelled visual
classification population exists.

## D. Detection acceptance

Frozen configuration: `fusion_with_url_fallback:0.575`, model bundle
SHA256 `70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da`.

| Population | n | Precision | Recall | FPR |
|---|---:|---:|---:|---:|
| Calibration | 1,259 | 94.51% | 91.07% | 4.89% |
| Exposed development | 970 | 91.43% | 90.03% | 5.70% |

The 5.70% development FPR exceeds the 5% gate. Empirical acceptance: FAIL.
Both reserved populations (10,995 PhreshPhish, 1,121 CGO3) remain sealed.
No final-test predictions were made.

## E. Safety and delivery

Browser isolation: Docker network-none, uid1001, no-new-privileges, seccomp
profile, Chromium sandbox, JavaScript disabled. Script-triggered POST bypass
was observed and documented; JavaScript remains disabled.

Hosted-proxy incident: Reviewed from local evidence only. Hosted receipt and
shared-database effects remain UNKNOWN. No hosted service contacted.

Retention: Tenant artifacts expire after 1 day (max 30 days), with physical
deletion on read and periodic purge. Transient capture directories deleted on exit.

Tests: Frontend 156/156 pass, lint + build pass. Backend 29/30 selected
FINAL tests pass (1 pre-existing login failure). Evaluation 219/219 pass.
Transport 12/12 pass. Controller 2/2 pass. Evidence 6/6 pass.

Exact final SHA: pending commit. CI: pending push.

Explicit confirmations:
- PUBLIC REFERENCE ACQUISITION: 4/5 succeeded
- DISCOVERED-DOMAIN ACQUISITION: 0/4 succeeded
- ACTUAL TARGET SCREENSHOTS: 1 (controlled fixture)
- CAPTURED HTML ANALYZED: 5 (1 fixture + 4 public references)
- AUTOMATIC MONITORING IMPLEMENTED: PARTIAL
- SCHEDULED CYCLES EXECUTED: 0
- DUPLICATE INVESTIGATIONS PREVENTED: not demonstrated live
- NOTIFICATION IDEMPOTENCY VERIFIED: not demonstrated live
- VISUAL EFFECTIVENESS: 75% top-1 on 4-image diagnostic
- CLASSIFIER CONFIGURATION FROZEN: YES
- EMPIRICAL ACCEPTANCE: FAIL
- FINAL TEST ACCESS: NO
- FINAL TEST PREDICTIONS: 0
- HOSTED-PROXY HISTORICAL OUTCOME: UNKNOWN
- SHARED NEON ACCESS DURING THIS CHECKPOINT: NO
- PRODUCTION SCORING CHANGED: NO
- PRODUCTION MONITORING ACTIVATED: NO
- ONGOING LIVE COLLECTION LEFT RUNNING: NO
- EXTERNAL AI INFERENCE: 0
- FINANCIAL EXPENDITURE: $0
- GITHUB PUSH: pending
- EXACT-SHA CI: pending
- DEPLOYMENT: NO
