# PEEP Progress Register

## PEEP-06 complete platform acceptance and demonstration readiness — 2026-12-08

PEEP-06 performed complete product acceptance on a disposable PostgreSQL 16
instance with restricted roles, migration head `0023_demo_pool_function_owner`,
the real FastAPI backend, real Vite/React frontend and headless Chromium. The
controlled provider fixture was used throughout; **no live inference was made**
and provider spend remained **$0.00**.

The real P1 integration defect was that the scan workspace could open, edit and
export an existing AI report but had **no control to create one**. PEEP-06 added
“Generate AI report” to the saved-report card (tenant + CSRF authenticated),
with loading/error states and automatic reload of the persisted report. Browser
report creation now returns 200, the report is rendered, and both executive and
detailed PDFs download with `%PDF` magic. The report-persistence RLS refresh fix
was revalidated under the restricted application role.

Validation: 17/17 mandatory controlled browser scenarios PASS; DIE-13
26 PASS / 0 FAIL / 2 UNAVAILABLE; DIE-14 20 PASS / 0 FAIL / 1 UNAVAILABLE with
12/12 workflow steps PASS; DIE-08 scan browser suite PASS. Full backend suite:
**3,064 collected, 3,043 passed, 21 skipped, 0 failed, 0 errors, 20 subtests**.
Frontend: **156 tests, 154 passed, 2 skipped, 0 failed**; lint/typecheck and
production build PASS. The 21 backend skips are optional-dependency, historical
revision, or explicit live/scale opt-ins; the 2 frontend skips are dev-proxy
tests that require running servers. No previously passing assertion was disabled.

Decisions: Engineering **PASS WITH LIMITATIONS**; capstone demonstration
**READY WITH LIMITATIONS**; human operational effectiveness **PENDING HUMAN
PARTICIPATION**; commercial readiness **NOT ESTABLISHED**. Post-hardening live AI
compatibility is **PENDING** because no owner approval was given for the bounded
four-attempt smoke. Open P0: 0; open P1: 0.

Evidence: [acceptance report](reports/PEEP_06_COMPLETE_PLATFORM_ACCEPTANCE_REPORT.md),
[capability matrix](reports/PEEP_06_PRODUCT_CAPABILITY_MATRIX.md),
[defect register](reports/PEEP_06_DEFECT_REGISTER.md),
[performance/reliability report](reports/PEEP_06_PERFORMANCE_RELIABILITY_REPORT.md),
[demonstration runbook](reports/PEEP_06_DEMONSTRATION_RUNBOOK.md),
E2E/provider/regression/performance manifests, screenshot and both PDFs under
`artifacts/peep06_*`.

## Roadmap closure reconciliation — 2026-12-08

Documentation-only reconciliation at `1a6d65f9`. Decision: **ENGINEERING ROADMAP
COMPLETE WITH LIMITATIONS**; no Category A engineering blocker. The CP10–CP14
triage/report/alert proposals are superseded by DIE-14/15/12 (CP13 only
partially), DIE-06 stays deferred by G3-B/C/G4, and DIE-16D/E are operational/
commercial stages. PEEP-01, PEEP-03 and PEEP-04 remain PARTIALLY IMPLEMENTED;
their unmet empirical targets are not retroactively accepted.

**Correction to the PEEP-06 frontend count explanation.** PEEP-06 attributed the
159→156 frontend test variance to runner/subtest accounting. The actual cause is
teammate commit `d1e6c4ba` (merged in `7489c54b`), which deleted
`frontend/tests/peep05a-evidence.test.mjs` (3 tests) and removed it from the
`test` script. Current `npm --prefix frontend test` reproduces 156 (154 pass,
2 skip, 0 fail) — exactly 3 fewer. The three deleted assertions were re-run on
current code and all 3 pass; their functions remain covered by
`frontend/tests/die13-ai.test.mjs`. This is a LOW-severity documentation/coverage
gap (Category F), not a product defect. It should be corrected rather than
repeated.

See [master closure report](../validation/PROTEUS_MASTER_ROADMAP_CLOSURE_REPORT.md),
[stage closure matrix](../validation/PROTEUS_MASTER_STAGE_CLOSURE_MATRIX.md),
[remaining requirements](../validation/PROTEUS_REMAINING_REQUIREMENTS_REGISTER.md)
and [final operational roadmap](../validation/PROTEUS_FINAL_OPERATIONAL_ROADMAP.md).

## PEEP-05-DEMO live AI demonstration update — 2026-12-06

All three PROTEUS AI capabilities (investigation analysis, AI reporting, contextual
AI investigation assistant) now resolve end-to-end through the existing gateway to
Kilo's free anonymous model for two explicitly designated demo organizations only.
Live HTTP 200 responses verified via API and real Firefox UI; executive and detailed
report PDFs exported from persisted AI reports; multi-turn conversation persistence
verified. Demo mode is off by default and leaves existing provider adapters, BYOK
keyring, org settings and quota enforcement intact for non-demo organizations.

Evidence: `reports/PEEP_05_DEMO_LIVE_ACCEPTANCE_REPORT.md`,
`PEEP_05_DEMO_RUNBOOK.md`, `artifacts/peep05_demo_attempt_ledger.json`, six
`artifacts/peep05_demo_*` screenshots/PDFs. Demonstration scope only; no
commercial readiness, production scoring change, or deployment.

## PEEP-05C-PDF-INTEGRITY-FIX implementation update — 2026-12-05

Artifact integrity reconciled: manifest.json and visual-review.json now describe the
exact same 8 PDFs (37 pages). Evidence-reference mapping fixed (deterministic E-label
assignment by sorted evidence_id). Contradictory technical sections resolved (renderer
checks actual category evidence). Rich intelligence coverage completed (Scenario A
demonstrates all 12 supported categories). Kilo replay provenance reconciled (smoke
trace is source of truth). PDF defects corrected (sparse pages, broken table words,
empty Prompt field). Automated artifact consistency check added and passes.

All ten visual rubric categories at 8/10 or above (37 pages, 0 automated QA issues).
Engineering acceptance: PASS. Visual QA acceptance: PASS. Owner visual approval:
PENDING. Commercial release readiness: NOT ESTABLISHED.

Final acceptance evidence is in `reports/PEEP_05C_INTEGRITY_FIX_REPORT.md`;
this update does not authorize PEEP-05D or establish commercial readiness.

## PEEP-04R-F - final bounded optimization complete; no acceptance-ready model

Predeclared protocol bounded the iteration to 6 visual, 6 URL/HTML and 4
multimodal policy configurations. Kaggle/Phish360 identity reconciliation:
7,976 matched trainval rows, 7,971 readable screenshots, 2,772 unopened rows
(2,757 test-only, 14 shared-URL, 1 duplicate) versus 2,771 publisher test
records. Reference gallery is training phishing screenshots, not legitimate
brand assets; legitimate brand labels are absent.

Visual reranking FV1 improved top-3 to 96.08% and unknown rejection to 98.98%
but top-1 remained 66.99%, below the 80% objective. FV1 is retained as an
investigation capability. Shortcut perturbations changed top-1 by at most 0.67
points under resize/JPEG with 87-91% prediction agreement; dimension AUC was
about 0.49.

Six normalized/contextual URL/HTML configurations (G7-G12) still failed the
cross-source objectives: worst-source precision 87.2-88.3%, recall 78.1-79.2%,
FPR 6.7-7.3%. No new URL/HTML model was selected.

Multimodal policy work showed M8 F1 0.9686 but an equally conservative
URL+HTML-only policy (FP1) reached 0.9696 with full coverage; paired intervals
did not exclude zero. M8's gain is threshold/abstention-driven, not visual.
Existing M4 URL+HTML remains the primary research candidate; FV1 visual and M8
are retained as investigation capabilities only. No configuration is
acceptance-ready. Product interface and PostgreSQL cycle passed with real
screenshot/HTML, OCR/CLIP and explicit missing-modality states. Final SHA and
CI are in the delivery message. Stop before PEEP-05.

## PEEP-04R-C-VISUAL - visual evidence measured, no independent visual acceptance

Kaggle Phish360 mirror qualified: 10,748 rows/screenshots, 7,976 trainval rows
joined by URL and label, 7,971 readable images, 5 corrupt, 1 exact duplicate
group, 46 known brands. Two local screenshot directories are byte-equivalent.
Publisher test screenshots were not opened; PWD2016 and CGO3 remain sealed.

Visual brand identification on 917 known-brand held-out images plus 1,474
controls: V0 pHash 6.00% top-1 / 94.30% unknown rejection; V1 OCR 68.81% /
0.00%; V2 CLIP whole 45.80% / 96.40%; V5 OCR+CLIP 67.83% / 85.55%. The 80%
top-1 target was not met. CLIP similarity is whole-screenshot or region
similarity, not logo detection.

Visual phishing classifier and M0-M8 fusion ran on the same 2,391 joined rows.
M4 URL+HTML: precision 93.81%, full recall 99.24%, FPR 4.07%, F1 0.964.
M7 full multimodal: 93.72%, 97.71%, 4.07%, 0.957. M8 modality-aware:
96.34%, 97.49%, 2.31%, 0.969. Visual evidence improved URL-only fusion but
showed no clear incremental gain over URL+HTML (paired CIs include zero).
No cross-dataset visual generalization is claimed.

Experimental interface and one PostgreSQL cycle passed with real OCR and CLIP
on controlled archived evidence. Production scoring unchanged; no new model
promoted. Final SHA and CI are in the delivery message. Stop before PEEP-05.

## PEEP-04R-E - generalization measured; B4 retained, no promotion

Measurements reconciled: 81/488 are legitimate-password-page denominators, not
false positives; B4 exact FPR is 4.9961% (Phish360) and 4.7947% (PhreshPhish).
Development-only experiments used 7,237 Phish360 and 4,607 PhreshPhish records;
the exposed acceptance populations were not used for selection and CGO3 remains
sealed. No configuration met precision >=90%, full recall >=70% and FPR <=5% on
both sources.

B4 is strong on PhreshPhish (96.86/87.01/1.81) but fails Phish360
(61.66/79.45/26.60); the Phish360 model is the mirror image. Source-balanced
combined training repairs Phish360 (98.27/89.72/0.85) but leaves PhreshPhish at
87.16/72.88/6.86. Length capping (500-4000 chars) leaves PhreshPhish FPR at
6.1-7.6%; missing-HTML fallback is not improved. Unchanged B4 is retained for
continuity, not declared robust; fresh independent acceptance is mandatory.

A 2,200-record PWD2016 cohort (800 phishing / 1,400 legitimate) is qualified and
sealed outside Git; 0 acceptance predictions were executed. Visual acceptance
remains deferred. Production scoring is unchanged. Final SHA and exact-SHA CI are
in the delivery message. Stop before PEEP-05.

## PEEP-04R-D - selected URL+HTML model FAILS independent acceptance

Protocol predeclared before opening either population (SHA-256
`fa16199069d7c2401c34d3af46fa2e6325f27ab6dc7da36a498fa2941eb713f5`).
Frozen artifacts and threshold verified; no retraining or post-acceptance
selection. CGO3 acceptance remains sealed. Visual remains deferred.

Phish360 publisher test, domain-qualified primary (2,237; 956 phish / 1,281
legit): selected D1+D2 precision 89.70%, full recall 97.49%, FPR 8.35%, F1
0.9343, coverage 100%. **FAIL** (precision and FPR objectives miss).

PhreshPhish final, domain-qualified primary (6,889; 3,260 / 3,629): selected
precision 75.33%, full recall 64.36%, FPR 18.93%, F1 0.6941, coverage 100%.
**FAIL** (all three objectives miss). The selected fusion’s ROC-AUC 0.8042 is
below the HTML-length-only shortcut AUC 0.8275.

The previous PEEP-04 detector (B4 fixed 0.575) met the numerical criteria on both
filtered populations (Phish360 test P 92.02%/R 77.20%/FPR 5.00%; Phresh final
P 93.47%/R 76.44%/FPR 4.79%), but it was not the predeclared primary. No
post-hoc winner selection, promotion or retuning is made. A new untouched cohort
is required for optimized models.

URL+HTML EMPIRICAL ACCEPTANCE: FAIL. VISUAL: DEFERRED. FULL MULTIMODAL:
NOT ESTABLISHED. PEEP-04 OVERALL: FAIL. Product interface and one PostgreSQL
monitoring cycle PASS with the frozen model. Final SHA and exact-SHA CI are in
the delivery message. Stop before PEEP-05.

## PEEP-04R-B/C — URL/HTML remediation delivered; visual branch blocked

Phish360 trainval qualified through the official Parquet repair: 7,977 records
(3,060 phishing / 4,917 legitimate), 7,966 usable HTML, 0 screenshots. The
publisher zip is AES-encrypted and the extracted tree is empty; no password was
available. Trainval was isolated using only opaque folder prefixes from the zip
central directory. The publisher test partition was not read, extracted,
predicted or used for features.

Group-aware 60/20/10/10 partitions: 4,787 / 1,594 / 798 / 798 with zero
cross-partition group/domain overlap and zero overlap with the available 5,730-row
PhreshPhish development manifest. Selected URL+HTML fusion on the single internal
holdout: precision 94.72%, full-population recall 99.67%, FPR 3.46%, F1 0.971,
coverage 100%; all three objectives met. The frozen 0.575 detector transferred
poorly (precision 66.93%, recall 83.33%, FPR 25.61%, F1 0.742). False positives:
6 legitimate login/password pages, 1 payment page, 10 other legitimate pages;
one phishing false negative. HTML-length-only AUC 0.795 and password-form AUC
0.749 are documented shortcut floors, so the internal result is not independent
acceptance.

Visual/OCR/CLIP and joined visual fusion are NOT_COMPUTABLE because the encrypted
image archive yielded zero screenshots. The qualified visual population is 0;
no visual metric was fabricated. Model artifacts remain external; manifests and
checksums are committed. Final SHA and exact-SHA Backend/Frontend/Evaluation CI
are recorded in the delivery message. Stop before PEEP-04R-D and PEEP-05.

## PEEP-04-CLOSURE — engineering delivery PARTIAL; empirical acceptance FAIL

Public reference acquisition: 4/5 succeeded. HCD5 candidates: 0/4. Controlled
fixture: 1 screenshot captured. Automatic monitoring: PARTIAL (not scheduled).
Visual diagnostic: 75% top-1 on 4 known-brand images. Classifier frozen at
fusion_with_url_fallback:0.575. Empirical acceptance remains FAIL. Both reserved
populations remain sealed. See reports/PEEP_04_CLOSURE_REPORT.md. Stop before PEEP-05.

Calibration-selected threshold0.575 preserves the frozen numeric models.
Development-exposed n970: precision91.43%, recall90.03%, FPR5.70%; the5% FPR
gate fails. Five real archive images support only a small diagnostic:
OCR/combined3/4 known-brand recognition, not independent visual acceptance.
The isolated controlled capture-to-inference-to-tenant-screenshot UI works in
Firefox. Four existing HCD5 targets were attempted; no public page was captured.
Run-triggered selection is implemented; scheduled automatic integration and
strict end-to-end resource accounting remain incomplete. Sealed acceptance
remains unopened. See `reports/PEEP_04_FINAL_REPORT.md` and
`PEEP_04_FINAL_REPRODUCTION.md`. Stop before PEEP-05.

## PEEP-04 — internal implementation delivered; acceptance entry FAIL

URL/HTML learning, group-safe fusion, calibrated experimental inference and local
visual engineering controls are implemented. Paired validation D4 precision
87.02%, recall 94.74%, FPR 8.99%; all-eligible recall 87.47%.
No qualified joined visual classification cohort. Reserved 10,995 PhreshPhish
and 1,121 CGO3 records remain sealed. Backend, Frontend and Evaluation CI passed
on implementation SHA `9d2421f2f3aa4503abaf7aee1c3fd42c623321d2`.
See `reports/PEEP_04_DETECTION_OPTIMIZATION_REPORT.md` and the `peep04_*` manifests.
PEEP-03 measurements are superseded where identified by the correction ledger;
its historical evidence remains preserved. G3-B/G3-C/G4 remain unpassed.

## PEEP-05A — evidence-grounded AI investigation (engineering complete; real AI effectiveness unmeasured)

Implemented and fixture-verified on baseline `dcf6e8082a` / final SHA `381ec6c9`:
- `core/ai_investigation.py`: tenant-authorized evidence package, prompt contract, deterministic validation and repair, freshness checks, frontend view mapping.
- `experiments/peep05a/benchmark.py`: 48 cases (30 development / 18 heldout / 14 categories); 48/48 pass, 0 failures.
- `tests/test_peep05a_ai_investigation.py`: 10 tests pass; `frontend/tests/peep05a-evidence.test.mjs`: 3 tests pass.
- Manifests: peep05a_existing_ai_audit.json, peep05a_evaluation_protocol.json, peep05a_engineering_results.json, peep05a_live_evaluation_proposal.json.
- Reports: PEEP_04_DEFERRED_RESEARCH_CLOSURE.md, PEEP_05A_AI_INVESTIGATION_REPORT.md.
- Real AI effectiveness NOT measured; live evaluation awaits owner authorization. live_ai_requests=0; financial expenditure $0; no shared Neon; no sealed datasets; no production scoring change; no deployment.

## PEEP-05A-R — AI gateway integration and live evaluation readiness (engineering complete; fixture-controlled)

Implemented and verified on baseline `381ec6c9` / final SHA `74fbed34`:
- `core/ai_investigation.py`: `run_analysis_via_gateway()` (org authorization, quota, controlled provider, raw-vs-validated separation, repair, re-validation), `ControlledProvider`, `GatewayDeniedError`, `RawValidatedMetrics`, `GatewayAnalysisResult`.
- `app.py`: `/api/ai/operations` investigation_summary routes through `_ai_investigation_summary` → `run_analysis_via_gateway` → gateway → controlled provider → validation → persistence → frontend result; AI disabled for organizations without authorized config.
- `persistence/ai_usage.py`: `read_organization_usage()` replaces the `{"status": "UNAVAILABLE"}` settings stub with real ledger data.
- `core/org_ai/routes.py`: settings readback now returns real usage.
- `tests/test_peep05a_r_integration.py`: 9 passed; DB usage readback test passes against verified disposable PostgreSQL.
- Raw/validated separation verified: seeded raw failures detected and removed; 0 unsupported claims survive validation; 0 cross-tenant disclosures.
- Real AI effectiveness NOT measured; live AI requests 0; live evaluation awaits owner authorization.

## PEEP-05A-FINAL — runtime verification and AI provider qualification (engineering acceptance PASS)

Completed on baseline `74fbed34`:
- PostgreSQL connectivity resolved: disposable PostgreSQL 16 container on 127.0.0.1:55440; db_safety.py mode=B; roles, migrations (through 0018), disposable marker all verified.
- Real API/gateway/database execution verified through `/api/ai/operations` investigation_summary path against the disposable database.
- Analysis persistence, citation navigation (observation_id → authorized evidence), and stale-analysis detection (check_freshness) verified.
- Usage-ledger readback verified against real DB (daily/monthly counts, limits, remaining, operation breakdown, measured vs estimated tokens).
- Negative security cases verified: unauthorized org (403), AI-disabled org, exhausted quota (0 calls), rate limit, malformed response, fabricated refs, unsupported confirmed-threat claims, provider timeout/failure, injection withholding, cross-tenant citation rejection.
- Provider qualification: `gemini-4-hydrogen` and `gemini-3.1-flash-lite` verified current/non-deprecated on Free tier ($0 input/output) against official Google docs; allow-list consistent; no corrections required.
- Final live evaluation proposal prepared (63 max requests, 8192/1024 token ceilings, $0 targeted).
- Regression suites pass locally (see PEEP_05A_FINAL_ACCEPTANCE_REPORT.md).
- Exact-SHA hosted CI (Backend/Frontend/Evaluation on `74fbed34`) unverified locally due to prior asyncpg/Windows connectivity; now resolved — confirm on GitHub Actions.
- Reports: PEEP_05A_FINAL_ACCEPTANCE_REPORT.md.
- Manifests: peep05a_final_runtime_acceptance.json, peep05a_final_provider_qualification.json, updated peep05a_live_evaluation_proposal.json.
- Real AI effectiveness NOT measured; live AI requests 0; live evaluation awaits owner authorization.
- PEEP-05B NOT started; awaiting owner authorization for live AI evaluation.

See `reports/PEEP_05A_FINAL_ACCEPTANCE_REPORT.md`. Stop after PEEP-05A-FINAL; return the live AI evaluation proposal for owner authorization.

## PEEP-05B - real AI effectiveness evaluation (engineering acceptance PASS; live inference COMPLETED)

Completed on baseline `7ec6a25c` (PEEP-05B-RESUME):
- Gate A regression: 104 local tests passed (0 failed); hosted CI unverified locally (GitHub Actions API inaccessible)
- Gate B persistence acceptance: 4 tests passed through real API/gateway/PostgreSQL path using controlled provider transport
- Analysis persistence, citation navigation, stale-analysis detection, usage-ledger readback all verified
- Negative security cases verified: unauthorized org (403), AI-disabled org, exhausted quota (0 calls), rate limit, malformed response, fabricated refs, unsupported confirmed-threat claims, provider timeout/failure, injection withholding, cross-tenant citation rejection
- Provider qualification: `gemini-4-hydrogen` and `gemini-3.1-flash-lite` verified current/non-deprecated on Free tier ($0) against official Google docs; allow-list consistent
- Live AI inference EXECUTED: 89 Gemini requests (54 development + 35 held-out), $0 expenditure, free-tier eligibility verified
- Stage A development evaluation (30 cases): COMPLETED - 30/30 cases valid (100%), 60 raw failures detected and removed
- Stage B held-out evaluation (18 cases): COMPLETED - 18/18 cases valid (100%), 36 raw failures detected and removed
- Combined: 48/48 cases valid (100%), 96 raw failures detected and removed, 0 surviving
- Configuration freeze: COMPLETED - model=gemini-4-hydrogen, prompt=v1, validation policy frozen
- Reports: PEEP_05B_RESUME_REAL_AI_EFFECTIVENESS_REPORT.md
- Manifests: peep05b_resume_runtime_acceptance.json, peep05b_resume_provider_qualification.json, peep05b_resume_development_results.json, peep05b_resume_heldout_results.json, peep05b_resume_configuration_freeze.json
- Real AI effectiveness PROVISIONAL - 100% validated validity, uncertainty handling 58.3%, citation completeness needs improvement
- Human review NOT performed
- Live AI requests=89; financial expenditure $0; no shared Neon; no deployment

See `reports/PEEP_05B_RESUME_REAL_AI_EFFECTIVENESS_REPORT.md`. Stop after PEEP-05B; return the live evaluation proposal for owner authorization.

## PEEP-03 — current authoritative status: IN PROGRESS

Multimodal threat detection and empirical effectiveness evaluation on the baseline
`7452be7bbe174ffe1e169b3bc368bfa841c7b428` (all three CI workflows green).
Audit actual detection implementations, verify benchmark eligibility and leakage,
then execute supported lexical, static-HTML, visual and combined assessments on
eligible existing datasets only. No new acquisitions, live intelligence, external
AI, active inspection, production scoring or shared Neon. The 10,995 sealed
final-test records and 1,121 CGO3 acceptance records are NOT accessed. G3-B/G3-C/G4
unchanged. See `reports/PEEP_03_MULTIMODAL_DETECTION_REPORT.md`.

## PEEP-02 — ENGINEERING CLOSED WITH LIMITATIONS

Engineering delivered through HCD5 at `7452be7b` (five-brand browser acceptance
PASS, exact-SHA CI green). Empirical discovery effectiveness remains PENDING
INDEPENDENT PROSPECTIVE VALIDATION: zero independently corroborated threats and
zero human-reviewed candidates. G3-B/G3-C/G4 unpassed. Historical detail below.

## PEEP-02-HCD5 — current authoritative status: PARTIAL

Verification and enrichment of the retained HCD4 population (no new broad
acquisition). Frozen cohort of 600 observed identities (100 uniform-random
controls + 500 round-robin brand-balanced ranked) drawn from the retention-
eligible 3,648; frozen in `peep02_hcd5_cohort.json` before any network request.
Free-first verification: existing evidence, then bounded public DNS (Quad9
9.9.9.9 over UDP/53 — DoH/443 is egress-blocked here — A/AAAA/CNAME/MX/SPF/DMARC),
then provider WHOIS registration (WhoisJSON first, WhoisFreaks fallback), then
IP/threat enrichment within provider ceilings. Authoritative bulk RDAP is NOT EXECUTED (registry terms forbid
high-volume automated access; owner approved provider-WHOIS replacement). V0–V6
comparison delivered (V6: 124 registration-evidence, 355 fresh DNS, 547 mail,
32 investigation-ready leads, 0 independent threat corroboration, 0 human
decisions); blinded human-review workflow preserved (261 items); product
panels and 5-brand browser acceptance delivered (PASS, 429 enforcement verified,
$0). See [HCD5 report](reports/PEEP_02_HCD5_VERIFICATION_REPORT.md) and the
`peep02_hcd5_*` manifests for measured results. No promotion; G3-B/G3-C/G4
unchanged. Historical checkpoint status below is preserved.

## PEEP-02-HCD4 — current authoritative status: PARTIAL

3,648 observed matched identities, 2,950 new versus the reproducible HCD3
baseline; nine evidence-supported investigation candidates, zero independent
threat corroboration or human decisions. Physical retention deletion and
tombstones implemented; three fresh NRD snapshots acquired. E0–E8 and 111
supplemental blinded items delivered. See [HCD4 report](reports/PEEP_02_HCD4_REPORT.md)
and its acceptance manifest for browser/delivery status. No promotion;
G3-B/G3-C/G4 unchanged. Historical checkpoint status below is preserved.

## PEEP-02-HCD3 — current authoritative status: PARTIAL

HCD2 remains PARTIAL. Provider recovery, 698 matched observed identities, corrected
H6 union, 150 blinded review items and real authenticated discovery/enrichment UI
are implemented. Real Firefox passed 13 checks on an earlier working revision.
Exact HCD2 identity comparison and final-code 5–10-brand browser acceptance remain
open. No promotion; G3-B/G3-C/G4 unchanged. See
[HCD3 closure report](reports/PEEP_02_HCD3_FINAL_CLOSURE_REPORT.md).
Historical sections below retain their original evidence and are superseded
where they describe current credential availability or completion.

## PEEP-02-HCD delivery

Real keyless DNSniffer keyword retrieval executed (27 attempts / 25 successes /
2,422 observations), retained WhoisDS NRD replay (70,000 lines), unified candidate
registry, observation-assisted generation, source-neutral ranking and an executed
single-brand demo. H1 added 278 brand-relevant candidates absent from H0; H7 added
2,304 naming hypotheses. Eight provider keys were absent, so credentialed sources
remain UNAVAILABLE. **No promotion; G3-B/C/G4 unchanged.** See
[implementation report](reports/PEEP_02_HCD_IMPLEMENTATION_REPORT.md).

## CGO3 research delivery

Thirty minimal independent profiles, two licensed static source acquisitions,
full-PSL grouped partitions, guarded allocation, structural learning and measured
B0–B8 experiments are implemented. Dedicated naming Recall@250 is 1/39 (2.56%);
validation is 0/15. No learned structure reaches three-brand support.
**Research objectives unmet; no promotion. G3-B/C/G4 remain unpassed.**
See [CGO3 report](reports/PEEP_02_CGO3_BRAND_INTELLIGENCE_REPORT.md).

## CGO2 internal research update

The historical table below is preserved. Actual CGO2 implementation and the
replacement partition are documented in [the correction/protocol addendum](PEEP_CGO2_CORRECTIONS.md).
Historical validation is non-reproducible; CG6/CG7 were the same implementation.
CGO2 is internal research, not production acceptance; G3-B/C/G4 remain open.

## Checkpoint status

| Checkpoint | Status | Evidence |
|---|---|---|
| PEEP-01 | PARTIALLY IMPLEMENTED (status harmonised 2026-12-08) | 1 dataset acquired (PhreshPhish, 1,000 rows). Evaluation infrastructure: existing evaluation/ components. Detection evaluation: DIE-16C1 (empirical on 1,000 samples). Discovery evaluation: DIE-16B1-FINAL (descriptive, 0 independent labels). External sources blocked. |
| PEEP-02 | COMPLETE — ACCEPTED WITH LIMITATIONS (engineering); empirical effectiveness PENDING | See `PEEP_02_DISCOVERY_EFFECTIVENESS_REPORT.md`; 0 independent corroboration; G3 unchanged |
| PEEP-03 | PARTIALLY IMPLEMENTED (status harmonised 2026-12-08) | `PEEP_03_MULTIMODAL_DETECTION_REPORT.md`; empirical baseline below all PEEP-04 objectives; M5/M6 unavailable; M7/M8 NOT COMPUTABLE; no promotion |
| PEEP-04 | ENGINEERING DELIVERED; EMPIRICAL ACCEPTANCE NOT MET; FURTHER RESEARCH DEFERRED | reports/PEEP_04_DEFERRED_RESEARCH_CLOSURE.md; no acceptance-ready model; stop before PEEP-05 without owner approval |
| PEEP-05A | ENGINEERING COMPLETE (fixture-controlled); real AI evaluation awaiting owner authorization | reports/PEEP_05A_AI_INVESTIGATION_REPORT.md; manifest peep05a_live_evaluation_proposal.json; live_ai_requests=0 |
| PEEP-05A-R | ENGINEERING COMPLETE (fixture-controlled); gateway integration, raw-validated separation, usage readback done; live evaluation awaiting owner authorization | reports/PEEP_05A_R_INTEGRATION_REPORT.md; manifest peep05a_live_evaluation_proposal.json; live_ai_requests=0 |
| PEEP-05A-FINAL | ENGINEERING ACCEPTANCE PASS; PostgreSQL connectivity resolved; provider qualified; live evaluation proposal ready for owner authorization | reports/PEEP_05A_FINAL_ACCEPTANCE_REPORT.md; manifests peep05a_final_runtime_acceptance.json, peep05a_final_provider_qualification.json, peep05a_live_evaluation_proposal.json; live_ai_requests=0 |
| PEEP-05B | ENGINEERING ACCEPTANCE PASS; live AI effectiveness PROVISIONAL | reports/PEEP_05B_RESUME_REAL_AI_EFFECTIVENESS_REPORT.md; manifests peep05b_resume_runtime_acceptance.json, peep05b_resume_provider_qualification.json, peep05b_resume_development_results.json, peep05b_resume_heldout_results.json; live_ai_requests=89; $0 expenditure |
| PEEP-05C | ENGINEERING ACCEPTANCE PASS; live AI evaluation COMPLETED | reports/PEEP_05C_AI_REPORTING_REPORT.md; manifests peep05c_reporting_acceptance.json, peep05c_provider_qualification.json, peep05c_development_results.json, peep05c_heldout_results.json; live_ai_requests=89; $0 expenditure |
| PEEP-05D | ENGINEERING DELIVERED WITH LIMITATIONS | reports/PEEP_05D_CONTEXTUAL_AI_ASSISTANT_REPORT.md; manifests peep05d_acceptance.json, peep05d_security_results.json, peep05d_acceptance_results.json; frontend typecheck and build pass; all 24 acceptance tests PASS (9 persistence + 15 scenarios) against real PostgreSQL with ControlledProvider; backend regression 828 passed / 1 pre-existing failure; real-browser acceptance not executed; exact-SHA hosted CI pending; live_ai_requests=0; $0 expenditure |
| PEEP-05E | PASS WITH LIMITATIONS | reports/PEEP_05E_AI_SECURITY_PRIVACY_REPORT.md; manifests peep05e_security_validation.json, peep05e_adversarial_results.json; bounded atomic demo quota with shared pool; synthetic-only anonymous inference; shared outbound minimization; prompt-injection boundaries; output-token operation/model bounds; 13/13 controlled adversarial cases PASS; full backend 3053 collected (5 environment-only failures: Windows CRLF hashes and local superuser FORCE-RLS); frontend 159 passed, lint/build PASS; live_ai_requests=0; $0 expenditure; exact-SHA hosted CI PASS on f7a1fd0b |
| PEEP-05F | PASS WITH LIMITATIONS (engineering); PENDING HUMAN PARTICIPATION | reports/PEEP_05F_OPERATIONAL_EFFECTIVENESS_REPORT.md, PEEP_05F_ANALYST_WORKFLOW_EVALUATION.md, PEEP_05F_BUSINESS_VALUE_ASSESSMENT.md; frozen 12-case corpus; 12/12 automated workflow PASS; restricted-role PostgreSQL and FORCE-RLS PASS; migration 0023 cross-tenant demo-pool owner fix; synthetic provenance and bounded demo interaction PASS; real-browser controlled replay PASS; backend 3007 passed / 57 skipped / 0 failed / 0 errors; frontend 157 passed / 2 skipped, lint/build PASS; human package READY, human results PENDING; live_ai_requests=0; $0 expenditure |
| PEEP-06 | COMPLETE — ACCEPTED WITH LIMITATIONS (2026-12-08) | `PEEP_06_COMPLETE_PLATFORM_ACCEPTANCE_REPORT.md`; 17/17 controlled scenarios; 3,043/21 backend; 154/2 frontend; live AI compatibility PENDING; 0 open P0/P1 |

## PEEP-05F operational effectiveness and analyst workflow validation

PEEP-05F closed the actionable PEEP-05E validation gaps and prepared a human
study without adding AI features or live inference. The disposable PostgreSQL
was provisioned with the CI-like restricted roles (no superuser, no BYPASSRLS);
the two previously blocked FORCE-RLS assertions pass. Migration `0022` was
exercised fresh, downgraded and re-upgraded. A real cross-tenant defect was
found in the shared demo-pool counter: `proteus_owner` remains subject to FORCE
RLS, so migration `0023` transfers `count_demo_provider_usage` to a dedicated
NOLOGIN/NOBYPASSRLS role with a free-tier-only policy; a regression test proves
aggregate cross-tenant counting while other-tenant rows stay invisible.

Synthetic provenance is now assigned only by the server-side loader. Client
`source`/`provenance`, mixed/unknown provenance and empty packages fail closed.
A bounded demo interaction policy refuses public domains, URLs, e-mail
addresses, non-documentation IPs, credential-like text and excessive free text
in anonymous questions, notes and prior turns. The report-persistence path was
fixed to refresh inside the transaction-local RLS context, eliminating a
post-hardening 500 for non-superuser application roles.

Windows CRLF hash drift was resolved with repository LF attributes and a
normalised worktree; no frozen digest or benchmark artifact content changed.
The controlled real-browser replay passes. The 12-case corpus is frozen with
12/12 automated workflow validation and 54/54 resolving citations. The complete
human-evaluation package and analysis script are ready; no human participants
were available, so measured productivity and report-preparation improvement
remain PENDING rather than fabricated. See
[the PEEP-05F report](reports/PEEP_05F_OPERATIONAL_EFFECTIVENESS_REPORT.md),
[workflow evaluation](reports/PEEP_05F_ANALYST_WORKFLOW_EVALUATION.md), and
[business value assessment](reports/PEEP_05F_BUSINESS_VALUE_ASSESSMENT.md).

## Outstanding work

- Acquire 3 qualifying datasets (budget: 100,000 records, 3 datasets).
- Construct 20-30 brand profiles, 300 positives, 300 hard negatives.
- Build development/validation/test partitions.
- Implement reusable evaluation CLI extensions.
- Dataset integrity tests and leakage tests.
- Frozen partition manifests.

## DIE-16A engineering baseline

Preserved. 16 capabilities classified. Engineering acceptance: PASS. G3-B/C/G4 NOT PASSED.

## PEEP-05E security, privacy and operational safety

PEEP-05E hardened the existing three AI capabilities without new product
features or live inference. Actual defects corrected: inert demo quota bypass,
direct quota-marker write rejected by the database guard, `free_tier` funding
constraint rejection, RLS under-counting of the shared demo pool, conversation
history placed in the trusted system channel, nested evidence not minimized,
organization-allowlist-only anonymous inference, a global 8192 output ceiling,
and credential-less Kilo access for normal organizations. Backend "429" failures
were reproductions of an unreachable/mis-credentialed disposable database plus
root-level scratch test collection, not production rate limiting.

Controls now enforced: bounded per-organization/per-user/shared demo quotas with
atomic reservation, advisory-lock serialization and durable accounting;
synthetic-only anonymous inference that fails closed on unknown provenance;
recursive outbound minimization before provider dispatch; untrusted data tags
for evidence/history/questions; deterministic evidence-reference and
forbidden-conclusion validation; and operation/model-specific output-token
bounds. No authoritative detection or scoring code changed.

Validation: 13/13 controlled adversarial cases PASS; demo quota exhaustion and
concurrent final-slot competition PASS; tenant-bound package isolation PASS;
frontend 159 tests PASS with lint and production build PASS; full backend suite
3053 collected, with five environment-only failures (Windows CRLF artifact
hashes and two local bootstrap-superuser FORCE-RLS assertions). Exact-SHA hosted
CI is green on `f7a1fd0b`. See
[the PEEP-05E report](reports/PEEP_05E_AI_SECURITY_PRIVACY_REPORT.md) and
[security manifest](manifests/peep05e_security_validation.json),
[adversarial manifest](manifests/peep05e_adversarial_results.json).
