# PEEP-04-FINAL owner report

## A. Decision

**Empirical acceptance FAIL; engineering delivery PARTIAL.** Stop before PEEP-05.
No sealed acceptance run is authorized. The10,995 PhreshPhish and1,121 CGO3
records remain unopened. Frozen URL/HTML numeric models and calibration are
preserved; experimental capture uses the calibration-selected operating point.
Production scoring is not replaced.

## B. Detection refinement

The declared threshold grid and tie-breaking rule selected fusion with URL
fallback at0.575 using calibration only. Scores below0.20 are benign; intermediate
scores abstain. Failed capture abstains. Previously inspected validation is
development-exposed, not independent acceptance.

| Population | n | Precision | Full recall | FPR | Decision coverage |
|---|---:|---:|---:|---:|---:|
| Calibration | 1,259 |94.51%|91.07%|4.89%|92.53%|
| Exposed development |970|91.43%|90.03%|5.70%|93.09%|

The development FPR exceeds5%. Of33 false positives,12 contain password inputs,
11 authentication vocabulary and8 suspicious URL terms; categories overlap.
Third-party authorization and infrastructure causality are not established.
No domain exclusions or subsequent threshold tuning were introduced.
The refinement manifest contains compatible full/paired R0–R4 comparisons,
confusion counts, abstentions, ROC/PR areas and operating curves.
R5 is only the visual diagnostic below; R6 is **NOT COMPUTABLE** without
independently labelled URL+HTML+image joins.

## C. Website inspection

Firefox acceptance displays an actual1280×800 controlled screenshot retrieved
with tenant authorization, HTML/screenshot checksums, form/redirect findings,
OCR/CLIP availability and a separate experimental classification.
The Docker browser runs sandboxed as uid1001 with network-none and JavaScript
disabled. A fixture POST bypass observed before disabling JavaScript is retained
as a safety finding, not erased by the successful rerun.

| Public experiment | Result |
|---|---|
| Retained HCD5 cohort / historically ready |600 /32|
| Selected targets / stored public captures |4 /0|
| Outcomes |redirect blocked, DNS failure, timeout, TLS failure|
| Public browser rendering |0; offline replay path only|

Default-off tenant configuration, authorized run selection, current public DNS,
pinned sockets, scope checks, durable quotas, freshness suppression and evidence
history are implemented. Limitations remain: no scheduled automatic discovery
hook; incomplete failed-transfer accounting; no proven30-second end-to-end
deadline or atomic cross-process storage cap. Offline HTML rendering omits
external assets. These prevent a claim of full inspection completion.

## D. Visual intelligence

Five actual archive images were visually reviewed before inference: four known
brand probes and one out-of-gallery DHL probe. Two reference icons came from
pinned Simple Icons CC0 collection; no probe served as a reference.

| Method | Correct known-brand top1 | Unknown rejection |
|---|---:|---:|
| pHash |0/4|1/1|
| OCR |3/4|1/1|
| CLIP |0/4|1/1|
| Combined |3/4|1/1|

The75% result misses80% and is a convenience diagnostic, not independent
acceptance. Two-class top3 is trivial. Archive image rights remain unqualified;
no raw archive images are redistributed. Brand resemblance is neither phishing
ground truth nor authorization. Whole-image similarity is not logo localization.

## E. Safety and evidence

Spend$0. No deployment, promotion, SMTP/email, vulnerability scan, external AI
inference or broad discovery. New acceptance uses marker-verified disposable
loopback PostgreSQL and verified loopback proxy/listener receipts.
The earlier hosted-proxy incident is reviewed from local evidence only:
hosted receipt and shared-database effects remain **UNKNOWN**.

Checksummed raw evidence, browser captures, dependency reports and failure logs
remain in the external `peep04-final-research` directory. Tenant artifacts have
physical expiry deletion; transient pipeline captures are deleted on exit.
Historical benchmark evidence is preserved separately.

## F. Delivery and next gate

The reproduction runbook documents commands, boundaries and remaining blockers.
Final commit and exact-SHA Backend/Frontend/Evaluation CI must be reported from
GitHub evidence at closeout, not inferred from prior runs. Engineering regression
results are recorded in the delivery manifest. Independent visual eligibility,
leakage/temporal/campaign review and the failed FPR gate must be resolved under a
new approved protocol before any sealed acceptance run.
