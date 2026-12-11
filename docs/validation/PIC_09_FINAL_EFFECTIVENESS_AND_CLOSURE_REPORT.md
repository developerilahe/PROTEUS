# PROTEUS PIC-09 — Independent Effectiveness Evaluation and Final PIC Acceptance

**Branch:** `feature/pic-09-effectiveness-closure` (from PIC-08 `bbf0f709`)
· **Expenditure: $0** · Offline + disposable local PostgreSQL only; no held-out
tuning; no push/deploy/provider activation.

**Reproduce:**

```
python -m evaluation.pic09_final --phase corrections   # §4 schema-valid corrections (18/18)
python -m evaluation.pic09_final --phase heldout       # frozen held-out controlled eval (one-shot, pic09-final-1)
python -m pytest tests/test_pic09_final.py -q
```

## Owner summary — what materially improved across PIC-01–09

PIC-01 proved the budget-8 starvation (2/80 dev evaluated) and lexical-only
elevation (11/26 negatives HIGH). PIC-02 removed existence-as-suspicion
points (11→1). PIC-03 acquired a licensed development population and proved
no brand-mapped benign class exists. PIC-04 fixed provider subject/timestamp
contracts. PIC-05 fixed temporal out-of-order handling and proved durable
history/restart/tenant isolation. PIC-06 fenced synthetic OCR from live
evidence. PIC-07 made correlation 22× faster at 500 records with identical
outputs. PIC-08 fixed AI context ordering (newest evidence was being dropped).
PIC-09 de-confounds PIC-08's analytical tests: four previously-masked
unsupported-claim classes are now deterministically flagged, duplicates are
collapsed in AI packages, and the frozen held-out evaluation reproduces the
historical coverage baselines exactly. **No effectiveness claim is made**:
independent historical/prospective effectiveness remains NOT EVALUABLE for
lack of an eligible independent population — that is the honest final state.

## Verdicts (§17)

| # | Dimension | Verdict |
|---|---|---|
| 1 | Engineering correctness | **PASS** |
| 2 | Controlled assessment correctness | **PASS** (frozen held-out: budget-8 0/40, unlimited 39/40 evaluated, abstention 6/6) |
| 3 | Intelligence evidence integrity | **PASS** |
| 4 | Historical intelligence | **PASS** (controlled replay; operational readiness separate) |
| 5 | Visual intelligence | **PARTIAL** (correctness PASS; no assets/population) |
| 6 | Resource efficiency | **PASS** (22.3× at 500, equivalence verified) |
| 7 | AI intelligence quality | **PARTIAL PASS** (structural/grounding PASS after PIC-09 fixes; live factual quality NOT ESTABLISHED) |
| 8 | Independent historical effectiveness | **NOT EVALUABLE** |
| 9 | Independent prospective effectiveness | **NOT EVALUABLE** |
| 10 | Operational monitoring readiness | **NOT ESTABLISHED** (disabled by design) |
| 11 | Capstone release-candidate readiness | **READY as engineering capstone** (hosted release preserved; no new deploy in PIC series) |
| 12 | Commercial pilot readiness | **NOT READY** — prerequisites in `remaining-blockers.md` (licensing decisions, live contract checks, independent evaluation population, human evaluation) |

Checkpoint classifications: PIC-01 PASS · PIC-02 PASS · PIC-03 PARTIAL PASS ·
PIC-04 PASS (engineering) · PIC-05 PASS (engineering) · PIC-06 PARTIAL PASS ·
PIC-07 PASS · PIC-08 PARTIAL PASS · PIC-09 PARTIAL PASS (closure complete;
effectiveness not evaluable).

## 1. Integrity (§3)

Linear ancestry verified for all eight expected revisions. Each PIC
correction verified present in code (see `checkpoint-integrity.json`).
Historical artifacts preserved; the single regenerated artifact
(DIE-09C benchmark, PIC-05) differs only by `implementation_sha256`.

## 2. PIC-08 corrections (§4) — the substantive PIC-09 work

Owner review was right: PIC-08 scenarios S02/S11/S14/S20 passed largely via
confounding `SCHEMA_EMPTY` failures. Rebuilt schema-valid with matched
controls, **all four bad claims previously passed validation untouched**.
Implemented in `core/ai_validation.py`:
- `EXISTENCE_AS_SUSPICION` — definitive phishing/malicious + existence basis
- `OWNERSHIP_FROM_VISUAL` — proves/confirms ownership + visual/logo basis
- `LEGITIMACY_FROM_AGE_OR_AUTH` — safe/legitimate verdict + age/SPF/DMARC/cert basis
- `UNCITED_DEFINITIVE_CONCLUSION` — definitive claim with zero authorized citations (fallback after specific rules, preserving their codes)

All four bad forms now rejected/qualified; all four neutral controls accepted.
Reference boundaries (§4.2): unknown/unauthorized/wrong-tenant citations
rejected structurally; wrong-type/wrong-subject semantic support remains
explicitly **unverified, not verified** — structural validity ≠ entailment.
Duplicates (§4.3): exact-duplicate records (same id + identical normalized
content) collapsed in `ai_context` builder with dropped-count disclosure;
same-id conflicts preserved (measured in harness).
Ordering edges (§4.4): equal timestamps tie-break by id, priority beats
recency, missing/unparseable timestamps last (PIC-09 fix), historical pairs
both retained, char-budget drops oldest/lowest first with disclosure.
`ai-validation-corrections.json`: **18/18**.

## 3. Frozen held-out evaluation (§7/§8)

Frozen at `pic09-final-1` (manifest + hashes in
`frozen-evaluation-manifest.json`; one harness slicing correction noted —
per-partition metrics — with evaluation code untouched and no tuning).
Results (`final-controlled-results.json`):

| Partition/mode | Evaluated | Historical |
|---|---|---|
| Full unlimited | 117/120 | 117/120 ✓ |
| Full budget-8 | 2/120 | 2/120 ✓ |
| Held-out unlimited | 39/40 (1 not-generated) | — |
| Held-out budget-8 | **0/40** (39 deferred) | 0/40 ✓ |
| Development unlimited | 78/80 | 78/80 ✓ |
| Development budget-8 | 2/80 | 2/80 ✓ |

Held-out unlimited elevated negatives **0/9** (was 4/9 pre-PIC-02 by
subtraction from frozen DEMO-03C), positives elevated 17/24, abstentions
6/6 correct. Candidate inclusion ≠ phishing verdict throughout.

## 4. Resource & historical regression (§9/§10)

Resource equivalence vs brute-force pre-PIC-07 semantics on 120-domain
batch: canonical outputs identical, 0 independence mismatches
(`resource-regression-results.json`). Historical replay: 12/12 scenarios,
DIE-16A eight assertions covered by green suites, durable retrieval after
restart + tenant isolation re-verified on disposable PG.

## 5. AI/report validation (§11)

Generated executive + detailed PDFs through the supported
`threat_report` workflow (`pic09-report-executive.pdf`,
`pic09-report-detailed.pdf`) plus a formats-export PDF; extracted text
inspected: correct subject, synthetic disclosure present, classification
UNDETERMINED (no malicious claim), E-references resolve, calibration
NOT_DEMONSTRATED. No renderer change was needed.

## 6. Rate-limit investigation (§13)

`test_ai_rate_limit.py` failures (also at clean HEAD): **stale test
doubles** — missing `start_attempt`/`finalize`, and `tenant.db=None` made
production correctly skip limiting/headers. Fixed the double (sentinel
db object); production rate-limit behavior unchanged. Distinct from the
PIC-05 `test_persistence` 429s, which were shared disposable-DB
`rate_limit_counters` state.

## 7. Final regression (§13)

Disjoint batches: backend PIC/AI batch **227 passed** · `tests/evaluation`
**219 passed** · frontend **218 pass / 2 skipped / 0 fail** · `tsc --noEmit`
clean · production build green (pre-existing chunk-size warning). Known
pre-existing: `test_frontend_dossier` retired `static/app.js` contract (4 tests).

## 8. Files changed

Production: `core/ai_validation.py` (4 rules + uncited check),
`core/ai_context.py` (dedup + invalid-timestamp ordering).
Tests: `test_pic09_final.py` (new), `test_ai_rate_limit.py` (double).
Harness/docs: `evaluation/pic09_final.py`, this report, `docs/validation/pic-09/*`
(13 artifacts incl. 3 PDFs, capability matrix, blockers, change ledger, roadmap).

**Total expenditure: $0.** Final PIC checkpoint stops here for owner review —
no PIC-10 created, nothing pushed/deployed/activated.
