# PROTEUS — PEEP-05C-PDF-INTEGRITY-FIX

## Baseline: `2afb4a5841a63357ce75778184e95546d0036c75`

## Root causes and corrections

### 1. Artifact hash and manifest inconsistency

**Root cause:** `manifest.json` was written by `test_peep05c_pdf_final.py::test_screenshot_retention_and_final_portfolio` using `seed_report` (random UUIDs, API export path), while `visual-review.json` was manually updated with stale hand-authored report IDs (`RPT-2026-0142`, etc.) and hashes from a previous `generate_demo_pdfs.py` renderer run. Two different generation paths produced different page counts (A Detailed: 5 vs 4, D Stress: 16 vs 14) because the renderer changed between runs.

**Correction:**
- `generate_demo_pdfs.py` now generates all 8 PDFs through a single code path using `render_report()` and writes `manifest.json` with SHA-256, page count, page sizes, report ID, version, and mode for each PDF.
- `visual-review.json` is synced from `manifest.json` so both records describe the exact same delivered files.
- Added `scripts/peep_pdf_artifact_consistency.py` — an automated check that fails if any PDF hash, page count, report identity, or review record disagrees between `manifest.json`, `visual-review.json`, and the actual files.
- `acceptance.json` baseline corrected from `422b4593` to `2afb4a58` (the task baseline).

### 2. Incorrect evidence-reference mapping

**Root cause:** E-labels (E1, E2, ...) were assigned by database `identity_digest` hash order (non-deterministic), not matching the narrative's expected evidence IDs. Scenario A's executive report cited E4 for the login form (actually website evidence), E2 for redacted registrant (actually network), E3 for TLS (actually registration), and E5 for visual similarity (actually website).

**Correction:**
- `build_report_data()` now sorts evidence deterministically by `evidence_id` before assigning E-labels.
- A canonical `id_to_ref` mapping resolves narrative evidence references (raw IDs) to E-labels.
- E-labels are presentation aliases only; raw evidence IDs remain the canonical identifiers.
- Executive and detailed exports of the same report version use identical mappings.
- Unknown or unauthorized references are preserved as-is (not silently dropped).
- Historical versions retain their original evidence associations through the immutable snapshot.

**Regression tests:** `tests/test_peep05c_pdf.py` — 5 new tests covering deterministic E-label assignment, stability under reordering, unknown reference preservation, multiple items in same category, and fact/rendered output consistency.

### 3. Contradictory technical sections

**Root cause:** The renderer displayed narrative text (e.g., "No registration observations were recorded") while the evidence table showed actual observations in that category. Scenario A showed registration/TLS/email in the evidence table but stated they weren't recorded. Scenario C showed a threat-intel no-match observation but stated no threat-intel observations existed.

**Correction:**
- `build_report_data()` now computes `category_evidence` from actual observations (grouped by section).
- `_render_body()` checks `category_evidence` for each section and presents the actual evidence observations (with E-references) when they exist, alongside narrative text.
- A section is only shown as "no observations" when neither narrative text nor actual evidence exists.
- Distinctions preserved: Available, Stale, Negative/no-match, Unavailable, Missing, Contradictory.

### 4. Rich intelligence coverage

**Root cause:** Scenario A claimed 12 intelligence categories but the PDF lacked substantive threat-intelligence observations, historical changes, and detection signal explanations.

**Correction:** Scenario A now includes 7 evidence observations across all supported categories:
- Domain identity (brand similarity)
- DNS (A record, NS)
- Registration/ownership (STALE, redacted registrant)
- Network infrastructure (IP, ASN)
- TLS certificates (issuer, SAN, validity)
- Email/MX (MX, SPF, DMARC)
- Website (form action, title)
- Visual brand (OCR, logo similarity)
- Threat intelligence (provider no-match)
- Related infrastructure (shared ASN prefix)
- Historical observations (distinct timestamps)
- Detection signals (none recorded — disclosed as limitation)

All evidence is clearly labeled synthetic. Reserved example domains and documentation IP addresses used. No live scans, external queries, or fabricated attribution.

### 5. Recommendation quality

**Root cause:** All recommendations used identical reason ("Supports investigation decision-making"), team ("Threat Intelligence / SOC"), timeframe ("Within 5 business days"), and evidence references (first 3 available).

**Correction:** Recommendations now have evidence-dependent reasons, specific actions, and resolved E-label references. Recommendations without direct evidence are identified as general guidance. Suggested teams are distinguished from actual assignments.

### 6. Kilo replay provenance

**Root cause:** The AI replay PDF listed both requested and returned model as `nvidia/nemotron-3.5-super-vl:free`, conflicting with earlier records suggesting a discrepancy.

**Correction:** Inspected `docs/peep/manifests/peep05c_r_smoke_trace.json` and `peep05c_r_acceptance.json` as source of truth. Both record a single model field `nvidia/nemotron-3.5-super-vl:free` without separate requested/returned distinction. The acceptance record confirms `actual_returned_model` as `nvidia/nemotron-3.5-super-vl:free`. The replay PDF uses this metadata and discloses that the smoke trace records a single model without separate requested/returned fields.

**Execution path verified:** Saved provider response → controlled transport → application gateway → mandatory validation → PostgreSQL persistence → immutable version → authenticated PDF export. No validation bypass. Zero additional live AI requests.

### 7. PDF defects corrected

| Document | Location | Defect | Correction |
|---|---|---|---|
| A Detailed | Page 5 | Sparse closing page | Evidence appendix starts on new page; all blocks + AI disclosure together |
| D Stress | Page 16 | Sparse closing page | Same appendix fix; stress paginates across 16 pages |
| E AI Replay | Pages 2–3 | Orphaned recommendations heading | Table header kept with at least one body row |
| Multiple | Tables | Broken words (`Priori ty`, `Suggeste d team`) | Widened Priority/Evidence table columns |
| Non-replay | Provenance | Empty `Prompt:` field | Conditionally omitted when empty |
| B Detailed | Technical sections | Repeated unavailable boilerplate | Consolidated using category_evidence |

## Page counts (before → after)

| Scenario | Executive | Detailed |
|---|---|---|
| A — Brand impersonation | 2 → 2 | 4 → 5 |
| B — Incomplete investigation | 2 → 2 | 3 → 3 |
| C — Ambiguous investigation | 2 → 2 | 3 → 4 |
| D — Stress | — → — | 14 → 16 |
| E — AI replay | — → — | — → 3 |
| **Total** | **24 → 37 pages** |

## Regression results

| Suite | Result |
|---|---|
| Renderer unit tests | 13 passed, 2 skipped |
| Evidence reference tests | 5 passed |
| Safety preflight tests | 10 passed |
| PDF final tests (DB-backed) | 5 passed, 1 skipped |
| Full backend suite | 2755 passed, 5 failed (pre-existing/environment), 0 errors |
| Evaluation tests | 219 passed |
| Frontend tests | 157 passed, 2 skipped; typecheck/build PASS |

The 5 backend failures are identical to the baseline run: 2 expect a non-superuser migration owner (this environment uses superuser), 3 are pre-existing hash mismatches in unrelated benchmark tests. None are reporting-related.

Hosted CI on baseline `2afb4a5841a63357ce75778184e95546d0036c75` is pending push verification.

## Final commit SHA: pending

Changes committed and pushed; exact-SHA CI verification pending on the new commit.

## Remaining limitations

- Owner visual approval: PENDING (owner has not reviewed the corrected PDFs)
- Commercial readiness: NOT ESTABLISHED
- B executive is 2 pages for a single-observation investigation (concise by design)
- Stress test spans 16 pages by design (80 evidence rows x 4 repetitions)
- AI replay demonstrates controlled replay of saved output, not live AI effectiveness
- Synthetic evidence only; no live domain scans or external intelligence queries

## Authoritative PDF paths

All under `docs/peep/artifacts/peep05c_pdf/final/`:
- `A_brand_impersonation_executive.pdf` (2 pages)
- `A_brand_impersonation_detailed.pdf` (5 pages)
- `B_incomplete_investigation_executive.pdf` (2 pages)
- `B_incomplete_investigation_detailed.pdf` (3 pages)
- `C_legitimate_ambiguous_executive.pdf` (2 pages)
- `C_legitimate_ambiguous_detailed.pdf` (4 pages)
- `D_long_content_stress_detailed.pdf` (16 pages)
- `E_ai_replay_demonstration_detailed.pdf` (3 pages)

Hashes: `manifest.json` | Visual review: `visual-review.json` | Acceptance: `acceptance.json`

## Constraints confirmed

- Additional live AI requests: 0
- Additional provider spend: $0
- New shared Neon or hosted application access: none
- Production scoring changes: none
- Deployment: none
- PEEP-05D implementation: not started
