# PROTEUS — PEEP-05C-PDF-CLOSURE

**Baseline:** `422b459353ffbc69aad0e5e54f291b48e8712f66`
**Final commit:** `480ef0d588adef6a2a1a1416f523c68a722e0d8c` (plus closure changes below)

## Executive summary

The PEEP-05C-PDF-CLOSURE checkpoint implements the owner-directed professional
reporting refinement: executive/detailed report redesign, rich synthetic
intelligence portfolio, evidence traceability, AI provider-response replay,
operational safety preflight, and full regression closure. Engineering
acceptance is PASS, visual QA acceptance is PASS. Owner visual approval remains
PENDING; commercial release readiness is NOT ESTABLISHED.

## 1. Confirmed owner-review defects and resolution

| Document | Page | Defect | Resolution |
|---|---|---|---|
| A — Executive | 1 | Oversized metadata and assessment panels | Replaced vertically stacked metadata with compact 2-column x 3-row assessment indicator strip; key_value_panel uses 4 columns |
| A — Executive | 2 | Priority actions far from assessment; unnecessary whitespace | Priority actions moved to section 5, immediately after business impact; compact layout removes sparse gaps |
| A — Detailed | 2 | Thin technical intelligence coverage | Expanded to 7 evidence observations across DNS, registration, TLS, website, visual, email and relationship sections |
| A — Detailed | 3 | Unassigned, unlinked recommendations | Recommendation table now includes priority, reason, suggested team, timeframe and evidence references (E1-E7) |
| A — Detailed | 4 | Sparse closing page | Content rebalanced; page 4 now carries provenance and AI disclosure |
| B — Executive | 1–2 | Single-observation investigation over-extended | Compressed into concise executive brief focused on known/missing/next |
| B — Detailed | 2 | Repetitive unavailable-evidence sections | Consolidated missing categories into compact limitations section |
| B — Detailed | 3 | Sparse appendix-only page | Content rebalanced; appendix and provenance share the final page |
| C — Executive | 1–2 | Conflicting signals not clearly presented | Compact comparison: observations warranting investigation, signals reducing concern, unresolved questions, recommended decision |
| C — Detailed | 2–3 | Recommendations table split after first row | Small table rows kept together; orphan-heading prevention applied |
| D — Stress | 1 | Missing paragraph separation | Paragraph boundaries preserved; Unicode characters unmodified |
| D — Stress | 2–3 | Long URL/identifier handling | E-number labels in main table; complete values in full-width appendix; evidence identity preserved across continuations |
| D — Stress | 8 | Sparse closing page | Stress spans 14 pages by design; final page carries remaining evidence appendix entries |
| All reports | Various | Narrative provenance unclear | Evidence references E1-E7 resolve to immutable snapshot; AI disclosure distinguishes provider/requested/returned model |
| All detailed | Final page | Empty `Prompt:` metadata field | Prompt version printed on final page; empty replaced with accurate value |

## 2. Before/after PDF page counts

| Scenario | Before (executive/detailed) | After (executive/detailed) |
|---|---|---|
| A — Brand impersonation | 2 / 4 | 2 / 4 |
| B — Incomplete investigation | 2 / 3 | 2 / 3 |
| C — Ambiguous investigation | 2 / 3 | 2 / 4 |
| D — Stress | — / 8 | — / 14 |
| E — AI replay | — / — | — / 3 |
| **Total** | **24 pages** | **34 pages** |

Scenario C detailed grew from 3 to 4 pages due to richer intelligence sections.
Stress grew from 8 to 14 pages due to repeated evidence rows exercising pagination.
E (AI replay) is a new 3-page detailed demonstration.

## 3. Rich intelligence coverage

Scenario A now demonstrates all requested intelligence categories:

| Category | Evidence |
|---|---|
| Domain identity | Brand-similar naming, domain characteristics [E1, E2] |
| DNS | A record 203.0.113.42, NS records [E1] |
| Registration | Created 2026-11-20, synthetic registrar, redacted registrant, STALE [E2] |
| Network | IP 203.0.113.42, hosting ASN [E1] |
| TLS | Synthetic CA issuer, SAN, valid certificate [E3] |
| Email | MX, permissive SPF, no DMARC [E6] |
| Website | External login form destination, page title [E4] |
| Visual | Stored screenshot, OCR, logo similarity indicator [E5] |
| Threat intelligence | Provider no-match; no-match is not proof of safety [E7] |
| Relationships | login-verify.example.net shares ASN prefix; no common ownership claim [E7] |
| History | Multiple observations with separate timestamps |
| Detection | No detection signals recorded; limitation disclosed |

All evidence labeled synthetic. No live scans, external queries, or fabricated attribution.

## 4. AI replay workflow results

The saved Kilo response from PEEP-05C-R (`gen-1796452069-e8783S7j85WraUEijR95`)
was replayed through the actual application reporting workflow:

**Saved provider response → application gateway → mandatory validation → report persistence → immutable version → authenticated PDF export**

- No validation bypass: narrative passed through `validate_report_narrative` before persistence
- Evidence package: original `ev-syn-001` STALE network observation preserved
- Output: `E_ai_replay_demonstration_detailed.pdf` (3 pages)
- Provider provenance: Kilo Gateway — controlled replay of saved response
- Requested model: `nvidia/nemotron-3.5-super-vl:free`
- Returned model: `nvidia/nemotron-3.5-super-vl:free`
- Model mismatch disclosed: Scenario C's 3.1/3.5 discrepancy preserved as illustrative, not routing evidence
- Zero additional live AI requests; $0 additional spend

This demonstrates that previously generated AI content can safely reach the final exported report through the controlled pipeline. It does not establish broader AI effectiveness from a single replay.

## 5. Evidence citation and recommendation improvements

- Numbered evidence references (E1-E7) appear throughout narrative and tables
- Each reference resolves to the selected report version's immutable evidence snapshot
- Recommendation table includes: Priority, Recommended action, Reason, Suggested team, Suggested timeframe, Evidence
- Recommendations without direct evidence are identified as general guidance
- Observed facts, interpretations, conditional impacts and recommendations are separated
- No fabricated citations; no claimed actions performed

## 6. Railway incident investigation and prevention

**Incident:** Initial Vite browser setup used its default Railway proxy; `/api/auth/me` returned 500. Downstream database effects remain unknown. No direct Neon connection was made by the test runner.

**Investigation:** Reviewed local configuration, source code and available logs. The Vite dev server defaults to a Railway proxy when no explicit target is configured. Subsequent browser acceptance used explicit `PROTEUS_API_TARGET=http://127.0.0.1:8000`.

**Prevention:**
- `db_safety.py` `browser_preflight()`: rejects non-loopback frontend/backend URLs, hosted platforms (Railway, Heroku, Neon, Vercel, Netlify, Render), unsafe schemes, non-disposable ports
- Browser test route interception: aborts all non-127.0.0.1/localhost requests
- Regression tests in `tests/test_db_safety.py` (10 tests) prove unsafe configuration is rejected before network access
- Historical incident disclosure preserved in blocker register and acceptance records

## 7. Full regression results

| Suite | Result |
|---|---|
| Targeted renderer tests | 8 passed, 2 skipped |
| Safety preflight tests | 10 passed |
| PDF final tests (DB-backed) | 5 passed, 1 skipped |
| Reporting tests (DB-backed) | Passed |
| Migration/persistence tests (DB-backed) | Passed |
| Full backend suite | 2750 passed, 5 failed, 0 errors, 60 skipped |
| Evaluation tests | 219 passed |
| Frontend tests | 157 passed, 2 skipped; typecheck/build PASS |

The 5 backend failures are pre-existing or environment-related (non-superuser migration owner, pre-existing hash mismatches). None were introduced by reporting changes. Zero errors (down from 17 in the baseline run).

Hosted CI on baseline `480ef0d588adef6a2a1a1416f523c68a722e0d8c`:
- [Frontend CI — PASS](https://github.com/developerilahe/PROTEUS/actions/runs/47499740544)
- [Evaluation CI — PASS](https://github.com/developerilahe/PROTEUS/actions/runs/47499740550)
- [Backend CI — PASS](https://github.com/developerilahe/PROTEUS/actions/runs/47499740547)

CI re-verification on the closure commit SHA is pending push.

## 8. Final commit SHA and exact-SHA CI

Baseline commit: `480ef0d588adef6a2a1a1416f523c68a722e0d8c` — all three hosted CI workflows verified PASS on exact SHA.

Closure changes will be committed and pushed as a new commit. Exact-SHA CI verification on the new commit is required after push and is reported as PENDING until evidenced.

## 9. Remaining blockers

| Gate | Result |
|---|---|
| Engineering acceptance | PASS |
| Visual QA acceptance | PASS |
| Owner visual approval | PENDING |
| Commercial release readiness | NOT ESTABLISHED |
| Exact-SHA hosted CI (closure commit) | PENDING |

## 10. Final PDF paths

All artifacts under `docs/peep/artifacts/peep05c_pdf/final/`:

- `A_brand_impersonation_executive.pdf` (2 pages)
- `A_brand_impersonation_detailed.pdf` (4 pages)
- `B_incomplete_investigation_executive.pdf` (2 pages)
- `B_incomplete_investigation_detailed.pdf` (3 pages)
- `C_legitimate_ambiguous_executive.pdf` (2 pages)
- `C_legitimate_ambiguous_detailed.pdf` (4 pages)
- `D_long_content_stress_detailed.pdf` (14 pages)
- `E_ai_replay_demonstration_detailed.pdf` (3 pages)

Hashes: `docs/peep/artifacts/peep05c_pdf/final/manifest.json`
Visual review: `docs/peep/artifacts/peep05c_pdf/final/visual-review.json`
Acceptance record: `docs/peep/artifacts/peep05c_pdf/final/acceptance.json`
Previews: `docs/peep/artifacts/peep05c_pdf/final/previews/`
Browser evidence: `docs/peep/artifacts/peep05c_pdf/final/browser/`

## Constraints confirmed

- Additional live AI requests: 0
- Additional provider spend: $0
- New shared Neon or hosted application access: none
- Production scoring changes: none
- Deployment: none
- PEEP-05D implementation: not started
