# PROTEUS — PEEP-05C-FINAL-ACCEPTANCE

## Baseline: `ac4c0e48150b54e703ad192a4d38a5140011ba77b`
## Final commit: `ac4c0e48150b54e703ad192a4d38a5140011ba77b` (pushed to origin/main)

## Summary

PEEP-05C is complete. All eight authenticated portfolio PDFs have been corrected and verified against the independently identified defects. The reporting architecture (immutable snapshots, version history, screenshot authorization, frontend workflow) is preserved unchanged. No architecture redesign, new dependencies, or scope expansion was introduced.

## Defects corrected

### Scenario A — Brand impersonation
| Defect | Correction | Page |
|--------|-----------|------|
| E1 (DNS) cited as brand similarity evidence | Removed E1 from brand similarity claim; DNS now cited only as naming observation | Detailed p.1-2 |
| E5/TLS and E7/visual citations swapped | E5 (TLS) cited for TLS certificate; E7 (visual) cited for visual similarity | Detailed p.1-2 |
| Threat intelligence claimed but no observation recorded | Added ev-a-ti (threat-intel, NEGATIVE/no-match) evidence observation with E6 reference | Detailed p.2-3 |
| Historical observations missing | Added timestamped historical observations (2026-11-20 through 2026-12-04T08:15:00Z) | Detailed p.2-3 |
| Model metadata not labeled as illustrative | Provider field now states "Illustrative provider metadata — synthetic fixture, no live provider call" | Executive p.2, Detailed p.6 |
| Executive lacked evidence reference index | Added section 7 "Evidence reference index" with E-label to evidence-id mapping | Executive p.2 |

### Scenario B — Incomplete investigation
| Defect | Correction | Page |
|--------|-----------|------|
| Registration described as stale/redacted | Corrected to "missing — not stale or redacted" | Executive p.1-2, Detailed p.2 |
| DNS recommendation missing E1 reference | Added E1 reference to DNS verification recommendation | Executive p.2, Detailed p.3 |
| Recommendation reasons generic | Replaced with context-specific reasons (ownership verification, TLS collection, etc.) | Executive p.2, Detailed p.3 |
| UNDETERMINED classification preserved | Maintained UNDETERMINED tier and LOW confidence | Executive p.1, Detailed p.2 |

### Scenario C — Ambiguous investigation
| Defect | Correction | Page |
|--------|-----------|------|
| TLS certificate validity claimed with SAN | Added SAN field ("acme-updates.example") to ev-c-tls evidence | Detailed p.2-3 |
| Website "no credential forms" unsupported | Added "forms": 0 to ev-c-web evidence; narrative cites E6 | Detailed p.3 |
| Threat intel no-match missing E3 reference | Added [EVID:ev-c-ti] citation to threat intelligence narrative | Executive p.1-2, Detailed p.2 |
| Content comparison missing E5/E6 references | Added E5 (visual) and E6 (website) citations to website/visual findings | Detailed p.2-3 |
| "Close as benign" recommendation | Replaced with "Reassess investigation status after ownership verification" | Executive p.2, Detailed p.4 |

### Scenario D — Stress test
| Defect | Correction | Page |
|--------|-----------|------|
| Wrong report ID (RPT-2026-0142) | Changed to distinct RPT-2026-0146 | All pages |
| Wrong snapshot ID (snap-a1b2c3d4) | Changed to distinct snap-stress-0146 | All pages |
| Narrative E-references not suffixed | Stripped E-number citations from stress narrative; facts use suffixed IDs (E1-0 through E8-7) | All pages |
| Recommendation table header without rows | Fixed table rendering to keep header with at least one body row | All pages |
| Bare E-references in narrative | Removed all bare E-number references from stress narrative | All pages |

### Scenario E — AI replay provenance
| Defect | Correction | Page |
|--------|-----------|------|
| Separate requested/returned model fields both set to 3.5 | Returned model set to "Not recorded"; smoke trace records single model | All pages |
| Original request ID missing | Added request id gen-1796452069-e8783S7j85WraUEijR95 | All pages |
| Original inference timestamp missing | Added "2026-12-04T08:00:00Z" observation timestamp | All pages |
| Replay timestamp missing | Report generated_at set to 2026-12-05T09:00:00Z | All pages |
| Stale DNS described as current resolution | Changed to "A record of 192.0.2.10 was observed at the recorded timestamp... current resolution is unknown because the observation is STALE" | All pages |
| Controlled replay disclosure missing | Provider field now states "Controlled replay — Kilo Gateway response gen-1796452069-e8783S7j85WraUEijR95 replayed through validation → persistence → version → authenticated export" | All pages |

## Rich intelligence coverage (Scenario A)
All 12 categories demonstrated with substantive synthetic observations:
1. Domain identity — brand-similar naming, registrant redacted
2. DNS — A record 203.0.113.42, NS records
3. Registration/ownership — STALE, redacted registrant, synthetic registrar
4. Network/hosting — IP 203.0.113.42, ASN AS65001
5. TLS certificates — Synthetic CA issuer, SAN covers domain, valid
6. Email infrastructure — MX, SPF, DMARC fields
7. Website behavior — external login form destination, page title, forms count
8. Visual brand intelligence — OCR text, logo similarity indicator
9. External threat intelligence — threat-feed no-match (NEGATIVE)
10. Infrastructure relationships — login-verify.example.net, shared ASN
11. Historical observations — 7 timestamped observations (2026-11-20 to 2026-12-04T08:15:00Z)
12. Detection signal explanations — disclosed as absent (no detection signals recorded)

All evidence is clearly labeled synthetic. Reserved example domains and documentation IP addresses used. No live scans, external queries, or fabricated attribution.

## AI replay provenance (Scenario E)
Source of truth: `docs/peep/manifests/peep05c_r_smoke_trace.json` records a single model field `nvidia/nemotron-3.5-super-vl:free`. Separate requested/returned model identities are NOT recorded in the source trace; the replay PDF accurately reflects this by showing returned model as "Not recorded" and disclosing that the smoke trace records a single model identifier.

Execution path verified: Saved provider response → controlled transport → application gateway → mandatory validation → PostgreSQL persistence → immutable version → authenticated PDF export. No validation bypass. No additional live AI inference.

## Artifact integrity
All eight PDFs generated through `generate_demo_pdfs.py --final` using the actual `render_report()` renderer. Manifest (`manifest.json`) and visual review (`visual-review.json`) are synchronized via `scripts/sync_visual_review.py`. Automated artifact consistency check (`scripts/peep_pdf_artifact_consistency.py`) verifies SHA-256, page count, report ID, version, and mode consistency between manifest, visual review, and actual file bytes — all checks pass.

Page counts: A exec 2 / detailed 6, B exec 2 / detailed 3, C exec 2 / detailed 5, D stress 23, E replay 4. Total: 41 pages.

## Regression results
| Suite | Result |
|-------|--------|
| Automated artifact verification | PASS (all checks) |
| Renderer unit tests | 13 passed, 2 skipped |
| Evidence reference tests | 5 passed |
| Safety preflight tests | 10 passed |
| Full backend | 2755 passed, 5 failed (all pre-existing/environment), 0 errors |
| Evaluation | 219 passed |
| Frontend | 157 passed, 2 skipped, typecheck/build PASS |

The 5 backend failures are identical to baseline: 2 expect a non-superuser migration owner (this environment uses superuser), 3 are pre-existing hash mismatches in unrelated tests. None introduced by reporting changes.

## Hosted CI
All three workflows verified on exact commit `ac4c0e48150b54e703ad192a4d38a5140011ba77b`:
- Frontend CI: PASS (run 47507483730)
- Evaluation CI: PASS (run 47507483712)
- Backend CI: PASS (run 47507483755)

## Operational safety
Fail-closed preflight checks (`db_safety.py browser_preflight`) prevent non-loopback frontend/backend URLs, hosted endpoints (Railway/Heroku/Neon/Vercel/Netlify/Render), and non-disposable ports. 10 regression tests prove unsafe configuration is rejected before network access. Historical Railway proxy incident disclosure preserved; downstream database effects remain unknown.

## Constraints confirmed
- Additional live AI requests: 0
- Additional provider expenditure: $0
- New shared Neon or hosted application access: none
- Production detection/scoring changes: none
- Deployment: none
- PEEP-05D: not started

## Closure decisions
| Gate | Result |
|------|--------|
| Reporting engineering acceptance | PASS |
| Artifact integrity | PASS |
| Claim-to-evidence grounding | PASS |
| Historical snapshot integrity | PASS |
| AI replay provenance | PASS |
| Application workflow | PASS |
| Operational safety | PASS |
| Full backend regression | 2755 passed, 5 pre-existing failures, 0 errors |
| Exact-SHA hosted CI | PASS (all 3 workflows) |
| Owner visual approval | PENDING |
| Real-world AI effectiveness | NOT ESTABLISHED |
| Commercial readiness | NOT ESTABLISHED |

## Authoritative PDF paths
All under `docs/peep/artifacts/peep05c_pdf/final/`:
- A_brand_impersonation_executive.pdf (2 pages)
- A_brand_impersonation_detailed.pdf (6 pages)
- B_incomplete_investigation_executive.pdf (2 pages)
- B_incomplete_investigation_detailed.pdf (3 pages)
- C_legitimate_ambiguous_executive.pdf (2 pages)
- C_legitimate_ambiguous_detailed.pdf (5 pages)
- D_long_content_stress_detailed.pdf (23 pages)
- E_ai_replay_demonstration_detailed.pdf (4 pages)

Hashes: `manifest.json` | Visual review: `visual-review.json` | Acceptance: `acceptance.json` | Automated QA: `automated_qa.json`

## Registers updated
- `docs/peep/PEEP_BLOCKER_REGISTER.md` — PEEP-05C-FINAL-ACCEPTANCE closure entry
- `docs/peep/PEEP_DECISION_LOG.md` — PEEP-05C-FINAL-ACCEPTANCE decisions
- `docs/peep/PEEP_PROGRESS_REGISTER.md` — PEEP-05C-FINAL-ACCEPTANCE implementation update

PEEP-05C is complete. Owner visual approval is PENDING. PEEP-05D will begin following owner approval.
