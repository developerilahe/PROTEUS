# Real Application Live Test — example.com

**Mode:** real frontend + real backend + isolated disposable PostgreSQL + live public DNS/RDAP/HTTPS. No synthetic provider responses were used for the primary scan.

## 1. Environment and startup commands

- Worktree: `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main` at baseline `bc196d899fe2d69b838adcea3082a2b6980622c6`.
- Isolated database: WSL2 Kali Linux, PostgreSQL 18.6, cluster `/tmp/proteus-pgdata`, port `55433`, database `proteus`. Roles created with the repository's `deploy/dev/init/01_roles.sh` and `02_cp5_roles.sh` (owner/app/maint/operator, no superuser for app).
- Migrations: `python -m alembic upgrade head` with `PROTEUS_MIGRATION_DATABASE_URL=postgresql+asyncpg://proteus_owner:***@127.0.0.1:55433/proteus`; applied `0001_baseline` → `0010_user_preferences` successfully.
- Backend: `python -m uvicorn app:app --host 127.0.0.1 --port 8010` with `PROTEUS_ENV=development`, `PROTEUS_MAILER=unconfigured`, `PROTEUS_ALLOWED_ORIGINS=http://127.0.0.1:3010`, `PROTEUS_PUBLIC_BASE_URL=http://127.0.0.1:3010`, `PROTEUS_DATABASE_URL` pointing only to the isolated database, and a local `PROTEUS_RATE_LIMIT_SECRET`.
- Frontend: `npm run dev -- --port 3010 --host 127.0.0.1` with `PROTEUS_API_TARGET=http://127.0.0.1:8010`.
- Health: `/health/live` → `{"status":"ok","service":"proteus"}`; `/health/ready` → `{"status":"ready","database":"ok"}`. Frontend `/` returned 200; proxied `/api/organizations` returned 401 before login and 200 after login.
- Ports 8000/3000 were already occupied by other processes, so 8010/3010 were used. No existing process or `.env` file was modified.

## 2. Repository SHA

Baseline and pre-edit HEAD: `bc196d899fe2d69b838adcea3082a2b6980622c6`; branch `main`, clean working tree, remote synchronized 0/0.

## 3. Test database isolation evidence

Connection string host was `127.0.0.1`, port `55433`, database `proteus` (WSL-local cluster). No `NEON_*` variables were set; no shared Neon endpoint was contacted. The repository's own role-bootstrap scripts were executed against this disposable cluster only. The protected checkout `C:\Users\hm\PROTEUS` at `bc245cd0…` was not used.

## 4–5. Actual scans

| | Initial scan | Post-fix scan |
|---|---|---|
| Scan ID | `608acb6f-8d0a-46d7-97a0-3d96136d0054` | `3b30d166-bd6c-47e2-b1f4-647ad4c1f184` |
| Started (UTC) | 2026-11-26 16:26:38.444382 | 2026-11-26 16:44:31.053003 |
| Completed (UTC) | 2026-11-26 16:26:50.795181 | 2026-11-26 16:44:42.563281 |
| Duration | 12.35 s | 11.51 s |
| Status | complete | complete |
| Generated | 298 | 297 |
| Findings | 4 | 7 |
| Discovery candidates retained / total | 250 / 293 | 250 / 290 |
| Backend exceptions | none | none |

Browser journey executed: sign-in as disposable user `livetest@example.test` (created directly in the isolated DB), organization auto-selected, "Run Scan", entered `example.com`, enabled **Live DNS**, left **Inspect Sites** disabled (generated lookalikes were not actively navigated), observed progress, opened results, reloaded/reopened the saved scan. No failed API request was observed after login. No paid AI call was made; the AI panel was not submitted.

## 6. Real DNS observations

From the live scan (recursive resolver `8.8.8.8` used by PROTEUS):
- A: `185.199.108.153, 185.199.110.153, 185.199.111.153, 185.199.109.153`
- AAAA: `2606:50c0:8000::153, …8001::153, …8002::153, …8003::153`
- NS: `ns-260.awsdns-32.com., ns-1483.awsdns-57.org., ns-810.awsdns-37.net., ns-2000.awsdns-58.co.uk.`
- MX: none observed (explicit `NO_RECORD`).

Bounded independent check (`Resolve-DnsName example.com`) returned `172.66.147.243, 104.20.23.154` — a different CDN edge set from a different recursive resolver. This is expected DNS/CDN variance, not a PROTEUS defect. `dns_status` was `resolved`; `observed_at` was the actual lookup time.

## 7. Real RDAP observations

- Registrar: `Amazon Registrar, Inc.`
- Registration date: `1995-08-14`; expiration `2027-08-13`; age 11,427 days (URL check).
- Authoritative source: `rdap.verisign.com`.
- Independent `Invoke-RestMethod https://rdap.verisign.com/com/v1/domain/example.com` confirmed registration date 1995-08-14. Registration evidence is correctly separate from DNS state.

## 8. Real website inspection

Active inspection of lookalike domains was deliberately disabled. Website inspection was exercised only for the explicitly authorized target via the URL Check tab:
- Final URL `https://example.com/`, host/registrable `example.com`, brand similarity 100%.
- Page title `Example Domain`, 0 redirects, no forms observed, inspect duration ~7.7 s.
- TLS certificate: none reported by that path; SPF OK, DMARC OK.
- IPs from the URL path: `172.66.147.243, 104.20.23.154, 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a`; hosting provider `CLOUDFLARENET`.
- Risk 0/100 LOW, confidence 55/100 MEDIUM; "No high-risk lexical, registration, or HTML harvesting signals detected."

## 9. Actual provider failures

- CT lookup for the first lookalike finding returned `Lookup timed out` (`status=ERROR`, `polarity=INCONCLUSIVE`). This reduced confidence and was labelled a provider failure; it did not create maliciousness evidence.
- Reputation enrichment was unavailable (no API credentials configured) and correctly remained `UNAVAILABLE` rather than NO_RESULT.
- These were real failures, not mocked.

## 10. Candidate generation results

- 297–298 candidates generated with valid domain syntax, IDNA/Punycode normalization, deduplication, technique provenance and discovery ranking.
- 290–293 discovery candidates were ineligible for findings; 250 were retained for display with exact total preserved (`discovery_candidates_total_is_exact=true`).
- Generated candidates were shown in a separate "Discovery candidates (unverified)" section with no risk score. No generated third-party domain was actively navigated.

## 11–12. Evidence-backed findings and assessment

Initial scan: 4 findings — 1 `LOW` (registered + resolving lookalike) and 3 `UNDETERMINED` (negative-only: registry not found + NXDOMAIN). Post-fix scan: 7 findings — 1 `LOW`, 6 `UNDETERMINED`. Primary tiers came from `threat_assessment` (`cp91d-1`), while legacy `tier=HIGH` remained as a compatibility field. Example: a lookalike with score 67/100 legacy had primary tier `LOW`, 13 provisional lexical points, confidence 60 MEDIUM, and limitation "one or more providers failed or timed out". No registration- or DNS-only finding was elevated to HIGH/CRITICAL. UNDETERMINED was displayed as "Undetermined — insufficient evidence", never as safe.

## 13. Frontend behavior and screenshots

Screenshots were captured in Firefox across Findings, Threat Map, URL Check, Dossier and Takedown views. Observed and corrected anomalies:

1. **Finding-row layout break:** confusable domains wrapped one character per line and tier text overflowed because a long primary-tier string consumed the flex row. Fixed with short tier badges (`UNDET`, `CRIT`) in `f-score`, CSS `white-space:nowrap`/ellipsis, and single-line `f-domain`. Retest screenshot showed clean single-line rows.
2. **Contradictory hero score:** "67/100 Low" implied 67 was a Low score. Fixed: hero now shows primary tier prominently and "Legacy heuristic 67/100" as secondary detail.
3. **Empty map UX:** large unlabelled dark globe when no geolocation existed. Fixed with an explanatory empty-state overlay.
4. **Takedown wording:** LOW-risk lookalike report said "Suspend or sinkhole" and "No high-risk signals" simultaneously. Fixed: takedown actions are now conditional on HIGH/CRITICAL or behavior/abuse evidence; low-evidence reports say "No takedown is justified by the current evidence."

No JavaScript errors or broken components were seen after the fixes. The AI Analyst tab rendered empty state; no explanation request was submitted.

## 14. Persistence/reload

After reloading `/scan/3b30d166-…`, findings remained 7, retained candidates 250, true total 290 with `is_exact=true`, assessment versions `cp91d-1`, statuses unchanged, and no duplicate findings. Organization ownership remained the test organization.

## 15. Exports

`GET /api/export/json?scan_id=…` (200, JSON) returned 7 findings with `verification`, `threat_assessment`, `primary_threat_tier` and `assessment_basis`. `GET /api/export/csv?scan_id=…` (200, text/csv) included the same assessment columns. `GET /api/takedown/…` (200) was exercised for a finding; after the fix it correctly stated no takedown was justified. No MISP event was transmitted externally.

## 16. Screenshots

Captured via Firefox MCP during the session: pre-fix findings list (character stacking), URL Check result, Threat Map empty state, post-fix findings list, and Takedown report. The tool returns images inline rather than persisting files; no screenshot file path is available.

## 17–19. Defects, fixes and tests

Defects found: four UI/UX issues and two backend evidence-semantics issues (a timed-out CT observation was labelled `HISTORICAL`; an unavailable reputation provider was listed as an evidence source). All six were fixed with focused regression tests. No migration, infrastructure change or production security-control change was needed.

Tests after fixes: full backend **688 passed, 418 skipped, 8 subtests**; frontend **107 passed**, lint 0, build 0. Backend logs showed no exceptions and no `/api/ai/*` calls.

## 20. Remaining limitations

- No approved labeled dataset; no real-world precision/recall claim.
- CT timed out in this environment; reputation had no credentials. Both remained inconclusive.
- Website inspection of generated lookalikes was intentionally not performed; only `example.com` was inspected.
- Map had no geolocation for the resolved IPs in this environment; empty state is now explicit.
- Screenshots were not persisted as files by the tooling.

## 21. Final decision

**PASS WITH LIMITATIONS.** The real application started, authenticated, ran a live `example.com` scan against the isolated database, produced evidence-backed assessments with honest unknowns, persisted and reloaded correctly, exported consistently, and had no backend exceptions. Optional CT/reputation telemetry was unavailable and correctly treated as inconclusive; real-world accuracy remains unmeasured.
