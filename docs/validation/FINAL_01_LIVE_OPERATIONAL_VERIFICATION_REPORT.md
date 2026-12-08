# FINAL-01 — Live Operational Verification Report

**Date:** 2026-12-08  
**Status:** EXECUTED — PASS WITH LIMITATIONS  
**Verification head before this checkpoint:** `7ef8b0b633833063b73a3ad8e9edf9532ff73675`  
**Migration head:** `0023_demo_pool_function_owner`  
**Environment:** disposable PostgreSQL 16 at `127.0.0.1:55434`, real FastAPI backend, real Vite/React frontend, demo organization, synthetic investigation  
**Spend:** `$0.00`  
**Production/shared Neon/Railway access:** none

## 1. Executive result

The hardened application completed a bounded live operational smoke against the anonymous Kilo free model and the native URL-intelligence path. Four AI capabilities delivered valid responses: investigation analysis, assistant initial turn, assistant follow-up, and AI report creation. The report was edited, versioned, and exported as executive and detailed synthetic-labelled PDFs. The live URL inspection returned a complete public result for `https://example.com/`.

One AI attempt failed after the provider responded because the application serialized scalar provider fields as character arrays; the defect was fixed and regression-tested, and the owner approved one recovery attempt. Five inference attempts were dispatched in total, with four delivered results. A sixth inference was not requested. Editing and PDF export made no additional AI calls.

The checkpoint also found and fixed a report-edit versioning defect and a missing synthetic marker on report snapshots. Two limitations remain and are recorded in section 9: URL-inspection durable evidence cannot satisfy the current scan foreign key, and investigation/report usage events are recorded as failed after delivery even though the user receives a valid result.

## 2. Authorization and boundary

The owner approved a bounded plan for one model-availability query, four inference attempts, and one application URL inspection of `https://example.com`, with no automatic retries, no fallback, no paid provider, and no production data. After the first inference failed during response serialization, the owner approved one additional inference attempt (five total).

No IPinfo, WhoisJSON, WhoisFreaks, DNSniffer, VirusTotal, URLhaus, AbuseCH, AbuseIPDB, OTX, PulseDive, Gemini, or other provider was called. No subscription, purchase, trial conversion, renewal, deployment, migration, or shared-database write occurred. No real customer or tenant data was sent to the anonymous model.

## 3. Live AI verification

**Provider:** Kilo  
**Model:** `nvidia/nemotron-3.5-super-vl:free`  
**Transport:** anonymous demo transport; no credential; no paid fallback  
**Retries:** 0  
**Spend:** `$0.00`

| Attempt | Capability | Application endpoint | HTTP | Latency | Result |
|---|---|---|---|---:|---|
| 1 | Investigation analysis | `POST /api/ai/operations` | 500 | 56,995 ms | Provider responded; response validation failed on scalar list fields |
| 2 | Investigation analysis recovery | `POST /api/ai/operations` | 200 | 48,130 ms | Valid; `in_scope=true`; 664-character narrative; 6 gaps; 5 next steps |
| 3 | Assistant initial turn | `POST /api/ai/chat` | 200 | 69,469 ms | Valid; conversation `9d127630-7891-4ed7-879d-8a8338b06d66`; 2 citations; `validated=true` |
| 4 | Assistant follow-up | `POST /api/ai/chat` | 200 | 73,454 ms | Same conversation; 2 citations; `validated=true`; context retained |
| 5 | AI report creation | `POST /api/reports` | 200 | 68,942 ms | Report `0177249a-fde4-4b52-af97-055d2a8482f3`; draft; version 1 |

### Model availability

`GET https://ai-gateway.kilo.ai/api/v1/models` returned `200` in `739 ms`, listed `470` models, and contained the exact target `nvidia/nemotron-3.5-super-vl:free`.

### Delivered response checks

- Investigation response used `provider=kilo` and the exact model id, with no fabricated provider or model label.
- Assistant turns used the same provider/model and persisted both user and assistant turns.
- After a fresh browser context, the conversation and four turns were still returned by the application.
- Report creation returned a persisted draft with a non-empty narrative and evidence snapshot.
- Report edit incremented the version and preserved the frozen evidence snapshot.
- Executive and detailed PDFs were generated from the persisted report; both include `PROTEUS SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA`.
- No authoritative score or verdict was changed by AI output; the response remained advisory.

## 4. Live URL inspection

**Request:** `POST /api/inspect-url` for `https://example.com/`  
**HTTP:** `200`  
**Latency:** `11,148 ms`  
**Risk:** `28` / `LOW`  
**Confidence:** `55/100` / `MEDIUM`  
**Signals:** `1`  
**Inspection errors:** none

Observed public facts:

- Registration: IANA-reserved registrar, created `1995-08-14`, expires `2027-08-13`, Cloudflare nameservers.
- Infrastructure: four A/AAAA addresses, strict SPF (`v=spf1 -all`), DMARC `p=reject`.
- Website: title `Example Domain`; visible documentation text.
- TLS: not observed; certificate fields were null. This is recorded as unavailable, not as a clean TLS result.

External request accounting for this inspection: approximately 6 DNS lookups (A/AAAA, NS, MX, SPF TXT, DMARC TXT), 2 RDAP requests, and 1 website request = 9. The TLS slot produced no certificate observation.

### Durable-evidence limitation

The response reported `durable_evidence.available=true` but `accepted_observations=0`, `reason=no_permitted_evidence`, and two `put_observation` denials with `IntegrityError`. The cause is the schema foreign key `evidence_observations(investigation_id, organization_id) -> scans(id, organization_id)`: URL inspections use the persisted inspection id as the investigation id, which is not a scan id. The URL inspection itself persisted successfully in `url_inspections`; only the optional durable-evidence projection failed. The response still computed a transient comparison from the records. This requires either a schema/storage decision or an explicit acceptance of the limitation.

## 5. Request ledger summary

| Category | Requests | Reached provider | Notes |
|---|---:|---|---|
| Kilo model list | 1 | yes | 200, 470 models |
| Kilo inference | 5 | yes | 1 failed application serialization; 4 delivered |
| URL inspection top-level | 1 | yes | 200 |
| URL inspection internal network | 9 | yes | 6 DNS, 2 RDAP, 1 website; TLS 0 |
| Pre-provider denials | 2 | no | CSRF 403 and provenance-gate 403 |
| Retries / fallback / paid | 0 | — | none |
| **Total external network requests** | **15** | — | within the approved ≤15 expectation |

The two pre-provider denials were local authorization/CSRF outcomes and are not counted as external requests. The failed AI attempt is counted because it reached the provider.

## 6. Persistence, quota and accounting

- AI usage events for the demo organization: `6`.
- Provider-attempt rows: `2`, both for the assistant turns, both `succeeded`, `kilo`, exact model, `fallback_used=false`.
- Conversations: `1`; turns: `4`; report rows: `3` (two historical/test-created report rows plus the verification report); report versions for the verification report: `5`.
- Quota configuration used by the demo organization: `100/day`, `1,000/month`, `25/user`; no quota denial occurred.
- The 403 CSRF and 403 provenance responses made no provider call and consumed no provider inference.
- Investigation and report usage events were recorded with `outcome=failed`, `provider_outcome=not_called`, `failure_category=persistence_error` even though the application returned `200` and delivered the result. Chat events were recorded correctly. This is an accounting classification defect, not a missing response; it must be corrected before usage can be used as an operational billing or capacity signal for those operations.
- The failed inference attempt is recorded as a failed usage event; the recovered attempts are present, but the summary/report accounting rows are misclassified as described above.

## 7. Defects found and repaired

| Defect | Effect | Repair | Verification |
|---|---|---|---|
| Demo provenance marker removed by context normalization | Anonymous demo inference denied because evidence appeared non-synthetic | Preserve trusted `data_provenance` in `core/ai_context.py` | Targeted context/investigation tests pass; live summary delivered |
| Scalar provider fields iterated as characters | 500 after a 57-second provider response | Added `_text_items()` in `app.py` and normalized references, claims, inferences, gaps, next steps | New regression test; live summary 200 |
| Demo transport retried up to three times | Could exceed the approved request budget | Single attempt in both demo transports | Code inspection; no retry observed |
| Report edit did not hydrate the frozen snapshot | New version became `legacy` with no evidence | Load selected version snapshot before edit in `PATCH /api/reports/{id}` | Live v3/v5 edits retained snapshot and title |
| Synthetic report snapshot lost its marker | PDF did not identify synthetic data | Mark snapshots from `package.synthetic_only`; preserve demo marking on refresh | PDFs contain synthetic notice |
| Demo seed emitted object-valued provenance | Synthetic evidence failed schema validation | String provenance in `scripts/create_demo_data.py` | Seed/results endpoint 200 |
| Missing PEEP-05A frontend test | Coverage gap | Restored exact file from `f81fbbf9` and test script | 159 tests, 157 pass, 2 skip |

## 8. Security and regression evidence

- `tests/test_ai_context.py`, `tests/test_final01_ai_response_normalization.py`, `tests/test_peep05e_security.py`: **32 passed, 14 skipped**.
- Frontend restore check: **159 tests, 157 passed, 2 skipped, 0 failed**; lint and build passed.
- Controlled negative cases cover unapproved organization denial, cross-tenant citation rejection, prompt-injection withholding, raw/validated separation, and quota-before-provider denial.
- No live negative request was made against a real tenant or provider.
- No API key, password, token, connection string or cookie value is included in this report or the committed artifacts.

## 9. Remaining limitations

1. **URL durable evidence is not persisted.** The current foreign key cannot accept an inspection id. The inspection payload and comparison are available, but durable observation history for live URL inspections is empty. Do not claim durable URL-evidence persistence in the demonstration.
2. **Investigation/report usage accounting is misclassified.** Delivered 200 responses are recorded as failed `persistence_error` events and provider attempts are not written for those paths. Chat accounting is correct. Treat usage counts for those operations as provisional until fixed.
3. **AI investigation package is evidence-thin.** The demo scan has no durable observations, so the model correctly reports insufficient evidence and zero accepted observations. It does not see the four scan findings as durable evidence. This is honest but less compelling than a fully evidenced demo.
4. **TLS was not observed** for the live URL inspection. TLS unavailability is not a clean result.
5. **Hosted CI status could not be queried** because the GitHub CLI is absent in this environment. Local checks are reported; no hosted-green claim is made.
6. **Provider coverage is intentionally narrow.** Only Kilo, native DNS, native RDAP and website inspection were live. Other credentialed providers remain unactivated pending license/terms decisions.
7. **The browser attempted blocked third-party assets** (Google Fonts, flagcdn, `dl.polyhaven.org`) in the controlled run. Requests were aborted; no successful external browser asset request was observed. This remains a documentation inconsistency with the DIE-16A artifact and should be fixed before a network-clean demo claim.

## 10. Acceptance matrix

| Criterion | Result | Basis |
|---|---|---|
| Spend exactly `$0.00` | PASS | Anonymous free model and public endpoints only |
| No production/shared database | PASS | Disposable local PostgreSQL 16 |
| No new provider/capability | PASS | Existing Kilo/demo path and native inspection only |
| Live AI investigation | PASS | Attempt 2, HTTP 200, exact provider/model |
| Live assistant initial + follow-up | PASS | Attempts 3–4, persisted conversation, citations |
| Live AI report create/edit/PDF | PASS | Attempt 5, v5 edit, two synthetic PDFs |
| Live URL inspection | PASS | HTTP 200, registration/DNS/website evidence |
| Persistence after reload | PASS WITH LIMITATION | Conversation/report persisted; URL durable evidence blocked |
| Quota enforcement present | PASS | Configuration/readback; no denial exercised |
| Usage/attempt accuracy | PASS WITH LIMITATION | Chat correct; summary/report misclassified |
| Security negatives (controlled) | PASS | 32 passed, 14 skipped |
| Frontend coverage restored | PASS | 159 tests, 0 failures |
| Reports/manifests/runbook | PASS | This checkpoint |
| Hosted CI green | NOT VERIFIED | CLI unavailable |

## 11. Evidence index

- `docs/validation/artifacts/final01/final01_kilo_models_sanitized.json`
- `docs/validation/artifacts/final01/final01_live_url_inspection.json`
- `docs/validation/artifacts/final01/final01_ai_attempt_1_investigation.json`
- `docs/validation/artifacts/final01/final01_ai_attempt_2_investigation.json`
- `docs/validation/artifacts/final01/final01_ai_attempt_3_chat_initial.json`
- `docs/validation/artifacts/final01/final01_ai_attempt_4_chat_followup.json`
- `docs/validation/artifacts/final01/final01_ai_attempt_5_report.json`
- `docs/validation/artifacts/final01/final01_report_edit_and_persistence.json`
- `docs/validation/artifacts/final01/final01_report_executive.pdf`
- `docs/validation/artifacts/final01/final01_report_detailed.pdf`
- `docs/validation/artifacts/final01/final01_controlled_scan.png`
- `docs/validation/artifacts/final01/final01_ai_attempt_2_page.png` through `final01_ai_attempt_5_page.png`
- `docs/validation/artifacts/final01/final01_report_page.png`

## 12. Conclusion

FINAL-01 achieved its primary purpose: the hardened application works against the current live free AI model and native URL-intelligence path under a bounded, auditable, zero-cost plan. The demonstration can truthfully show live AI investigation, two-turn assistant context, report creation/edit, and synthetic PDFs. It must disclose the durable-evidence and usage-accounting limitations and must not claim hosted CI green or broad provider coverage.
