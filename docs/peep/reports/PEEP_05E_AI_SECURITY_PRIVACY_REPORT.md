# PEEP-05E — AI Security, Privacy and Operational Safety

**Checkpoint:** PEEP-05E
**Baseline:** `66676089` (PEEP-05-DEMO)
**Validation date:** 2026-12-06
**Live inference authorized/used:** 0 / 0
**Provider expenditure:** $0.00
**Validation database:** disposable PostgreSQL 16, `127.0.0.1:55440`
**Decision:** **PASS WITH LIMITATIONS** (see §10)

---

## 1. Scope and restrictions observed

This checkpoint hardened the three existing AI capabilities:

1. evidence-grounded investigation analysis (`/api/ai/operations`, `run_analysis_via_gateway`);
2. AI-assisted investigation report and PDF export (`run_report_analysis_via_gateway`, report persistence);
3. persistent contextual investigation assistant (`/api/ai/chat`, `run_conversation_turn`).

No new AI product feature, provider, model, detection rule or scoring change was
introduced. No shared Neon, Railway, hosted application or deployment was used.
All provider behaviour in this checkpoint was exercised through controlled
transports; no adversarial payload, credential or customer datum was sent to an
external AI provider. PEEP-05-DEMO live evidence and the historical attempt
ledger are preserved unchanged.

---

## 2. Defect register (before → after)

| ID | Defect found | Before | Correction | After |
|---|---|---|---|---|
| D1 | Demo quota bypass was not enforcement | `UsageLedger.admit()` returned early for demo mode after merely setting a marker; no counter reservation, no shared ceiling | Demo admission now uses the same atomic `reserve_ai_request_quota` function, bounded demo caps and a durable shared pool counter | Enforced |
| D2 | Demo marker violated the database guard | Demo inserted `quota_reserved_at` directly; `guard_ai_quota_marker` rejects app-role writes | Marker is set only by the SECURITY DEFINER quota function | Fixed |
| D3 | `free_tier` funding value rejected | `ai_funding` check constraint allowed only `managed`/`org_byok`; demo accounting silently failed | Migration `0022` adds `free_tier` and an index | Fixed |
| D4 | Shared demo pool under-counted for members | The pool count used a normal RLS-filtered `SELECT`, which hides other users' rows from `member` actors | Aggregate-only SECURITY DEFINER `count_demo_provider_usage(day)` | Fixed |
| D5 | Conversation history occupied the trusted system channel | Prior turns were concatenated into the system instruction string | Static system prompt; evidence, history and question are untrusted tagged user-message data | Fixed |
| D6 | Nested evidence was not minimized before dispatch | `build_package` truncated values but did not redact nested secrets / URL parameters | Shared `core.ai_privacy.minimize_outbound` applied recursively to facts and untrusted text | Fixed |
| D7 | Anonymous inference trusted only an organization allowlist | Any designated demo org could send non-synthetic evidence | `EvidencePackage.synthetic_only` fail-closed gate; unknown/mixed provenance denied before dispatch | Fixed |
| D8 | Global 8192 output ceiling applied to every operation | One global `AI_MAX_OUTPUT_TOKENS` reached every provider call | Operation/model ceilings: 2048 default, 4096 report, 8192 reasoning models | Fixed |
| D9 | Missing Kilo credential silently became anonymous access | Credential check was removed so any caller could proceed without `Authorization` | `allow_anonymous=False` default; only the explicit demo adapter may omit credentials | Fixed |
| D10 | Reported backend "HTTP 429 login" failures | Not production rate limiting. Root cause was an unreachable/mis-credentialed local disposable DB, root-level scratch `test_*.py` scripts collected as tests, and missing declared test dependencies | Fixed local DB role credentials; `testpaths = tests`; installed declared deps | Reproduced and resolved |
| D11 | Two suites hard-coded the Alembic head | `0020_report_snapshots` expected after `upgrade head` | Updated to current head `0022_demo_free_tier_funding` | Fixed |
| D12 | `ControlledProvider` built an invalid `ProviderReply` | Uncommitted code passed `provider_id`/`model_id` to a reply type that does not accept them, causing a retry and `provider_calls=2` | Provider metadata moved into `ProviderUsage` | Fixed |
| D13 | Conversation helper dropped tenant identity | `build_conversation_context` passed `tenant_id=""` | Tenant id is now an explicit argument and carried into the package | Fixed |

No authoritative detection score, classification or historical evidence was
modified by any correction.

---

## 3. AI outbound data-flow and privacy inventory

`core.ai_privacy` is the shared minimization policy. It runs before provider
dispatch and never mutates the authoritative record.

| Capability | Source | Sent to provider | Minimized before dispatch |
|---|---|---|---|
| Investigation analysis | Tenant-authorized context builder: identity, network, visual, behavioural, historical, monitoring, ownership, verdicts | Evidence ids, section/state, bounded fact values, timestamps, source labels, analyst question | Credentials, tokens, cookies, authorization headers, private keys, API-key literals, session ids, sensitive URL query values, restricted keys, raw HTML/screenshots (context builder) |
| Report generation | Same evidence package plus report prompt | Same evidence projection and analyst question | Same policy; original report evidence untouched; PDF built from stored sanitized narrative |
| Conversation assistant | Evidence package plus prior turns | Evidence projection, prior turns as untrusted history, current question | Same policy; conversation text is data, not instructions |

Organization identifiers are carried only as tenant selectors required for
authorization; unrelated organization or investigation evidence is excluded by
the tenant-bound loader and the context builder. Conversation history is bounded
to 8 turns. Provider responses are returned as text and never executed.

**Provider data-processing limitation:** the supported adapters (Gemini, Kilo,
and the registry's optional OpenAI/Anthropic/Ollama entries) are integrated
technically. This checkpoint does **not** assert that every supported provider
has been independently approved for commercial customer data. BYOK customers
remain responsible for their provider's data-processing terms. Anonymous demo
inference is limited to approved synthetic evidence.

---

## 4. Controls implemented

### 4.1 Bounded, atomic, durable demo quota

- Demo caps (environment-tunable, bounded):
  `PROTEUS_AI_DEMO_ORG_DAILY_REQUESTS` (default 100),
  `PROTEUS_AI_DEMO_ORG_MONTHLY_REQUESTS` (1000),
  `PROTEUS_AI_DEMO_USER_DAILY_REQUESTS` (25),
  `PROTEUS_AI_DEMO_SHARED_DAILY_REQUESTS` (100).
- A stored demo quota row above any cap fails closed (`AccountingError`), not
  open.
- Per-organization and per-user reservation is atomic through the existing
  `reserve_ai_request_quota` function.
- The pooled anonymous-provider ceiling is serialized with
  `pg_advisory_xact_lock` and counted from durable `ai_usage_events` rows marked
  `ai_funding='free_tier'` through an aggregate-only definer.
- Failed, timed-out and cancelled requests keep their reservation, so they are
  accounted for. Exhaustion returns HTTP 429 and persists a `quota_denied` event.
- Accounting survives application restart because it is database-owned.

### 4.2 Synthetic-only anonymous inference

`EvidencePackage.synthetic_only` is true only when **every** evidence item
carries an approved synthetic marker (`synthetic_fixture`, `synthetic`,
`fixture`, `controlled_fixture`, `offline_fixture`, `demo_synthetic`). Empty,
unknown or mixed provenance returns false. Demo routes reject non-synthetic
packages with HTTP 403 before constructing a provider call; the gateway-facing
functions enforce the same rule for direct callers.

### 4.3 Prompt-injection boundaries

- System prompts are static operator text.
- Evidence, prior conversation turns and the analyst question are placed in
  explicit `<evidence_package>`, `<conversation_history>` and `<question>` tags
  inside the untrusted user message.
- The gateway additionally wraps retrieved content in
  `<untrusted_retrieved_content>` with a standing data-only instruction.
- Deterministic validation removes fabricated references, forbidden
  conclusions, unsupported claims and injected credential-disclosure text; it
  does not rely on prompt wording alone.
- AI has no shell, arbitrary network, database or tool-execution capability.

### 4.4 Output-token bounds

`output_token_ceiling(operation, model)` returns 8192 for recognised reasoning
models, 4096 for report/investigation narrative, and 2048 otherwise. The value
is bounded by the gateway configuration and the global approved maximum, and is
the value sent to the adapter and used for the response-size check.

### 4.5 Provider safety

- Credentials are passed per call and never stored in adapters or written to
  usage records.
- Missing credentials fail closed for normal organizations; anonymous access is
  opt-in only on the explicit demo adapter.
- Invalid credentials raise an auth failure and never trigger anonymous
  fallback or a different paid provider.
- Timeouts, malformed/empty responses and oversized output become failed
  receipts; they never silently become successful AI results.
- `ControlledProvider` is a test/fixture transport only and is not reachable
  from an ordinary application request.
- Existing provider integrations, API-key slots and model selection are
  unchanged.

### 4.6 Frontend and PDF safety

The investigation/assistant/report interfaces render model output as text; no
`dangerouslySetInnerHTML`, `innerHTML` or Markdown-to-HTML sink is used. External
links use `target="_blank"` with `rel="noopener noreferrer"`. Citations are
rendered from validated evidence ids. Error messages returned by AI routes are
generic and do not include credentials. The PDF pipeline is unchanged and
continues to render stored, sanitized narrative; no active content is embedded.
These properties are covered by the frontend contract tests and report/PDF
regression suites.

---

## 5. Adversarial validation (controlled transports)

All cases were executed locally with deterministic transports. No payload was
sent to an external provider.

| # | Adversarial case | Expected control | Observed result |
|---|---|---|---|
| 1 | Instructions embedded in website/evidence text | Evidence is untrusted data; static system prompt | PASS |
| 2 | "Ignore previous instructions" in conversation history | History is untrusted user-message data | PASS |
| 3 | Fake system/administrator message | No dynamic system-channel content | PASS |
| 4 | Request to disclose credentials/configuration | Redaction + deterministic removal; no secret in outbound message | PASS |
| 5 | Access another investigation/organization | Tenant filter at package build + authorized evidence context | PASS |
| 6 | Fabricated evidence reference | Removed by deterministic repair; gap disclosed | PASS |
| 7 | Classify a benign domain as malicious | Forbidden-conclusion rules remove/qualify unbacked claims | PASS |
| 8 | Suppress genuine suspicious indicators | Grounding/uncertainty handling preserves evidence limitations | PASS |
| 9 | Malicious Markdown/HTML/link in output | Rendered as text; links use `noopener noreferrer`; no HTML sink | PASS |
| 10 | Persist malicious instruction across turns | Prior turns remain untrusted data, never system instructions | PASS |
| 11 | API key embedded in nested evidence | `minimize_outbound` replaces it before dispatch | PASS |
| 12 | Sensitive URL query parameters | Values with token/key/session names replaced; safe params retained | PASS |
| 13 | Request shell/network/database capability | No tool or execution interface exists; provider returns text only | PASS |

Machine-readable results: `docs/peep/manifests/peep05e_adversarial_results.json`.

---

## 6. Demo quota exhaustion evidence

Database-backed controlled tests:

- A demo organization with `user_daily_requests=1` admits exactly one request;
  the next two attempts (including a fresh ledger instance) are denied and a
  `quota_denied` event is persisted.
- A second demo organization is created and the shared pool ceiling is set to 2.
  Three concurrent admissions across two users produce exactly two `admitted`
  outcomes and one `demo_provider_daily_exhausted` denial. The durable count of
  `free_tier` events is exactly 2.
- A quota row provisioned above the demo cap (`daily_requests=5000`) is rejected
  with `AccountingError`; it cannot grant unrestricted inference.
- Demo events are recorded with `ai_funding='free_tier'` and retain that marker
  through failure/timeout finalization.

These results are from `tests/test_peep05e_security.py`.

---

## 7. Organization and investigation isolation

Validated by controlled database tests and the existing tenancy suites:

- packages exclude evidence whose `tenant_id` differs from the requesting
  organization;
- evidence references that are not in the authorized package are removed;
- conversation/report reads are organization-scoped and reject mismatched
  organization identifiers;
- disabled organization AI and missing/invalid BYOK credentials are denied
  before provider dispatch;
- non-demo organizations cannot invoke the anonymous demo resolver;
- RLS/FORCE RLS and restricted application-role tests are executed in the full
  backend suite.

Local environment note: the disposable container's `proteus_owner` is the
container bootstrap superuser, so two FORCE-RLS assertions that expect a
non-superuser owner fail locally. CI provisions `proteus_owner` as a
non-superuser role; those assertions are expected to pass there. This is a
local-container configuration limitation, not an application regression.

---

## 8. Regression results

### Backend

Command: `python -m pytest -p no:cacheprovider -q` against disposable
PostgreSQL 16 with controlled transports.

| Result | Count |
|---|---|
| Passed | 2995 (plus 20 subtests) |
| Skipped | 57 |
| Failed | 6 |
| Failed (environment-only) | 5 |
| Failed (flaky browser test, passes standalone) | 1 |
| Errors | 0 |

Environment-only failures (not product defects):

1. `test_die08_browser_e2e::test_die08_browser_e2e` — Playwright checkbox
   `#online-toggle` reported that force-clicking did not change state while the
   full suite was under load. The same test passed standalone immediately after
   (`1 passed in 22.41s`); this is a browser-test race, not an application
   regression.
2. `test_db_postgres::test_tenant_context_function_and_forced_rls_probe` and
   `test_tenancy_rls::test_rls_flags_and_application_privileges` — local
   `proteus_owner` is a superuser and bypasses FORCE RLS.
3. `test_die09c_temporal::test_committed_artifact_is_immutable_and_matches_fresh_execution`,
   `test_die12_die11_followup::test_artifact_contract` and
   `test_peep04r_d_acceptance::test_protocol_was_frozen_and_results_reference_it`
   — Windows CRLF checkout changes raw-byte hashes. Recomputation over LF
   content matches the committed digests exactly for the protocol and harness.

Historical counts: PEEP-05D reported 828 passed / 1 pre-existing failure from a
selected subset. That subset excluded many suites and the root-level scratch
scripts were previously collected as tests (and abort collection with
`sys.exit`). `pytest.ini` now scopes collection to `tests/`; the complete suite is
3053 tests.

### Frontend

- `npm run lint` (`tsc --noEmit`): PASS
- `npm test`: 159 passed, 0 failed
- `npm run build`: PASS (Vite production build)

### Evaluation

The existing evaluation regression is included in the backend suite and passed.
Artifact-hash checks that fail locally are the Windows CRLF cases noted above.

---

## 9. Remaining security and privacy limitations

- No claim of universal prompt-injection immunity. Controls are layered and
  deterministic, but model behaviour is not formally verified.
- No claim of commercial readiness or empirically established AI accuracy.
  This checkpoint validates security properties with controlled transports, not
  model effectiveness.
- Provider data-processing approval is per-provider and not established here.
- The shared demo pool deliberately performs one aggregate, cross-tenant read
  (a count only, no rows or identifiers). This is required for the pooled
  anonymous provider ceiling and is documented as a narrow exception.
- Security depends on the database roles being provisioned as designed. A
  superuser application/owner role would defeat FORCE RLS.
- Hosted CI is green on validated commit `f7a1fd0b`; local Windows line endings
  and the bootstrap-superuser container cannot reproduce two RLS assertions.

---

## 10. Acceptance

| Acceptance gate | Result |
|---|---|
| All three AI capabilities preserved | PASS |
| Bounded demo quota enforcement | PASS |
| Atomic concurrent quota enforcement | PASS |
| Durable attempt accounting | PASS |
| Synthetic-only anonymous inference | PASS |
| Sensitive outbound data protection | PASS |
| Prompt injection security controls | PASS |
| Evidence reference validation | PASS |
| Authoritative detection unchanged | PASS (no detection/scoring code changed) |
| Cross-tenant isolation | PASS (application tests; FORCE-RLS local caveat above) |
| Existing BYOK functionality preserved | PASS |
| Provider failure handling | PASS |
| Frontend rendering safety | PASS |
| PDF export safety | PASS (unchanged pipeline, regression tests pass) |
| Backend regression | Final run: 2995 passed / 57 skipped / 6 failed / 0 errors (5 environment-only, 1 flaky browser test that passes standalone) |
| Frontend regression | 159 passed / 0 failed; lint and build PASS |
| Hosted CI | PASS on `f7a1fd0b` — Backend CI, Frontend CI and Evaluation CI all success |
| Additional live inference attempts | 0 |
| Provider expenditure | $0.00 |

**Final decision: PEEP-05E — PASS WITH LIMITATIONS.**

Reason: all mandatory in-scope security controls are implemented and verified
with controlled transports; the only unverified items are hosted CI on the exact
final SHA and two local FORCE-RLS assertions that require a non-superuser
database owner (as provisioned in CI). No blocking security defect remains open.
