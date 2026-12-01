# PROTEUS Mail Shield final validation

- **Repository** `C:\Users\Student\Downloads\PROTEUS`
- **Branch** `feature/mail-shield`
- **Baseline** `ef05d5d`
- **Validation date** 2026-11-30, Asia/Baku
- **Verdict** READY WITH LIMITATIONS

## Executive summary

The final review covered the tracked integration changes and all untracked Mail Shield files. It checked SPF qualifiers, recursive includes and redirects, macro syntax and budgets. It checked DKIM, DMARC, MTA-STS, TLS-RPT and MX parsing, evidence and status mapping, plus audit orchestration, FastAPI authorization and React rendering. Protocol references and supported behavior are in the [Mail Shield architecture documentation](architecture/MAIL_SHIELD.md).

The focused backend regressions, frontend tests and mocked browser integration passed. Live audits against four public domains succeeded when given the existing Windows-configured resolver for the diagnostic process. The default Python resolver remained unavailable in this execution context. The full suite remained affected by baseline failures and missing disposable PostgreSQL. No database migrations or shared Neon tests ran.

## Defects fixed

| Finding | Correction and regression coverage |
| --- | --- |
| RSA 1024 DKIM keys returned a size warning before hash and service eligibility were checked | Check eligibility first. A SHA-1-only key now returns a failure. |
| Invalid DMARC destinations could coincide with an unqualified enforcement pass | Validate `rua` and `ruf` URI syntax, preserve legacy size suffix handling, and report malformed destinations separately from enforcement. |
| TLS-RPT accepted malformed URI characters | Validate URI characters, escapes and supported destination schemes before passing. |
| MX NXDOMAIN looked like implicit MX | Report that the domain does not exist. Keep implicit MX for domains with no explicit exchange. |
| A fetched MTA-STS policy could pass vacuously with null MX | Return `NOT_CHECKED` and preserve the observed policy and null MX evidence. |
| Advertised MTA-STS with definitive absence of both policy-host address families looked like a transport failure | Report missing policy-host configuration and perform no HTTPS fetch. |
| Public-looking IPv6 transition addresses could reach the policy transport | Reject mapped, 6to4, Teredo and well-known translation ranges, plus nonglobal and prohibited addresses, before connecting. |
| A default resolver with an empty nameserver list was mislabeled as upstream SERVFAIL | Return `SOURCE_UNAVAILABLE` with zero DNS queries. |
| Published audit evidence included unrelated TXT values and resolver infrastructure addresses | Keep matching SPF, DMARC, MTA-STS and TLS-RPT policy TXT and retain query metadata. Identify the DNS source without returning its IP address. |

## Security and authorization

- The POST route requires an authenticated session, trusted Origin and valid CSRF token. The mounted API tests exercised unauthenticated, wrong-Origin, missing-CSRF, oversized, invalid and successful requests. The audit is stateless and returns public configuration observations. It reads no tenant-owned audit records and persists no results. Production session and RLS behavior still require disposable PostgreSQL validation.
- Domain and composed DNS names are validated with IDNA and length limits. Selectors are explicit, normalized and capped at eight. Per-request DNS caching and budgets, a 16 KiB body cap and four concurrent audits per process bound ordinary resource use. A deployment-wide quota is outside this implementation.
- MTA-STS uses only the derived HTTPS host and fixed policy path. The transport pins a vetted public IP, verifies the policy hostname and TLS certificate, follows no redirects and imposes deadlines and response limits. Tests cover forbidden addresses, rejected redirects, bad media types, incomplete and oversized responses. The normal DNS resolver should have a public view appropriate to a public audit.
- The UI renders records as text. The browser test displayed HTML-like text without executing it. Findings describe mail configuration. They do not add phishing, SIEM/Wazuh or NIST scoring signals.
- Repository status and diffs were reviewed against the original worktree. The delivery scope contains no environment files, credentials, screenshots or generated benchmark output. A pattern scan for private-key blocks, credential-bearing database URLs and common API-key formats returned no tracked delivery matches. This was a targeted local scan.

## Live DNS and public-domain audits

The initial four PowerShell diagnostic commands returned `Access is denied` after about 1.26–1.33 seconds in the initial restricted execution context. After loopback/network permission was granted for validation, all four commands succeeded without changing DNS settings.

| Diagnostic | Independent observation | Elapsed |
| --- | --- | ---: |
| `Resolve-DnsName google.com -Type TXT` | SPF published with `~all` | 1,244 ms |
| `Resolve-DnsName _dmarc.google.com -Type TXT` | DMARC `p=reject` | 98 ms |
| `Resolve-DnsName google.com -Type MX` | MX preference 10, `smtp.google.com` | 50 ms |
| `Resolve-DnsName google.com -Type TXT -Server 8.8.8.8` | Independently confirmed the same SPF policy | 220 ms |

The application process still saw zero configured nameservers in its dnspython resolver. Before the fix, four default audits each showed five misleading `SERVFAIL` results in about 1 ms. After the fix they reported source unavailable, zero DNS queries and `UNKNOWN` for the affected checks. Windows-native DNS succeeded, and a direct DNS request to the same resolver already configured in Windows also succeeded. The observed problem is resolver discovery in the Python execution environment. No upstream DNS SERVFAIL response was observed. A diagnostic-only resolver instance used the existing Windows endpoint with no DNS setting changes.

| Public domain | Local time | Runtime | Queries | Mail Shield outcome | Independent Windows DNS comparison |
| --- | --- | ---: | ---: | --- | --- |
| google.com | 16:38:29 | 1.134 s | 8 | SPF warning, DMARC/MTA-STS/TLS-RPT/MX pass | SPF softfail, reject policy, STS and TLS-RPT advertisements, one MX |
| microsoft.com | 16:38:30 | 1.352 s | 13 | SPF/DMARC/MTA-STS/TLS-RPT/MX pass | SPF hard fail for unmatched senders, reject policy, STS and TLS-RPT advertisements, one MX |
| cloudflare.com | 16:39:53 | 1.168 s | 13 | SPF unknown from a dynamic macro, DMARC/TLS-RPT/MX pass, MTA-STS fail | SPF and reject policy, STS and TLS-RPT advertisements, four MX records. Mail Shield received NODATA for both policy-host address families. |
| example.com | 16:38:32 | 0.411 s | 5 | SPF/DMARC/MX pass, MTA-STS not applicable, TLS-RPT missing warning | SPF hard fail, reject policy, no STS or TLS-RPT advertisement, null MX |

The evidence sources were Windows-native `Resolve-DnsName`, the existing Windows-configured resolver used by Mail Shield and actual HTTPS policy responses for Google and Microsoft. No DKIM selectors were supplied, so DKIM was `NOT_CHECKED` for all four. These observations are point-in-time configuration results.

## Dashboard and integration

The normal `python -m uvicorn app:app --port 8002` attempt with dotenv disabled failed during existing inspection startup because sandboxed Chromium closed. The machine had no authorized disposable PostgreSQL endpoint and Docker's Linux engine was unavailable. Startup security settings were preserved. The separate fixture used Vite on port 3000, Uvicorn serving the real FastAPI app on port 8000 with fixture-only session and DNS/HTTPS dependencies, and installed Chrome. Its startup mode and results do not demonstrate a database-backed session.

The fixture verified login redirection, domain and optional selector input, selector normalization, loading and duplicate-submit prevention, validation errors, all five assessment statuses, missing and unavailable evidence, severity, recommendations and DNS and HTTPS evidence. It checked desktop at 1440 px and mobile at 390 px, with no page-level horizontal overflow, uncaught JavaScript exception or unexpected 5xx. The existing workspace navigation scrolls horizontally on narrow screens. Screenshots are delivered separately and show **mocked** data.

- `mail-shield-dashboard.png`
- `mail-shield-audit-fixture.png`
- `mail-shield-dns-failure-mobile-fixture.png`

## Reproducible test commands and results

Backend commands ran from the repository root with `PYTHON_DOTENV_DISABLED=1`, `PROTEUS_LIVE_DNS=0` and the repository database static preflight. The full-suite command below uses `$validationDir` for the isolated work directory. The full suite used the local `PLAYWRIGHT_BROWSERS_PATH` installation.

```powershell
.\.venv\Scripts\python.exe -c "from db_safety import static_preflight; static_preflight()"
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q tests/test_mail_security_dns.py tests/test_mail_security_spf.py tests/test_mail_security_audit.py
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q -rs tests/test_mail_security_dns.py tests/test_mail_security_spf.py tests/test_mail_security_audit.py tests/test_native_dns_improvements.py tests/test_enrichment_cache.py tests/test_enrichment_collectors.py tests/test_enrichment_models.py tests/test_enrichment_reliability.py tests/test_enrichment_sources.py tests/test_auth.py tests/test_tenancy_api.py tests/test_tenancy_rls.py tests/test_api.py tests/test_preferences_api.py tests/test_url_risk_api.py tests/cp92i_ar/test_db_safety.py
.\.venv\Scripts\python.exe -u -m pytest -p no:cacheprovider -q --tb=short -r fE --junitxml="$validationDir\delivery-backend.xml"
npm.cmd test
npm.cmd run lint
npm.cmd run build
```

| Run | Results |
| --- | --- |
| Mail Shield backend | 150 passed, 26 subtests passed, 0 skipped, 0 failed, 0 errors |
| Targeted backend regressions | 217 passed, 80 skipped, 38 subtests passed, 0 failed and 0 errors. All 80 skips required disposable PostgreSQL credentials. |
| Full backend | 1,882 passed, 522 skipped, 32 failed, 19 errors and 46 subtests passed in 205.74 s. |
| Frontend | 107 passed, 0 skipped, 0 failed, 0 errors with Vite/FastAPI fixture available |
| Browser fixture | Passed desktop/mobile rendering and real application route checks with injected auth, DNS and HTTPS fixtures |
| TypeScript and build | Passed. Vite emitted a bundle-size advisory. |

The previous 1,866-pass run used the earlier implementation. The intermediate rerun during this review recorded 1,879 passed, 522 skipped, 32 failed and 19 errors. The latest full suite's failing and errored node IDs were compared to the unchanged Windows checkout at `ef05d5d`. All 51 matched the unchanged baseline. The isolated browser subset reproduced 28 failures and 19 errors associated with existing sandboxed Chromium startup. Four additional pre-existing failures were Windows checkout artifact and hash mismatches. The 522 skips included 501 disposable PostgreSQL cases, 18 external snapshot cases, one opt-in streaming case and two opt-in live cases.

<details>
<summary>All pre-existing failure and error node IDs</summary>

- FAILED ? Windows checkout artifact/hash ? `tests/discovery/test_whoisfreaks_adapter.py::test_replay_metrics_artifact_is_measured_and_explicit`
- FAILED ? Windows checkout artifact/hash ? `tests/evaluation/test_die08_visual.py::test_manifest_hashes_match_local_files`
- ERROR ? sandboxed Chromium ? `tests/test_die09c_reference_api.py::test_reference_endpoints_auth_csrf_role_and_tenant`
- ERROR ? sandboxed Chromium ? `tests/test_die09c_reference_api.py::test_screenshot_resolves_durable_content_identity`
- FAILED ? Windows checkout artifact/hash ? `tests/test_die09c_temporal.py::test_committed_artifact_is_immutable_and_matches_fresh_execution`
- FAILED ? Windows checkout artifact/hash ? `tests/test_identity.py::test_manifest_records_authoritative_data_versions_and_hashes`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_browser.py::test_browser_service_idempotent_start`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_browser.py::test_browser_service_start_stop`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_browser.py::test_real_browser_invalid_scheme`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_browser.py::test_real_browser_local_navigation`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_forms_images.py::test_brand_none_is_safe`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_forms_images.py::test_brand_present_is_detected`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_forms_images.py::test_failed_and_blocked_images_are_not_logo_evidence`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_forms_images.py::test_form_classification_distinguishes_registration_and_login`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_forms_images.py::test_form_values_are_never_read`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_blocked_redirect_preserved_in_result`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_js_navigation_is_client_side_only`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_meta_refresh_distinct_and_has_no_status`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_redirect_chain_records_each_hop_without_client_side_duplicates`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_redirect_loop_still_fails_safely`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/abs-302]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/code/301-301]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/code/302-302]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/code/307-307]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/code/308-308]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/proto-302]`
- ERROR ? sandboxed Chromium ? `tests/test_inspection_redirect_evidence.py::test_relative_and_absolute_locations_recorded_once[/rel-302]`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_remediation_lifecycle.py::test_effective_browser_launch_has_no_no_sandbox`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_remediation_lifecycle.py::test_failed_inspection_then_successful_inspection`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_remediation_lifecycle.py::test_orchestrator_three_sequential_findings`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_remediation_lifecycle.py::test_three_sequential_inspections_share_one_browser`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_request_interception.py::test_real_browser_cleanup_after_failed_interception`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_request_interception.py::test_real_browser_request_interception_permits_and_blocks`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_budget_exhaustion`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_connection_failure_is_inconclusive`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_controlled_brand_page`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_explicit_http_status_preserved`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_fixture_redirect_outside_mapped_origin_is_blocked`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_inspection_precedes_eligibility`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_navigation_timeout_is_inconclusive`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_no_duplicate_evidence_counting`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_partial_extraction_distinguished`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_policy_blocked_redirect_preserved`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_redirect_is_distinct_outcome`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_scan_completes_after_browser_failure`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_screenshot_shared_registry`
- FAILED ? sandboxed Chromium ? `tests/test_inspection_scheduling.py::test_successful_page_and_generic_login`
- FAILED ? sandboxed Chromium ? `tests/test_visual_inspection.py::test_favicon_outcomes_are_bounded_and_local`
- FAILED ? sandboxed Chromium ? `tests/test_visual_inspection.py::test_page_and_console_errors_are_observed`
- FAILED ? sandboxed Chromium ? `tests/test_visual_inspection.py::test_render_stability_is_time_bounded`

</details>

## Delivery scope and pull request

Include exactly these paths after review. Keep screenshots and local execution logs outside the repository.

- Integration and dependencies — `app.py`, `deploy/requirements.txt`
- Backend — `core/mail_security/__init__.py`, `audit.py`, `dns_client.py`, `models.py`, `mta_sts.py`, `policies.py`, `routes.py`, `spf.py`
- Frontend — `frontend/src/App.tsx`, `frontend/src/app/router.tsx`, `frontend/src/app/layouts/SiteHeader.tsx`, `frontend/src/api/mailShield.ts`, `frontend/src/app/pages/MailShieldPage.tsx`, `frontend/src/styles/mail-shield.css`
- Tests — `tests/test_mail_security_audit.py`, `tests/test_mail_security_dns.py`, `tests/test_mail_security_spf.py`
- Documentation — `docs/architecture/MAIL_SHIELD.md`, `docs/mail_shield_final_validation.md`

The final review scope is 21 files relative to HEAD. Five tracked files account for 18 inserted lines and 1 deleted line. Sixteen new files account for 4,079 lines. Nothing is staged.

**Suggested commit** `feat(mail-shield): add authenticated email security audits`

**Pull request title** Add Mail Shield email security audits and dashboard

### Proposed pull request description

Adds an on-demand email security audit for signed-in PROTEUS users. The workspace page calls a CSRF-protected FastAPI endpoint that evaluates SPF, explicitly supplied DKIM selectors, DMARC, MTA-STS, TLS-RPT and MX. Results include configuration status, severity, evidence and remediation. Audits require no new database schema.

The review tightened DKIM eligibility, report URI validation, NXDOMAIN and Null MX handling, MTA-STS policy-host and SSRF checks, resolver availability classification and evidence disclosure. DNS and HTTPS collection are bounded. The browser renders untrusted policy text literally.

Validation included the Mail Shield backend suite, related regressions, frontend tests, type checking, a production build, a browser fixture and four controlled public-domain audits. The existing backend baseline failures, database-dependent skips and the execution environment's default resolver and sandboxed Chromium limitations are detailed in the validation report.

### Approval boundary

The work is ready to review as a PR with the stated limitations. Treat normal startup, real session validation and default resolver discovery as deployment-environment verification gates. No commit, push, merge, PR or shared Neon operation was performed.

