# DIE-05B — Targeted Ownership and Browser Safety Follow-up

**Status:** implemented and executed against a verified disposable PostgreSQL and a
controlled loopback browser fixture. No live scanning, no production discovery
changes, no Neon/shared credentials, and no commit/push were performed.

## Validation honesty

Executed (venv `ci2-clean-venv`, `PYTHONDONTWRITEBYTECODE=1`):

- `python db_safety.py` → `PASS mode=B` (explicit `PROTEUS_TEST_*` URLs, operator
  authorization and database-side disposable marker; no application `.env` used).
- `python -m alembic upgrade head` → all revisions `0001…0011` applied.
- `python -m pytest tests/test_ownership_integration.py tests/test_inspection_scheduling.py
  tests/test_ownership_db_safety_followup.py tests/test_inspection_pipeline.py
  tests/test_domain_ownership.py -q` → **123 passed**.
- Standalone source-derived diagnostic (temporary script, no repo edits) that read
  the *actual* nested `COMPROMISE_SIGNAL_KEYS`/`_independent_compromise` out of
  `app.py` via AST and fed it real `assess_domain` signals: current code returned
  `True` for a generic login form (`credential_form`, `external_form_action`).

Not executed: live DNS/network scanning, production/staging environments, Neon,
the full repository suite. Two `PytestUnraisableExceptionWarning` messages about
unclosed asyncio transports appeared during Playwright teardown; they are warnings
in pre-existing browser fixture code, not test failures. No CVSS score is claimed.

Files owned and changed: `app.py` (narrow compromise-path correction only),
`domain_ownership/integration.py`, `tests/test_ownership_integration.py`,
`tests/test_inspection_scheduling.py`, new `tests/test_ownership_db_safety_followup.py`,
and this document. No other file was modified.

## 1. Observed evidence → finding pipeline (F-1, Medium — fixed)

Trace verified in production code:

1. **Observed website evidence** — `BrowserService.inspect` extracts forms, brand
   mentions and images as `EvidenceItem`s (`core/inspection/browser.py:720-963`).
   The orchestrator converts them to `InspectionResultSchema`
   (`navigation_result_to_schema`, `:1395-1545`).
2. **Assessment signals** — `app._run_scan_job` re-assesses with `assess_verification`
   and `assess_domain`; `calculate_risk` emits keys such as `credential_form`,
   `payment_form`, `external_form_action`, `brand_in_page_title` and
   `blocklist_confirmed_hit` (`core/analysis/risk.py:364-520`).
3. **Independent-compromise determination** — `app._independent_compromise`
   (`app.py:141-146`).
4. **Ownership adjustment** — `ownership_adjustment`
   (`domain_ownership/integration.py:342-390`) decides suppression vs preservation.
5. **Final finding** — `app.py:759-801` suppresses or emits the finding.

**Defect (confirmed):** the production compromise key set previously included
`payment_form`, `credential_form` and `external_form_action`. A verified-owned site
with an ordinary login/payment form, a brand mention/logo, or a third-party auth
destination was therefore classified `INDEPENDENT_COMPROMISE`, forcing
`preserve_compromise=True` and bypassing verified-ownership suppression — a
false positive against a legitimate owner.

**Fix:** `COMPROMISE_SIGNAL_KEYS` is now module-level and contains only corroborated
external abuse signals — `blocklist_confirmed_hit`, `threat_intel_flagged`,
`phishing_threat_tag` (`app.py:136-146`). Page-content context can no longer override
verified ownership; independently established abuse is still preserved. An ownership
lookup failure yields an explicit `UNKNOWN`/`LOOKUP_FAILED` decision, never a
protection claim and never abuse evidence. Regression tests drive the real
`assess_domain` → `_independent_compromise` → `ownership_adjustment` chain for generic
login, payment, external third-party auth, brand/logo-only, all three threat-intel
signals, and lookup failure (`tests/test_ownership_integration.py:466-...`). A domain
that is *not* owned still emits a finding via the unaffected self-impersonation path.

## 2. Ownership boundaries (F-2, Medium — fixed)

Verified `github.io` previously covered `tenant.github.io` because the helper used
only the ICANN registrable domain with `private=False`. A PSL private/public suffix
is not an owned apex: DNS suffix equality must not authorize independently operated
hosted tenants.

`_covers` now also parses the verified host in **private** PSL scope and refuses
apex-to-descendant coverage unless `private_registrable_domain == canonical_hostname`
(`domain_ownership/integration.py:148-171`). Exact-host coverage is preserved. Tests
cover exact host, apex descendants, delegated subdomains (exact host only),
`github.io`/`blogspot.com`/`s3.amazonaws.com`/`co.uk` suffix boundaries, confusable
hosts, and unknown-suffix uncertainty (`tests/test_ownership_integration.py:283-...`).
Uncertain states remain `UNKNOWN` with evidence preserved.

## 3. Ownership DB safety (no defect; 8 DB-backed tests passed)

`tests/test_ownership_db_safety_followup.py` is gated on mode B (verified disposable
marker) and reads exclusively through the restricted `proteus_app` role with
transaction-local `app.current_organization_id`. Seed/teardown use the supplied
superuser URL of the same disposable instance. Verified results: restricted-role
context load (asserted `current_user/session_user == proteus_app`), cross-tenant
denial under FORCE RLS with the foreign row proven to exist, the real
`domain_conflict_exists`/`register_domain_claim` definer path, revocation, expiry,
ownership change during a scan (immutable snapshot), stale snapshot vs fresh lookup,
and an injected `REVOKE SELECT` lookup failure restored in `finally`. These are
**DB-backed**, distinct from the helper/mocked tests in `test_ownership_integration.py`
and the fixture-driven browser tests. No BLOCKED item remains for this task.

## 4. Browser fixture isolation (no defect; revalidated)

`tests/test_inspection_scheduling.py` now revalidates: explicit enable-flag values
(`0/false/no/off/empty` rejected), DI via `path=` as the preferred path without the
flag, staging/production rejection for both env and DI paths, caller-supplied URLs
and `fixture_domain` values unable to activate an unmapped domain, canonical-key and
loopback-only mapping validation, and redirects outside the exact mapped origin
(different loopback port) recorded as `POLICY_BLOCKED`. Existing tests already cover
in-origin redirects and external-NAT redirects. All 22 tests pass.

## Findings and severity

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-1 | Medium | Generic form/brand/external-action signals treated as independent compromise, overriding verified ownership | Fixed; regressions pass |
| F-2 | Medium | Hosting/public suffix apex could authorize independently operated tenants | Fixed; regressions pass |
| F-3 | Informational | Browser fixture isolation requires explicit enable, loopback-only mapping, redirect revalidation | Verified; tests added |
| F-4 | Informational | Restricted-role RLS, conflict definer, revocation/expiry/staleness, lookup failure | Verified DB-backed (8 passed) |

Residual: DNS-rebinding TOCTOU and egress control remain deployment responsibilities
(accepted from DIE-04). Live scanning and production configurations were out of scope.
