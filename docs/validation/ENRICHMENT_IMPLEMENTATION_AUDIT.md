# PROTEUS Phase 4 Stage 2A — Enrichment Implementation Audit (Corrected)

**Status:** Corrected and closed — supersedes the previous Stage 2A audit, whose headline findings were disproven by direct inspection and execution.
**Date:** 2026-11-21
**Basis:** Repository state at commit `e425e43`, plus one working-tree change (`tests/test_enrichment_collectors.py`) created during this correction.
**Verification type:** Source-code verification and mocked unit tests. **No live network validation has been performed** (that is Stage 2B).

---

## 1. Repository verification

| Property | Value |
|---|---|
| Branch | `main` |
| HEAD | `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` (merge commit) |
| Remote tracking | `main...origin/main [ahead 3]` (not pushed) |
| Working tree | Exactly one modified file: `tests/test_enrichment_collectors.py` |
| `core/enrichment/dns.py` | **No changes** — `git diff --stat core/enrichment/dns.py` returns empty; file is byte-identical to HEAD |
| Full suite | **189 passed, 0 failed, 2 warnings, 8 subtests passed** in 126.56 s (re-run for this audit, not assumed) |
| Focused collectors suite | **13 passed, 4 subtests passed** in 0.08 s |

### Exact diff of `tests/test_enrichment_collectors.py` (vs HEAD)

`1 file changed, 80 insertions(+), 2 deletions(-)` — the two deletions are the two import lines replaced:

1. `from dns.exception import Timeout` → `from dns.exception import DNSException, Timeout`
2. `from core.enrichment.dns import lookup_dns` → `from core.enrichment.dns import _SOURCE, lookup_dns`

plus **7 new failure-path tests appended** (Section 2.1). No existing test was removed or weakened; `test_invalid_hostname_is_rejected_before_fetching` — which a previous working tree had deleted — is present and matches HEAD.

---

## 2. Corrected findings

### 2.1 DNS — SEC-001 withdrawn

**SEC-001 ("UnboundLocalError in `_resolve()` on DNS failure") is a false positive and is formally withdrawn.**

**Why the report was wrong.** In `core/enrichment/dns.py`, `_resolve()` (line 47) has a `try` at line 53 with two handlers:

- `except NXDOMAIN` (line 57) returns `LookupResult(..., source=_SOURCE, ...)`
- `except (DNSException, OSError)` (line 61) returns `LookupResult(..., source=_SOURCE, ...)`

`_SOURCE` is the **module-level constant** `"_SOURCE = "System DNS""` (line 18). The handlers pass it as a *keyword argument*; they never read the local variable `source`. The local assignment `source = f"DNS resolver {answer.nameserver}" ...` occurs at line 67, **only on the success path after the `try` block**. The previous audit misread the keyword argument name `source=` in the handlers as a read of the local `source`. Python raises `UnboundLocalError` only when a local name is *read* before assignment — which never happens on any path here.

**Empirical confirmation** (executed against the committed implementation with a mocked resolver):

```
NXDOMAIN  -> LookupStatus.NO_RECORDS   | source = System DNS | detail = NXDOMAIN
DNSEx     -> LookupStatus.LOOKUP_FAILED | source = System DNS | detail = DNSException
OSError   -> LookupStatus.LOOKUP_FAILED | source = System DNS | detail = OSError
(no UnboundLocalError raised)
```

**Why production DNS code did not need modification.** The reported defect did not exist. The temporary `source = _SOURCE` line that had been added to `dns.py` for this non-bug was removed, restoring the file to its committed state (empty diff). No production file carries any change from this audit.

**Duplicate test definitions caused earlier test copies to be shadowed.** The previous working tree contained **two definitions of each of seven DNS test functions** in `DnsCollectorTests`. Python keeps only the *last* definition in a class, so the first (correct) copies never ran; the shadowing copies ran instead and failed:

- Four used names never imported (`_SOURCE`, `DNSException`) → `NameError`
- `test_successful_a_record_lookup` returned one A-record answer for **every** record type, so the TXT branch parsed A rdata → `AttributeError: 'A' object has no attribute 'strings'`
- `test_empty_answer_returns_no_records` asserted `data == ()`, contradicting the `NO_RECORDS ⇒ data=None` convention (below) → `AssertionError: None != ()`

The duplicate block was deleted, the missing imports were added, and the wrong assertion was corrected to `assertIsNone`. One authoritative copy of each test remains; the file now has 13 unique test names and no shadowing.

**Seven additional failure-path tests** (all passing, all mocked — no network):

| # | Test | Verifies |
|---|---|---|
| 1 | `test_successful_a_record_lookup` | Happy path: per-record-type routing by `(name, record_type)`, `FOUND` with data, provenance `DNS resolver 192.0.2.53` |
| 2 | `test_nxdomain_returns_no_records` | `NXDOMAIN` → `NO_RECORDS`, source `System DNS`, detail `NXDOMAIN` |
| 3 | `test_dns_exception_returns_lookup_failed` | `DNSException` → `LOOKUP_FAILED`, detail = exception class name |
| 4 | `test_os_error_returns_lookup_failed` | `OSError` → `LOOKUP_FAILED`, detail = exception class name |
| 5 | `test_no_resolver_configured_returns_source_unavailable` | No resolver → `SOURCE_UNAVAILABLE`, detail `No DNS resolver configured` |
| 6 | `test_empty_answer_returns_no_records` | Empty answer → `NO_RECORDS`, provenance preserved, **`data is None`** |
| 7 | `test_one_record_type_failure_does_not_affect_others` | One record type failing does not corrupt sibling record types |

Also restored: `test_invalid_hostname_is_rejected_before_fetching` (invalid host raises `ValueError` **before** `Resolver` is instantiated — `ascii_hostname()` at `dns.py:96` precedes `_resolver()` at line 97).

**The established `NO_RECORDS` convention uses `data=None` — confirmed and enforced by the model.** `LookupResult.__post_init__` (`core/enrichment/models.py:35`) requires `(status == FOUND) == (data is not None)`, so a `NO_RECORDS` result *cannot* carry data. `dns.py:74` returns `NO_RECORDS` without a `data` argument (defaults to `None`), and `_policy()` (`dns.py:86-88`) explicitly sets `data=None` when SPF/DMARC filtering leaves no match. The corrected test asserts `assertIsNone(result.a.data)` accordingly.

### 2.2 Certificate Transparency — MED-002 withdrawn

Inspected `core/enrichment/certificates.py`. The claimed "non-dict entry → AttributeError" defect **does not exist**:

```python
# certificates.py:29
if not isinstance(entry, dict) or not isinstance(entry.get("name_value"), str):
    raise ValueError("Invalid crt.sh certificate entry")
```

The `isinstance(entry, dict)` check short-circuits **before** any `.get()` call, so a non-dict entry raises `ValueError`, never `AttributeError`. `_lookup()` catches `ValueError` at line 55 and returns `LOOKUP_FAILED`. **MED-002 is not retained.**

**Behavior clarification (not a defect):** a malformed entry fails the **whole lookup** with `LOOKUP_FAILED` (fail-closed); it is *not* skipped. The previous audit's error table ("skipped (continue, not fail)") was incorrect — the only `continue` in the loop (line 36) applies to well-formed entries that do not match the target domain.

### 2.3 RDAP — LOW-002 withdrawn

Inspected `core/enrichment/rdap.py` vCard parsing (`_registrar`, lines 34-47):

```python
# rdap.py:40 — card structure guarded
if not isinstance(card, list) or len(card) != 2 or not isinstance(card[1], list):
    continue
# rdap.py:43 — length checked before indexing
if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
    name = _text(item[3])
```

`len(item) >= 4` is verified before `item[3]` is read, and non-list items are rejected by `isinstance`. **An IndexError on malformed vCard entries is not possible. LOW-002 is not retained.**

### 2.4 Test coverage — corrected inventory

The previous audit listed two test files that **do not exist**: `tests/test_enrichment_network.py` and `tests/test_enrichment_browser.py`. The actual suite is 11 files, 178 test functions, **189 collected cases** (one function carries 12 `parametrize` cases in `test_inspection_network.py`).

**Unit tests (pure logic, no I/O):**

| File | Tests | Covers |
|---|---|---|
| `test_analysis.py` | 6 | Analytical logic, scoring, confidence, correlation, impact |
| `test_engine.py` | 16 | Offline detection engine regressions |
| `test_enrichment_models.py` | 2 | `LookupResult` contract enforcement (`__post_init__` invariants) |
| `test_enrichment_cache.py` | 9 | Cache reuse, TTLs, per-provider retry delays, `Retry-After` parsing (4 subtests) — mocked clock and fetch |
| `test_inspection_network.py` | 23 | SSRF / URL-scheme / IP-literal validation (12 parametrized cases) |

**Mocked provider tests (patched `Resolver` / `fetch_json` / Playwright — never contact a provider):**

| File | Tests | Covers |
|---|---|---|
| `test_enrichment_collectors.py` | 13 | RDAP (3) and DNS (10) provider responses, error classes, provenance (4 subtests) |
| `test_enrichment_sources.py` | 7 | VirusTotal, URLhaus, crt.sh, RIR/registration collectors |
| `test_inspection_evidence.py` | 36 | Evidence integrity, form/redirect/screenshot capture with `MagicMock` pages |
| `test_inspection_browser.py` | 20 | `BrowserService` unit tests + **2 real-browser tests gated on the Playwright import**, which start Chromium against a **local 127.0.0.1** server only (and are SSRF-blocked anyway) |

**In-process integration tests (ASGI `TestClient`, no sockets, no external network):**

| File | Tests | Covers |
|---|---|---|
| `test_api.py` | 23 | API contract: scan submit/status/results, exports, error codes |
| `test_inspection_pipeline.py` | 23 | Full scan pipeline with `inspect_websites=True`; module docstring states "Uses mocked browser and local FastAPI TestClient. Never contacts external" |

**Live integration tests: none.** Zero test files contact external providers; every provider test patches the transport. Live validation is Stage 2B (per `LIVE_VALIDATION_RUNBOOK.md`).

### 2.5 Cross-provider audit — retained verified findings

All items below were re-verified against source. They are **source-code facts**, not live observations.

**Provider timeouts** (defaults; the scan pipeline overrides some):

| Provider | Default timeout | In pipeline (`resolver.py:163-171`) |
|---|---|---|
| DNS / PTR | 3.0 s (`dns.py:92,107`) | 2.0 s (DNS), 3.0 s (IP) |
| RDAP (domain / IP network) | 5.0 s (`rdap.py:139,151`) | default 5.0 s |
| Certificate Transparency | 5.0 s (`certificates.py:63`) | default 5.0 s |
| Reputation | 5.0 s (`reputation.py:101`) | default 5.0 s |
| IP infrastructure | 5.0 s (`infrastructure.py:14`) | 3.0 s |

**Retry behavior:** there are **no automatic retries anywhere**. The word "retry" in `cache.py` refers to *delay bookkeeping*: a `429`, or a `503` with `Retry-After`, records a per-provider delay (default 60 s; `Retry-After` honored as delta-seconds *or* HTTP-date, `http.py:56-71`). While the delay is active, lookups return `SOURCE_UNAVAILABLE` with `retry_after_seconds` **without contacting the provider** — a rate-limit circuit breaker, not a retry loop.

**Caching** (`EnrichmentCache`, `cache.py`): bounded LRU (512 entries); `FOUND` TTL 300 s; `NO_RECORDS` TTL 60 s; `LOOKUP_FAILED` / `SOURCE_UNAVAILABLE` results are **not cached** (failures are retried next call, subject to provider delays); per-provider locks serialize concurrent requests to the same provider; `cache=None` bypasses caching entirely. In-memory only — lost on process restart.

**Error classification** (all `LookupStatus` values are used as designed):

- DNS: `NXDOMAIN → NO_RECORDS`; `DNSException/OSError → LOOKUP_FAILED` (detail = class name); no resolver → `SOURCE_UNAVAILABLE` (no `checked_at` — a non-attempt)
- RDAP: HTTP 404 at the bootstrap (`rdap.org`) → `SOURCE_UNAVAILABLE` ("No authoritative RDAP service found"); 404 at the registry → `NO_RECORDS`; other HTTP → `SOURCE_UNAVAILABLE` for 401/403/429/5xx, else `LOOKUP_FAILED` (`http.py:80-81`); parse `ValueError` → `LOOKUP_FAILED` ("Invalid provider response")
- CT: non-list payload or malformed entry → `ValueError` → `LOOKUP_FAILED`; empty result → `NO_RECORDS`
- Reputation: VirusTotal 404 → `NO_RECORDS`; 429 → `SOURCE_UNAVAILABLE` with `retry_after_seconds`; URLhaus `query_status=no_results` → `NO_RECORDS`; `unknown_auth_key`/`no_auth_key` → `SOURCE_UNAVAILABLE`; no credentials → `SOURCE_UNAVAILABLE`
- IP: non-global/multicast/reserved address → `NOT_COLLECTED` ("Address is not public unicast") — never a failure
- HTTP transport: HTTPS-only redirects enforced (`http.py:20-24`); 2 MiB response cap (`http.py:17`); auth headers added as *unredirected* headers so API keys are not forwarded across redirects; `HTTPException` converted to `OSError`

**Reputation provider selection — corrected description:** selection is **credential-based, not sequential fallback** (`reputation.py:100-121`). If `VIRUSTOTAL_API_KEY` is set, VirusTotal is used **exclusively**; only when it is unset is `URLHAUS_AUTH_KEY` consulted. A VirusTotal *failure* does **not** fall through to URLhaus. With neither key set, the result is `SOURCE_UNAVAILABLE` ("No reputation API credentials configured"). (The previous audit's "tried in sequence" wording was wrong on this point; "only one provider is used per lookup" was right.)

**Provenance:** every attempted result carries a `source` (enforced by `models.py:37-38` except for `NOT_COLLECTED`). DNS attributes successes to `DNS resolver <nameserver>` and failures to `System DNS`; RDAP attributes to the **final redirect hostname** (the registry server, falling back to `rdap.org`); CT is always `crt.sh`; reputation is `VirusTotal` or `URLhaus`; infrastructure inherits from its sub-lookups.

**Timestamps:** every attempted result carries `checked_at` (UTC ISO-8601, enforced by `models.py:39-50`: attempted statuses require it, `NOT_COLLECTED` must not have it, and any provided value must have a zero UTC offset).

**Fixture isolation — no silent fallback in live mode (verified from source):**

- The enrichment modules (`core/enrichment/*`) contain **zero** fixture references; they only perform real lookups or return explicit failure statuses.
- `DynamicResolver.__init__` (`resolver.py:131`) sets `self._fixture = None` when `online=True` — in live mode **no fixture code path exists**; failures surface as `LOOKUP_FAILED` / `SOURCE_UNAVAILABLE`, never as fixture data.
- Offline mode is an explicit request flag: `ScanRequest.online_enrich: bool = False` (`core/schemas.py:134`), passed at `app.py:266` (`DynamicResolver(FIXTURE, online=req.online_enrich)`).
- Fixture-derived facts are tagged `source="OFFLINE FIXTURE"` (`resolver.py:294`); live facts are tagged `source="LIVE PUBLIC"` (`resolver.py:211`).
- `assert_offline_safe()` (`resolver.py:298-306`) refuses any resolver that is not explicitly offline-safe.
- Narrative fixture strings in `core/intel.py` are labeled "(fixture)"; `core/exporters.py:210` states telemetry is fixture-derived unless explicitly tagged `LIVE PUBLIC`.
- Budgets in live mode: `LIVE_CAP = 8` enrichment attempts per scan, `IP_CAP = 4` (`resolver.py:124-125`).

---

## 3. Test results

| Run | Result |
|---|---|
| Full suite (`pytest tests/ -q`, re-run for this audit) | **189 passed, 0 failed, 2 warnings, 8 subtests passed** in 126.56 s |
| Focused (`tests/test_enrichment_collectors.py`) | **13 passed, 0 failed, 4 subtests passed** in 0.08 s |

The 8 subtests: 2 in the RDAP 404-meaning test, 2 in the DNS absence test, 4 in the `Retry-After` parsing test.

### Warning 1 (counted, ×2): `PytestUnraisableExceptionWarning`

Both counted warnings are identical in nature and originate from **`tests/test_inspection_browser.py`**, not from the test they are attributed to in a full run:

```
Exception ignored while calling deallocator <function _ProactorBasePipeTransport.__del__ ...>
Exception ignored while calling deallocator <function BaseSubprocessTransport.__del__ ...>
  ... asyncio/proactor_events.py __del__ → _warn("unclosed transport ...")
  ... __repr__ → self._sock.fileno() → ValueError: I/O operation on closed pipe
```

**Investigation performed (not assumed harmless):**

1. `test_inspection_evidence.py::test_redirect_capture_http_redirect` run **in isolation → 1 passed, zero warnings.** The test's own code is pure `MagicMock` — it spawns nothing.
2. `tests/test_inspection_browser.py` run **alone → 20 passed with exactly the same 2 warnings.** Playwright is installed (`import playwright` succeeds), so the real-browser tests launch Chromium; its driver communicates over Windows Proactor pipe/subprocess transports.
3. In a full suite run, garbage collection of those driver transports happens to occur while the evidence redirect test is executing, and pytest attributes unraisable warnings to whichever test is active — hence the misleading attribution.

**Assessment:** `BrowserService.stop()` does await `browser.close()` and `playwright.stop()` (`core/inspection/browser.py:154-168`), and the browser tests call `stop()` in `finally`. The residual signal is that Playwright driver transport objects are finalized by GC *after* their event loop is torn down by pytest-asyncio, at which point the "unclosed transport" `ResourceWarning` cannot even render its own `repr` (closed pipe). This has **no effect on assertions**, but it is a genuine resource-hygiene finding: two transport objects per run are not cleanly closed, which on Windows can correspond to lingering driver handles. The production lifespan path (uvicorn, single long-lived loop) is **not** exercised by this warning and may behave differently. **Follow-up (not done here):** force full driver teardown/`gc.collect()` before loop close, or reproduce under uvicorn lifespan before dismissing it.

### Warning 2 (printed at session start, not counted in the "2"): `PytestDeprecationWarning`

```
pytest_asyncio/plugin.py:306: The configuration option "asyncio_default_fixture_loop_scope" is unset.
```

**Investigation:** the repository has **no pytest configuration file at all** (no `pytest.ini`, `pyproject.toml`, `setup.cfg`, or `tox.ini` at the root), so the option cannot be set. Current practical risk is **low** because the suite contains **no async fixtures** (grep confirms none) — a future pytest-asyncio upgrade would change default fixture loop-scope semantics, which only matters once async fixtures appear. It is emitted during plugin initialization, before pytest's warning capture, which is why it prints but is not part of the "2 warnings" count. **Follow-up (not done here):** add a pytest config file setting `asyncio_default_fixture_loop_scope = function`.

---

## 4. Final assessment

**Stage 2A implementation audit: COMPLETE.** Every provider module has been traced, every finding in the previous audit has been re-verified against the actual repository state, and this corrected report supersedes it.

**Confirmed defects: none in production code.** After independent verification:

- SEC-001 (`dns.py` UnboundLocalError) — **false**; withdrawn.
- MED-002 (CT non-dict AttributeError) — **false**; withdrawn.
- LOW-002 (RDAP vCard IndexError) — **false**; withdrawn.
- The defects that *were* real lived in the **audit document and the working tree**: 7 shadowed duplicate test names, 2 missing imports, 1 wrong assertion, 1 wrongly deleted test, 2 non-existent test files in the inventory, and 1 unnecessary `dns.py` edit — **all corrected**, with `dns.py` restored to HEAD.

**Minor observations carried forward (not defects):**

1. A malformed crt.sh entry fails the whole CT lookup instead of being skipped (fail-closed behavior; behavior note only).
2. The 2 `PytestUnraisableExceptionWarning`s from browser-test transport teardown (Section 3) — follow-up recommended.
3. The unset `asyncio_default_fixture_loop_scope` configuration (Section 3) — follow-up recommended.

**Outstanding limitations:**

1. **No live network validation has been performed.** No live DNS, RDAP, crt.sh, VirusTotal, or URLhaus response has ever been observed in this environment; every provider test is mocked. Stage 1 previously recorded that no live DNS was ever performed here, and this session observed flaky egress (a `github.com` DNS timeout that succeeded on retry) — egress must be re-verified per the runbook.
2. No reputation provider API keys are configured/exercised; the no-credentials path is the only reputation path ever observed.
3. DNS rebinding cannot be fully prevented by application-level validation.
4. The enrichment cache is in-memory only (lost on restart); the scan store is in-memory (single process).
5. `data/fixtures/dns_fixture.json` must never be presented as live evidence; fixture/live separation is enforced by tags and `assert_offline_safe()`, but remains a discipline requirement for every future report.

**Stage 2B readiness: READY TO SCHEDULE — NOT STARTED.** The single claimed code blocker (SEC-001) was false, so no implementation fix gates Stage 2B. Preconditions per `LIVE_VALIDATION_RUNBOOK.md`: written authorization for exact targets, configured provider API keys, confirmed egress policy, and one evidence record per source using the template. **Live enrichment is NOT validated; no such claim is made anywhere in this report.**

---

## 5. Constraint compliance

- **No production code modified** — the only production-file touch (`dns.py`) was reverted; its diff is empty.
- **No scoring changes, no providers added.**
- **Regression tests** were changed only to fix the verified issues listed in Section 2.1 (duplicates, imports, wrong assertion, deleted test); no expectation was weakened to make a test pass.
- **Nothing committed or pushed.**
- **Phase 3 scope freeze untouched** (`docs/PHASE_3_SCOPE_FREEZE.md` unmodified).
