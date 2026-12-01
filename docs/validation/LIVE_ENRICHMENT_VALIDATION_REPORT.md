# PROTEUS Phase 4 Stage 2B — Live Enrichment Validation Report

**Date:** 2026-11-21 · **Commit under test:** `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` (`main`)
**Procedure:** `docs/validation/LIVE_VALIDATION_RUNBOOK.md` (§1–§11), records shaped after `LIVE_VALIDATION_RECORD_TEMPLATE.md`
**Operator:** repository operator (single operator; approvals recorded in-session, see §2)
**Test window (UTC):** 2026-11-21 02:13Z – 03:05Z
**Nature of evidence:** live network observations, compared against independent raw provider responses. No fixtures were used. Mocked unit tests are cited only where they are the sole coverage (marked as such).

**Bottom line:** four of six providers were validated against live services with value-level comparison (DNS partially, due to a degraded resolver environment). VirusTotal and URLhaus could not be validated (no credentials; URLhaus additionally fails TLS from this runner). **Website inspection was attempted and failed**: two independent, fatal defects in the Playwright request-interception handler make every live navigation time out. No production code was modified. **Stage 2B is NOT complete.**

---

## 1. Environment and repository details

| Property | Value |
|---|---|
| Repository | `C:\Users\hm\PROTEUS` |
| Branch / HEAD | `main` / `e425e4396677ca97dcf9b37ec5a4a74fe0f63658` (merge commit) |
| Remote tracking | `main...origin/main [ahead 3]` (not pushed) |
| Working tree at validation | `M .gitignore`, `M tests/test_enrichment_collectors.py`, `?? docs/validation/ENRICHMENT_IMPLEMENTATION_AUDIT.md`; `core/` diff empty |
| Python | 3.14.7 (`.venv`) |
| OS | Microsoft Windows NT 10.0.26300.0 |
| Playwright / browser | 1.65.2; Chromium build 1255 (`ms-playwright/chromium-1255`) |
| Clock | Host UTC verified against `rdap.org` `Date:` header at 2026-11-21T02:32:07Z (PowerShell UTC = Python UTC = header). Local display is UTC+4; all PROTEUS `checked_at` values are stored as UTC with `+00:00`. |
| Evidence location | `C:\Users\hm\AppData\Local\Temp\opencode\stage2b_evidence` (outside the checkout) |
| Pytest warning status | Carried from Stage 2A; not re-run in Stage 2B (no test changes made in this stage) |

### 1.1 Credentials (presence only — values never read or printed)

| Credential | Status |
|---|---|
| `VIRUSTOTAL_API_KEY` | **not set** |
| `URLHAUS_AUTH_KEY` | **not set** |
| `.env` at start of window | did not exist |

Per operator instruction, a `.env` file with **placeholder** values was created for later use and `.env` was added to `.gitignore`. The placeholders were **not loaded** into the process environment and no request used them. `.env` is untracked/ignored and does not appear in `git status`.

### 1.2 Egress probes (provider infrastructure only, no subject data)

| Endpoint | Result |
|---|---|
| `https://rdap.org/` | HTTP 200 |
| `https://crt.sh/` | HTTP 200 |
| `https://www.virustotal.com/` | HTTP 200 |
| `https://urlhaus-api.abuse.ch/` | **TLS verification failure** (3 attempts: Python `CERTIFICATE_VERIFY_FAILED`, curl/schannel exit 35; chain served but untrusted from this runner) |
| `https://www.virustotal.com/api/v3/domains/example.com` (unauthenticated probe) | **HTTP 401** — endpoint reachable, key required |

### 1.3 DNS resolver environment (material finding)

Configured resolvers: `8.8.8.8`, `8.8.4.4`, `192.168.100.1`, `172.29.172.254`. During the window **only `172.29.172.254` answered**; `8.8.8.8`, `8.8.4.4`, `192.168.100.1` and `1.1.1.1` silently dropped Do53 on both UDP and TCP. dnspython does not skip a dead nameserver until its per-server timeout expires, so PROTEUS's 3.0 s default DNS lifetime was consumed by the first dead server and most lookups returned `lookup_failed: LifetimeTimeout`. With an extended lifetime (12–20 s) the collector reached the working resolver and returned real data. This is an environment condition, not a code defect (see OBS-2B-001), but it limits what was observed live (A and DMARC records were never observed in a successful lookup).

---

## 2. Authorized targets

| Target | Kind | Scope | Authorization |
|---|---|---|---|
| `example.com` | Domain | DNS (all 7 record types), RDAP, CT | Operator approval, in-session, 2026-11-21 (selected "example.com + reserved names"; cited as approval record) |
| `example.org` | Domain | Reserved for the same approval set; not needed in the executed checks | same |
| `stage2b-nonexistent.invalid` | Domain | NXDOMAIN negative case | same |
| `1.1.1.1` | Public IP | RDAP registration + PTR only (no connection to the host) | same |
| `https://example.com/` | URL | One website inspection | Operator approval, in-session ("Authorize one URL now") |

All names are RFC 2606 / RFC 5737 reserved or public read-only registry queries. No scanning of the IP, no SSRF exploitation, no internal resources were accessed. Written approval for *other* targets was not provided and was not assumed.

---

## 3. Method

Per runbook §5–10, each provider check ran in a **fresh process** against the committed collector (`core.enrichment.*`), with a UTC start timestamp, the raw PROTEUS result serialized verbatim, and raw provider responses fetched independently (curl / Windows `Resolve-DnsName` / direct RDAP endpoints) for comparison. Failures caused by the network were retried and every attempt is recorded. Raw evidence is stored outside the checkout; this report contains redacted excerpts only.

Legend used below: **LIVE** = actual network observation · **INDEPENDENT** = separate client used for comparison · **NOT RUN** = not executed, with reason · **UNAVAILABLE** = provider could not answer (never reported as `no_records`).

---

## 4. Provider-by-provider results

### 4.1 DNS (System resolver)

| Field | Entry |
|---|---|
| Test ID | 2B-DNS-01 / 02 / 03 |
| Start times (UTC) | 02:22:06 (default 3 s) · 02:38:11 (extended 12 s) · 02:44:46 (12 s, repeat) · 02:39:58 (NXDOMAIN case) |
| Targets | `example.com`; `stage2b-nonexistent.invalid` |
| Expected request | UDP/TCP 53 queries A, AAAA, MX, NS, TXT, SPF (TXT), `_dmarc` TXT |
| Actual response | Resolver `172.29.172.254` answered; A/AAAA/MX/NS/TXT/SPF/DMARC answers obtained (values in table below). Independent `Resolve-DnsName` returned the same values. |
| PROTEUS result | Run 1 (3 s): all 7 types `lookup_failed` (`LifetimeTimeout`). Runs 2–3 (12 s): see table. |
| Provenance | Found results: `DNS resolver 172.29.172.254`; failures: `System DNS` |
| `checked_at` | UTC with `+00:00`, e.g. `2026-11-21T02:44:45.793834+00:00` |
| Errors | `LifetimeTimeout` on every record type in the 3 s runs; intermittent `LifetimeTimeout` on individual types in the 12 s runs |

Record-type comparison (union across runs 2–3; **LIVE** vs **INDEPENDENT**):

| Type | PROTEUS (live) | Independent `Resolve-DnsName` | Match |
|---|---|---|---|
| A | `lookup_failed` / `LifetimeTimeout` | `172.66.147.243`, `104.20.23.154` | **UNAVAILABLE** (not `no_records`) |
| AAAA | `found` — `2606:4700:10::ac42:93f3`, `2606:4700:10::6814:179a` | same two addresses | exact |
| MX | `found` — `0 .` | `.` preference `0` (null MX) | exact |
| NS | `found` — `elliott.ns.cloudflare.com.`, `hera.ns.cloudflare.com.` | same two hosts | exact |
| TXT | `found` — `v=spf1 -all`, `_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9` | same two strings (different order) | set-equal |
| SPF | `found` — `v=spf1 -all` | substring of TXT | exact |
| DMARC | `lookup_failed` / `LifetimeTimeout` | `v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s` | **UNAVAILABLE** (not `no_records`) |

Negative case (**LIVE**): `stage2b-nonexistent.invalid` at 02:39:58 produced `mx` and `ns` → `no_records` with detail `NXDOMAIN`; other types returned `lookup_failed: LifetimeTimeout`. INDEPENDENT resolver confirmed genuine `NXDOMAIN` for A and MX. This confirms the required distinction **live**: NXDOMAIN ⇒ `NO_RECORDS`; resolver timeout ⇒ `LOOKUP_FAILED`, never conflated.

### 4.2 RDAP — domain registration

| Field | Entry |
|---|---|
| Test ID | 2B-RDAP-01 |
| Start time (UTC) | 02:22:43 (attempt 1) · 02:26:14 (retry) |
| Target | `example.com` |
| Expected request | HTTPS `GET https://rdap.org/domain/example.com` (bootstrap 302 → registry RDAP) |
| Actual response | Attempt 1 transport failure. Retry: `rdap.org` 302 → `https://rdap.verisign.com/com/v1/domain/example.com` HTTP 200; independent fetch confirmed 200 and the same body. |
| PROTEUS result | Attempt 1: `lookup_failed`, detail `Request failed`. Retry: **`found`** |
| Provenance | `rdap.verisign.com` — the final redirect host, as designed |
| `checked_at` | `2026-11-21T02:26:14.976501+00:00` |
| Comparison | Registration `1995-08-14T04:00Z` = raw · Expiration `2027-08-13T04:00Z` = raw · Statuses `client delete/transfer/update prohibited` = raw · Nameservers `elliott/hera.ns.cloudflare.com` = raw (case-insensitive) · Registrar `RESERVED-Internet Assigned Numbers Authority` = raw `entities[role=registrar]` vCard `fn` (handle 376) |
| Errors | One transient transport failure; no HTTP error statuses observed |

### 4.3 Certificate Transparency (crt.sh)

| Field | Entry |
|---|---|
| Test ID | 2B-CT-01 |
| Start time (UTC) | 02:22:54 |
| Target | `example.com` |
| Expected request | HTTPS `GET https://crt.sh/?q=example.com&output=json` |
| Actual response | HTTP 200, 81 rows (44 unique issuer/validity keys); independent re-fetch also 200 (first independent attempt returned HTTP 000 — transient egress) |
| PROTEUS result | **`found`**, 42 entries (41 unique keys — duplicate log entries collapsed) |
| Provenance | `crt.sh` (constant, correct) |
| `checked_at` | `2026-11-21T02:22:54.712968+00:00` |
| Comparison | **All 41 unique PROTEUS keys are present in the raw response (0 missing)**; sample entry issuer `C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3`, `not_before 2026-09-26T22:49:11`, `not_after 2026-12-25T22:56:35` match raw exactly. `logged_at` is `null` in both PROTEUS and the raw rows (crt.sh returned no `entry_timestamp` for these rows) — faithfully propagated, not fabricated. |
| Errors | none in the successful attempt |

### 4.4 VirusTotal — **NOT VALIDATED**

| Field | Entry |
|---|---|
| Test ID | 2B-VT-01 |
| Start time (UTC) | 02:23:11 |
| Target | `example.com` |
| Expected request | `GET https://www.virustotal.com/api/v3/domains/example.com` with `x-apikey` **— not performed: no credential** |
| Actual response | None from PROTEUS. Independent unauthenticated probe: HTTP 401 (endpoint reachable; auth required). |
| PROTEUS result | `source_unavailable`, source `VirusTotal / URLhaus`, detail `No reputation API credentials configured`, no `checked_at` (non-attempt) |
| Verdict | Correct classification: **UNAVAILABLE, explicitly not `NO_RECORDS`**, and no request was sent. Live VT validation is impossible without a key (401 confirms). |

### 4.5 URLhaus — **NOT VALIDATED**

| Field | Entry |
|---|---|
| Test ID | 2B-UH-01 |
| Start time (UTC) | 02:23:11 |
| Target | `example.com` |
| Expected request | `POST https://urlhaus-api.abuse.ch/v1/host/` with `Auth-Key` **— not performed: no credential; service also fails TLS from this runner** |
| Actual response | None. TLS chain served but untrusted (`CERTIFICATE_VERIFY_FAILED`; Windows schannel curl exit 35); main site timed out (curl exit 28). Independent unauthenticated POST: HTTP 000. |
| PROTEUS result | `source_unavailable`, source `VirusTotal / URLhaus`, detail `No reputation API credentials configured`, no `checked_at` |
| Verdict | **UNAVAILABLE, not `NO_RECORDS`**. Even with a key, this runner cannot reach the API over TLS until the trust-chain/egress issue is resolved. |

VirusTotal and URLhaus were exercised **independently** (separate processes, separate credential checks), as required; neither was inferred from the other.

### 4.6 IP registration and PTR — `1.1.1.1`

| Field | Entry |
|---|---|
| Test IDs | 2B-IP-01 (registration) · 2B-PTR-01 (PTR) |
| Start times (UTC) | 02:22:55 (attempt 1) · 02:40:59 (12 s) · 02:42:30 (20 s) |
| Target | `1.1.1.1` |
| Expected request | `GET https://rdap.org/ip/1.1.1.1` (→ APNIC) and a PTR query |
| Actual response | APNIC RDAP HTTP 200 (independent, direct `rdap.apnic.net`; the `rdap.org` bootstrap also succeeded earlier); PTR independently `one.one.one.one` |
| PROTEUS result | Attempt 1: both `lookup_failed`. 12 s: registration **`found`**, PTR `lookup_failed`. 20 s: registration **`found`**, PTR **`found` — `one.one.one.one.`** |
| Provenance | registration `rdap.apnic.net` (final redirect host); PTR `DNS resolver 172.29.172.254` |
| `checked_at` | registration `2026-11-21T02:40:59.006028+00:00`; PTR `2026-11-21T02:40:59.923694+00:00` |
| Comparison | `1.1.1.0 – 1.1.1.255`, name `APNIC-LABS`, handle `1.1.1.0 - 1.1.1.255`, country `AU` — all equal to the raw APNIC document |
| Errors | PTR `LifetimeTimeout` until the resolver answered within a 20 s lifetime |

---

## 5. Website inspection — **FAILED (defects found)**

| Field | Entry |
|---|---|
| Test ID | 2B-WEB-01..03 |
| Start time (UTC) | 03:04:46 |
| Authorized URL | `https://example.com/` (operator approval in-session) |
| Runner | runbook §11 single-target harness: `BrowserService(InspectionConfig(screenshot_dir=<outside checkout>))`, `inspect()` once, `stop()` in `finally` |

**Observations (LIVE):**

| Check | Result |
|---|---|
| Browser start | ✔ Chromium launched (`is_started = True`) |
| Navigation of authorized URL | ✘ `InspectionError: Navigation timed out after 15.0s` (15.12 s wall). stderr: `AttributeError: 'Route' object has no attribute 'url'` at `core/inspection/browser.py:738` inside `on_request` |
| Evidence extraction | ✘ never reached (navigation aborted) |
| Redirect handling | ✘ not exercised live — `example.com` serves 200 on both HTTP and HTTPS with no `Location` (verified independently), and the redirect path is blocked by the same defect |
| Screenshot integrity | ✘ not verifiable (no screenshot produced) |
| Failure behavior — blocked scheme | ✔ `file:///C:/Windows/win.ini` → `NavigationBlocked: Unsupported URL scheme 'file'; only http and https are allowed` (pre-flight, zero network I/O) |
| Failure behavior — unresolvable host | ✔ `https://nonexistent-stage2b.invalid/` → `NavigationBlocked: Hostname 'nonexistent-stage2b.invalid' resolves to a prohibited address` (fail-closed at pre-flight) |
| Resource cleanup | ✔ `stop()` completed (`is_started = False`); **0** lingering `ms-playwright` chrome/chromedriver processes after the run |

**Root cause (proven by controlled experiment, no production code touched):**

| Case | Handler shape | Result |
|---|---|---|
| A | shipped: `route.url`, no `continue_()` | `AttributeError` + timeout at 10.0 s |
| B | URL read fixed (`route.request.url`), still no `continue_()` | timeout at 10.0 s — **independently fatal** |
| C | URL fixed + `await route.continue_()` | **SUCCESS in 7.9 s, title `Example Domain`** |

**Why the test suite missed it:** every mocked test supplies `MagicMock` pages (attribute access always succeeds and no route handler is invoked), and the only real-browser tests (`tests/test_inspection_browser.py:262`, `:296`) assert `NavigationBlocked` **before** a browser context is created, so `context.route(...)` never runs with a real Playwright `Route`. The handler was therefore never executed against a real object in the suite.

---

## 6. Evidence references

All raw evidence is outside the checkout at `...\Temp\opencode\stage2b_evidence\` (redacted here; no secrets exist in it — no API keys were configured):

| Evidence | Content |
|---|---|
| `dns_example_com.json`, `dns_example_com_timeout12.json`, `dns_example_com_timeout12_r2.json` | DNS attempts (3 s / 12 s / repeat) with per-type status, source, `checked_at`, data |
| `dns_nxdomain.json`, `dns_nxdomain_timeout12.json` | NXDOMAIN negative case (`NO_RECORDS` / detail `NXDOMAIN`) |
| `rdap_example_com.json`, `rdap_example_com_retry1.json` | RDAP attempt 1 (transport failure) and retry (found) |
| `rdap_raw_independent.json`, `rdap_ip_raw_independent.json` | Independent raw RDAP bodies (Verisign domain, APNIC IP) |
| `ct_example_com.json`, `ct_raw_independent.json`, `ct_compare.py` | PROTEUS CT result, raw crt.sh body, subset comparison (0 missing keys) |
| `ip_1_1_1_1*.json` | IP registration + PTR attempts (3 s / 12 s / 20 s) |
| `virustotal_nokey.json`, `urlhaus_nokey.json`, `vt_api_probe3.json` | Credential-free prechecks and the unauthenticated 401 probe |
| `inspection_example_com_as_shipped.json`, `inspection_example_com.json` | As-shipped inspection failure, stderr traceback, block/nav-failure checks, cleanup |
| `route_defect_ab.py` | A/B/C controlled experiment output (quoted in §5) |
| `dns_path_diag.py`, `health_rotation.py`, `tls_diag.py`, `egress_precheck.py` | Environment diagnosis (nameserver rotation, TLS chain, egress) |

---

## 7. Defects and severity

| ID | Severity | Component | Summary | Evidence | Impact |
|---|---|---|---|---|---|
| **DEFECT-2B-001** | **HIGH** | `core/inspection/browser.py:738` (`on_request`) | The route handler receives a Playwright `Route` but reads `request.url`. `Route` exposes only `.request`, so every intercepted request raises `AttributeError: 'Route' object has no attribute 'url'`. | As-shipped run: AttributeError + 15 s timeout; experiment case A | Every live navigation fails; website inspection is non-functional for any allowed URL |
| **DEFECT-2B-002** | **HIGH** | `core/inspection/browser.py:737–751` (`on_request`) | For allowed requests the handler never calls `route.continue_()` (nor `fallback()`), so even with the URL read fixed the request is never released and navigation hangs. | Experiment case B: URL fixed, still 10 s timeout; case C succeeds | Independently fatal; both must be fixed together |

**Combined effect:** all live website inspection fails deterministically (timeout after `navigation_timeout`). Secondary consequence: the intended network-layer SSRF check (`is_redirect_destination_allowed` on each subresource) is **inert** — the handler raises at line 738 before the check runs — though the primary pre-flight validation (`validate_url_scheme`, `is_destination_allowed`) still blocks prohibited URLs, so no SSRF bypass was observed (blocked requests never load anything).

**Proposed fix (NOT applied — requires a separately approved task):**

```python
async def on_request(route: Any) -> None:
    req_url = route.request.url
    try:
        is_redirect_destination_allowed(req_url)
    except NavigationBlocked:
        blocked_redirects.append({...})
        await route.abort()
    else:
        await route.continue_()
```

A regression test with a fake `Route` object (`request.url` + recorded `continue_`/`abort` calls) would have caught both defects without network access and is recommended as part of the fix task.

### Observations (not defects)

| ID | Observation | Assessment |
|---|---|---|
| OBS-2B-001 | DNS default 3.0 s lifetime is consumed by a dead first nameserver on this host (`8.8.8.8` silent, working resolver 4th). Most types returned `lookup_failed: LifetimeTimeout` at default settings; 12–20 s succeeded. | Environment-specific. The 3 s default is a design choice that is adequate on a healthy resolver set; worth documenting in deployment guidance. |
| OBS-2B-002 | `urlhaus-api.abuse.ch` fails TLS chain verification from this runner (Python + Windows schannel). | Runner/egress environment; unresolved. Blocks URLhaus live validation regardless of credentials. |
| OBS-2B-003 | VirusTotal API requires a key (unauthenticated probe 401). | Expected; live VT validation needs an operator-supplied key. |
| OBS-2B-004 | Transient HTTP 000 / connect failures to `crt.sh`, `rdap.org`, `rdap.org/ip`, and the VT endpoint. | Flaky egress; every affected check was retried and the final attempt is recorded. |
| OBS-2B-005 | With no credentials, `lookup_reputation` reports source `VirusTotal / URLhaus` (combined collector label). | By design (`reputation.py:119`); not a mis-attribution of a provider response. |

---

## 8. Remaining limitations

1. **VirusTotal and URLhaus were not validated live.** No keys were configured; `.env` contains placeholders only. URLhaus is additionally TLS-blocked from this runner. Both returned `source_unavailable`, correctly distinguished from `no_records`.
2. **Website inspection was not validated** — blocked by DEFECT-2B-001/002. Navigation behavior, evidence extraction, redirect handling, and screenshot integrity remain unverified against a live target.
3. **DNS A and DMARC records were never observed in a successful lookup** because of the degraded resolver environment. They were `lookup_failed`, never `no_records`, and the independent resolver confirmed the expected values — but PROTEUS's parsing of those two types remains unvalidated live.
4. **No authenticated rate-limit behavior was observed** (no 429s): no authenticated provider API was exercised. The 429/`Retry-After` circuit breaker remains verified from source and mocked tests only (Stage 2A).
5. **Single window, single operator.** Observations are point-in-time; egress quality was unstable and several checks required retries.
6. **No end-to-end scan pipeline run** (JSON export, MISP push, takedown submission) was performed in this stage; only provider collectors and the inspection service were exercised directly.
7. **No detection-accuracy claim** is made. This report validates connectivity, parsing fidelity, provenance, and failure classification — not detection quality.

---

## 9. Stage 2B completion decision

| Area | Verdict |
|---|---|
| DNS collector | **PASS (partial)** — AAAA, MX, NS, TXT, SPF validated live and matched independent values; NXDOMAIN ⇒ `NO_RECORDS` validated; A/DMARC blocked by resolver environment (recorded as unavailable) |
| RDAP domain | **PASS** — live `found`, all parsed values match raw registry data, provenance = final redirect host, UTC `checked_at` verified |
| Certificate Transparency | **PASS** — live `found`, 41/41 unique certificates present in raw crt.sh data, sample fields exact, dedupe behavior faithful |
| VirusTotal | **BLOCKED** — no credential (401 confirms key required); correctly `source_unavailable`, no request sent |
| URLhaus | **BLOCKED** — no credential and TLS verification failure from this runner; correctly `source_unavailable` |
| IP registration + PTR | **PASS** — live `found` for both; values match independent APNIC RDAP and independent PTR |
| Website inspection | **FAIL** — two HIGH defects make every live navigation time out |

**Decision: Stage 2B is INCOMPLETE.**

- Provider enrichment connectivity, parsing fidelity, provenance, `checked_at` discipline, and unavailable-vs-`NO_RECORDS` separation were validated live for 4 of 6 providers (DNS partially); 2 providers are blocked on credentials/egress.
- Website inspection cannot be validated until DEFECT-2B-001 and DEFECT-2B-002 are fixed under a separately approved production-change task, after which §5 must be re-run against the authorized URL.
- After that fix and (optionally) credential provisioning for VirusTotal/URLhaus, a short follow-up run can close Stage 2B. Until then **no claim of complete live enrichment validation is made.**

---

## 10. Constraint compliance

- **No production code modified.** `git diff --stat core/` is empty; `core/inspection/browser.py` is byte-identical to HEAD. The website defect is reported, not fixed.
- **No scoring changes**, no architecture redesign, no new providers.
- **No unauthorized scanning**: only the operator-approved reserved names, `1.1.1.1` (registry queries only), and `https://example.com/`.
- **No SSRF exploitation** and no internal-resource access; the only blocked-URL test used `file://` (rejected pre-flight, zero network I/O).
- **No secrets in this report**; credentials were never set; only presence was checked. The placeholder `.env` was not loaded and is ignored by git.
- **Nothing committed or pushed.**

### Working-tree change summary (this stage)

```
 M .gitignore                                   +1 line  (.env)
 M tests/test_enrichment_collectors.py          (Stage 2A, unchanged in Stage 2B)
?? docs/validation/ENRICHMENT_IMPLEMENTATION_AUDIT.md   (Stage 2A report)
?? docs/validation/LIVE_ENRICHMENT_VALIDATION_REPORT.md (this report)
   .env                                         (untracked, ignored)
   core/                                        no changes
```

> **Note:** Section 10 describes the original Stage 2B validation window. Production code was subsequently changed under a separately approved remediation task; see Section 11.

---

## 11. Remediation follow-up (2026-11-21, after the original validation window)

Sections 1–10 are preserved as the historical record of the first live attempt. This section records the remediation and the final live retest.

### 11.1 Three distinct evidence states

| State | When (UTC) | Result |
|---|---|---|
| 1. Original live failure | 2026-11-21 03:04:46 | Navigation timed out after 15.0 s; `AttributeError: 'Route' object has no attribute 'url'` in `on_request`; no evidence extracted |
| 2. Controlled remediation validation | post-fix, loopback only | Real Chromium, local `127.0.0.1` server: page loaded, title extracted, permitted subresource loaded, prohibited subresource aborted with evidence |
| 3. Final live validation | 2026-11-21 03:31:29 | `https://example.com/` via the committed `BrowserService`: navigation completed in 0.81 s with all required checks passing (see 11.5) |

Controlled loopback testing alone would **not** prove successful external live inspection; the final live retest is the evidence for that claim.

### 11.2 Defects remediated

| ID | Root cause | Remediation |
|---|---|---|
| DEFECT-2B-001 | Handler read `route.url`; Playwright `Route` exposes only `.request` | URL read from `route.request.url` (`_intercept_request`) |
| DEFECT-2B-002 | Permitted requests were never continued; blocked requests used a fire-and-forget task | Explicit `await route.continue_()` for permitted requests; `await route.abort()` for prohibited requests; fail-closed abort on unexpected errors |
| DEFECT-2B-003 (latent, found during remediation) | `on_framenavigated` compared against `context.main_frame`, which does not exist on `BrowserContext` | Main frame detected via `frame.parent_frame is None` |

Files changed: `core/inspection/browser.py` (`_intercept_request`, `_cancel_download`, `BrowserService.inspect`, `on_framenavigated`); tests: `tests/test_inspection_request_interception.py` (new, 27 cases) and `tests/test_inspection_browser.py` (public-IP test no longer performs a live navigation).

### 11.3 Controlled real-browser validation

- New interception suite: **27 passed**, including two real-Chromium tests.
- Permitted document and permitted image loaded; page title `Interception Test Page` extracted.
- Prohibited subresource (`http://10.255.255.1/x.css`) aborted by the real route handler and recorded as blocked evidence.
- The loopback policy exception exists **only in the test** (`monkeypatch`); production policy is unchanged.
- Cleanup verified: `is_started=False`, `_browser`/`_playwright` cleared.

### 11.4 Independent security review

[`STAGE_2B_REMEDIATION_REVIEW.md`](STAGE_2B_REMEDIATION_REVIEW.md) — verdict **PASS WITH LIMITATIONS**. No route can be silently permitted, redirects and subresources remain validated, blocked evidence schema is unchanged, downloads/sandbox/lifecycle controls are preserved. Six non-blocking weaknesses are recorded (notably synchronous DNS resolution inside the interception path and silent fail-closed aborts).

### 11.5 Final authorized live website-inspection retest

Target: `https://example.com/` (the operator-authorized URL; no other target used). Implementation: the committed `BrowserService`, one `inspect()` call, screenshots stored outside the repository.

| Check | Result |
|---|---|
| Browser startup | ☑ Started |
| Navigation | ☑ Completed in 0.81 s (timeout 20 s), final URL `https://example.com/`, `blocked=False` |
| Page title | ☑ `Example Domain` |
| Visible text | ☑ 917 characters extracted |
| Metadata | ☑ `viewport=width=device-width,initial-scale=1` |
| Request interception | ☑ Executed with **0** event-listener errors in stderr |
| Redirect handling | **NOT TESTED** — `example.com` returns 200 with no redirect (`redirects` evidence: `not_found`, `[]`) |
| Subresources | **NOT TESTED** — page has no images/forms; only implicit favicon; permitted-request continuation proven by successful navigation |
| Blocked destination policy | ☑ `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `[::1]`, `ftp://` all blocked (policy evaluation, no connection) |
| Screenshot | ☑ Viewport PNG, 36,642 bytes, stored outside both `static/` and the repository |
| Screenshot integrity | ☑ Recomputed SHA-256 matches recorded `400bd0d9…c35bbe`; PNG magic valid; `reference_id` opaque (`0f115db062b7c0dd_1795231890297_viewport`) |
| Browser cleanup | ☑ `stop()` completed; browser and Playwright refs cleared; **0** lingering `ms-playwright` processes |

**DEFECT-2B-004 discovered (LOW, open):** with the default `brand=None`, `_extract_brand_mentions` embeds Python `None` into evaluated JavaScript (`const brand = {brand!r}`), so that one evidence item fails with `ReferenceError: None is not defined`. The scan pipeline always passes a brand string (`orchestrator.py:88`), so the production scan path is unaffected; the live retest had no brand. Not fixed in this validation task — reported for a separate decision.

Raw evidence: `...\Temp\opencode\stage2b_evidence\live_retest_stdout.json`, `live_retest_stderr2.txt`, screenshot under `...\stage2b_evidence\screenshots_live\`.

### 11.6 Provider status (unchanged; not re-tested)

DNS partial (AAAA/MX/NS/TXT/SPF and NXDOMAIN validated; A and DMARC still unvalidated) · RDAP pass · CT pass · VirusTotal blocked (no key) · URLhaus blocked (no key + TLS) · IP registration pass · PTR pass. Unavailable providers remain explicitly **not** `no_records`.

### 11.7 Test results after remediation

| Run | Result |
|---|---|
| Interception tests | 27 passed · 0 failed · 0 skipped · 1.61 s |
| Inspection network tests | 34 passed · 0 failed · 0 skipped · 7.87 s |
| Inspection browser tests | 20 passed · 0 failed · 0 skipped · 1.49 s |
| Inspection pipeline tests | 23 passed · 0 failed · 0 skipped · 2.09 s |
| Full suite | **216 passed · 0 failed · 0 skipped · 8 subtests passed · 0 counted warnings · 112.48 s** |

Baseline was 216 passing tests / 8 subtests; the remediation added 27 cases and the full suite count is unchanged in outcome. The pytest-asyncio `asyncio_default_fixture_loop_scope` **startup deprecation warning still prints** and is not counted in the warning total; the two unraisable exceptions from Stage 2A did not reproduce.

### 11.8 Scope note

Production code (`core/inspection/browser.py`) was changed only under the separately approved remediation task. An additional, unrelated frontend syntax/runtime fix in `static/app.js` is committed separately; it is documented in [`STAGE_2B_FINAL_REPORT.md`](STAGE_2B_FINAL_REPORT.md) and [`FRONTEND_RUNTIME_FIX.md`](FRONTEND_RUNTIME_FIX.md) and is not part of Stage 2B validation.
