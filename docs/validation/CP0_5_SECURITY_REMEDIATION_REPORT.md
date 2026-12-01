# PROTEUS — CP0.5 Pre-Public Security Remediation Report

**Date:** 2026-11-22
**Scope:** Security remediation only: SSRF destination policy, AI request limits, source-accuracy copy, screenshot-lifecycle review, and deployment-control documentation.
**Not in scope:** authentication, PostgreSQL, persistence, tenancy, RLS, quotas, monitoring, screenshots implementation, provider changes, scoring changes.
**Result:** **CP0.5 — PASS** (checkpoint scope). This does **not** authorize public deployment.

---

## 1. Baseline and working-tree status

| Item | Value |
|---|---|
| Branch / HEAD | `main` / `abc75a43046774f915daae53c1a357ded3681ad6` |
| Ahead / behind | `0 / 0` vs `origin/main` |
| Stash | none |
| Commits / pushes | none |
| Working tree | pre-existing uncommitted feature work preserved; CP0.5 changes are additional edits to the same tree |
| Previous baseline suite | 351 passed, 1 skipped |
| CP0.5 final suite | **398 passed, 1 skipped, 8 subtests passed** |

No unrelated file was reset, stashed, or discarded. No application dependency was added or removed.

---

## 2. Exact files changed

### Code

| File | Change |
|---|---|
| `core/ai_limits.py` | **New.** AI body-size middleware + shared limit constants. |
| `core/inspection/network.py` | CGNAT `100.64.0.0/10`; IPv4-mapped IPv6 classification; generic literal parsing replacing the dead bracketed-IPv6 branch; public `is_prohibited_address` predicate. |
| `core/url_risk.py` | Uses the shared destination predicate for literal rejection and response IP filtering. |
| `core/schemas.py` | AI history/finding/context field limits and validators; typed `AiAssistantContext`. |
| `core/ai_analyst.py` | Prompt copy corrected (certificate-transparency/IP-registration, not TLS handshake/GeoIP). No scoring or provider behavior changed. |
| `app.py` | Registers the body-size middleware; sanitized `RequestValidationError` handler; typed assistant context. |
| `tests/test_network_policy_cp05.py` | **New.** 34 SSRF policy tests. |
| `tests/test_ai_limits.py` | **New.** 13 body/field/sanitization tests. |

### Frontend copy (no routing/UI redesign)

| File | Change |
|---|---|
| `frontend/src/components/UrlRiskEvaluator.tsx` | "GeoIP" → "IP registration location"; "TLS certificate data" → "certificate-transparency data". |
| `frontend/src/components/ProteusAboutUs.tsx` | "probe TLS certificates" → "read certificate-transparency records". |
| `frontend/src/components/ProteusLandingSections.tsx` | SVG "SSL probe" → "CT records". |
| `frontend/src/data/demoExampleScan.ts` | Fixture confidence factor "TLS handshake" → "TLS certificate metadata (fixture)". |

### Documentation

- This report.
- Minimal status updates to `PROTEUS_CURRENT_ARCHITECTURE.md`, `STAGE_2_API_SPECIFICATION.md`, `ARCHITECTURE_RECONCILIATION_REPORT.md`, and design §21.

---

## 3. Vulnerability before / after

### A. CGNAT and IP destination policy

**Before**
- `_is_private_or_reserved` did not block `100.64.0.0/10`; Python's `ipaddress.is_private` is `False` for that range.
- The IPv6 literal branch in `is_destination_allowed` checked `host.startswith("[")`, but `urlsplit().hostname` strips brackets, so the branch was unreachable (no bypass because the hostname path still resolved, but the code was misleading and untested).
- `core/url_risk._prepare` and `_public_ips` used their own address checks, which also omitted CGNAT.

**After**
- `_CGNAT_NETWORK = 100.64.0.0/10` is rejected by the shared policy.
- IPv4-mapped IPv6 is recursively classified by the mapped IPv4 address, so `::ffff:100.64.0.1`, `::ffff:10.0.0.1`, etc. are blocked.
- Generic literal parsing (`ipaddress.ip_address(host)`) handles bracketed IPv6 and IPv4-mapped forms after URL parsing.
- `is_prohibited_address()` is the single public predicate; URL risk uses it for literal rejection and for filtering resolved addresses from responses.
- Initial navigation, redirects, and per-request interception all use the same `_is_private_or_reserved`/`is_destination_allowed` path (unchanged call sites).

### B. AI request size and field limits

**Before**
- `AiExplainRequest.finding` was an arbitrary `dict`; history text and item count were unbounded.
- No HTTP body limit; a client could send an arbitrarily large JSON body.
- Pydantic's default 422 response echoed the offending `input`, which could include investigation content.

**After**
- A pure-ASGI middleware enforces a **1 MiB** body cap on both AI paths, before routing/parsing. It checks `Content-Length` when present and also counts streamed chunks, so missing or misleading headers cannot bypass it; accepted bodies are replayed downstream.
- Schema limits (below) reject oversized structures before sanitization/provider calls.
- `AiAssistantContext` is typed (`route` ≤80, unknown keys forbidden).
- A sanitized `RequestValidationError` handler returns only `loc`, `msg`, and `type`; it never echoes `input`, `ctx`, or submitted content.
- Oversized bodies return `413 {"detail":"Request body too large."}`; structural/field violations return `422` with sanitized details.

### C. Screenshot/evidence lifecycle

Reviewed and documented; **not implemented** in this checkpoint (see §8).

### D. Source accuracy

| Before | After |
|---|---|
| URL evaluator copy implied direct TLS handshakes and GeoIP | "certificate-transparency data" and "IP registration location" |
| About page said "probe TLS certificates" | "read certificate-transparency records" |
| Landing SVG said "SSL probe" | "CT records" |
| AI prompt referred to "TLS, hosting ASN/GeoIP" | "certificate-transparency metadata, hosting ASN/IP-registration" |
| Demo fixture said "TLS handshake" | "TLS certificate metadata (fixture)" |

Missing certificate-transparency data remains explicitly unavailable (`SOURCE_UNAVAILABLE`); it is never presented as a clean TLS result. No scoring/confidence/impact/provenance logic changed.

---

## 4. Chosen limits and rationale

Measured against the running backend (262 findings):

| Payload | Measured |
|---|---|
| Finding JSON, offline scan | min 8,440 B · median 9,195 B · p95 10,906 B · max 12,675 B |
| Finding JSON, live scan | min 7,657 B · median 8,404 B · p95 9,009 B · max 10,899 B |
| Finding JSON, inspection enabled | max 13,042 B (fixtures did not yield large pages) |
| Browser `visible_text` ceiling | 256 KiB (`_MAX_VISIBLE_TEXT_BYTES`) |
| Full scan results | ~2.2–2.5 MB for 262 findings |

Chosen values:

| Limit | Value | Rationale |
|---|---|---|
| `AI_MAX_BODY_BYTES` | **1,048,576 (1 MiB)** | Covers a worst-case inspected finding (~270 KiB) plus JSON overhead with ~3× headroom; bounded parse memory. |
| `AI_MAX_FINDING_BYTES` | **786,432 (768 KiB)** | Above the 256 KiB visible-text ceiling plus facts/signals/osint/inspection metadata. |
| `AI_MAX_FINDING_STRING` | **300,000 chars** | Just above the 262,144-char visible-text cap. |
| `AI_MAX_FINDING_KEYS` | **2,000** | Far above real findings (~30 top-level, <200 nested). |
| `AI_MAX_FINDING_LIST` | **500** | Far above real arrays; signals are separately capped. |
| `AI_MAX_FINDING_DEPTH` | **10** | Real payloads are shallow. |
| `AI_MAX_SIGNALS` | **50** | Sanitizer displays 14; headroom. |
| `AI_MAX_HISTORY` | **8** | Matches the assistant UI; explain uses 4. |
| `AI_MAX_HISTORY_TEXT` | **2,000 chars** | Assistant answers can be up to 1,200 chars and are sent back as history; 2,000 avoids false rejections. |

No dependency was added. `starlette.responses.JSONResponse` is already part of the installed FastAPI stack.

---

## 5. Regression tests and results

| Suite | Result |
|---|---|
| `tests/test_network_policy_cp05.py` (new) | **34 passed** |
| `tests/test_ai_limits.py` (new) | **13 passed** |
| `tests/test_inspection_network.py` (existing) | **34 passed** |
| `tests/test_ai_api.py` + `tests/test_url_risk_api.py` (existing) | **21 passed** |

Coverage added:

**Network**
- CGNAT boundaries (`100.64.0.0`, `100.127.255.255`) and representative addresses.
- Public addresses just outside CGNAT remain allowed.
- Private IPv4, loopback IPv4/IPv6, link-local IPv4/IPv6, IPv6 ULA, IPv4-mapped IPv6.
- Bracketed IPv6 after URL parsing.
- Public IPv4/IPv6 allowed.
- Redirects to prohibited destinations blocked; public redirect allowed.

**AI**
- Body under/exact/over limit with and without `Content-Length`; misleading low `Content-Length`.
- Oversized finding string; excessive signal count; oversized history text; excessive history entries; unknown context fields.
- Exact finding-string boundary accepted; exact body boundary accepted; one byte over rejected.
- Rejected requests do not invoke the endpoint/provider.
- Validation errors do not echo submitted content (`input` absent, secret text absent).

---

## 6. Full backend test results

```
398 passed, 1 skipped, 8 subtests passed in 37.63s
```

The single skip is the same pre-existing provider-dependent skip present in the baseline; it was not introduced by CP0.5. No failures.

**Frontend after copy changes:**

```
tsc --noEmit        -> pass
vite build          -> pass (pre-existing chunk-size warning only)
```

**Live checks against the restarted backend:**

| Check | Result |
|---|---|
| `POST /api/inspect-url` with `http://100.64.0.1/` | `422` "Target address is not a public destination" |
| `POST /api/inspect-url` with `http://[::1]/` | `422` |
| AI body >1 MiB | `413 {"detail":"Request body too large."}` |
| AI history >2,000 chars | `422` with `loc/msg/type` only; submitted text and `input` absent |
| AI without key | `503` (unchanged fail-closed behavior) |

---

## 7. Scan and intelligence behavior preservation

- No changes to `core/scoring.py`, `core/analysis/*`, `core/intel.py`, `core/exporters.py`, candidate generation, clustering, confidence, impact, or provenance.
- The only shared-engine change is the **destination policy** (`network.py`), which broadens prohibited ranges (CGNAT) and fixes IPv6 literal parsing. Public destinations remain allowed.
- Full backend suite (including scan, export, inspection, and Stage 4/5 remediation tests) passes.
- `core/url_risk.py` still uses the same signal/scoring model; only its address predicate changed.
- AI prompt text changed for accuracy; provider behavior, models, and error mapping are unchanged.

---

## 8. Screenshot lifecycle findings and CP4 recommendation

### Findings (verified in source)

1. **Scan screenshots** are captured by `InspectionOrchestrator`'s own `BrowserService` (created in `app.py` lifespan). `_store_screenshot` writes `data/screenshots/{domain_hash}/{ref}.png` and records `ref -> path` in that instance's in-memory `_screenshot_refs`.
2. **The app-level `browser_service` is a different instance.** `GET /api/screenshot/{scan_id}/{ref}` resolves via the app-level instance's `_screenshot_refs`, so scan screenshots are generally not resolvable (404) even when authorization passes.
3. **URL-inspection screenshots** are captured by the app-level `browser_service` (used by `/api/inspect-url`). Their refs are in that map, but they are not attached to any scan finding, so the scan screenshot route rejects them (404/403).
4. **Restart** loses all refs (in-memory), while PNG files remain on disk. No endpoint can retrieve them.
5. **Orphans accumulate.** Every inspection/evaluation writes PNGs; there is no retention, quota, or cleanup. Repeated URL checks can grow disk usage.
6. **No ownership model.** There is no org/user association for screenshots or URL inspections.

### CP4 recommendation (do not implement now)

- Use one `BrowserService` for scans and URL evaluations, or persist references independently of the instance.
- Add a durable `evidence_objects` (or `screenshots`) table: `id`, `organization_id`, `created_by_user_id`, optional `scan_id` / `url_inspection_id`, `kind`, `sha256`, `storage_key`, `width`, `height`, `created_at`, `expires_at`, `deleted_at`.
- Store files in private storage with a quota; never store a filesystem path in the API.
- Serve via an authorized route that looks up the row, checks org/role/ownership, then streams the object; do not accept paths or trust reference IDs alone.
- Retention: expire with the parent scan/URL inspection or after a configured window; run an orphan sweeper; delete on org/scan deletion.
- Deduplicate by SHA-256 where practical; record access/audit events for evidence downloads.
- Do not expose URL-inspection screenshots until an owning record exists.

---

## 9. Remaining DNS-rebinding and deployment-level risks

These are **not solved** by CP0.5 and require deployment controls:

1. **DNS rebinding (TOCTOU):** the application resolves and validates, then Chromium resolves again. A rebinding host can change addresses between checks. Mitigate with deny-by-default egress and connection-time IP enforcement at the network boundary.
2. **Egress policy:** deny all outbound traffic from the browser except approved destinations; block private, loopback, link-local, CGNAT, metadata, and internal ranges at the firewall/gateway. Application policy is defense-in-depth only.
3. **Chromium sandbox:** code sets `chromium_sandbox=True` and does not pass `--single-process`, but effective sandboxing must be verified in the actual runner (user namespaces, seccomp, non-root).
4. **Resource limits:** CPU, memory, PID, disk quota, response-size, and hard job deadlines must be enforced outside the app; `ignore_https_errors=True` remains a trust trade-off.
5. **Screenshot retention/quota:** not implemented; disk growth and evidence privacy remain.
6. **Trusted proxy configuration:** the limiter keys on `request.client.host` (socket peer) and does not trust `X-Forwarded-For`. Behind a reverse proxy, configure trusted forwarding deliberately; otherwise all clients share one bucket or IP-based limits are meaningless.
7. **Public exposure:** authentication, tenancy, quotas, persistence, and AI data-handling terms remain separate requirements. CP0.5 does not change that.
8. **AI provider:** no live Gemini request has succeeded here; `gemini-4-hydrogen` is publicly documented but not account-verified. Data sent to Google needs a privacy/DPA decision.
9. **URL endpoint body size:** `/api/inspect-url` still lacks the dedicated body-size middleware; its URL/brand fields are bounded, but a proxy/server body cap should be set. This is separate from the AI limits delivered here.

---

## 10. Acceptance criteria — pass/fail

| Criterion | Result | Evidence |
|---|---|---|
| CGNAT addresses rejected by shared browser policy | **PASS** | `_CGNAT_NETWORK`; 34 new policy tests; live 422 |
| IPv6 literal handling correct and tested | **PASS** | Generic `ipaddress.ip_address` branch; bracketed/mapped tests |
| Existing SSRF protections intact | **PASS** | 34 existing network tests + full suite |
| AI request bodies have a verified hard size limit | **PASS** | 1 MiB ASGI middleware; unit/integration tests; live 413 |
| AI nested fields and history explicitly bounded | **PASS** | Schema limits; 13 new tests |
| Rejected AI requests do not call the provider | **PASS** | Provider/endpoint patched to raise if invoked; all rejections occur earlier |
| Existing URL and AI API tests pass | **PASS** | 21 existing tests pass |
| Full backend test suite passes | **PASS** | 398 passed, 1 skipped, 8 subtests |
| Frontend type-check/build after copy changes | **PASS** | `tsc --noEmit` and `vite build` pass |
| Existing scan behavior / Stage 4–5 guarantees unchanged | **PASS** | No engine changes; full suite; URL policy only broadens blocking |
| Remaining DNS-rebinding/deployment risks documented | **PASS** | §9 above |

---

## Final decision

**CP0.5 — PASS.**

This certifies the checkpoint's narrow scope: the CGNAT/IPv6 policy gap is fixed, AI bodies and fields are bounded and sanitized, copy is accurate, and the residual deployment risks are documented.

It does **not** authorize public deployment. Authentication, tenant isolation, quotas, persistence, durable evidence handling, AI usage attribution, and deployment egress/sandbox controls remain required. Do not begin CP1 automatically.
