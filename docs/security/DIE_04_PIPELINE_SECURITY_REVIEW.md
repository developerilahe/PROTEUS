# DIE-04 — Pipeline Security Review

**Status:** static source review only. No test suite, benchmark, database, Neon, network request or live scan was executed by this review. Line numbers are working-tree reads at verification time (HEAD `8e4d1b0e` plus concurrent uncommitted edits); any uncommitted edit may still change. Severity is qualitative; no CVSS score is claimed.

## Scope and validation honesty

Reviewed: `app.py`, `core/{verification,resolver,intel,url_risk,identity,schemas,analysis/confidence}.py`, `core/enrichment/infrastructure.py`, `core/inspection/{orchestrator,network,browser,models}.py`, `core/intelligence/{evidence,adapters,offline}.py`, `domain_ownership/{service,integration}.py`, `evaluation/{offline,runners/ownership,runners/pipeline}.py`, `persistence/service.py`, `db_safety.py`, `migrations/versions/0011_domain_ownership.py`. **Not executed:** pytest, B4/B7/B8, RLS/disposable-DB tests, browser fixtures, lint/build. Historical results cited below are prior evidence, not re-runs. During review, other agents added uncommitted helper implementations for infrastructure promotion, inspection scheduling and a shareable browser service; their security properties are reasoned about statically only.

## 1. SSRF

- Application guard: only `http`/`https`, scheme/URL parsing and hostname required (`core/inspection/network.py:131-150`); bare IPv4 and generic IP literals parsed and blocked when private/reserved (`:117-128,167-188`); hostname resolution blocks if **any** address is loopback, RFC1918, link-local, multicast, reserved, unspecified, CGNAT `100.64/10` or metadata `169.254.169.254` (`:63-80,94-114,190-195`); IPv4-mapped IPv6 classified by mapped address (`:66-69`). Redirects revalidated (`:198-207`); browser revalidates resolved redirects and final URL (`core/inspection/browser.py:1170-1178,1228-1242`).
- Fail-closed postures: an unresolvable host is blocked (`network.py:101-105`); URL-echo filtering uses the same predicate (`core/url_risk.py:195-207`). Residual: DNS-rebinding TOCTOU and interception bypass require container/firewall egress control (`network.py:24-31`) — unchanged by DIE-04.
- **Uncommitted edit under review:** a controlled-test fixture hook (`core/inspection/browser.py:273-360,1047-1085`) allows a canonical domain to map to a loopback URL, rejects the hook when `PROTEUS_ENV=production` (`:313-315`), requires exact canonical domain keys and loopback-only http(s) URLs without credentials (`:317-360`), and exempts only that exact origin from scheme/redirect/final checks. This is a deliberate, narrow SSRF exception for local fixtures; it must never be reachable in production and must be validated before acceptance. **PENDING validation.**

## 2. Browser safety

Chromium is launched with the renderer sandbox enabled (`core/inspection/browser.py:452`); navigation, extraction and screenshot timeouts are 15/10/10 s with max 3 concurrent inspections and 5 redirects (`core/inspection/models.py:61-73`). Orchestrator caps 20 inspections and records individual failures as error evidence rather than treating them as safe (`core/inspection/orchestrator.py:34,83-119`). New uncommitted error classes distinguish navigation timeout, connection failure and browser failure (`core/inspection/browser.py:273-283`) — useful for keeping `WebsiteState.UNKNOWN` (`core/verification.py:112-120`), but not yet validated.

## 3. Canonicalization

`core/identity.py` provides typed, I/O-free identities (`DomainIdentity` `:492`, `IPIdentity` `:776`, `URLIdentity` `:894`, `parse_domain_identity` `:541`, `registrable_domain_identity` `:677`, `parse_ip_identity` `:807`, `parse_url_identity` `:951`, `confusable_skeleton` `:405`, `security_policy_target` `:1091`) with versioned keys; skeletons are observational, never aliases or authorization (`DIE_03_CANONICAL_ENTITY_IDENTITY.md:74,88,102`). The ownership helper canonicalizes keys with `parse_domain_identity(..., private=False)` and rejects rather than rewrites (`domain_ownership/integration.py:120-125`). Identity parsing does **not** authorize navigation — the SSRF guard remains authoritative (`DIE_03_CANONICAL_ENTITY_IDENTITY.md:88`).

## 4. Tenant isolation and ownership privacy

- RLS is `ENABLE + FORCE` on all four ownership tables with `organization_id = public.current_organization_id()` policies (`migrations/versions/0011_domain_ownership.py:162-186`); app role cannot delete domain/challenge rows or update evidence/audit (`:182-186`). Cross-tenant conflict detection is a definer function returning only a boolean (`:188-247`; `domain_ownership/service.py:152-158`).
- Job claim/progress/screenshot/URL paths apply org context (`app.py:536,574,1255,1271,1284`); scan ownership must use the job org id (`domain_ownership/integration.py:196-197,227,244-245`). The helper batches conflict checks into one bounded statement (`:161-178`) and swallows exception detail on failure (`:308-316`).
- **Not proven here:** cross-tenant reads returning none and uniform 404s require disposable-DB tests (`DIE_04_IMPLEMENTATION_HANDOFF.md:93-102`); none were run.

## 5. Screenshot authorization — open issue (DIE-GAP-003)

`/api/screenshot` authorizes the reference against completed scan findings (`app.py:1160-1169`), requires the global browser service (`:1171-1176`) and confines the resolved path to the configured screenshot directory (`:1178-1184`, 403 on escape). At verification time scan inspections still ran in a **separate** `BrowserService` (`app.py:193-196`), so a scan screenshot reference was not resolvable via the global service. An uncommitted factory option now allows sharing the lifespan-owned browser (`core/inspection/orchestrator.py:469-486`, `stop()` leaves it running), but `app.py` does not pass `browser_service=` yet. Safety impact: availability/authorization mismatch, not path traversal. **OPEN / PENDING wiring**; route screenshots from the instance used by the scan.

## 6. Evidence integrity and AI inputs

- Failure/negative/polarity separation is preserved: `RegistrationState`/`DnsState`/`WebsiteState` independent (`core/verification.py:89-147`), `INCONCLUSIVE` on provider failure (`:231-240`), positive vs negative polarity computed separately (`:247-266`), `should_emit_finding` requires both heuristic hit and eligibility (`:342-344`). Fixture SYN values are labelled and blocked from live resolver output (`core/resolver.py:87-118,199-208`); observations cap at 20/domain (`app.py:690-693`); 1 MiB persistence guard (`persistence/service.py:42,86-91`).
- **Uncommitted edits:** `core/schemas.py:151-175` widens `EvidenceObservationSchema` with optional evidence dimensions and filters unknown keys; `core/analysis/confidence.py:139-150` removes a `+5` confidence bonus for a no-match threat-intel query and adds a "not benignness" factor. Both are security-relevant corrections, but **PENDING validation**; do not credit them until the full suite runs.
- AI: `/api/ai/explain-domain` uses `scan_id` only as an authorized lookup selector, checks scan completion, re-reads persisted findings, derives provenance from trusted state, and marks output as AI not observed evidence (`app.py:1315-1382`). No DIE-04 change was verified here.

## 7. Database safety

`db_safety.py:57-168` rejects any `NEON_*` variable, non-loopback hosts and forbidden ports, requires full explicit test URL configuration plus operator authorization and a database-side disposable marker before writes. `evaluation/offline.py:18-48` blocks sockets and rejects database configuration. The ownership helper adds bounded queries (`MAX_ROWS=1000`, `MAX_DOMAINS=2000`, `integration.py:38-39,202-223`) and no row lock is held across external work (`service.py:292-301`). No database was contacted for this review.

## 8. Findings and severity

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-1 | **High** | Verified-owned/authorized inventory is not consulted by the production funnel (`app.py:612-613,639-641`); B7 baseline FAIL 0.667 (4/6) (`DIE_02_BASELINE_RESULTS.md:43`). Helper exists unwired. | **PENDING integration**, owner numbers pending |
| F-2 | **Medium** | Inspection runs after the final eligibility gate (`app.py:675-703` vs `:745-756`); a page-observable-only domain is lost. Typed pre-gate orchestration helper exists (`core/inspection/orchestrator.py:39,56,271`) but is not wired. | **PENDING integration/validation** |
| F-3 | **Medium** | Committed baseline discarded collected IP registration/PTR from `DnsFacts` (`core/resolver.py:403-463`; `adapters.py:192-206`). Uncommitted collected-only projection (`core/enrichment/infrastructure.py:262-330`) promotes country/org/netblock/rDNS, keeps ASN unset and rejects fixture values; URL parity helper also changed. | **PENDING validation** |
| F-4 | **Medium** | Scan screenshots use a private browser instance while `/api/screenshot` uses the global one (`app.py:193-196,1171-1176`). Factory now permits sharing (`core/inspection/orchestrator.py:469-486`) but is not called that way. | **OPEN / PENDING wiring** |
| F-5 | **Low** | `cached_from` lineage absent (contract target `DIE_03_UNIFIED_EVIDENCE_CONTRACT.md:56,102`); cache hits cannot be losslessly deduplicated. | **OPEN** |
| F-6 | **Low** | SSRF fixture exemption and confidence/schema edits are uncommitted and unvalidated. | **PENDING validation** |
| F-7 | **Informational** | DNS-rebinding TOCTOU requires deployment-level egress filtering (`core/inspection/network.py:24-31`). | Accepted residual |

**No security claim is made for DIE-04 code in this review.** All production-equivalence, B7 and B8 claims remain gated on the owner's executed evidence (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:16,28`; `evaluation/runners/pipeline.py:151-155`).


## Final validation addendum (DIE-04)

Real disposable PostgreSQL (verified marker, restricted application role) passed migration, RLS, ownership and persistence tests. Real controlled Playwright inspection ran only fixture-mapped domains; no live third-party navigation or unauthorized scanning. Screenshot retrieval required tenant authorization; foreign tenant received 404. `db_safety.py` was preserved and shared Neon was not accessed. Critical/high security findings in changed scope: 0.
