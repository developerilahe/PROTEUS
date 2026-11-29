# DIE-05B — Stage 2 Implementation Report (documentation-only)

**Status:** documentation only. **No code, test, CI, provider, account, agreement, purchase, download, network or Neon change was made by this report.** It records the repository state observed on **2026-11-29** at `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`. **Stage 2 is BLOCKED pending owner authorization. No credit has been consumed and no real provider request has been executed.**

## 1. SHA / state — verified

| Item | Verified value / evidence |
|---|---|
| Observed `HEAD` (correction time) | `65ff68efbef339b845bab42714710fcd6005ab4a` — `feat: add bounded WhoisFreaks evaluation and Stage 2 preparation` (2026-11-29 10:49:07 +0400). Verified with `git rev-parse HEAD` and `git show -s --format=fuller 65ff68ef`. This commit contains the final WhoisFreaks experimental client described in §2; it supersedes the authoring-time observation below. |
| Short SHA | `65ff68ef` (top of `git log --oneline` at correction time) |
| Tracked working tree | Clean for tracked files at the time of verification (`git status --short --untracked-files=no` returned no entries). Concurrent work by other owners (e.g. `core/deployment.py` and new offline provider adapters) appeared later and is not owned or described by this correction. |
| Authoring-time `HEAD` (superseded) | `6526d1fb373019d99c71358bf6b5f86021573a35` — `fix: normalize generator source hash for cross-platform benchmarks` (2026-11-29 09:43:42 +0400). |
| Prior Stage 1 final SHA | `9b8485093fabaec59758052ba1477e64182bfade` (`docs/validation/DIE_05B_IMPLEMENTATION_REPORT.md` "Final results and decisions"); no new code commit was made by this report or by the DIE-05BR documentation correction. Final SHA for the DIE-05BR documentation set: **PENDING**. |

## 2. Code tracks observed (read-only) — final WhoisFreaks experimental client

These files were **read, not modified**. The authoring-time statement that "no WhoisFreaks live API adapter ... was found" is **superseded** by commit `65ff68ef`, which added a bounded experimental client. Its live path is opt-in and was never used here.

**Stage 1 offline NRD adapter (still offline, licence-gated):**

- `experiments/discovery/adapters/nrd_sample.py`: module docstring states it is an "Offline, source-shaped WhoisFreaks-like NRD sample adapter (DIE-05B Stage 1)" that "performs no network request, download, provider authentication or archive execution, and is not imported by production code." It defines `DEFAULT_LICENSE_REF = "UNRESOLVED"`, `SAMPLE_MODE = "offline_sample"`, `REAL_MODE = "real"`, and `LicenseError`; `check_license()` raises `LicenseError` in real mode unless an explicit `license_authorization` string and a resolved `license_ref` are supplied.
- `experiments/discovery/source_registry.py` (lines ~40–47): `nrd_sample` is registered with `offline_only=True`, `license_status="UNRESOLVED"`, described as "Offline source-shaped WhoisFreaks-like NRD sample only ... real mode requires explicit license authorization."

**Final experimental client (`experiments/providers/whoisfreaks/`, added in `65ff68ef`):**

- `client.py`: `POLICY_VERSION = "wf-experimental-client-v1"`, `PRODUCTION_EQUIVALENT = False`, `BASE_URL = "https://api.whoisfreaks.com"`, `ENV_KEY_NAME = "WHOISFREAKS_API_KEY"`. Four allowlisted endpoints with explicit nonnegative credit costs: `nrd_sample` (0, cacheable, `whois`), `domain_available` (1), `domain_whois` (2), `domain_bulk` (3, paginated). Unknown/non-GET/unsafe paths are blocked before transport. Default `NoNetworkTransport` raises `LiveTransportDisabled`; `HttpTransport` requires explicit `enable_live=True`, allowlisted HTTPS base URL and TLS verification. Parameters are strict-allowlisted; requests are one attempt only, with classified errors, key-free metadata, response-size cap, bounded TTL cache/dedup, per-page charging and `MAX_REQUESTS_PER_RUN = 50`.
- `ledger.py`: fail-closed `CreditLedger` — injected balance stays `UNVERIFIED` until an explicit owner authorization; `RESERVED_CREDITS = 50` are never spendable; positive-cost reserve requires verification and an experiment ceiling; overruns are recorded, never absorbed; no DB access.
- `schema.py`: response validation, personal/non-allowlisted field stripping (`Secret`, `sanitize_payload`, `validate_response`), and `make_provenance` with `PROVIDER_REPORTED`/`NO_THREAT_VERDICT` semantics.
- `replay.py`: deterministic offline replay from fixed fixtures under `tests/providers/fixtures/`; no network, credentials, database or wall-clock timestamps; `PRODUCTION_EQUIVALENT = False`.
- `tests/providers/test_whoisfreaks_client.py`: 17 test functions, one parametrized with four cases → **20 executed provider tests**, all offline; no socket, credit spend or production/DB credential read (see §5).

No live request, provider account, key, credit consumption, balance check, downloader, NRD sample acquisition or production hookup was executed or added. Stage 2 remains blocked on owner authorization.

**Gating documents (unchanged):** `docs/validation/DIE_05B_IMPLEMENTATION_REPORT.md` §8 ("Stage 2 ... BLOCKED — OWNER SOURCE ACQUISITION AUTHORIZATION REQUIRED"; "Stage 3 ... NOT STARTED"); `docs/intelligence/DIE_05B_REAL_OBSERVATION_PILOT_PROTOCOL.md` §1/§3 and `DIE_05B_SOURCE_ACQUISITION_APPROVAL_PACKAGE.md` §C/§H (exact sample URL variants, unresolved sample rights, every owner decision `PENDING`).

## 3. Documentation delivered by this report's owner

Five new files, all documentation only:

1. `docs/intelligence/DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md` — official-source verification, endpoint costs/limits, rights, classifications.
2. `docs/intelligence/DIE_05B_CREDIT_ACCOUNTING_REPORT.md` — proposed ledger, zero consumption, UNVERIFIED balance, proposed 500-credit ceiling with 50 reserved (not approved).
3. `docs/intelligence/DIE_05B_INCREMENTAL_INTELLIGENCE_ANALYSIS.md` — conceptual layer separation, no fabricated measurements.
4. `docs/intelligence/DIE_05C_PROVIDER_SELECTION_HANDOFF.md` — criteria once evidence exists.
5. This file.

Other DIE-05B correction docs (owned by another agent) and all code/test/CI files were not modified.

**Later correction note:** six new DIE-05BR documentation files (`docs/intelligence/DIE_05BR_*.md`, `docs/intelligence/DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md`, `docs/validation/DIE_05BR_IMPLEMENTATION_REPORT.md`) and status-only updates to the gap register and roadmap were added subsequently by a different documentation owner. They are not attributed to this report's original five files and change no code, test, CI or measurement.

## 4. Stage decisions (unchanged)

- **Stage 1** (experimental engine/performance/integrity): engineering readiness previously recorded as PASS WITH LIMITATIONS; no real data; no change by this report.
- **Stage 2** (owner-authorized source acquisition, including any WhoisFreaks API credit use or NRD sample acquisition): **BLOCKED — OWNER AUTHORIZATION REQUIRED**. The committed final WhoisFreaks experimental client is offline by default and licence/credit-gated; its existence does not grant commercial/evaluation rights or authorize credit consumption, a live transport, an NRD sample download or production wiring. The official-documentation facts in `DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md` remain provisional.
- **Stage 3 / G3-C** (comparative real-data evaluation and provider selection): **NOT STARTED**.
- **DIE-06 / G4** production integration: **DEFERRED**.

## 5. Verification and limitations

**Verified:** SHA and commit metadata via `git rev-parse HEAD` / `git show -s --format=fuller 65ff68ef`; code gating by reading the named Stage 1 and `experiments/providers/whoisfreaks/` modules; official WhoisFreaks facts via read-only `webfetch` on 2026-11-29 (product, pricing, credit-usage, rate-limiting, errors, terms, privacy, NRD product/pricing/docs). No API call, download, purchase, account, credential or agreement was made.

**Executed provider tests (offline, no live transport):** `py -m pytest tests/providers/test_whoisfreaks_client.py -q --confcutdir=tests/providers -p no:cacheprovider` → **20 passed** in 0.10 s (17 test functions, one parametrized into four cases). A plain `py -m pytest` invocation failed while importing `tests/conftest.py` (`ModuleNotFoundError: No module named 'alembic'` in this environment); `--confcutdir` isolated the offline provider test file. These tests exercise credential redaction, endpoint/parameter allowlists, fail-closed credit ledger, bounded pagination, error classification with one attempt and zero credit spend, schema stripping, cache/dedup, deterministic replay with provenance, and blocking of the live transport. They prove client safety properties only — **not** real-provider observations, discovery effectiveness or production readiness.

**Not verified / explicit gaps:** real account balance; real endpoint behaviour or 429/206/210 treatment; licensing for the exact commercial/evaluation use; any incremental coverage measurement; full repo test suite and CI outcome. Nothing in this report should be read as evidence of discovery effectiveness, product effectiveness, or production readiness.
