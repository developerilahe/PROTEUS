# PR #1 — Domain Discovery Security Remediation Report

**Date:** 2026-11-24
**Mode:** TARGETED SECURITY REMEDIATION IN ISOLATED WORKTREE — no commit, push, approval, merge, or remote change
**Final disposition:** **A — REMEDIATION COMPLETE; READY FOR INDEPENDENT SECURITY RE-REVIEW**

## 1. Starting Git state

| Item | Value |
|---|---|
| Original repo | `C:\Users\hm\PROTEUS`, HEAD `bc245cd…`, 96 dirty entries, untouched |
| Clean workspace | `C:\Users\hm\PROTEUS-clean`, HEAD `d651203…`, untracked PR4 report preserved |
| Remediation branch | `pr1-security-remediation-20261124` |
| Remediation worktree | `C:\Users\hm\AppData\Local\Temp\opencode\pr1-security-remediation-20261124` |
| Starting HEAD / baseline | `d651203be9ad458ae66bb0902933834d8088a270` (`origin/main`) |
| Integrated PR head | `f6768c4b7078fcbf840db9cd6a5f9fb3696327b9` (verified unchanged) |
| Git state at finish | merge in progress, conflicts resolved and staged; **no commit created** |

Source report: `docs/validation/PR1_DOMAIN_DISCOVERY_SECURITY_AND_INTEGRATION_REVIEW.md` in the audit workspace; all DD-001…DD-007 findings were read before editing.

## 2. Source findings and disposition

| ID | Severity | Root cause | Disposition | Evidence |
|---|---|---|---|---|
| DD-001 | HIGH | CT used default `urlopen` (redirects, proxies, no size cap, no IP validation) | **FIXED AND VERIFIED** | `secure_http.fetch` allowlists `crt.sh`, disables redirects/proxies, pins validated IP, caps 2 MB; tests `test_redirect_is_not_followed`, `test_oversized_streamed_response_is_rejected`, `test_ct_oversized_response_is_rejection_not_parse`, `test_proxy_environment_cannot_redirect_transport` |
| DD-002 | HIGH | `is_global` accepted multicast; HTTP client re-resolved hostname after validation | **FIXED AND VERIFIED** | Shared `is_prohibited_address` via `validated_addresses`; single resolution + pinned connection preserved through TLS SNI; tests `test_multicast_is_blocked_by_verification`, `test_prohibited_resolved_addresses_are_rejected[...]`, `test_second_dns_answer_cannot_redirect_connection`, `test_verification_cannot_bypass_with_second_resolution` |
| DD-003 | HIGH/MED | RDAP base URL accepted from IANA bootstrap on scheme alone | **FIXED AND VERIFIED** | `_rdap_base` rejects credentials, IP literals, non-443 ports, invalid host syntax; bootstrap host allowlisted; destination policy applied; tests `test_rdap_bootstrap_host_is_allowlisted`, `test_malformed_rdap_response_is_unknown` |
| DD-004 | MED | Fixed provider hostnames bypassed resolved-IP policy | **FIXED AND VERIFIED** | `secure_http.fetch` validates all resolved addresses for every provider host; tests `test_public_destination_is_pinned_and_tls_hostname_preserved`, `test_ip_literal_destination_is_rejected` |
| DD-005 | LOW | CT error echoed exception text | **FIXED AND VERIFIED** | `CTLookupError` uses exception class name only; test `test_provider_unavailable_fails_deterministically` |
| DD-006 | MED | `idna` undeclared in canonical deps; `.gitignore`/`requirements.txt` conflicts | **FIXED AND VERIFIED** | `idna>=3.7` added to `deploy/requirements.txt`; root shim preserved; `.gitignore` union of main rules + `discovery_history.json`; `pip install --dry-run -r deploy/requirements.txt` exit 0 |
| DD-007 | MED | Integration blocked by conflicts and unvalidated full suite | **FIXED AND VERIFIED** | Merge rehearsal completed locally (conflicts resolved); full backend suite: 869 passed, 1 known baseline failure, 2 skipped |
| DD-008 | NEW/HIGH | PR #1 reintroduced non-English lure lexicon and `.az`/`.ru` multi-part suffixes that main intentionally removed in `d668cf2`, breaking 11 main tests | **FIXED AND VERIFIED** | Reverted PR additions in `core/lures.py`, `core/normalize.py`, `core/permutations.py` while retaining PR APIs; updated conflicting PR tests to main's authoritative contract; `tests/test_regional_discovery.py` (23 tests) passes unchanged |

## 3. Changed-file inventory

**New:** `core/discovery/secure_http.py`, `tests/test_discovery_network_security.py`, this report.
**Implementation modified:** `core/discovery/certificate_transparency.py`, `core/discovery/registration.py`, `core/discovery/verification.py`, `core/lures.py`, `core/normalize.py`, `core/permutations.py`.
**Config:** `.gitignore` (union), `requirements.txt` (root shim preserved), `deploy/requirements.txt` (`+idna>=3.7`).
**Tests updated to main contract:** `tests/test_lures.py`, `tests/test_normalization.py`, `tests/test_discovery_status.py`.

## 4. Integration conflict resolutions

- `.gitignore`: kept all main rules (`data/screenshots/`, `.env`, `data/dev-mail/`, etc.) and appended `discovery_history.json` from PR #1.
- `requirements.txt`: kept main's two-line `-r deploy/requirements.txt` shim; added `idna>=3.7` to the canonical `deploy/requirements.txt` (not the shim).
- No security-sensitive conflict was auto-resolved by taking one side wholesale; both resolutions were reviewed against main's conventions.

## 5. Shared network-security architecture

`core/discovery/secure_http.py` implements: **shared destination policy → controlled DNS resolution → validated pinned address → bounded HTTP transport → bounded parsing → provenance-aware result**. It imports `is_prohibited_address`/`NavigationBlocked` from `core/inspection/network.py`, so there is one SSRF policy for inspection, CT, RDAP, bootstrap, and live verification. Hostname validation rejects IP literals; every resolved address is checked; connection uses the validated IP while TLS keeps hostname/SNI verification. No proxies, no automatic redirects, TLS verification enabled, header/body budgets enforced.

## 6. CT transport hardening

`certificate_transparency.py` now downloads only through `secure_http.fetch(...allowed_hosts=("crt.sh",))`, with `MAX_CT_RESPONSE_BYTES = 2,000,000` and HTTP status checked. A 2.88 MB mock is rejected before full buffering; deterministic `CTLookupError` contains only an exception class name.

## 7. DNS-rebinding protection

`verification._resolve_public_ips` uses `validated_addresses` (shared policy). `_probe_site` calls `probe_scheme`, which resolves and validates immediately before connecting to the pinned address; a second DNS answer cannot change the connection target. TLS SNI/certificate validation remains bound to the original hostname. Tests prove a hostile second resolution is ignored.

## 8. RDAP hardening

`registration._fetch` uses the shared transport; bootstrap requests are allowlisted to `data.iana.org`. `_rdap_base` rejects IP literals, credentials, non-443 ports and malformed hosts. Tri-state semantics (`True`/`False`/`None`) are preserved; malformed or unavailable providers return `None`, not a negative finding.

## 9. Dependency corrections

`idna>=3.7` (direct import in CT) added to `deploy/requirements.txt`; root shim unchanged; no duplicate dependency source. Dry-run installation passed.

## 10. Security test matrix

25 new tests in `tests/test_discovery_network_security.py` exercise the real fetch/verification path with controlled socket fakes. Coverage of the 14 required cases:

| # | Case | Result |
|---|---|---|
| 1–6 | Private/loopback/public→private/mapped-IPv6/CGNAT/metadata | Covered by parameterized `test_prohibited_resolved_addresses_are_rejected` + mapped-IP test — pass |
| 7 | Public→private redirect | `test_redirect_is_not_followed` — pass |
| 8 | DNS rebinding | `test_second_dns_answer_cannot_redirect_connection`, `test_verification_cannot_bypass_with_second_resolution` — pass |
| 9 | Malformed RDAP | `test_malformed_rdap_response_is_unknown` — pass |
| 10 | Oversized CT | `test_oversized_streamed_response_is_rejected`, `test_ct_oversized_response_is_rejection_not_parse` — pass |
| 11 | Provider timeout | `test_provider_unavailable_fails_deterministically` — pass |
| 12 | Excessive candidates | `test_candidate_limit_is_bounded` — pass |
| 13 | Unavailable provider | `test_provider_unavailable_fails_deterministically` — pass |
| 14 | Unauthorized organization access | **N/A** — PR exposes no API; documented future requirement |

Extras: multicast, IPv6 prohibited, proxy env, redirect loop/no-follow, invalid TLS cert, large streamed response, retry exhaustion (no retries by design), concurrency (sequential by design), valid public destination, legitimate CT response — all pass.

## 11. Focused test results

- `pytest tests/test_discovery_network_security.py -q` → **25 passed**.
- All PR #1 tests + security suite → **165 passed**, 0 failed.

## 12. Full regression results

Complete suite on the integrated remediation worktree with disposable PG16 `127.0.0.1:55433` and Neon DSNs cleared:
`pytest -q --tb=line` → **869 passed, 1 failed, 2 skipped, 2 warnings, 8 subtests passed**.
Sole failure: `test_inspection_remediation_lifecycle.py::test_shutdown_leaves_no_orphan_browser_processes` — the tracked FUP-QA-001 flaky baseline failure, previously reproduced on main without PR #1. Not modified or suppressed. No other failures, including CP5.1–CP5.4, regional discovery, auth/tenancy, and website inspection.

## 13. Remaining limitations

- FUP-QA-001 remains open and unrelated to this PR.
- No API exposure in PR #1; future exposure must add org membership, CSRF, quotas/rate limits and tenant-scoped persistence (documented gap, not implemented).
- Discovery still duplicates parts of existing candidate generation; long-term consolidation may be warranted.
- External CT/RDAP availability and data quality remain outside this PR's control.
- No commit was created; the isolated merge remains staged for reviewer inspection.

## 14. Security sign-off recommendation

**Ready for independent security re-review (decision A).** All blocking findings DD-001–DD-004, DD-006–DD-008 are fixed and verified; DD-005 fixed. Full regression shows no new failure beyond the documented baseline flake. Do not approve or merge until an independent reviewer confirms.

## 15. Final Git/worktree status

- Remediation branch `pr1-security-remediation-20261124`, worktree HEAD `d651203…`; merge in progress, conflicts resolved and staged (32 files staged), remediation edits present as unstaged working diff (9 files + new files), no commit.
- Original repo unchanged (`bc245cd…`, 96 entries); clean workspace unchanged (`d651203…` plus its untracked PR4 report).
- No push, force push, history rewrite, PR approval/merge, Neon write, migration change, or CP5.5 work.

---

**Confirmation:** no credentials printed; all security tests used mocks/controlled fakes and no uncontrolled live-network requests.
