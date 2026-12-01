# DIE-14B — organization AI controls and relationship closure

## Scope and boundary

Baseline: `60efa37f53bf2358b805ee571f39cb2040d7bb39`. This is a controlled
application implementation, **not** a provider activation, deployment, real-model
quality assessment, or production promotion. No live AI/provider request, shared
Neon access, paid service, or new provider integration was authorized.

Gemini is the only approved provider. Approved model identifiers are
`gemini-4-hydrogen` and `gemini-3.1-flash-lite`. Every organization starts
`DISABLED`. `MANAGED` additionally requires the separate server setting
`PROTEUS_ORG_AI_MANAGED_ENABLED=true` and an available managed key. `BYOK`
uses an authenticated, tenant-bound AES-GCM credential, with no managed or
alternate-provider/model fallback. Configuration changes are version-checked;
credentials are write-only in the HTTP API. CP5 admission and provider-attempt
accounting remain database-owned. AI responses remain advisory.

## Evidence

- Baseline relationship API correction: unshimmed targeted closure, 8/8
  relationship and 10/10 monitoring assertions; see
  `../intelligence/benchmarks/artifacts/die14b_relationship_correction.json`.
- Historical LF-checkout Mode B preflight **before BYOK integration**:
  2,602 passed, 45 skipped, 0 failed, 20 subtests passed; see
  `../intelligence/benchmarks/artifacts/die14b_mode_b_execution.json`.
- Disposable PostgreSQL only: `db_safety.py` returned `PASS mode=B` for
  `127.0.0.1:55434/proteus` with marker `die07b-disposable-marker`.
  `0017` downgraded to `0016`, upgraded to head and reported
  `0017_organization_ai (head)`. Targeted tenant/RLS, encrypted credential,
  version, key rotation and revocation test passed. The API settings/credential
  test passed against the same disposable instance.
- Offline tests verify managed opt-in, cross-tenant AAD, tamper detection,
  BYOK no-fallback, and gateway replay authorization. Frontend tests passed
  150/152 with two skips; TypeScript lint and production build passed.
- First integrated LF-checkout Mode B run: **2,606 passed, 45 skipped,
  6 failed**. Failures were the historical CP5.2 downgrade fixture
  referencing new columns at revision `0006`, two quota fixtures expecting
  AI access before configuring an organization, the intermittently duplicated
  DIE-08 launch-domain input, and DIE-13/DIE-14 browser fixtures lacking
  explicit managed-mode authorization. The CP5.2 compatibility and quota
   cases subsequently passed focused disposable-DB reruns; corrected browser
   reruns and the final full suite passed as recorded below. The failed run is
  retained at `C:\Users\hm\AppData\Local\Temp\opencode\die14\die14b-modeb-integrated.txt`.
- `die14b_controlled_evaluation.json` and companion artifacts use deterministic
  fixture replies. The reference fixture is **not** production-security proof.
  Its 22 cases now meet their frozen expectations. The harness corrections
  register the second tenant's fake credential before testing foreign-key use,
  pass the built evidence context into response validation, and identify the
  local finding as a first-party fixture rather than inventing a provider licence.
- Firefox tested the real React settings UI and local FastAPI against the
  disposable database. A fake write-only BYOK credential was not present in
  displayed text, and after restarting the backend the UI read back the same
  BYOK provider/model and credential-configured status. No provider request
   was made. See `../intelligence/benchmarks/artifacts/die14b_browser_e2e.json`.
   Firefox revocation after restart was not confirmed; revocation is covered
   by API/database tests, not claimed as a completed browser check.

## Integrated validation and release tracking

Complete Mode A passed in the LF verification checkout: **2,130 passed,
531 skipped, 20 subtests passed, exit 0**. Log:
`C:\Users\hm\AppData\Local\Temp\opencode\die14\die14b-modea-lf-final.txt`.
The earlier CRLF-checkout failure is retained separately; fixture hashes
were not changed to accommodate Windows line endings.

Complete integrated Mode B passed: **2,616 passed, 45 skipped, 20 subtests
passed, exit 0**, in 757.38 seconds. Four warnings concern Windows async
subprocess/pipe deallocator cleanup. Log:
`C:\Users\hm\AppData\Local\Temp\opencode\die14\die14b-modeb-verified-final.txt`.
Historical failed runs are preserved in `die14b_mode_b_execution.json`;
`final_integrated_result` is the passing result.

The normal commit/push and final-SHA CI are the remaining release steps.
Final SHA and CI results will be reported from the remote after completion.
Do not interpret
preflight, static seam availability, or fixture scores as satisfying that gate.
G3-B/C/G4 remain NOT PASSED and DIE-06 production promotion remains DEFERRED.
