# DIE-15 execution plan

Goal/spec: execute the owner's DIE-15 reporting and SOC integration requirements.
Architecture: approved `2026-11-30-die15-design.md`; FastAPI, PostgreSQL,
SQLAlchemy, React, separate in-repository delivery worker.
Constraints: $0, local receivers and verified disposable DB only; no deployment.
Review focus: source permission revocation, tenant boundaries, SSRF, fencing,
immutable event identity, no secret disclosure or unsupported compatibility claims.

- [ ] `tests/test_die15_contract.py`: failing signature/replay, destination,
  envelope, report restrictions and format tests. Run focused pytest first.
- [ ] `core/reporting/`, `core/integrations/`: implement only tested contracts;
  reuse `core/exporters.py`, provider gates, keyring and pinned network policy.
- [ ] `tests/test_die15_database.py`, migration `0018`: fail-first tests for
  composite tenant references, RLS, transactional enqueue, lease/fencing,
  duplicate suppression, cancellation and bounded retries.
- [ ] `persistence/integration_store.py`, authenticated routes and worker:
  persist metadata, references, encrypted secrets and attempts. No raw receiver
  responses. Verify actual DB and controlled transports.
- [ ] Extend organization, investigation, case and monitoring UI; test controls,
  downloads, history and forbidden actions with existing frontend tooling.
- [ ] Close DIE-14B browser revocation and shim-free closure; investigate cleanup
  warnings using reproduced failures and process evidence. Preserve artifacts.
- [ ] Verify migration upgrade/downgrade/re-upgrade, complete pytest Mode A and B
  sequentially against an LF checkout, frontend tests/lint/build, actual browser
  and local receiver E2E. Record timings, sizes and storage measurements.
- [ ] Write `docs/validation/DIE_15_IMPLEMENTATION_REPORT.md`, machine-readable
  evidence and DIE-16 handoff; update roadmap/gaps. Review intended diff, normal
  commit/push, Backend/Frontend/Evaluation CI on final SHA.

Primary Python runner already demonstrated in DIE-14B:
`C:\Users\hm\AppData\Local\Temp\opencode\cp5-audit-reports\ci2-clean-venv\Scripts\python.exe`.
Targeted command: runner `-m pytest -p no:cacheprovider -q tests/test_die15_contract.py`.
DB commands must first pass `db_safety.py` with independently verified disposable
role URLs and marker; never source a developer `.env`.
