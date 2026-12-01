# CP9.2I Gate A-R — Owner Approval Checklist

All approvals are **PENDING** unless explicitly granted in writing. Silence is not approval.

## A. Technical validation status (not owner approvals)

| Item | Status | Evidence |
|---|---|---|
| Database boundary guard | COMPLETE | `db_safety.py`, conftest preflight, CI marker step, 11 negative tests |
| Isolated PostgreSQL validation | COMPLETE | disposable container on 127.0.0.1:55436, dedicated credentials, no shared Neon |
| Migration 0011 rehearsal | COMPLETE | upgrade to head executed with exit 0 |
| Restricted-role RLS tests | COMPLETE | executed in Mode B |
| Concurrency tests | COMPLETE | executed in Mode B |
| Browser E2E | COMPLETE | VERIFIED, refresh, history, revocation, wrong token, rotation |
| Full backend suite | PASS WITH KNOWN FLAKE | 1260 passed, 4 skipped, 1 flaky browser-process failure that passes in isolation |
| Frontend tests / lint / build | PASS | 105 passed, lint 0, build 0 |
| CI on final SHA | VERIFY AFTER PUSH | both workflows must be green |

These are engineering facts, not owner decisions. A technical failure must never be reclassified as an owner approval item.

## B. Owner authorization blockers

| # | Required approval | Proposed choice | Status | Blocking |
|---|---|---|---|---|
| 1 | Resolve domain-ownership feature conflict | COMPLETED — Option A restored in CP9.2I-R, teammate work preserved | APPROVED | NO |
| 2 | Staging backend hosting | Named platform/environment, one worker, HTTPS | PENDING | YES |
| 3 | Staging frontend hosting | Named static host with staging API origin | PENDING | YES |
| 4 | Staging database | Dedicated database and identities, distinct from shared Neon | PENDING | YES |
| 5 | Migration 0011 on staging | Apply only after identity verification and backup | PENDING | YES |
| 6 | HMAC secret provisioning | Owner secret store, ≥32 chars, active key ID, optional previous key | PENDING | YES |
| 7 | DNS test domain | Project-controlled domain with written authorization | PENDING | YES |
| 8 | DNS TXT modification | Explicit window, record name and cleanup permission | PENDING | YES |
| 9 | Retention policy | 12-month audit retention; destructive cleanup job disabled | PENDING | NO |
| 10 | Conflict adjudication | Manual review by authorized operator; no automatic takeover | PENDING | NO |
| 11 | Monitoring | Existing logs plus safe reason-code metrics and thresholds | PENDING | NO |
| 12 | Rollback | Feature disable plus previous-key window; no destructive DB downgrade | PENDING | YES |
| 13 | Gate B deployment | Separate explicit authorization with change window and operator | PENDING | YES |
| 14 | CT / discovery providers | Remain disabled | APPROVED-DEFAULT | NO |

**Current outcome:** Gate A-R technical validation is complete; staging and DNS remain blocked pending owner approvals 2–8, 12 and 13. No deployment, DNS change, shared Neon access or provider account was performed during this checkpoint.
