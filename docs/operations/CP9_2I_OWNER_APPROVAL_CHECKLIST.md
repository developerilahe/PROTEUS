# CP9.2I Gate A — Owner Approval Checklist

All items are **PENDING** unless explicitly approved in writing. Silence is not approval.

| # | Required approval | Proposed choice | Evidence | Risk if unapproved | Status | Blocking |
|---|---|---|---|---|---|---|
| 1 | Resolve domain-ownership feature conflict | **APPROVED — Option A executed in CP9.2I-R**: restored validated feature, preserved teammate work | `9bfa8aa1` removed production wiring; CP9.2I-R restored byte-identical contracts | CI red; staging target undefined | APPROVED | NO |
| 2 | Staging backend hosting | Named platform/environment with one worker and HTTPS | no deploy workflow exists | no controlled deployment target | PENDING | YES |
| 3 | Staging frontend hosting | Named static host with staging API origin | `serve.mjs` exists; template mentions Cloudflare Pages | CORS/origin mismatch | PENDING | YES |
| 4 | Staging database | Dedicated database and identities, distinct from shared Neon | `deploy/staging.env.example` placeholders | accidental shared-data access | PENDING | YES |
| 5 | Migration 0011 authorization | Apply only after identity verification and backup | rehearsed on disposable PG in CP9.2H | wrong-target migration | PENDING | YES |
| 6 | HMAC secret provisioning | Owner secret store, ≥32 chars, active key ID, optional previous key | CP9.2H key design; checks removed by teammate | weak key / token forgery | PENDING | YES |
| 7 | DNS test domain | Project-controlled domain with written authorization | none supplied | unauthorized DNS changes | PENDING | YES |
| 8 | DNS TXT modification | Explicit window, record name, cleanup permission | none supplied | external DNS impact | PENDING | YES |
| 9 | Retention policy | 12-month audit retention; deletion job disabled | CP9.2H proposal | data retention uncertainty | PENDING | NO |
| 10 | Conflict adjudication | Manual review by authorized operator; no automatic takeover | CP9.2H safe CONFLICTED state | cross-tenant takeover | PENDING | NO |
| 11 | Monitoring | Existing logs + safe reason-code metrics; proposed thresholds | CP9.2H metric list | blind operations | PENDING | NO |
| 12 | Rollback | Feature disable + previous-key window; no destructive DB downgrade | CP9.2H rollback validation | unsafe recovery | PENDING | YES |
| 13 | Gate B deployment | Separate explicit authorization with change window and operator | none | unauthorized deployment | PENDING | YES |
| 14 | CT / discovery providers | Remain disabled | current state | out-of-scope provider use | APPROVED-DEFAULT | NO |

**Current outcome:** Item 1 is approved and implemented (CP9.2I-R). Gate A still cannot proceed to staging until items 2-8, 12 and 13 are approved. No deployment, DNS change, shared Neon write or provider account was performed.
