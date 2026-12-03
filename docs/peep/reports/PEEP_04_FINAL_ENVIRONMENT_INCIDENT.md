# Hosted-proxy incident: local-evidence review

The initial PEEP-04 browser acceptance process started Vite without
`PROTEUS_API_TARGET`. The checked-in `frontend/vite.config.ts` therefore selected
`https://proteus.up.railway.app`. In development the frontend API client uses
relative `/api` URLs, which Vite forwards without path rewriting.

The browser runner filled a newly generated disposable fixture email/password
and submitted the login form. Its local log records `Browser login failed`.
The contemporaneous loopback backend log contains no authentication request for
that first attempt. The original Vite log contains startup output but no proxy
request/response tracing. No retained first-attempt HAR, packet capture or hosted
response status is available in the evidence reviewed.

**Configured destination: hosted. Attempted browser login submission: yes.
Confirmed hosted receipt: UNKNOWN. Hosted database access or mutation: UNKNOWN.**
Login is a potentially state-changing POST even though authentication failed.
Absence of loopback authentication logs is not proof of hosted delivery.
No hosted service or shared database was contacted for this review.

The successful rerun explicitly used loopback proxying and has local backend
login/detection/429 evidence. It does not resolve the historical unknown.

## Remediation

Acceptance now requires the dedicated disposable API launcher and Vite acceptance
configuration. Before browser authentication, the runner verifies exact loopback
origins, explicit experimental mode, disabled dotenv fallback, all database URLs,
absence of proxy overrides, a fresh per-launch nonce, the resolved Vite proxy
receipt, listener process ownership and the database-side disposable marker.
Missing or mismatched evidence aborts acceptance. The receipt is local trusted
launcher evidence, not an attestation against a compromised host administrator.

Production proxy configuration is unchanged. Historical shared-Neon access must
remain UNKNOWN; this review must not be represented as proof that it never occurred.

## FINAL controlled-capture safety finding

The first network-none controlled fixture run with JavaScript enabled observed a
script-generated POST despite request interception's non-GET/HEAD rejection.
The only reachable server was the loopback fixture inside the isolated container;
this is not evidence of a public form submission. The successful static-only run
disabled JavaScript and recorded only GET `/` and GET `/redirect`. The latter
redirected toward metadata and was blocked, yielding unavailable modalities.
Do not claim interception alone prevents all noninteractive side effects.
The final pipeline therefore disables JavaScript and uses Docker network-none,
including for offline replay of publicly acquired HTML.

The bounded public experiment subsequently returned redirect-blocked, DNS,
timeout and TLS errors for four selected identities, with zero stored pages.
An HTTP response cleanup error (`_BoundedReader.flush` missing) was also emitted;
the wrapper was corrected and its lifecycle covered by a local regression.
No live retry was made to hide those original failures.
