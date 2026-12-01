# Mail Shield

Signed-in users can open **Mail Shield** at `/mail-shield`, enter a domain, and optionally provide up to eight known DKIM selectors. The panel displays policy findings, evidence, and remediation guidance. The audit evaluates domain configuration. Individual-message authentication and phishing attribution require separate evidence.

## Architecture and usage

The React panel sends a same-origin POST through the Vite proxy in development. FastAPI validates the session, Origin, CSRF token, body size, domain and selectors. The per-request auditor collects DNS evidence, retrieves an eligible MTA-STS policy and returns findings immediately. The audit stores no results and has no schema migrations or tenant-owned records. Audit results use `Cache-Control: no-store`.

Install backend dependencies with `python -m pip install -r deploy/requirements.txt` in the repository virtual environment. Install frontend dependencies with `npm ci`. Follow the repository README for Playwright Chromium and a supported development database. Start FastAPI with `python -m uvicorn app:app --port 8000` and Vite with `npm run dev`. Sign in, open **Mail Shield** and run an audit. Supply selectors only when you know which ones the mail provider publishes.

## API

`POST /api/mail-shield/audit` accepts a session cookie, an allowed Origin and `X-CSRF-Token`.

```json
{"domain":"example.com","selectors":["mail"]}
```

A response excerpt from a synthetic null MX audit follows. The full response also includes the other protocol findings.

```json
{
  "domain": "example.com",
  "selectors": ["mail"],
  "dns_queries_used": 6,
  "runtime_seconds": 0.02,
  "findings": [
    {
      "check_type": "mx",
      "status": "pass",
      "configuration_status": "valid",
      "code": "MX_NULL",
      "severity": "info",
      "confidence": "high",
      "explanation": "The domain explicitly announces that it does not accept mail.",
      "recommendation": "Keep the null MX if this is intentional.",
      "evidence": [
        {"query_name":"example.com","record_type":"MX","lookup_status":"found","records":["0 ."],"source":"System DNS"}
      ]
    }
  ]
}
```

Authentication and Origin or CSRF errors return 401 or 403 when session infrastructure is available. Invalid input returns 422, an oversized body returns 413, and an audit at worker capacity returns 429 with `Retry-After`.

## Checks and interpretation

| Check | What the audit evaluates |
| --- | --- |
| SPF | Syntax, qualifiers, static include and redirect paths, cycles, permissive mechanisms and the 10-term lookup limit. Message-dependent macro expansion and runtime void lookups require a message evaluator. |
| DKIM | Explicit selectors, revocation, public key encoding and algorithm, RSA size, SHA-256 eligibility and service flags. No selector means DKIM was skipped. |
| DMARC | Direct or inherited configuration, policy enforcement and testing, legacy percentage, alignment mode syntax, subdomain disposition and report URI syntax. The report destinations are never contacted. |
| MX | Explicit exchanges, null MX, NXDOMAIN and potential implicit fallback. Address reachability and SMTP delivery are outside the assessment. |
| MTA-STS | DNS advertisement, fixed HTTPS policy, mode, age and MX pattern coverage. SMTP STARTTLS and exchanger certificates require separate checks. |
| TLS-RPT | TXT configuration and mailto or HTTPS report URI syntax. Report delivery is outside the assessment. |

`PASS` reflects a supported configuration result. `WARNING` highlights a weakness, limited enforcement or a configuration that warrants review. `FAIL` identifies a material defect or invalid configuration. `UNKNOWN` indicates insufficient evidence and `NOT_CHECKED` indicates a skipped or inapplicable check. Severity describes the urgency of the configuration finding. Confidence describes the strength of the available evidence. Neither is a domain reputation signal.

## Evidence and security

Each audit has a 40-query and 15-second collection budget, DNS queries have a 3-second maximum, and MTA-STS HTTPS gets up to 4 seconds from the remaining budget. DNS evidence preserves relevant observed policy records, collection status, source category and available timestamps. Audit responses omit unrelated policy TXT values and resolver infrastructure addresses. DNS errors and exhausted collection budgets have distinct statuses from missing records. The collector limits records and bytes per DNS response and the HTTPS body to 64 KiB. The API allows four concurrent audits per process and caps request bodies at 16 KiB.

MTA-STS validates all collected A and AAAA addresses against the public address policy and rejects IPv6 transition ranges. It connects to a vetted IP with the policy hostname used for TLS SNI and certificate validation. It requests the fixed policy path on port 443 and does not follow redirects. The UI renders evidence as text. Deploy with a resolver suitable for public audits. DNS answers are those visible to the configured resolver, including any split-horizon view. Application-level address validation supplements deployment egress restrictions.

## Validation and follow-up

See [final validation](../mail_shield_final_validation.md) for executed commands, live DNS results, regression comparisons and browser evidence. For focused offline verification, disable dotenv loading, run the repository database preflight and run `python -m pytest -p no:cacheprovider -q tests/test_mail_security_dns.py tests/test_mail_security_spf.py tests/test_mail_security_audit.py`. Run `npm test`, `npm run lint` and `npm run build` from the repository root.

Future improvements include resolver-approved live CI, disposable PostgreSQL browser integration, per-account or deployment-wide audit quotas, conformance fixtures for additional policy edge cases, report destination authorization and optional SMTP delivery checks.

Protocol references include [SPF](https://www.rfc-editor.org/rfc/rfc7208), [DKIM](https://www.rfc-editor.org/rfc/rfc6376), [DKIM key sizes](https://www.rfc-editor.org/rfc/rfc8301), [Ed25519 for DKIM](https://www.rfc-editor.org/rfc/rfc8463), [DMARC](https://www.rfc-editor.org/rfc/rfc9989), [SMTP](https://www.rfc-editor.org/rfc/rfc5321), [Null MX](https://www.rfc-editor.org/rfc/rfc7505), [MTA-STS](https://www.rfc-editor.org/rfc/rfc8461) and [TLS-RPT](https://www.rfc-editor.org/rfc/rfc8460).
