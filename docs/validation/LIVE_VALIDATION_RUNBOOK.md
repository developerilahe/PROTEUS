# PROTEUS Phase 4 Stage 2B live validation runbook

Use this procedure for controlled, authorized live checks. Record a separate result for each source using the [evidence template](LIVE_VALIDATION_RECORD_TEMPLATE.md). Stage 2A owns provider implementation auditing. This runbook defines requests, observable outcomes, and evidence criteria.

## 1. Verify the checkout, runner, and scope

From the repository root, capture `git status --short --branch`, `git rev-parse HEAD`, `python --version`, and UTC time. Record the approved commit, operating system/image, operator, egress policy reference, and test window. Review the [environment configuration](ENVIRONMENT_CONFIGURATION.md) and [deployment gates](DEPLOYMENT_SECURITY_REQUIREMENTS.md). Stop if the checkout differs from the approved baseline, a target lacks authorization, or the intended runner cannot enforce the appropriate controls.

Record written permission covering the exact domain, registrable domain, public IP if applicable, browser URL/path, redirect and asset hosts where needed, timeframe, and disclosure of targets to each external API. Use an organization-controlled synthetic page with harmless content. Dataset identifiers, names, ground-truth labels, and fixture outputs are for offline procedures. They do not authorize live traffic and must not be reused as proof of live collection.

## 2. Install dependencies and prepare Chromium

Use the approved interpreter, a fresh virtual environment, and the validation runner's approved package source. Example for PowerShell from the project root:

```powershell
python -m venv .venv
$validationPython = '.\.venv\Scripts\python.exe'
& $validationPython -m pip install -r requirements.txt
& $validationPython -m pip freeze
& $validationPython -m playwright --version
& $validationPython -m playwright install chromium
```

On an approved Linux image, use `.venv/bin/python` and provision Chromium OS libraries when building the image, for example with `python -m playwright install --with-deps chromium`. Record resolved package versions, Chromium build/version, and image digest. Treat browser installation as preparation. A successful launch, including a blank-page check, does not demonstrate effective sandboxing. Verify the actual release and its sandbox without contacting a website before opening the website validation gate. [Playwright browser installation](https://playwright.dev/python/docs/browsers)

## 3. Configure provider credentials

Use the validation secret store or the approved runner's session injection. Use separate fresh processes for VirusTotal and URLhaus. Set only `VIRUSTOTAL_API_KEY` for the former and only `URLHAUS_AUTH_KEY` for the latter. Run Chromium in a fresh process with both absent. Record only provider selection and whether its credential was present. Keep command traces, full environments and auth headers out of evidence.

## 4. Confirm reachability and choose the correct entry point

Verify the system resolver and approved provider egress before collecting results. Use one approved subject per request, the normal integration method, and the runner's approved logging. Record DNS failure, TLS/connectivity failure, HTTP status when known, and retry guidance separately. Check the deployment policy for RDAP redirects. Respect provider cooldown and quotas. A generic home-page response does not demonstrate access to the actual API method or usable credentials.

The current API uses a background brand scan (`POST /api/scan` then `GET /api/scan/{scan_id}/status` and `/results`) and stores jobs in memory. It generates additional domains and projects lookups into legacy facts. The results and `GET /api/export/json?scan_id=<id>` are insufficient as the sole source of provider evidence because the scan job discards the structured collector results. Use direct collector calls for single-target provider checks. Do not start an online brand scan for the single-target validation window. The API `allowlist` excludes candidates. It does not constrain where scans or the browser are allowed to connect.

## 5–10. Run the six provider checks

Use a new process for each row and each repeat. The following PowerShell block calls the repository collectors without starting FastAPI or enabling website inspection. Enter only the approved subject for the selected operation. Confirm approval outside the script. The program emits a normalized result including any provider-supplied text. Keep the terminal and any saved output private, then review and redact before sharing.

```powershell
$testKind = Read-Host 'Test kind (dns, rdap, ct, virustotal, urlhaus, ip)'
$testSubject = Read-Host 'Approved ASCII hostname, registrable domain, or public IP'
@'
import json
import os
import sys
from dataclasses import asdict
from datetime import datetime, timezone

from core.enrichment.certificates import lookup_certificates
from core.enrichment.dns import lookup_dns
from core.enrichment.infrastructure import lookup_ip
from core.enrichment.rdap import lookup_rdap
from core.enrichment.reputation import lookup_reputation

kind, subject = sys.argv[1:]
collectors = {
    "dns": lookup_dns, "rdap": lookup_rdap, "ct": lookup_certificates,
    "virustotal": lookup_reputation, "urlhaus": lookup_reputation, "ip": lookup_ip,
}
if kind not in collectors:
    raise SystemExit("Unknown test kind")
vt = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
uh = bool(os.environ.get("URLHAUS_AUTH_KEY", "").strip())
if kind == "virustotal" and uh or kind == "urlhaus" and vt:
    raise SystemExit("Unset the nonselected provider key")

started = datetime.now(timezone.utc).isoformat()
result = collectors[kind](subject)
print(json.dumps({
    "test": kind, "subject": subject, "started_at": started, "result": asdict(result)
}, indent=2))
'@ | & $validationPython -B - $testKind $testSubject
```

For controlled positive and negative checks, use subjects with documented DNS or provider expectations. A valid empty response verifies how absence is represented. It does not demonstrate the positive-data path. Run a credential-free precheck when appropriate to verify `source_unavailable`, and record it as no request. Never force rate limits by sending excess traffic.

| Step / test ID | Expected request | Successful response should show | Empty or unavailable response | Record as evidence | Interpretation limit |
|---|---|---|---|---|---|
| 5 / DNS | Query the system resolver for A, AAAA, MX, NS and TXT at the exact hostname, plus TXT at `_dmarc.<hostname>`. SPF is selected from hostname TXT. | Expected record values where published, independent statuses, resolver source and timestamps. | NXDOMAIN and a valid missing record type are absence cases. No configured resolver is unavailable. A timeout or resolver error is failed. | Query name/type, resolver, RCODE when observable, normalized answer, UTC and per-type status. Keep null MX distinct from mail service. | Records do not prove website uptime, email deliverability, or maliciousness. Exact-host DMARC does not establish inherited policy. |
| 6 / RDAP | HTTPS `GET https://rdap.org/domain/{registrable-domain}`, following the approved registry redirect. | Correct domain, registry provenance, and registration/expiration, registrar, domain statuses and registry nameservers when disclosed. | A bootstrap 404 means no known authoritative service. An authoritative registry 404 can mean no record. Access limits, service failures and transport/parser failures are separate. | Bootstrap/final host, HTTP status if captured, dates, disclosed fields, and lookup status/time. | Missing or redacted fields do not determine ownership or domain availability. A lookup failure does not establish that a domain is unregistered. |
| 7 / CT | HTTPS `GET https://crt.sh/?q={hostname}&output=json` for the exact approved hostname. | Matching logged identities and issuer/validity/log timestamps where supplied. | Valid empty/matching-empty result means no entries for this query. Provider failure, throttling or invalid output leaves coverage unknown. | Query, HTTP status if captured, exact matches, count, timestamps and status. | A log entry does not prove current HTTPS service, certificate deployment, ownership, or safety. |
| 8 / VirusTotal | HTTPS `GET /api/v3/domains/{hostname}` on `www.virustotal.com`, using the configured header. Read an existing report only. | Domain report attributed to VirusTotal, analysis counts and analysis time where present. Record explicit zero separately from missing data. | A provider 404 can denote a missing report. Missing credentials, rejected access, quota or service failure cannot assess reputation. | Requested domain, provider/HTTP status, supported counts, analysis time, PROTEUS status/UTC and retry hint. Omit headers. | Zero flags, an old report, or no report does not establish that the site is safe. |
| 9 / URLhaus | HTTPS `POST /v1/host/` on `urlhaus-api.abuse.ch`, with only the host in the form and the configured auth header. This is a lookup, not a submission. | An `ok` host response with the observed URL count and URLhaus provenance. | `no_results` means no match in URLhaus coverage. Missing/rejected auth, quota, provider errors or invalid output are separate. | Host, HTTP status if captured, provider query outcome where visible, reported match count, PROTEUS status/UTC. Omit headers and unsafe URLs from shared evidence. | URLhaus coverage concerns reported malware-distribution URLs. No hit does not establish general safety or absence of phishing. |
| 10 / IP and PTR | For a separately approved public IP, HTTPS `GET https://rdap.org/ip/{ip}` with its registry redirect, plus DNS PTR on the reverse name through the approved resolver. Do not connect to the IP as a website. | Allocation range covering the IP when disclosed, registry provenance and independent reverse-DNS results/status. | No PTR is a valid absence. Registry discovery or access failure leaves allocation unknown. Non-public IPs are skipped by the collector. | IP and authorized scope, registry host/status and range, PTR name/RCODE where known, source and UTC for both. | Allocation country is not precise host location. PTR or co-location is not proof of control or shared attacker ownership. |

The neutral result states are `found`, `no_records`, `lookup_failed`, `source_unavailable` and `not_collected`. Keep the request outcome, protocol response, and PROTEUS result separate. If the normalized result lacks a raw HTTP status or DNS RCODE, record it as unobserved. Do not substitute a guessed 200 or NXDOMAIN. A second approved request or redacted gateway record can supply independent evidence and must be labeled as such. A cache hit retains the original timestamp and is not proof of another network request.

[RDAP bootstrap behavior](https://about.rdap.org/) · [VirusTotal domain report](https://docs.virustotal.com/reference/domain-info) · [URLhaus Community API](https://urlhaus.abuse.ch/api/)

## 11. Validate one authorized website

**Hold on the reviewed revision.** Proceed only after the sandbox launch and runtime are approved, renderer isolation has been checked, network enclosure is verified, and the exact URL and ancillary hosts are authorized. Do not bypass failed gates by using an unrestricted browser or by enabling `inspect_websites` on a brand scan. See the [deployment requirements](DEPLOYMENT_SECURITY_REQUIREMENTS.md).

After approval, use the reviewed single-URL `BrowserService.inspect(url, brand=...)` path from a credential-free runner. Start from an empty browser profile. Open only the approved static, read-only page. No sign-in, form filling, submission, downloads or unrelated navigation. Require the gateway to block undeclared requests and stop on unexpected redirects or asset hosts.

| Item | Expected and recorded |
|---|---|
| Request | One initial navigation to the explicitly approved URL and only in-scope redirects and subresource requests. Record the initial URL, HTTP status from approved telemetry if visible, final URL and applicable redirects. |
| Success | Expected title and synthetic text, expected form structure if the owner provided an inert form, and screenshot reference and hash if capture was approved. Record observation statuses and UTC. Check the PNG's SHA-256 and record the match. |
| Unavailable or failed | Document a blocked destination, browser launch/timeout, page error, missing screenshot, or unavailable observation separately. Preserve available partial evidence. Do not interpret a failed fetch, empty page, error page or absent form as proof of safety. |
| Interpretation | A form alone does not prove phishing. CT or page reachability does not prove valid TLS. A successful rendering does not prove sandboxing or network isolation. Do not represent a direct screenshot check as proof of API retrieval. |

For a single-target harness, instantiate `BrowserService(InspectionConfig(screenshot_dir=<restricted directory>))` using the reviewed build, call `inspect` once, and stop the service in `finally`. Preserve the original per-observation statuses and timestamps before schema conversion, which can flatten missing observations to empty values. Keep the process running while checking screenshot references with `get_screenshot_path(reference_id)` on that same service. Compute SHA-256 over the retrieved PNG and compare it with its recorded hash. Do not record the local filesystem path in a shared report. If an approved end-to-end API session is available with authorized candidate selection, test screenshot API retrieval separately and record the observed status or error.

## 12. Preserve evidence and close the run

1. Record the UTC time, target and scope reference, checkout, request and response outcomes, source timestamp and independent evidence link for each test. Include the redacted excerpt or artifact hash for successful, empty, failed and skipped tests.
2. Keep evidence private and outside the checkout. Preserve only necessary provider fields, sanitized browser output and approved screenshots. Do not copy API keys, auth headers, environment dumps, full Playwright traces, cookie-bearing URLs or unreviewed provider payloads.
3. Record whether each planned test passed, failed, or remains blocked. Document gaps and the owner of follow-up. Cite a live provider only when there is evidence that its actual request reached it. Fixture runs, mocked responses and configuration checks do not qualify.
4. Stop the browser, release the runner, clear session credentials, and apply the approved retention policy. Confirm the repository remains free of raw evidence and credentials.
