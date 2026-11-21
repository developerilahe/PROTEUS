# PROTEUS Stage 2B environment configuration

Reviewed against `main` at `40f205f`. This is a configuration and exposure review. Provider implementation validation belongs to Stage 2A.

## Environment variables

No PROTEUS-specific environment variable is required to import the application or use offline fixtures, DNS, RDAP, Certificate Transparency, or IP/PTR enrichment. The current FastAPI lifespan does require Playwright and its matching Chromium installation to start normally, even when an API request leaves website inspection off. Direct collector calls do not start Chromium.

| Name | Requirement | Default and behavior |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | Required for the VirusTotal test only | Unset. A nonblank trimmed value selects VirusTotal and goes in the HTTPS `x-apikey` header. |
| `URLHAUS_AUTH_KEY` | Required for the URLhaus test only | Unset. A nonblank trimmed value selects URLhaus when the VirusTotal key is blank or absent. It goes in the HTTPS `Auth-Key` header. |
| `PLAYWRIGHT_BROWSERS_PATH` | Optional Playwright setting | Unset. Playwright uses its platform-specific browser cache. If a dedicated path is set, use the same setting during installation and execution. |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | Optional runtime settings | PROTEUS supplies no values. Python's HTTP client can inherit proxy configuration, including platform settings. Verify the effective route separately for Python HTTP, system DNS, and Chromium. An HTTP proxy variable alone does not enforce browser egress. |

`core/enrichment/reputation.py` reads the process environment on each lookup using `os.environ.get(...)` and strips whitespace. No PROTEUS code loads a `.env` file or reads provider keys from scan JSON. Use a session-scoped secret injection mechanism or have the validation runner set the environment before launching Python. The repository does not ignore `.env`, so keep secret files outside the checkout. For repeatability, run one provider per process and unset the other key. If both keys are absent or blank, reputation returns `source_unavailable` with detail `No reputation API credentials configured`, without a request or lookup timestamp. A configured but rejected VirusTotal key does not trigger fallback to URLhaus.

## Operational defaults

| Setting | Current default |
|---|---|
| FastAPI scan request | `brand` required. `scan_pass=1`, `online_enrich=false`, `inspect_websites=false`, `allowlist=[]`. The scan excludes the submitted brand and listed domains from candidate processing. `allowlist` is an exclusion list, not a target authorization control. |
| Candidate generation and enrichment | Up to 2,000 generated candidates. The resolver attempts live enrichment for up to eight and looks up at most four addresses per candidate. The current async scan uses candidate generation order. |
| Default lookup timeouts | DNS helper 3 s, domain and IP RDAP 5 s, CT and reputation 5 s. The live resolver passes 2 s for forward DNS and 3 s to the IP/PTR collector. These are per-call settings, not a scan-wide deadline. |
| Cache and HTTP | In-memory cache: 512 entries, 300 s for found data, 60 s for empty results, and a 60 s fallback delay for HTTP 429 without a usable retry hint. The HTTP JSON body limit is 2 MiB. Use fresh processes for evidence of fresh attempts. |
| Website inspection | Orchestrator limit 20 per scan, browser service concurrency 3, configured redirect limit 5, navigation 15 s, extraction 10 s, screenshot 10 s. Headless Chromium, JavaScript enabled, 1280×800 viewport, viewport screenshots on and full-page screenshots off. Screenshots are relative to the working directory under `data/screenshots/`. |
| Validation API deployment | Use one worker and a private operator connection. Jobs and screenshot references are in process memory. Keep the same worker alive until evidence collection finishes. |

The request switches are independent. In this revision, enabling inspection with live enrichment off can pass fixture-backed findings to the real browser. Keep both switches off in offline runs, and use the single-target procedure for authorized browser validation. The live API job calls `DynamicResolver.lookup`, which projects evidence to legacy facts and discards the structured enrichment record. Use the direct collector results to record provider statuses and timestamps. [Live runbook](LIVE_VALIDATION_RUNBOOK.md)

## Secret exposure review

| Surface | What the repository does | Operator control |
|---|---|---|
| Outbound provider calls | Keys are supplied as headers, outside the request URL and form body. The HTTP helper uses unredirected headers and rejects redirects away from HTTPS. | Use approved network infrastructure. Redact authentication headers in proxy, TLS inspection, monitoring, and request capture. |
| Logs and API errors | The reputation path does not deliberately log keys, echo headers, or return raw provider bodies. Expected HTTP and transport failures produce status and generic details. Some API, inspection, and export paths expose exception text or log tracebacks. | Disable verbose HTTP debugging, shell tracing, environment dumps, and raw header captures. Review error artifacts before sharing. |
| API responses and reports | Enrichment results carry observations and provenance. Credentials are not fields in their response or export models. Screenshots, extracted text, and URLs can independently contain confidential data. | Use a synthetic, credential-free test page. Sanitize report excerpts and store evidence privately. |
| Child processes | PROTEUS does not give Playwright a restricted launch environment. A browser and driver can inherit the runner's environment. | Run reputation tests separately from the browser. Start Chromium with both keys, proxy credentials, and other unrelated secrets absent. Use an isolated filesystem and identity. |

Record only which provider was selected and whether a key was present. Do not record values, prefixes, hashes, authorization headers, or raw dumps. [Playwright launch options](https://playwright.dev/python/docs/api/class-browsertype#browser-type-launch)
