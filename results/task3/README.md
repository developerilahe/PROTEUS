# Task 3 live results

Generated 2026-12-02 from the Windows project environment.

| File | Meaning |
|---|---|
| `paypal.com.{json,csv,md}` | PayPal research brand, final saved pass |
| `microsoft.com.{json,csv,md}` | Microsoft research brand, final saved pass |
| `pashabank.az.{json,csv,md}` | Pashabank research brand, final saved pass |
| `control-example.com.{json,csv,md}` | Reserved/generic-brand control showing sibling-TLD ambiguity |
| `control-exact-domain.{json,csv,md}` | Cert Spotter/HackerTarget exact-domain control on PayPal |
| `combined_summary.{json,md}` | Combined counts produced by `alt_discovery.combine_results` |

Important:

- Counts vary between runs because Subdomain Center's anonymous response is a
  shuffled 500-row sample and provider availability is not guaranteed.
- The final saved passes were run independently to avoid provider rate limits,
  then combined from the saved JSON files. This is why a source may show
  `ReadTimeout` or `not run` in one brand while it succeeded in another.
- Every candidate is **discovery-only** and **unvalidated**. No discovered
  domain was resolved, visited, screenshotted or fetched.
- See `docs/TASK3_ALTERNATIVE_DOMAIN_DISCOVERY_REPORT.md` for source terms,
  rate limits, safeguards and integration recommendations.
