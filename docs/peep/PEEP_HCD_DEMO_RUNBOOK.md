# PEEP-02-HCD demo runbook (experimental only)

This workflow is isolated from production scoring, `/api/scan`, deployment and
shared Neon. It uses a disposable local working directory and writes raw
provider responses only outside Git.

## 1. Preconditions

- Working tree: `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main`
- Python: `C:\Users\hm\AppData\Local\Temp\opencode\cp5-audit-reports\ci2-clean-venv\Scripts\python.exe`
- Frozen profiles: `docs/peep/manifests/peep02_cgo3_brand_profiles.json`
- External research directory: `C:\Users\hm\AppData\Local\Temp\opencode\cgo2-research-v1`

The eight provider keys are read only by presence check. If a key is absent,
that provider is reported UNAVAILABLE and no request is made. DNSniffer public
keyword search needs no key.

## 2. Single-brand live demo

```
python scripts/eval/peep02_hcd_demo.py \
  --profiles docs/peep/manifests/peep02_cgo3_brand_profiles.json \
  --brand usps \
  --external ../cgo2-research-v1 \
  --mode live \
  --capacity 50 \
  --k 10
```

Output: predictive candidates, retrieved observed candidates, source
contributions, a deduplicated ranked pool, match explanations, evidence
references, quota ledger, unavailable providers and explicit UNKNOWN
enrichment. Full evidence payload: `<external>/hcd-demo-payload.json`.

Other brands can be selected by changing `--brand`; valid names are the `id`
values in the frozen profile manifest.

## 3. Replay demo (no network)

```
python scripts/eval/peep02_hcd_demo.py ... --mode replay --brand usps
```

Replay reads lawfully retained DNSniffer responses from
`../die05br/dnsniffer/responses` and sets `replay_not_live: true`. Never present
these as newly fetched results.

## 4. Full bounded experiment

```
python scripts/eval/peep02_hcd_run.py \
  --external ../cgo2-research-v1 \
  --profiles docs/peep/manifests/peep02_cgo3_brand_profiles.json \
  --qualification docs/peep/manifests/peep02_hcd_provider_qualification.json \
  --acquisition docs/peep/manifests/peep02_hcd_acquisition.json \
  --full-results ../cgo3-research/hcd-full-results.json \
  --results docs/peep/manifests/peep02_hcd_results.json \
  --mode live
```

Ceilings enforced in code: 80 DNSniffer attempts, 150 MB transfer, 250,000
observations, 500 MB extracted data, $0. One attempt per request, no retry.
Raw responses and candidate identities stay in the external directory; only
aggregate manifests are committed.

## 5. Interpretation rules

- Brand relevance is a transparent M4 matcher score, not ownership or maliciousness.
- Provider-reported threat association is not an independent verdict; all discovery candidates carry `NO_THREAT_VERDICT`.
- No phishing recall/precision claim is made against historical labels.
- Multiple source attributions are not independent corroboration.
- Missing enrichment fields remain UNKNOWN; no silent fallback.

## 6. Frontend/backend boundary

No production route, API schema, scoring weight, deployment flag or shared
database is modified. The frontend `/demo` page remains a separate presentation
concern; do not connect this experimental runner to `/api/scan` without a new
owner authorization and a dedicated acceptance protocol.
