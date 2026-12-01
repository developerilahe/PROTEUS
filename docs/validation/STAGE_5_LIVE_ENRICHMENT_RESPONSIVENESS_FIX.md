# Stage 5 — Live Enrichment Responsiveness and Progress Fix

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS`
**Branch / HEAD:** `main` / `804c4f1b843002c88dc4c2afb64229eabbe301f3`
**Trigger:** live-DNS scans remained at "Starting scan"/0 and could take minutes or hang.
**Status:** fixed and verified; changes are uncommitted.

---

## 1. Root causes

1. **Blocking lookups on the async event loop.** `run_scan_job()` called `DynamicResolver.resolve()` synchronously. Live DNS/RDAP/HTTP lookups blocked the event loop, so status polling could not be answered while a live lookup was in progress. The UI correctly showed 0 because no status response could complete.
2. **Unbounded provider waits.** `lookup_enrichment()` waited on provider futures with no total budget (`dns_future.result()` etc.) and the `ThreadPoolExecutor` context manager waited for every worker on exit. One slow provider could hold a scan open indefinitely.
3. **Timeout fallback crashed the job.** The first bounded fallback created a `LookupResult` with `status=LOOKUP_FAILED` but no `checked_at`. `LookupResult.__post_init__` rejects that, so the background task raised `ValueError` and the job stayed `running` forever at `1/169`.
4. **Windows accept-loop failure.** With the blocking scan, the default Proactor accept loop died with `WinError 64` under client connection churn. The process stayed alive but stopped listening. The live backend now runs under Granian, whose HTTP accept loop is independent of the Python event loop.

---

## 2. Changes

### `app.py`

- Imported `asyncio`.
- Offloaded the blocking resolver call:

  ```python
  facts, enrichment = await asyncio.to_thread(
      resolver.resolve, c.registrable, c.registrable
  )
  ```

  Status polling now returns in single-digit milliseconds while a live lookup runs.
- Renamed the scan body to `_run_scan_job()` and added a `run_scan_job()` wrapper that marks a job `failed` with an error message if an unexpected exception escapes. The UI can now show a terminal error instead of polling forever.

### `core/resolver.py`

- Added whole-scan and per-domain live budgets:

  ```python
  LIVE_SCAN_BUDGET = 12.0
  LIVE_DOMAIN_BUDGET = 3.0
  ```

- The live phase marks itself complete after the scan budget, returning the existing "Scan lookup budget reached" collection note. No scoring or confidence logic changed.
- Replaced sequential per-future waits with one `concurrent.futures.wait()` deadline per domain. Unfinished providers are cancelled and recorded as timed-out evidence.
- Bounded IP registration/PTR lookups with the same per-domain deadline and a separate pool.
- `pool.shutdown(wait=False, cancel_futures=True)` prevents a hung provider thread from blocking the scan.
- Timeout fallbacks now include a real `checked_at` timestamp, satisfying `LookupResult.__post_init__`.
- A DNS-specific fallback remains a `DnsEnrichment`, so a failed DNS future cannot be mistaken for a generic lookup result.

### Runtime

- `granian 2.8.9` installed in `C:\Users\hm\PROTEUS\.venv` and used to serve the live backend on `127.0.0.1:8000`.
- `py-spy 0.4.4` installed in the venv for stack diagnosis.
- These are runtime/diagnostic packages, not repository source changes and not added to `requirements.txt`.

---

## 3. Verification

### Backend tests

```text
python -m pytest tests/test_live_dns.py tests/test_api.py \
  tests/test_enrichment_models.py tests/test_enrichment_sources.py -q

32 passed, 1 skipped
```

### Live-DNS scan

Request: `brand=akm.az`, `scan_pass=1`, `online_enrich=true`, `inspect_websites=false`.

Observed progress (status polling every 250 ms):

```text
+37ms    1/169  analyzing 4km.az
+1089ms  2/169  analyzing km.az
+1622ms  3/169  analyzing am.az
+4792ms  4/169  analyzing ak.az
+7685ms  5/169  analyzing aakm.az
+10599ms 6/169  analyzing akkm.az
+12201ms 169/169 complete
```

Result: **169 findings**, 6 `LIVE PUBLIC` enriched findings, 163 without live facts after the budget was exhausted. Status requests returned in **2–8 ms** throughout.

### UI check

Headless Firefox, Live Enrich enabled:

```text
analyzing 4km.az        1/169 (0%)
analyzing km.az         2/169 (1%)
analyzing am.az         3/169 (1%)
analyzing ak.az         4/169 (2%)
analyzing akmasia.az  108/169 (63%)
complete              169/169, 169 rows
```

The progress bar width tracked the counts (`0% → 1% → 1% → 2% → 63% → complete`). No error was shown.

### Offline and integration regression

- Offline `akm.az` scan: **complete in 216 ms**, 169 findings.
- Full Vite/FastAPI probe: **12/12 checks passed** (scan lifecycle, results, CSV/JSON/MISP exports, takedown, screenshot route, validation errors, SPA fallback).

---

## 4. Trade-offs and limitations

- Live enrichment is deliberately bounded to **12 seconds per scan** and **3 seconds per domain**. Unfinished lookups are visibly represented as timed-out/missing evidence; no values are fabricated.
- Only the first up to 8 candidates are eligible for live lookup (`LIVE_CAP`), and the 12-second budget may stop earlier. In the verified scan, 6 findings received live facts.
- Live data quality still depends on the network. If a provider is slow or blocked, the scan finishes with partial live evidence rather than hanging.
- `LIVE_SCAN_BUDGET` and `LIVE_DOMAIN_BUDGET` can be tuned for more coverage at the cost of scan time.
- The live backend currently uses Granian because the Windows Proactor accept loop proved unstable under the previous blocking workload. Standard uvicorn was not re-tested for long-duration stability after the concurrency fix.

---

## 5. Files changed

- `app.py` — async offload, scan failure wrapper.
- `core/resolver.py` — live budgets, deadline-aware provider waits, bounded IP lookups, timestamped timeout fallbacks.

No scoring, confidence, impact, clustering, schema, or export behavior was changed. No frontend file was changed for this fix. The Stage 4 working-tree changes and existing validation reports remain untouched.

---

## 6. Git status

```text
## main...origin/main
 M app.py
 M core/intel.py
 M core/resolver.py
 M tests/test_stage4_remediation.py
?? docs/validation/ACC_4_002_FRESHNESS_BOUNDARY_REPORT.md
?? docs/validation/STAGE_4_FINAL_ACCEPTANCE_REVIEW.md
?? docs/validation/STAGE_5_CHECKPOINT_3_API_COMPATIBILITY_REPORT.md
?? docs/validation/STAGE_5_CHECKPOINT_4_BUILD_AND_VITE_REPORT.md
?? frontend/
```

Nothing was staged, committed, or pushed.
