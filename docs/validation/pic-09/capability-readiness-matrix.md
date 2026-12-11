# PIC-09 — Final Capability Readiness Matrix

Columns: Implemented | Enabled by default | Controlled validation |
Historical validation | Independent effectiveness | Operational readiness |
Commercial readiness | Remaining blockers. No single aggregate score.

| Capability | Impl. | Default-on | Controlled | Historical | Independent eff. | Operational | Commercial | Blockers |
|---|---|---|---|---|---|---|---|---|
| Domain assessment | Yes | Yes (scan path) | Yes (DEMO-03A dev+held-out frozen) | Yes (fixtures) | **No** | Limited (offline scans) | No claim | No independent corpus |
| Registration intelligence | Yes (native RDAP) | Opt-in live | Yes (fixtures) | Partial | No | No (provider off) | Conditional (WhoisJSON terms) | Live readiness not established |
| Network intelligence | Yes (native DNS) | Opt-in live | Yes | Partial | No | No | No claim | Provider off |
| DNS intelligence | Yes | Opt-in live | Yes | Partial | No | No | No claim | Provider off |
| Reputation intelligence | Partial (fixture/HCD only) | No | Fixture only | No | No | No | No | No production adapter (AbuseIPDB/Pulsedive/OTX); URLhaus blocked |
| Historical observations | Yes (durable store) | On scan path additive | Yes (PIC-05 replay) | Synthetic only | No | Disposable-proven only | No claim | No real historical population |
| Temporal comparison | Yes | On durable path | Yes (12 scenarios) | Synthetic | No | No | No claim | Equal-timestamp conflicts follow-up |
| Relationship interpretation | Yes | On scan path | Yes (DIE-11/16A suites) | Synthetic | No | Limited | No claim | No licensed independent population |
| Visual comparison | Yes (opt-in, default off) | No | Yes (synthetic PIC-06) | No | No | No | No claim | No assets, no OCR backend, logo unavailable |
| Independent brand attribution | **No (research only)** | No | Historical FV1 66.99% (not re-run) | Phish360-derived, license unresolved | **Not evaluable** | No | No | Phish360 license; no production implementation |
| AI investigation analysis | Yes (gated) | No (org AI/demo gates) | Yes (stub corpus PIC-08/09) | Saved outputs | No | No (no live eval) | No claim | Live factual quality not established |
| AI assistant | Yes (gated) | No | Yes (suites) | Saved outputs | No | No | No claim | Same |
| Report generation | Yes | Manual/API-driven | Yes (suites + PIC-09 PDFs) | Yes (saved) | n/a | Limited | No claim | Live narrative quality not evaluated |
| Alert/case workflows | Yes | Monitoring off | Yes (DB suites) | Synthetic | No | No (monitoring disabled) | No claim | No operational monitoring |
| Monitoring | Implemented, **disabled** | No | Suites only | No | No | **No** | No | External monitoring not enabled/validated |
| Tenant isolation | Yes | Yes | Yes (RLS suites) | Yes | n/a | Yes (code) | n/a | — |
| Resource efficiency | Yes | Yes | Yes (PIC-07 benchmark, PIC-09 equivalence) | n/a | n/a | Local only | n/a | Hosted capacity untested |
