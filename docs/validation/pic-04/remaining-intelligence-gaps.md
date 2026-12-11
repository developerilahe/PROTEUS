# PIC-04 — Remaining Intelligence Gaps

1. **Live readiness NOT ESTABLISHED for every provider.** PIC-04 was
   offline-only by design. PDEI-01 live evidence (2026-12-09) is historical;
   passing mocked contract suites does not establish current live function.
   A bounded, owner-authorized live contract check (WhoisJSON/IPinfo first)
   remains future work.
2. **WhoisFreaks / DNSniffer** remain experimental/offline: WhoisFreaks
   production use blocked on terms, DNSniffer customer rights unresolved.
   Both stay denied at durable/customer sinks.
3. **AbuseIPDB / Pulsedive / AlienVault OTX** have no production adapters
   (HCD operations only); OTX live functionality was never established.
4. **URLhaus/abuse.ch remains blocked** by licensing (key blank); no
   permitted usage path established.
5. **Commercial readiness is conditional**, not established: WhoisJSON
   display-with-attribution path exists but needs attribution surfacing,
   no-raw-redistribution enforcement review, and GDPR handling; IPinfo
   non-Lite data would need a Commercial license (Lite=CC BY-SA with
   attribution is the only cleared path).
6. **PIC-03 residuals preserved:** PhreshPhish development population is
   406 eligible positives + 594 missing-brand-context; no brand-conditioned
   benign population (precision/FPR NOT EVALUABLE); 55 registrable / 16
   target family overlap between train subset and test shard remains a
   leakage consideration; historical *metadata* availability does not imply
   historical infrastructure-evidence availability; ground-truth brands
   must never become prediction inputs; visual evaluation still blocked
   (Phish360 license).
7. **Historical/prospective detection effectiveness: NOT EVALUABLE** —
   unchanged. PIC-04 measurements are engineering/contract measurements.
8. **`test_frontend_dossier.py` stale artifact contract:** the suite reads
   `static/app.js`, deleted in `8c5cc30c` when the build moved to hashed
   Vite bundles (`static/index.html` → `/static/assets/index-<hash>.js`,
   present and served). Classified as a retired test contract, not a
   regression; updating it to resolve the hashed bundle is future test
   maintenance, deliberately not done by weakening anything in PIC-04.
9. **Disposable-DB end-to-end (provider→persistence→PDF) with live-shaped
   provider data** was validated at the interface/schema level plus
   existing saved-output/report suites; a full disposable-stack browser
   pass with provider fixtures is future work if activation is approved.
