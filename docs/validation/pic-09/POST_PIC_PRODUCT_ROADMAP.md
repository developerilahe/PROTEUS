# Post-PIC Product Roadmap (workstreams, not PIC-10)

No automatic PIC-10 is created. Future work is organized as capability
workstreams, prioritized by analyst/customer outcome:

1. **Independent evaluation data (highest leverage)** — acquire/license a
   brand-mapped corpus with legitimate comparison population (or Phish360
   terms), freeze partitions, then run the first honest effectiveness
   evaluation. Unblocks: effectiveness claims, attribution promotion,
   visual readiness.
2. **Authorized pilot hardening** — owner-gated WhoisJSON/IPinfo Lite
   activation with attribution surfacing, GDPR handling, quota budget,
   and one bounded live contract check each; disposable→hosted history
   ingestion so analyst timelines show durable evidence.
3. **Human analyst evaluation** — run the PIC-09 package with 5–10
   reviewers; feed findings into AI/report iteration.
4. **Visual capability decision** — if licensing resolves: reference-asset
   curation (licensed brand assets with provenance), OCR backend decision,
   logo-crop detection; evaluate against frozen independent population.
5. **Operational monitoring pilot** — enable only after (2): bounded
   watchlists, alert→case workflow telemetry, quota/capacity validation
   under real (authorized) load.
6. **Maintenance** — fix `test_frontend_dossier` hashed-bundle contract;
   temporal equal-timestamp conflict semantics; context dedup telemetry.

Explicitly not recommended: more general audits without a population to
measure against, scoring-weight tuning on synthetic fixtures, or
provider activation before (2)'s prerequisites.
