# PIC-07 — Remaining Operational Gaps

1. **External request-policy limits unchanged:** budget-8 coverage
   (2/120 full, 0/40 held-out, 2/80 dev) is a policy/scheduling property,
   deliberately untouched. Local processing gains do not raise discovery
   coverage.
2. **Repeated assessment in `app.py` scan path** (assess twice + final
   `assess_domain` per planned domain, PIC01-B07) was measured as small
   offline (~41 ms scoring + ~3 ms verification per 78 records in PIC-01)
   and left unchanged: restructuring the scan loop risks tier-display
   semantics for negligible measured benefit. Recorded, not implemented.
3. **Correlate remains pairwise within a scope bucket** — single-domain
   batches with many observations are still O(n²) by necessity of pairwise
   contradiction detection; PIC-07 removed the redundant normalization
   constant, not the algorithmic bound.
4. **Live provider readiness NOT ESTABLISHED** (PIC-04 carry-forward);
   operational safeguards are code-verified offline only.
5. **Operational monitoring not established** — no external monitoring
   enabled; capacity tested is local-only (≤500-record workloads).
6. **PIC-03 residuals:** no brand-mapped legitimate population; family
   overlap 55/16; visual reference registry empty; independent attribution
   unimplemented; visual observations still contribute nothing to scoring.
7. **Hosted capacity not claimed** — loopback disposable PG timings do not
   extrapolate to hosted free-tier constraints.
8. Owner's uncommitted migration edit (`0011` neondb_owner grant) still
   breaks fresh local migrations without that role (worked around locally
   in the disposable container only; repo file untouched).
