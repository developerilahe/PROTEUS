# PIC-02 Remaining Research Gaps

Documented hypotheses and pre-existing semantics **not** changed in PIC-02.
Each item states why it was left, and what evidence would be required to revisit it.

## G1 — Mitigating credit for established evidence (PIC01-B03, not implemented)

Age (~2500d), SPF, and DMARC presence contribute no offsetting points; a
lexical-pattern domain can still reach HIGH on technique+similarity+lure
alone (the 1 remaining elevated dev negative, `umibankhelp.net` 64→55).
PIC-02 deliberately did **not** add mitigating credit: §6 requires that age,
SPF/DMARC, and certificate presence must not automatically establish
legitimacy or safety, and any offset weight would be arbitrary without
independent data. Research question for a future checkpoint with a
brand-mapped corpus (PIC01-B05): does an evidence-based mitigation term
improve calibration on *independent* records, or does it merely fit fixtures?
Ablation A4/A5 in `ablation-results.json` show age/TLD context points are
not the driver here (removing either leaves elevated negatives at 11).

## G2 — Fresh-domain and risky-TLD points retained (A4/A5 research only)

`fresh_domain` (+2, <30d) and `risky_tld` (+2) remain scored. Ablations:
removing either changes 2 records' tiers and leaves elevated negatives at
11 pre-fix / unchanged post-fix direction. These are temporal/reputational
*context* factors, not mere existence; PIC-02 retains them pending an
independent corpus. A4/A5 are recorded so a future checkpoint can revisit
with data rather than intuition.

## G3 — Stale-only evidence is historical-eligible (pre-existing CP9.1B semantics)

A domain whose *only* observation is a stale threat-intel hit (or a
historical certificate) is `HISTORICAL_OBSERVATION` and eligible for
emission — it is never CURRENT and never POSITIVE polarity, and stale intel
contributes no points. PIC-02 verified and preserved this; whether
historical-only eligibility should be sufficient for a *finding* (vs a
discovery candidate) is a product-semantics question for the owner, not
changed here (weakening eligibility was explicitly out of scope).

## G4 — Lexical/technique baseline still dominates tiering

Post-fix, tier is driven almost entirely by technique baseline (≤50) +
similarity (≤25) + lure (≤10). One dev negative remains HIGH on that basis
alone. Whether technique weights (e.g. tld_substitution 70 → 35 points)
are calibrated is untestable on synthetic fixtures and was not tuned.
Requires PIC01-B05 corpus.

## G5 — Confidence/tier divergence on fixture evidence

All elevated dev records carry confidence 15/LOW because fixture facts earn
no DNS corroboration in `calculate_confidence`. This is correct behaviour
for synthetic inputs but means offline tier/confidence pairs cannot be
read as production pairs. No corpus scenario exercises live-observed
confidence gradations.

## G6 — Inspection-driven categories still have no offline corpus coverage

Branding/credential-form/redirect categories contributed 0 across all dev
records (unchanged by PIC-02). Recorded inspection fixtures are PIC01-B04.

## G7 — Standalone extractors in `risk.py` are dead code with divergent caps

`extract_dns_infra_signals`/`extract_registration_signals` are not called by
`calculate_risk` (documented since STAGE-4 REVIEW-4-027). PIC-02 aligned
their existence points to 0 for semantic consistency, but they remain
unreachable; removal is a cleanup decision for a future checkpoint.
