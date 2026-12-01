# DIE-16B handoff — research and acquisition readiness

Status: **handoff only**. DIE-16A performed no DIE-16B research, acquisition,
provider activation, live scan or dataset download. All capability here is
inherited from existing artifacts and remains gated.

## 1. Existing discovery experiments (inherit, do not rerun blindly)

- `DIE_05_DISCOVERY_EXPERIMENT_HANDOFF.md`, `DIE_05A_EXPERIMENTAL_DISCOVERY_ARCHITECTURE.md`,
  `DIE_05A_DISCOVERY_EXPERIMENT_RESULTS.md`, `DIE_05B_EXPERIMENT_INTEGRITY_REPORT.md`,
  `CP9_2B_EXPERIMENTAL_DISCOVERY_BENCHMARK_REPORT.md`.
- B7 is PASS at `e32f720c` (6/6 original, 13/13 expanded) for the pure ownership
  helper; DB-backed RLS evidence is **not** claimed. B2/B5 BLOCKED. B8 has
  `production_equivalent=False` with seven documented differences.
- Generation Recall@250: 2.27% historical / 0% independent strict — regeneration
  numbers, not discovery coverage.
- Injection point: DIE-05 sources add **candidate entities**, never findings.
  Ownership/allowlist/emission gates must not be bypassed.

## 2. Available datasets and licensing constraints

- PhreshPhish v1.0.1 (CC BY 4.0, research) approved for exploratory evaluation
  only; partial test split, one strict brand, no audited legal ownership.
- OpenPhish terms prohibit commercial product use.
- New independently labelled, unseen-brand dataset required before any
  incremental-coverage claim. Frozen manifests mandatory; raw feed data never committed.
- Discovery-capable sources are untested: SSLMate CT Search (exact-domain only,
  cannot discover unknown names), crt.sh wildcard (no published terms — PoC only),
  SSLMate Firehose (~USD 1,000/mo), SecurityTrails DSL (USD 500/mo), ICANN CZDS
  (per-TLD approval), Farsight DNSDB ToS (bars product/ML use), WhoisXMLAPI (MSA,
  prohibits AI/ML), CIRCL (partner-only). No account, trial or purchase authorized.

## 3. Independent-label requirements

G3-C requires independently labelled incremental discovery coverage at equal
request budget: unique discovered names, overlap with generation, recall delta,
candidate-volume delta, freshness, provider failure/staleness and cost per unique
name. A domain counts only if it is not generated first and passes positive
traceable OBSERVED/HISTORICAL_OBSERVATION with provenance. Re-observation of a
known name is enrichment, not discovery.

## 4. Unresolved acquisition decisions (owner only)

1. Approve any provider account/trial/purchase (budget remains $0 until then).
2. Verify crt.sh commercial/redistribution rights.
3. Approve per-TLD CZDS agreements and retention policy.
4. Supply/approve the authoritative owned/authorized inventory (G2 owner-signed
   safety review).
5. Approve an independent unseen-brand labelled dataset.

## 5. Gates preserved

G3-B NOT PASSED · G3-C NOT PASSED · G4 NOT PASSED · DIE-06 promotion DEFERRED ·
unified assessment SHADOW/UNCALIBRATED · empirical AI quality and product
effectiveness NOT DEMONSTRATED. No threshold tuning, live provider intelligence
or quota consumption is authorized by this handoff.
