# PEEP Decision Log

## PEEP-02-HCD decisions

- Qualified operations from official documentation; refused all operations with
  UNAVAILABLE, PERMISSION_UNRESOLVED or unknown billing exposure.
- Verified credential *presence only*; no value was read into code, logs or Git.
  All eight keys are absent, so only DNSniffer's keyless public endpoint and
  retained data were exercised.
- Kept the experimental runner outside production import paths; no scoring,
  `/api/scan`, deployment flag or shared Neon was changed.
- Enforced one-attempt transport, host/path allowlist, no redirects, request and
  byte ceilings, redaction and explicit failure accounting.
- Separated live from replay evidence, registration date from certificate/zone
  sightings, and brand relevance from threat or ownership conclusions.
- Did not lower ambiguity thresholds, copy observed identities into generated
  dictionaries, or claim recall against incompatible historical labels.
- Stopped after PEEP-02-HCD; G3-B/C/G4 definitions remain unchanged.

## CGO3 checkpoint decisions

- Owner authorized incremental passive research: $0, 50 brands, five datasets,
  100,000 metadata records, 750 MB transfers, 2 GB storage and 400 requests.
  The cumulative CGO3 ledger preserves previous over-acquisition disclosures.
- Freeze 30 minimal official-source profiles; never infer legitimate aliases
  from phishing identities. Preserve missing/ambiguous profile evidence.
- Use CC-BY static CSV/range data, publisher-label caveats, full vendored PSL and
  brand/domain connected-component partitions. Seal new acceptance before experiments.
- Keep broad phishing, publisher-labelled impersonation, synthetic correctness
  and legitimate-domain safeguards separate.
- Preserve pre-guard results. Correct official-domain eligibility using only
  independent profiles, freeze B8=B7, and disclose the repeated validation run.
- No naming-support threshold relaxation. No effectiveness or promotion claim
  from the singleton hit. Stop after CGO3; original G3-B/C/G4 requirements remain.

## CGO2 controlled reconstruction

Owner approved reconstructing only evidence-backed training membership and,
when historical validation cannot be recovered, a new group-aware research
split. See [the protocol and corrections](PEEP_CGO2_CORRECTIONS.md).
Reserved final-test files remain closed for this work. The reconstructed split
inherits trace exclusions without independently rechecking final identities.

## Owner decisions (from DIE-16B HANDOFF, binding)

1. Provider purchases: rejected. Free research sources only.
2. crt.sh: commercial use not authorized. Prefer direct CT logs where research collection is permitted.
3. ICANN CZDS agreements: deferred.
4. Brand ownership inventory: use authoritative public documentation where available. Unverified authorization remains UNKNOWN.
5. Independent unseen-brand benchmark: authorized and prioritized.

## Methodology decisions

- PEEP-01 reuses existing `evaluation/` components rather than implementing a redundant framework.
- Raw datasets remain outside Git unless explicitly permitted.
- Derived artifacts committed only where permitted (aggregate statistics, manifests, hashes).
- No production scoring, discovery or deployment changes during PEEP.
- No live AI or active website inspection.
- No shared Neon access.
- Retention: 30 days default or shorter source-required period.

## Checkpoint decisions

- DIE-16A: engineering acceptance PASS (with commercial blockers preserved).
- DIE-16B: research complete at acquisition boundary, G3-B/C/G4 NOT PASSED.
- DIE-16B1: descriptive discovery evaluation closed, G3-B/C/G4 NOT PASSED.
- DIE-16B2: bounded acquisition, G3-B/C/G4 NOT PASSED.
- DIE-16C: empirical detection on URL-level evidence, G3-B/C/G4 NOT PASSED.
- DIE-16C1: evidence-rich detection evaluation, G3-B/C/G4 NOT PASSED.
- PEEP-01: in progress.
