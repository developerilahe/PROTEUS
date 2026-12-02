# PEEP Blocker Register

## PEEP-02-HCD current interpretation

The historical table below is retained. DNSniffer public retrieval and retained
WhoisDS NRD are now qualified and exercised. Remaining blockers:

- All eight provider API keys are absent from every inspected scope; WhoisFreaks,
  WhoisJSON, OTX, Pulsedive, abuse.ch, IPinfo and AbuseIPDB live operations are
  UNAVAILABLE. Injection with verified entitlement is required.
- WhoisFreaks reverse-WHOIS credit cost and remaining balance are not verifiable
  without a key; half-balance reservation remains unexercised.
- Threat-indicator strategies H2/H4 are unavailable; no recall/precision is
  claimable against temporally incompatible historical labels.
- Demo readiness does not satisfy G3-B, G3-C or G4.

See [implementation report](reports/PEEP_02_HCD_IMPLEMENTATION_REPORT.md).

## CGO3 current interpretation

The historical table below is retained. Source acquisition is no longer absent:
two CC-BY sources and 30 official-source profiles are available. However:

- Representative independently adjudicated domain-name-abuse coverage is still
  insufficient; website phishing labels are not malicious-registration proof.
- Only 39 profiled development pairs are in frozen naming scope; validation has
  15 profiled pairs from one brand and connected-component uncertainty is weak.
- No generalizable naming pattern meets the three-brand support threshold.
- Final-test overlap is not independently reverified; campaign provenance is unknown.
- G3-B owner/source authorization, G3-C independent incremental equal-budget
  effectiveness and G4 safeguarded authorized integration remain unpassed.
- Four local artifact-integrity failures were line-ending drift, corrected without
  changing expected hashes; Backend test-package collection was corrected separately.

See [CGO3 report](reports/PEEP_02_CGO3_BRAND_INTELLIGENCE_REPORT.md) and acquisition ledger.

## Unresolved blockers

| ID | Severity | Capability | Evidence | Prevents | Required | Checkpoint |
|---|---|---|---|---|---|---|
| BLK-G3B | HIGH | Source rights | Roadmap/gap register | Commercial acceptance | Independent source-rights verification | PEEP-02 |
| BLK-G3C | HIGH | Independent discovery | 0 independent labels | Commercial acceptance | Independently labelled dataset | PEEP-02 |
| BLK-G4 | HIGH | Production discovery | G4 NOT PASSED | Commercial acceptance | Production acceptance protocol | PEEP-06 |
| BLK-QUALITY | HIGH | AI quality/effectiveness | Controlled fixtures only | Commercial acceptance | Separately authorized empirical evaluation | PEEP-05 |
| BLK-DATA | MEDIUM | Benchmark datasets | No qualifying dataset acquired | PEEP-02/03 | Owner authorization for dataset acquisition | PEEP-01 |
| BLK-LABELS | MEDIUM | Independent labels | 0 human-reviewed annotations | PEEP-02/03 | Blinded annotation effort | PEEP-01/02 |
| BLK-MISP | LOW | MISP compatibility | Local structural schema only | Neither (limited claim) | Controlled MISP consumer validation | Future |
| BLK-CI-NOISE | LOW | Windows CI cleanliness | CPython/Windows GC artifact | Neither | Optional narrow test-only cleanup | Future |
| BLK-DEVOPS | LOW | Worker deployment | Explicit CLI invocation only | Commercial operational acceptance | Separate deployment authorization | PEEP-06 |
| BLK-HISTORICAL | MEDIUM | Historical evidence | No DNS/TLS/registration available for PhreshPhish | PEEP-03 | Acquire historical intelligence | PEEP-01/03 |

No engineering-acceptance blockers remain. All blockers are commercial-readiness or data-availability.
