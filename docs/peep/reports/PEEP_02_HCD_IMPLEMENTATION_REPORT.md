# PEEP-02-HCD — Free-source hybrid candidate discovery

## Decision

**Experimental hybrid discovery implemented and executed; no production activation.** Real source-assisted retrieval, a unified candidate registry, observation-assisted generation, common ranking, and an executable demo are delivered. G3-B, G3-C and G4 remain unpassed; demonstration readiness does not satisfy them.

Baseline SHA `989c37284f5c95b76be721836f888c054f2daab8`. Final delivery SHA and exact-SHA CI are stated in the delivery message, not predicted here.

## Provider qualification and real access

Sixteen operations across nine providers were qualified from official documentation (manifest hash recorded). DNSniffer's public keyword endpoint is QUALIFIED_DISCOVERY: free, read-only, no key, cursor-paginated, CT/zone-index observations. WhoisDS's retained domain-only NRD snapshot is QUALIFIED_DISCOVERY in replay mode; a new download remains RESEARCH_ONLY.

**All eight owner-described API credentials are absent** from Process, User and Machine scopes, the credential store, `.env` files and OpenCode configuration. No authenticated request was attempted, no billing was exposed, and no key value was read into a manifest. WhoisFreaks, WhoisJSON, OTX, Pulsedive, abuse.ch, IPinfo and AbuseIPDB are therefore UNAVAILABLE for live use. WhoisJSON subdomain discovery and Pulsedive/abuse.ch scanning are additionally excluded as provider-triggered active operations; abuse.ch customer display is unresolved.

| Provider | Live access | Requests | Unique observations | Brand matches | Selected candidates |
|---|---|---:|---:|---:|---:|
| DNSniffer (public keyword) | YES, keyless | 27 | 2,422 | 306 | 250 at K=250 |
| DNSniffer (authenticated subdomains) | NO — key absent | 0 | 0 | 0 | 0 |
| WhoisFreaks reverse WHOIS | NO — key/cost absent | 0 | 0 | 0 | 0 |
| WhoisDS retained NRD (replay) | REPLAY only | 0 | 70,000 lines | 6 | 6 |
| WhoisJSON enrichment | NO — key absent | 0 | 0 | 0 | 0 |
| OTX indicator/pulse | NO — key absent | 0 | 0 | 0 | 0 |
| Pulsedive explore | NO — key absent | 0 | 0 | 0 | 0 |
| abuse.ch URLhaus | NO — key absent | 0 | 0 | 0 | 0 |
| IPinfo enrichment | NO — key absent | 0 | 0 | 0 | 0 |
| AbuseIPDB enrichment | NO — key absent | 0 | 0 | 0 | 0 |

Twenty-five DNSniffer pages succeeded; two timed out. Failures were recorded once with no retry. One initial run of 27 requests received HTTP 403 because the default Python user agent was blocked; an explicit identifying user agent restored access. Those bytes were not counted twice.

## Implementation

`experiments/hcd/qualification.py` freezes operation rights, entitlements, costs, rate limits, schemas and restrictions; `transport.py` is HTTPS/host/path allowlisted, redirect-free, TLS-verified, byte- and request-capped, single-attempt and redacting. `registry.py` and `discovery.py` reuse the DIE-05A identity/evidence contracts and the four-strategy brand matcher, retaining every source attribution while deduplicating canonical identities. Certificate validity, certificate sighting, zone-file presence and DNS sighting are stored separately; registration date remains UNKNOWN. `evaluator.py` implements H0–H8 at a common 2,000-candidate capacity.

## Acquisition and consumption

Live acquisition used one page per eligible brand (27 attempted, 25 successful), 652,068 response bytes, 2,422 raw live observations, plus 1,150 retained DNSniffer replay observations and 70,000 retained WhoisDS lines. Total processed: 73,572 observations, below the 250,000 ceiling. Zero provider credits were consumed; WhoisFreaks' 50-credit ceiling and the half-balance reservation were untouched. Network transfer 652,068 bytes against 150 MB; extracted storage 652,068 bytes against 500 MB. Two additional direct endpoint checks during diagnosis were read-only. Financial expenditure: $0.

## H0–H8 results

| Strategy | Pool | New vs baseline | Selected at K=50 | Selected at K=250 | Reviewed relevance |
|---|---:|---:|---:|---:|---:|
| H0 production generator | 8,812 | 0 | 50 | 50 (250 possible) | predictive only |
| H1 DNSniffer retrieval | 306 | 278 | 50 | 250 | 306 brand-relevant |
| H2 WhoisFreaks reverse | 0 | 0 | 0 | 0 | unavailable |
| H3 WhoisDS matching | 6 | 6 | 6 | 6 | 6 brand-relevant |
| H4 threat indicators | 0 | 0 | 0 | 0 | unavailable |
| H5 combined observations | 312 | 284 | 50 | 250 | 312 brand-relevant |
| H6 generation + retrieval | 9,090 | 278 | 50 | 250 | 306 observed |
| H7 observation-assisted generation | 2,564 | 2,304 | 50 | 250 | 306 observed |
| H8 hybrid + related + common rank | 2,570 | 2,310 | 50 | 250 | 312 observed |

At K=50, newly introduced candidates were 43 (H1), 45 (H5) and 40 (H7/H8); at K=250, 227/227/227 and 225 for H6. DNSniffer contributed 306 observed candidates absent except 28 from baseline; WhoisDS contributed six. Related-domain expansion contributed zero because no qualified response exposed a direct relationship. H2/H4 are honestly empty, not renamed experiments.

**Observed-domain versus predictive:** H1 contributed 278 brand-relevant candidates the baseline never generated (3.2% of baseline pool). H6 kept all 8,812 baseline candidates and added those 278. **Observation-assisted generation:** two aggregate contexts and 44 supported suffixes were learned without copying any observed hostname; H7 produced 2,329 hypotheses, 2,304 absent from baseline. These are naming hypotheses, not verified impersonations.

## Demo and verification

`scripts/eval/peep02_hcd_demo.py` was executed for USPS in live mode: 50 predictive candidates, three observed candidates, a 53-identity deduplicated pool, ranked explanations, evidence references, one successful request (25,136 bytes), and graceful UNAVAILABLE enrichment. Cached results are labelled replay, never live. `tests/test_hcd_core.py` and `tests/test_hcd_delivery.py` add 20 checks covering configuration, redaction, parsing, ceilings, failures, retention labelling, deduplication, provenance, ambiguity, source-neutral ranking, shared-infrastructure safeguards, ground-truth independence and sealed artifacts. Raw responses stay outside Git; committed manifests contain aggregates only.

## Limitations and additional sources

Provider-reported threat association is not independent maliciousness confirmation; brand resemblance is not confirmed impersonation. No recall or precision is claimed: live 2026-12 observations and historical benchmark labels are temporally incompatible. No ownership or registration proof was obtained. To close H2/H4 and enrichment, the owner must inject the eight keys with verified entitlements (especially WhoisFreaks reverse cost and abuse.ch commercial terms); no new account or provider was registered.

Explicit status: REAL SOURCE-ASSISTED DISCOVERY IMPLEMENTED — YES; OBSERVATION-ASSISTED GENERATION IMPLEMENTED — YES; DEMO WORKFLOW EXECUTED — YES; INCREMENTAL CANDIDATE COVERAGE — MEASURED; PROVIDER CREDIT CONSUMPTION — 0; FINANCIAL EXPENDITURE — $0; ACTIVE WEBSITE INSPECTIONS — 0; EXTERNAL AI REQUESTS — 0; FINAL TEST ACCESS — NO; FINAL TEST PREDICTIONS — 0; SHARED NEON ACCESSED — NO; PRODUCTION SCORING CHANGED — NO; PRODUCTION DISCOVERY ACTIVATED — NO; CONTINUOUS COLLECTION STARTED — NO; EMPIRICAL DISCOVERY EFFECTIVENESS — limited to brand-relevance/novelty measures above; DEPLOYMENT — NO.
