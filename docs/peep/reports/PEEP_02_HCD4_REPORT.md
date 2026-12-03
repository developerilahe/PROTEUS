# PEEP-02-HCD4 — passive coverage and evidence

Status: **PARTIAL research acceptance; no production promotion**.
Baseline: `22a0510aa0c06f2109e10c07605f94eb88ab68ba`.
Measured on 2026-12-02 against the same 30 frozen independent profiles.

## Measured outcomes

| Metric | HCD3 | HCD4 |
|---|---:|---:|
| Observed matched identities | 698 | 3,648 |
| New observed identities versus HCD3 | — | 2,950 |
| Observed identities absent from predictive baseline | 643 | 3,410 |
| DNSniffer contribution | 694 | 3,592 |
| Reverse WHOIS contribution | 4 | 53 |
| Fresh NRD contribution | 0 | 5 |
| Direct passive-DNS relationship contribution | 0 | 1 (already in DNSniffer) |
| Independent threat corroboration / human decisions | 0 / 0 | 0 / 0 |
| Preserved / supplemental blinded review items | 150 / 0 | 150 / 111 |

HCD4's mean is 121.6 identities/brand, median 104, range 0–537.
IBM, British Telecom and CSS Versicherung remain zero. No ambiguity threshold was
relaxed. Counts measure resemblance, not impersonation or maliciousness.
DNSniffer and reverse WHOIS overlap by two identities; NRD adds five independent
identities. The OTX relationship adds provenance, not incremental coverage.

## Acquisition and qualification

| Provider | Attempts | Ceiling |
|---|---:|---:|
| DNSniffer | 96 | 150 |
| WhoisFreaks | 12 | 50 |
| WhoisJSON | 12 | 60 |
| OTX | 4 | 40 |
| Pulsedive | 1 | 25 |
| abuse.ch | 1 | 15 |
| IPinfo / AbuseIPDB | 0 / 0 | 30 / 30 |
| WhoisDS downloads | 3 | 5 |

129 attempts: 123 successes, six failures; 15,196,494 transport bytes.
WhoisFreaks account balance was verified at 482 before and 449 after: 33 actual
credits, below 100 and preserving over half. Ledger units across providers are
45, not 45 WhoisFreaks credits. All eight credentials were present. Header-based
reserves apply where providers return finite balances; absence of a balance
header is not proof of an unlimited entitlement.

Official qualification references:
`https://dnsniffer.com/api/v1/openapi.json`,
`https://dnsniffer.com/terms`,
`https://whoisfreaks.com/documentation/reverse-whois-api`,
`https://whoisfreaks.com/documentation/dns-checker-api`,
`https://whoisfreaks.com/documentation/credit-usage`,
`https://www.whoisds.com/newly-registered-domains`,
`https://whoisjson.com/documentation`.

DNSniffer supports authenticated domain search, wildcard queries, cursor
pagination, 1,000-record pages and an existing hostname index. At **27 requests
each**, 100-record pages yielded 326 matched records and 1,000-record pages 1,802.
These are query-level matches, not deduplicated identities; transfer budgets
were not equal. Fifteen cursor requests yielded 1,126 matched records; fifteen
hostname requests yielded 686, with one 502. Provider index observations may
originate from certificates; no direct CT collection occurred.

Broad reverse WHOIS yielded nine matches/300 records over three requests.
Verified-alias/workflow searches yielded 44/200 over two requests. This diagnoses
conversion loss from overly broad keyword retrieval without changing the matcher.
The arms differ in query mix; this is descriptive, not a controlled efficacy claim.

Three explicitly reusable domain-only ZIPs dated November 29–December 1 contained
210,000 records / 209,938 canonical identities and five matches. Parsing took
109.906 seconds, peak traced Python memory 25,231,348 bytes. No archive extraction
or registration-date inference occurred. See the NRD manifest for hashes.

OTX search timed out; bounded passive DNS returned 27 relationships, one distinct
nonseed matched identity. Pulsedive returned 429 and opened its circuit; subsequent
calls were blocked locally. The abuse.ch recent feed returned 271 records and
zero matches. No active scans were triggered to manufacture yield.
WhoisJSON's live DNS, certificate checks and brute-force subdomains were excluded.

## Evidence, ranking and evaluation

Nine observed candidates have registration evidence; two have usable passive mail
evidence (one MX present, one no explicit MX observed). Fourteen retrieved mail
observations are expired and one historical lookup was unavailable. SPF and DMARC
states retain provenance; missing DMARC evidence remains unavailable. MX presence
does not prove sending capability, mailbox existence or malicious intent.
Null MX, unavailable and expired states are exercised in controlled tests.

The ten independent funnel attributes cover generation, observation, registration,
current infrastructure, resemblance, legitimate association, mail, provider threat
association, independent corroboration and human review. Legitimate association is
unresolved; current infrastructure, provider threat matches, independent
corroboration and human review are zero. Nine identities qualify for
evidence-supported investigation, not confirmed-threat escalation.

Experimental priority counts inspectable evidence reasons and breaks ties using
the existing source-neutral rank. It is not a calibrated risk score. E0–E8 reuse
the generator, matcher and registry: predictive baseline, HCD3 observed baseline,
expanded DNSniffer, reverse WHOIS, NRD, threat feeds, observed union, assisted
generation and evidence-prioritized hybrid.

| Strategy | Unique pool | Observed | Observed selected at K=8/25/50/100/250 |
|---|---:|---:|---|
| E0 | 8,782 | 0 | 0/0/0/0/0 |
| E1 | 698 | 698 | 8/25/50/100/250 |
| E2 | 3,592 | 3,592 | 8/25/50/100/250 |
| E3 | 53 | 53 | 8/25/50/53/53 |
| E4 | 5 | 5 | 5/5/5/5/5 |
| E5 | 0 | 0 | 0/0/0/0/0 |
| E6 | 3,648 | 3,648 | 8/25/50/100/250 |
| E7 | 19,594 | 0 | 0/0/0/0/0 |
| E8 | 21,940 | 3,648 | 8/25/50/100/250 |

K is a global brand-candidate-pair budget; independent per-brand selections,
ambiguity, overlap and E0 displacement are in `peep02_hcd4_results.json`.
Unfilled source-only slots are not additional discoveries. Generation capacity is
2,000/brand for every generator arm. Production/HCD3-assisted/HCD4-assisted pools
overlap the observed union by 238/629/1,302 respectively. These are in-corpus
coverage measurements, not held-out recall. Supplemental reviews include new
observations, mail evidence, hypotheses, low-ranked controls and displaced
predictions. No human labels were fabricated.

## Integrity and acceptance

HCD3's 698-identity baseline is reproducible from retained artifacts and hashes.
Exact HCD2 comparison is **NOT COMPUTABLE**: its historical manifest contains
only 200 probe records, not the complete public-discovery identity snapshot.

An explicit inventory adopted 94 HCD3 artifacts. None was expired at adoption.
Controlled clocks actually unlink expired raw/cache/derived/run artifacts,
inherit earliest parent deadlines and prevent resurrection with tombstones.
The purge runner handles only inventoried paths, preserving unrelated files.
Restricted identities, screenshots and review keys remain outside Git.
Manual one-shot purge is required after expiry; continuous collection is disabled.

Verification: 309 focused/broader tests passed, one skipped; 219 evaluation tests
passed; 54 post-hardening focused tests passed; frontend typecheck and tests passed.
Final-code Firefox acceptance passed across PayPal, USPS, Netflix, Amazon and
Microsoft (55 per-brand checks plus case navigation and the pre-reset rate-limit
check). Implementation hashes and screenshot hashes are in the acceptance
manifest. Exact-SHA CI is verified separately at delivery.
The initial browser run detected a stale frontend process; its failed HCD4-label
check is not counted as acceptance.
The owner later authorized a disposable demo-user quota reset for the final
check, after rate-limit blocking had been demonstrated. Provider budgets and
limiter implementation were unchanged; the acceptance manifest records the reset.

Constraints: **$0; no shared Neon, deployment, production scoring/activation,
external AI, final-test access, active website inspection, SMTP, email,
registration, submissions or continuous collection.** G3-B/G3-C/G4 remain unchanged.
Effectiveness acceptance remains partial: no independent threat truth or human
adjudication, historical HCD2 identities unavailable, and finite provider balances
not exposed by every service cannot be certified. Stop at HCD4.
