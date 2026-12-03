# PEEP-02-HCD5 — Verification, Enrichment and Actionability

Status: **DELIVERED — 5-brand browser acceptance PASS; research effectiveness PARTIAL.**
Baseline: HCD4 `951ad50e1edc776f722bfd6ca913d41004cf3f66` (delivery closed,
Backend/Frontend/Evaluation CI green).

## Strategy

HCD4 raised observed coverage to 3,648 identities but left an evidence-verification
bottleneck: nine candidates with registration evidence, two with usable mail
evidence, zero independent corroboration. HCD5 verifies the existing population
rather than generating more candidates.

A frozen cohort of 600 observed identities (100 uniform-random controls chosen
first, then 500 round-robin brand-balanced ranked candidates) is drawn from the
retention-eligible 3,648. Selection order: brand resemblance, recent observation,
absence from predictive generation, evidence gaps, identity. The cohort and its
hash are frozen in `peep02_hcd5_cohort.json` before any network request.

## Free-first verification

1. Valid existing HCD4 evidence.
2. Public DNS via the **Quad9 (9.9.9.9) resolver over standard UDP/53** (dnspython)
   — A, AAAA, CNAME, MX, SPF TXT, DMARC TXT, with per-query TTL-derived freshness,
   bounded concurrency, durable de-duplication and a 6,000-query ceiling. Google/
   Cloudflare/Quad9 DoH (TCP/443) is egress-blocked in this environment (TLS
   handshake dropped to public-resolver addresses), so DoH is not used; UDP/53 to
   9.9.9.9 is reachable and is a documented free public resolver. The resolver
   identity and transport are recorded per query; no connection is made to any
   resolved target address.
3. Registration via existing entitled provider WHOIS (WhoisJSON first at no
   credit cost, WhoisFreaks at one credit as fallback), de-duplicated at the
   registrable-domain level.
4. IP/infrastructure and existing threat-indicator enrichment within provider
   ceilings.
5. Explicit UNKNOWN/UNAVAILABLE/EXPIRED where evidence is missing.

Authoritative bulk RDAP is **NOT EXECUTED**: Verisign and Google Registry terms
forbid high-volume automated RDAP access, and that restriction is the registries'
to grant. The owner approved replacing it with provider WHOIS for registration.
Provider WHOIS results are reported as provider WHOIS, never as authoritative
RDAP. RDAP support remains optional and disabled where permissions are unresolved.

## Evidence model

DNS states distinguish POSITIVE, NODATA, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT,
INVALID_RESPONSE and UNAVAILABLE; a timeout is never treated as NXDOMAIN and no
negative-cache TTL is invented. Mail assessment separates explicit MX, null MX,
no-explicit-MX-observed, unavailable and expired, with SPF syntax and DMARC
policy (including organizational-domain fallback) kept distinct from inference.
MX presence never establishes sending capability, mailbox existence or
maliciousness. Provider count never becomes independent corroboration; only
independently validated distinct source lineages do, and none are assumed.

Investigation readiness is predeclared: strong brand resemblance, no supported
legitimate association, no DNS conflict, registration evidence, and resolving
public infrastructure (address or explicit MX). Ready is not malicious.

## Comparative experiments

V0 HCD4 existing evidence; V1 + public DNS; V2 + registration; V3 + provider
WHOIS; V4 + IP/infrastructure; V5 + threat associations; V6 full prioritization.
All run on the same frozen cohort and evidence snapshot with no refetch. Reported:
coverage, readiness, ranking displacement at K=8/25/50/100/250, request cost,
latency. No phishing precision/recall without independent ground truth.

### Measured results (frozen 600-identity cohort)

| Metric (denominator = 600) | V0 | V6 |
|---|---|---|
| DNS evaluated (any successful state) | 0 | 558 |
| Fresh DNS (within TTL) | 0 | 355 |
| Address resolution (public A/AAAA) | 0 | 176 |
| Registration evidence | 4 | 124 |
| Mail assessment complete | 0 | 547 |
| Explicit MX / null MX / no-explicit-MX | 0 / 0 / 0 | 65 / 19 / 202 |
| SPF evaluated / DMARC evaluated | 0 / 0 | 292 / 322 |
| Threat associations | 0 | 0 |
| Independent threat corroboration | 0 | 0 |
| Investigation-ready (not malicious) | 0 | 32 |

DNS transport: Quad9 (9.9.9.9) UDP/53, 3,621 attempts, states POSITIVE 1,187,
NODATA 1,635, NXDOMAIN 531, SERVFAIL 236, INVALID_RESPONSE 10, TIMEOUT 22 (0.6%),
334 KB. Ranking displacement V0→V6 at K=8/25/50/100/250 = 7/22/36/73/120.
Registration: provider WHOIS (WhoisJSON, 98 domains resolved, no credits; WhoisFreaks
fallback rate-limited, actual balance unchanged at 449/500). IP/threat: 50 IPs + 59
domains (IPinfo/OTX, no credits). Financial cost $0. No independent threat
corroboration and no human decisions; 32 investigation-ready candidates are
evidence-supported leads, not maliciousness findings.

## Human review

The 261 retained blinded items (150 HCD3 + 111 HCD4) are preserved. A local
authenticated, CSRF-protected workflow records separate reviewer decisions per
dimension without exposing ranking or expected labels and without requiring
reviewers to open suspicious sites. Only actual decisions are counted.

## Constraints

$0; no shared Neon, production promotion, deployment, active website inspection,
SMTP/email, port scans, external AI, final-test access or continuous collection.
Provider budgets, retention deletion/tombstones and production boundaries
unchanged. G3-B/G3-C/G4 unchanged.

## Acceptance

Real Firefox (headless) against the disposable loopback app (PostgreSQL
`127.0.0.1:55439`, container `proteus-hcd3-local`): all five brands
(paypal, usps, netflix, amazon, microsoft) passed every check — authenticated
REPLAY run, all source toggles, observed/predictive separation, source
contributions, quota display, HCD5 verification panel, investigation-ready and
priority reasons, `maliciousness UNKNOWN`, provenance, selective evidence, and
**no navigation to any suspicious site**. Case-workspace navigation verified;
a sixth run correctly returned **HTTP 429** (rate-limit enforcement intact).
No fixture injection. The owner-authorized, test-only local quota reset
(`scripts/eval/hcd5_local_quota_reset.py`, refuses any non-loopback/non-
disposable target) cleared only the app's internal counters in the disposable
database; limiter code and configuration are unchanged and external provider
quotas/credits were untouched. See `peep02_hcd5_acceptance.json`.

## Verification

See `peep02_hcd5_results.json`, `peep02_hcd5_evidence_coverage.json`,
`peep02_hcd5_verification_ledger.json`, `peep02_hcd5_registration.json` and the
acceptance manifest for measured coverage, resource use, browser acceptance and
exact-SHA CI.