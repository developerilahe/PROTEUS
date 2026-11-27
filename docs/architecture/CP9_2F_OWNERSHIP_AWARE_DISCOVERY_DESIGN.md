# CP9.2F — Ownership-Aware Discovery Design

**Scope:** experimental design under `tests/cp92f/`. No production integration boundary is crossed.

## 1. Ownership states

| State | Meaning |
|---|---|
| VERIFIED_OWNED | Authoritative owner-provided evidence that the protected organization controls the registrable domain |
| VERIFIED_AUTHORIZED | Customer-confirmed authorization for a domain (subsidiary, partner, defensive registration) |
| VERIFIED_NOT_OWNED | Authoritative owner exclusion for a domain |
| UNKNOWN | No verified evidence, stale evidence, provider failure, reserved name, or non-evidence signals only |
| CONFLICTED | Verified owned and verified not-owned evidence both present; never silently resolved |

## 2. Acceptable ownership evidence

Only these evidence types can establish a verified state: `OWNER_INVENTORY`, `DOMAIN_CONTROL`, `ORGANIZATIONAL_REGISTRY`, `AUTHORIZED_CONFIRMATION`, `OWNER_EXCLUSION`. Each record carries source, collected timestamp, optional observed timestamp and provenance. Evidence older than 365 days is stale and cannot establish a verified state.

Explicitly **not** ownership evidence: shared brand tokens, string similarity, certificate SAN inclusion, DNS resolution, shared hosting, RDAP organization strings without verification, reserved/special-use status, sibling TLDs, provider failure.

## 3. Verification lifecycle

1. Ingest an owner-provided inventory or customer confirmation.
2. Normalize to registrable ASCII domain; record source and timestamp.
3. Classify each candidate's ownership with fresh evidence only.
4. If conflicting verified states exist, flag CONFLICTED and stop.
5. Revalidate on inventory refresh; expire stale evidence to UNKNOWN.
6. Provider failure leaves ownership UNKNOWN; it never becomes NOT_OWNED or OWNED.

## 4. Reserved-domain safeguards

RFC 2606/RFC 6761 special-use names (`example.com/.net/.org`, `.test`, `.invalid`, `.localhost`) are registered as `reserved_name=true` but ownership stays UNKNOWN. A reserved name can never trigger investigation from lexical association alone. In CP9.2E six live CT observations for `example.com` siblings were all STRONG lexical matches; the CP9.2F safety layer reduces investigation eligibility from 6 to 0 with zero threat points, without rewriting CP9.2E results.

## 5. Brand association

Lexical association (STRONG/MODERATE/WEAK/NONE) is retained from CP9.2E and computed on the registrable label, not a subdomain prefix. It is a discovery-context label only. It is never converted to a risk score and never establishes ownership.

## 6. Investigation eligibility

| Situation | Eligibility |
|---|---|
| STRONG/MODERATE + VERIFIED_OWNED | Not eligible |
| STRONG/MODERATE + VERIFIED_AUTHORIZED | Not eligible |
| STRONG/MODERATE + UNKNOWN | Not eligible; retained as unverified candidate |
| STRONG/MODERATE + VERIFIED_NOT_OWNED | Eligible for investigation, not automatically malicious |
| CONFLICTED | Not eligible; conflict flagged |
| Reserved name | Not eligible from lexical association |
| Independent behavior/abuse evidence | Eligible regardless of ownership uncertainty, with explicit reason |

Threat points from association/ownership are always zero. Existing evidence-first assessment remains the only source of threat tier.

## 7. Candidate provenance

CP9.2E `CandidateObservation` fields are reused: normalized domain, protected domain, source, method, provider/upstream IDs, observed/collected timestamps, source record ID, provenance fingerprint, source confidence, independence, freshness, verification status and safe metadata reference. Ownership classification appends its own evidence types and timestamps; it never overwrites source provenance.

## 8. Proposed production integration boundary

```
DiscoverySource (approved)
  → CandidateObservation
  → Dedup / normalize
  → ownership-aware eligibility gate (new; ownership evidence required)
  → existing 8-request VerificationScheduler
  → existing evidence normalization + correlation + assessment
  → findings / discovery candidates
```

Only the eligibility gate and observation adapter would be new. `core/permutations.py`, `core/intelligence/assessment.py`, scoring weights, finding eligibility and database schema remain unchanged until owner approval.

## 9. Security considerations

- Offline evaluation; sockets blocked in benchmark runners.
- No navigation to discovered domains; no provider URLs treated as destinations.
- Bounded input size, response size, record caps and IDNA validation.
- Source timestamps must be timezone-aware; unknown freshness stays UNKNOWN.
- No credentials, raw responses or certificates stored in the repository.
- Tenant isolation and existing SSRF/DNS-rebinding protections unchanged.

## 10. Rollback requirements

Any future production rollout must be feature-flagged per source, with: immediate disable switch, restore of permutation-only ordering, preservation of already-persisted evidence provenance, and an audit log of source observations and ownership decisions used. Rollback must not delete prior findings or alter assessment versions.
