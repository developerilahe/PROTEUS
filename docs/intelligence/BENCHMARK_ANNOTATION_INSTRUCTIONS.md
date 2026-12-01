# DIE-05D blinded annotation instructions

Internal-use only. The sample is drawn from an internal, non-redistributable
source. **Do not redistribute the CSV, the domain list, or derived row-level
findings.** Return only the completed CSV to the study coordinator.

## Rules (read first)

1. **Do not visit any candidate.** Do not open, resolve, ping, browse, fetch,
   screenshot, or submit any hostname/domain in the sheet to any system. No
   WHOIS/RDAP lookups, DNS calls, URL scanners, search engines, or live feeds.
2. **Do not ask a model to decide.** No LLM-generated verdicts, no automated
   classifiers, no copied third-party labels. Your own documented reasoning is
   the only label source.
3. **Do not infer one dimension from another.** A lookalike name is not a
   maliciousness verdict; a malicious verdict is not an ownership fact; an
   official-looking name is not proof of authorization.
4. If the permitted evidence in a row is insufficient for a dimension, set that
   dimension to `UNKNOWN`. `UNKNOWN` is a valid, expected answer — never guess.

## What each row contains

`review_id` (anonymous), `research_brand`, `candidate_hostname`,
`registrable_domain`, and `permitted_supporting_evidence` (the evidence you are
allowed to consider). The three label columns start empty and the three status
columns start `UNKNOWN`. Reviewer fields (`reviewer_id`, `review_timestamp_utc`,
`reviewer_notes`) start empty. Arm, rank, matcher score, scheduler and source
are deliberately withheld: do not attempt to infer them.

## Label the three dimensions independently

### 1. `brand_relationship` — relationship to the named research brand
- `ASSOCIATED` — the candidate is an official asset of, or is explicitly
  documented by the brand as an approved property/service (corroborated
  evidence, not name similarity alone).
- `NOT_ASSOCIATED` — evidence shows the candidate is unrelated to the brand.
- `AMBIGUOUS` — plausible association but the permitted evidence cannot resolve
  it (e.g., a generic word shared by the brand and an unrelated party).
- `UNKNOWN` — insufficient permitted evidence.

### 2. `authorization` — authority to use the brand identity
- `VERIFIED_OWNED` — the candidate registrable domain is the brand's official
  domain or a documented owned asset.
- `VERIFIED_AUTHORIZED` — a named licensee/partner with written authorization
  is evidenced.
- `VERIFIED_NOT_OWNED` — affirmative evidence the party is not the owner and
  has no authorization.
- `CONFLICTED` — evidence supports both authorized and unauthorized claims.
- `UNKNOWN` — no authorization evidence is present (the default here).

### 3. `security_verdict` — security assessment of the candidate
- `CONFIRMED_MALICIOUS` — permitted evidence contains direct, auditable
  indicators of abusive/phishing activity.
- `CONFIRMED_BENIGN` — permitted evidence positively establishes legitimate,
  non-abusive use.
- `SUSPICIOUS_UNCONFIRMED` — indicators of concern exist but are not conclusive.
- `UNKNOWN` — no security-relevant evidence; this is expected for most rows,
  because domain-only registration listings are not verdicts.

## Evidence standard

Use only `permitted_supporting_evidence` plus the hostname/domain strings
themselves. A newly registered domain listing is an **observation**, not a
threat verdict, not proof of ownership, and not proof of brand association.
Record the reason for each non-`UNKNOWN` label in `reviewer_notes`; cite exactly
which permitted evidence you relied on. Leave the status columns as `UNKNOWN`
only if you did not actually complete that dimension.

## Completion

When done, set each `*_status` column to `COMPLETED`, fill the label column, and
return the CSV. Do not edit `review_id`, candidate fields, or any blinded
column. Do not add rows.
