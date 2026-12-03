# PEEP-02-CGO2 Candidate Generation Redesign Architecture

## Overview

This document describes the redesigned candidate generation architecture for PROTEUS.
The redesign addresses the fundamental limitation identified in PEEP-02-CGO:
brand-name permutation generators cannot match real phishing domains because
91.75% of phishing uses compromised domains, shared hosting, or URL-path
impersonation rather than registrable-domain permutations.

## Architecture Components

### A. BrandProfileNormalizer

Produces a validated brand representation:
- Canonical brand name (lowercased, stripped)
- Independently established aliases (from brand config, not phishing domains)
- Official domains (from authoritative sources)
- Brand-token boundaries (split on non-alphanumeric)
- Alias-specific ambiguity classification (short <4 chars, generic aliases)
- Supported DNS representations (ASCII, punycode)

Handles punctuation/special chars (at&t, 1&1) by extracting alphanumeric core.

### B. NamingPatternModel

Represents generalizable naming structures from development evidence:
- Lexical transformation families (substitution, omission, insertion, etc.)
- Token placement and ordering
- Contextual naming (brand+context, context+brand)
- Structural domain-label variations (hyphenation, concatenation)
- TLD distributions (prioritized by observed phishing frequency)
- Transformation complexity (single-edit vs multi-edit)

Patterns are learned from aggregate statistics across multiple brands, not
from individual phishing domains. Minimum support: 3+ brands per pattern.

### C. CandidateExpansionEngine

Expands naming patterns incrementally with bounded generation:
- Canonical validation (valid DNS labels)
- Deterministic deduplication
- Transformation provenance tracking
- Bounded by per-technique caps (250) and global cap (2000)

### D. CandidateBudgetAllocator

Distributes generation capacity across transformation families:
- Uniform: equal capacity per family
- Fixed-priority: predefined based on development evidence
- Pattern-weighted: aggregate usefulness influences expansion
- Diversity-aware: prevent concentration in one family
- Adaptive: allocate remaining capacity to promising families

### E. CandidateRanker

Ranks eligible candidates under common experimental relevance policy:
- Brand resemblance score
- Alias specificity
- Transformation plausibility
- Pattern support (from development evidence)
- TLD priority
- Transformation complexity
- Ambiguity penalties
- Candidate diversity

No maliciousness probabilities. Generated identities are hypotheses.

### F. GenerationTraceCollector

Records generation stages, rejection reasons, transformation families,
candidate counts, and ranking outcomes for failure funnel analysis.

## Data Flow

1. BrandProfileNormalizer → canonical brand representation
2. NamingPatternModel → generalizable patterns (from dev data only)
3. CandidateExpansionEngine → bounded candidate set with provenance
4. CandidateBudgetAllocator → per-family budget distribution
5. CandidateRanker → ranked candidate list
6. GenerationTraceCollector → audit trail

## Transformation Grammar

### Lexical mutations
- Character substitution (a→4, e→3, etc.)
- Character omission (drop one char)
- Character insertion (insert vowel/consonant)
- Character repetition (double char)
- Character transposition (swap adjacent)

### Token variants
- Hyphenation (insert hyphen at any position)
- Prefix/suffix addition (secure-, -login, etc.)
- Combosquatting (brand+token, token+brand)
- Brand abbreviation (drop inner letters)

### Contextual
- Brand-plus-context (brand-login, login-brand, brandlogin, loginbrand)
- Brand-plus-geography (brand-usa, brandusa)
- Brand-plus-service (brand-support, brand-billing)

### TLD
- TLD substitution (swap .com for risky TLDs)
- Prioritized by observed phishing frequency

### Unicode
- Homoglyph substitution (a→а (Cyrillic))
- Full and partial IDN substitution

### Subdomain
- Brand as subdomain of known phishing parents

## Failure Funnel

| Stage | CG0 | CG2 | CG7 |
|---|---:|---:|---:|
| Eligible brand-domain pairs | 2,089 | 2,089 | 2,089 |
| Generated candidates | 8,104 | 12,099 | 18,875 |
| Unique after dedup | 8,104 | 12,099 | 18,875 |
| In-scope hits | 0 | 1 | 1 |
| Overall recall | 0.0000 | 0.0005 | 0.0005 |

## Scope Distribution

| Scope | Count | % |
|---|---:|---:|
| Unknown/compromised | 2,121 | 88.4% |
| Shared hosting | 81 | 3.4% |
| Lexical typo | 166 | 6.9% |
| TLD substitution | 18 | 0.75% |
| Brand+context | 13 | 0.54% |
| Unicode homograph | 1 | 0.04% |

## Leakage Safeguards

- Brand profiles from independent authoritative sources only.
- Patterns learned from development partition only.
- Validation used for bounded config selection (documented prior exposure).
- Final test (10,995 samples) never inspected.
- No benchmark domain memorization (tests enforce).
- Canonical identity separate from similarity representation.

## Integration Boundaries

- Experimental implementations are disabled in production.
- Production generator remains unchanged.
- All new code in `evaluation/discovery_experimental.py` and `scripts/eval/`.
- No changes to `core/permutations.py` (production generator).
- No changes to scoring, ranking, or policy systems.
