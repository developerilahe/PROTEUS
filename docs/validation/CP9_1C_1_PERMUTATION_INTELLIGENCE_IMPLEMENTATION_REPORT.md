# CP9.1C-1 Evidence-Based Permutation Intelligence Upgrade — Implementation Report

**Status:** implemented and validated. No deployment, no migration, no shared Neon access. CP9.1C-2 not started.

## 1. Repository baseline

- Repository `developerilahe/PROTEUS`, branch `main`, initial SHA `4cb55791a91daa10706d2cfc3006347e8e507be6` (local == remote, clean, 0/0 ahead/behind).
- Source of truth: current code in `core/permutations.py`, `core/normalize.py`, `core/discovery/deduplication.py`, `core/discovery/similarity.py`, `core/verification.py`, `app.py`, plus CP9.1 plan/research and CP9.1A/B reports.
- One material addition beyond the approved plan: an 18th research-grounded technique and explicit generation budgets; both are documented below.

## 2. Existing technique inventory

All 17 techniques at the baseline SHA were audited with implementation location, expansion bound, reserved-domain example, metadata, overlap, noise risk, research support and test coverage. Test coverage `G1/G2` = `tests/cp91a/test_permutations.py::test_all_techniques_are_declared_and_emitted` and the parameterized `test_technique_metadata_and_scoring_signal`.

| # | Technique | Rule / impl | Bound (n = label length) | Reserved example | Research | Tests | Class | Reason |
|---|---|---|---|---|---|---|---|---|
| 1 | character_substitution | `digit_for_letter`, `_gen_substitution` | ≤ n | `4cmecorp.example` | 1, 11 | G1/G2 | **IMPROVE** | Directly documented but high overlap with legitimate brands |
| 2 | character_omission | `drop_char`, `_gen_omission` | n | `acecorp.example` | 1, 9 | G1/G2 | **KEEP** | Bounded and directly supported |
| 3 | character_insertion | `insert_char`, `_gen_insertion` | 10(n+1) | `acamecorp.example` | 1, 9 | G1/G2 | **IMPROVE** | Highest-volume branch; collides with repetition |
| 4 | character_repetition | `double_char`, `_gen_repetition` | n | `aacmecorp.example` | 1, 9 | G1/G2 | **KEEP** | Documented; ordering protects unique output |
| 5 | character_transposition | `swap_adjacent`, `_gen_transposition` | n−1 | `acemcorp.example` | 1, 9 | G1/G2 | **KEEP** | Bounded; skips equal neighbours |
| 6 | hyphenation | `insert_hyphen`, `_gen_hyphenation` | n−1 | `a-cmecorp.example` | 1, 2, 8 | G1/G2 | **IMPROVE** | Login/verification hyphenation supported; generic positions are not |
| 7 | prefix_addition | `prepend_token`, `_gen_prefix` | 10 | `account-acmecorp.example` | 1, 2, 8 | G1/G2 | **IMPROVE** | Credential tokens supported; `my-`/`official-` are hypotheses |
| 8 | suffix_addition | `append_token`, `_gen_suffix` | 10 | `acmecorp-account.example` | 1, 2, 8 | G1/G2 | **MERGE** | Exact collisions with `brand_service` (`-billing`, `-support`) |
| 9 | combosquatting | `brand_plus_token`/`token_plus_brand`, `_gen_combosquat` | 50 | `accountacmecorp.example` | 2, 8, 10 | G1/G2, T2/T5 | **RESTRICT** | Research supports auth/payment/support; 25-token set is broader |
| 10 | tld_substitution | `swap_tld`, `_gen_tld_sub` | 28–29 | `acmecorp.az` (illustration only) | 1, 9, 11 | G1/G2 | **RESTRICT** | Curated risky/typo set plus nine extra general TLDs |
| 11 | homoglyph | `single_char_swap`, `_gen_homoglyph` | ≤ 2n | `xn--acecorp-uig.example` | 1, 3, 11 | G1/G2, T1/T3/T7 | **KEEP** | Directly documented; strict IDNA now enforced |
| 12 | idn_punycode | `full_idn_label`/`partial_idn_label`, `_gen_idn` | 0–2 raw | `xn--r-7sbp1alncc.example` | 1, 3, 11 | G1/G2, T1/T7 | **MERGE→FIXED** | Both rules previously emitted identical labels; corrected here |
| 13 | subdomain_impersonation | `brand_as_subdomain`, `_gen_subdomain` | 4 | `acmecorp.account-verify.icu` (illustration only) | 1, 2 | G1/G2, T3 | **KEEP** | Documented; fixed parent set; ranking caveat noted |
| 14 | brand_abbreviation | 3 rules, `_gen_abbreviation` | ≤ 5 (n≥4) | `alogin.example` | none in catalog | G1/G2 | **RESTRICT** | No catalog row; two rules overlap other techniques |
| 15 | brand_geography | `brand_plus_geo`/`brand_geo_concat`, `_gen_geography` | 22 | `acmecorp-asia.example` | 1, 2, 8, 35/45 contraindicated | G1/G2 | **RESTRICT** | Research explicitly declines country/language rules |
| 16 | brand_service | `brand_plus_service`, `_gen_service` | 8 | `acmecorp-compliance.example` | 1, 2, 8 | G1/G2 | **MERGE** | Two tokens duplicate `suffix_addition` exactly |
| 17 | brand_typo_keyword | 2 rules, `_gen_typo_keyword` | 3s+2(n−1) | `4cmecorp-login.example` | 2, 8, 37 | G1/G2, T6 | **IMPROVE** | Hybrid grounded; transposition branch lacked equal-neighbour guard |

Classifications are recommendations for future checkpoints: no existing technique was removed, and all 17 remain declared, emitted and tested.

## 3. Fixed defects

- **Defect A — CATEGORY_CAPS KeyError:** root cause was two standalone extractors (`extract_registration_signals`, `extract_dns_infra_signals`) referencing cap keys that were never defined; they were unreachable from `calculate_risk` but raised `KeyError` when called directly. Added `registration: 15` and `dns_infra: 15` to `core/analysis/risk.py::CATEGORY_CAPS`. Regression test: `test_standalone_risk_extractors_no_longer_raise_keyerror`.
- **Defect B — domain length/IDNA:** added strict `core/normalize.py::is_valid_domain()` validating the encoded IDNA form: NFC normalization, ≥2 labels, non-empty labels, no leading/trailing hyphen, `idna.encode(uts46=True, std3_rules=True)` success, ≤63 encoded octets per label, ≤253 total encoded octets, non-numeric TLD. `generate()` drops invalid candidates before dedup; no truncation or silent rewriting. Tests cover long labels, total length, hyphen edges, empty labels, numeric TLD and Unicode forms.
- **Defect C — deduplication metadata divergence:** `core/discovery/deduplication.py` retained the first-seen technique while taking `max(weight)`, so a candidate could report `character_repetition` with `character_insertion`'s weight. The canonical candidate is now the highest-weight transformation with deterministic lexicographic tie-breaking, while all provenance tuples are merged. Maximum weight (and therefore current scoring) is unchanged; metadata is now accurate. Tests cover the colliding `aacmecorp.example` case in both input orders and all generated candidates.

Additionally, `idn_punycode` full/partial rules no longer emit the same label: full replaces all eligible positions, partial replaces a strict subset of at least two positions (and is skipped when fewer than three positions exist), avoiding cross-technique duplication with `homoglyph`.

## 4. Techniques improved

- `idn_punycode`: distinct transformations (above).
- All techniques: strict encoded-domain validity filtering and per-technique budgets now apply uniformly.
- `character_repetition`/`character_insertion`/`suffix_addition`/`brand_service`: attribution corrected by Defect C fix (counts shift between techniques, total unique output unchanged apart from the new technique).
- No risk weights were recalibrated.

## 5. New techniques added

**`homoglyph_context`** (family `hybrid`, importance `Very High`, weight `85`, rule `homoglyph_plus_context`): substitutes up to four confusable characters in the brand label and combines the result with the bounded credential context tokens `login`, `verify`, `secure`, in both prefix and suffix order. Output is capped at `CONTEXT_CANDIDATE_CAP = 24`.

It is distinct from `homoglyph` (no context token) and `brand_typo_keyword` (ASCII digit substitutions only). Every emitted candidate carries `index`, `to_codepoint`, `token` and `order` provenance and passes strict IDNA validity checks.

## 6. Research evidence for the addition

| Requirement | Evidence |
|---|---|
| Mechanism 1: homoglyph / IDN substitution | Source 1 (MITRE ATT&CK T1583.001), source 3 (ICANN IDN guidelines), source 11 (ICANN 2005 homograph statement), pattern catalog row 4 (`R:31`) |
| Mechanism 2: credential/login impersonation | Source 2 (MITRE G1015 — domains spoofing corporate login portals), source 8 (APWG Q2 2026 impersonation), pattern rows 5–6 (`R:32-33`) |
| Existing coverage gap | Verified by benchmark: 0 synthetic examples with both an `xn--` label and a `login`/`verify`/`secure` token existed in the original 17-technique output |
| Bounded expansion | 24 candidates per brand/TLD; fixed four-position and three-token limits |
| Validity/normalization | `is_valid_domain()` on every emitted candidate; Punycode provenance retained |
| Tests | `test_homoglyph_context_is_separate_deterministic_and_bounded`, `test_incremental_coverage_over_original_17_generators` |

The combination is treated as a composition of two independently documented mechanisms, **not** as a standalone published attack pattern. No maliciousness claim is made for any generated candidate.

## 7. Deferred techniques and reasons

- Localized/country-specific terminology, ccTLD prevalence, regional service names: source catalog `R:35,45` explicitly finds no supporting evidence; `core/lures.py:20-23` records that non-English lexicons were intentionally removed from the authoritative contract and must not be reintroduced. Deferred.
- Geography and abbreviation expansion: no catalog support; existing behavior preserved and flagged RESTRICT.
- New TLD rankings or rankings by TLD maliciousness: not justified by research; existing curated set preserved.
- Certificate-derived discovery: classified as a discovery source, not a permutation technique; out of scope.
- Broader context vocabularies (`password`, `reset`, delivery terms): partially inferred only (`R:37`); require a labeled dataset before expansion.

## 8. Candidate ranking design

`generate(..., rank_by_similarity=True)` is now used by `app.py` before verification. Ranking uses `core/discovery/similarity.py::rank_candidates` (lexical similarity descending, then weight, then ASCII form) and is applied **before** the global cap so the most brand-relevant candidates survive truncation. It is deterministic and stable. Ranking is discovery priority only — it adds no fields, changes no risk score, and cannot bypass CP9.1B verification. Test: `test_similarity_ranking_is_stable_and_is_not_risk`.

## 9. Generation budget

| Budget | Value | Where |
|---|---|---|
| Global candidates per scan | 2,000 | `GLOBAL_CANDIDATE_CAP`, `generate()` and `app.py` |
| Per technique | 250 | `TECHNIQUE_CANDIDATE_CAP`, applied before dedup |
| Per context (new technique) | 24 | `CONTEXT_CANDIDATE_CAP` |
| New homoglyph substitution positions | 4 | `HOMOGLYPH_CONTEXT_MAX_SUBSTITUTIONS` |
| Non-English language | 0 | `LANGUAGE_CANDIDATE_CAP` (no lexicon by contract) |
| TLD | 32 | `TLD_CANDIDATE_CAP` (fixed curated set, no expansion) |
| Verification requests | 8 | `VERIFICATION_REQUEST_CAP` / `DynamicResolver.LIVE_CAP` |
| Discovery candidates exposed | 250 | `app.py::DISCOVERY_CANDIDATE_CAP` (CP9.1B) |

Trade-off: the per-technique cap prevents insertion or combosquatting from consuming the budget and preserves high-value technique diversity; for very long brands most generated names are invalid and are dropped, which is intentional.

## 10. Verification integration

No changes to `core/verification.py` eligibility logic beyond the polarity field below. Every candidate — including the new technique — flows through `assess_verification()` and `should_emit_finding()`. Generated-only candidates remain in the separate discovery-candidate area with no score or tier. All eight activated CP9.1B expectations still pass.

## 11. Negative-evidence correction

CP9.1B treated RDAP 404 and NXDOMAIN as eligible observations without a machine-readable distinction from positive existence. Added `EvidencePolarity` (`POSITIVE`, `NEGATIVE`, `INCONCLUSIVE`, `GENERATED_ONLY`, `LEGACY`) to `core/verification.py`, exposed as optional `VerificationSchema.polarity` and `VerificationDto.polarity`. NXDOMAIN and RDAP not-found now carry `NEGATIVE`; they remain useful verification evidence but cannot be mistaken for a currently existing threat. Labels explicitly say "No DNS resolution observed at verification time" / "Registry reports domain not registered". No scoring changes. Tests: `test_negative_only_observations_have_explicit_polarity`.

## 12. API and persistence changes

Additive only: `VerificationSchema.polarity` and optional frontend `polarity` DTO field. No persisted schema change; `polarity` round-trips inside the existing `scan_findings.payload` JSONB with `LEGACY` default. No migration, no shared Neon, no RLS changes.

## 13. Benchmark before/after

Command: `python -m tests.cp91c1.benchmark --out tests/cp91c1/data/benchmark_results.json`

| Brand | Baseline candidates | Upgraded candidates | Invalid rejected |
|---|---|---|---|
| `acmecorp.com` | 285 | 309 | 0 |
| `pashabank.az` | 309 | 333 | 0 |
| 70-character brand (synthetic) | 1,266 | 4 | 1,636 |

Baseline means the original 17 generator set with the corrected IDN/dedup/validity helpers, excluding the new technique; total counts are unique, valid, ranked candidates. Budget utilization for `acmecorp.com`: 14.25% → 15.45% of 2,000. Duplicate rate after dedup: 0% in both. Verification fixtures: 21 total, 15 eligible, polarity counts POSITIVE 13 / NEGATIVE 2 / INCONCLUSIVE 4 / GENERATED_ONLY 2 — identical to CP9.1B.

## 14. Incremental pattern coverage

Synthetic pattern: encoded IDN label (`xn--`) combined with a credential token (`login`/`verify`/`secure`). `acmecorp.com`: covered before 0, after 24, newly covered 24, redundant 0, cost ≈1.0 additional candidate per newly covered example. `pashabank.az`: 0 → 24 newly covered. Real-world precision and recall remain unmeasured: no representative labeled dataset is available, and no such claim is made.

## 15. Performance

Local synthetic benchmark: generation plus 21-case verification classification across three brands took 3,823 ms with a traced-memory peak of 2,410,609 bytes (the benchmark intentionally regenerates raw candidates multiple times for before/after and invalid-rejection accounting). Production scan latency was not measured. The per-technique and validity filters reduce work for pathological brands (1,266 → 4 candidates) and prevent combinatorial explosion.

## 16. Security validation

All fixtures use reserved `.example` names and in-memory stubs. No live probing, third-party scanning, provider calls, credentials, paid APIs, cloud resources or deployment. SSRF, DNS-rebinding, browser sandbox, tenant/RLS, CSRF, session auth and rate-limit regression suites remain green. No secrets introduced; no shared Neon modification.

## 17. Test results

- New tests: `tests/test_cp91c1_permutations.py` (defects, validity, dedup consistency, new technique, budgets, ranking stability, polarity) and `tests/cp91c1/test_cp91c1_benchmark.py`.
- Full backend suite: **619 passed, 417 skipped, 8 subtests passed** (44.06 s). All CP9.1A and CP9.1B tests remain passing; two CP9.1A characterization assertions were updated to encode the intentional length-limit fix and the 18-technique engine, without deleting coverage.
- Frontend: 97 passed, lint exit 0, production build exit 0 (pre-existing chunk-size warning).
- API/export/security regressions: included in the full suites and green.

## 18. Known limitations

- "Baseline" benchmark figures use the original 17 generator set with current defect fixes, not a pristine historical snapshot.
- Incremental coverage is measured on synthetic patterns only; no real-world labeled dataset exists in the repository.
- Defect classifications MERGE/RESTRICT for `suffix_addition`, `brand_service`, `combosquatting`, `tld_substitution`, `brand_abbreviation` and `brand_geography` were documented, not implemented, to avoid changing established behavior without a labeled dataset.
- The new technique's composition is supported by two documented mechanisms, but its prevalence is not independently published.
- Legacy findings keep `LEGACY` polarity; they are not retroactively reclassified.

## 19. CP9.1C-2 enrichment handoff

Prerequisites: owner decision on provider licensing (Web Risk, commercial URLhaus, Censys/Shodan), benchmark dataset source/license, and confirmation of live CT/registration lookups in customer deployments. Recommended scope: attribute normalized `EvidenceObservation` records to independent source types; implement duplicate-fingerprint collapsing and contradiction retention; add a verification-cost budget per candidate; validate with labeled malicious/benign lookalikes; keep generation priority separate from maliciousness. Existing stubs in `tests/cp91a/providers.py` are reusable. No CP9.1C-2 code was written here.

## 20. Final decision

**CP9.1C-1 — PASS WITH LIMITATIONS.** All three deferred defects are fixed with regression tests; all 17 original techniques remain covered; one research-grounded technique adds measurable synthetic coverage; generation is deterministic, valid, deduplicated and bounded; negative evidence is explicitly represented; CP9.1B verification-first behavior is intact; benchmark and full suites are green. Limitations are the synthetic-only coverage measurement, documented-but-deferred MERGE/RESTRICT classifications and the absence of a labeled real-world dataset. No migration, shared Neon change or deployment occurred.

**Implementation SHA:** `93a33bb37f29d8a8ff35e45362c7871bfda2ed16`.
**CI-fix SHAs:** `353602a78f1dfafacd63baed742458e7b3747672` and `c9fd4349d207ff4995de36f52bc3085c90945a83` (test-only: database-backed scan tests mocked `generate` with the old signature and needed to accept the new `rank_by_similarity` keyword).

## GitHub CI (verified)

The first publication commit failed CI because DB-backed tests in
`tests/test_inspection_pipeline.py` and `tests/test_stage4_remediation.py`
monkeypatched `app.generate` with signatures that did not accept the new
`rank_by_similarity` keyword. Two test-only follow-ups updated those mocks;
no production behavior was changed. Final CI result for `c9fd4349`:

- Backend Tests — `success`, check run `139932772713` (https://github.com/developerilahe/PROTEUS/actions/runs/45826755679/job/139932772713)
- Frontend Tests, Lint and Build — `success`, check run `139932771274` (https://github.com/developerilahe/PROTEUS/actions/runs/45826755379/job/139932771274)
