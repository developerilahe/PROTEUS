> **DIE-02 reconciliation (do not misread the original findings below):** the "BLOCKED" reproduction statements in this document reflect the *initial* audit pass, when the approved snapshots were not yet located. In the final DIE-01 pass, hash-matching snapshots at `C:\Users\hm\AppData\Local\Temp\opencode\cp92a-data` and `cp92c-data` were used with `run_offline()` (sockets blocked, no writes) to reproduce CP9.2A Recall@250 = 1/44 = 2.27%, MRR 0.0204, classification recall 0/44, and CP9.2C production strict recall 0/22. No new effectiveness data was obtained. DIE-GAP-100 is updated accordingly; DIE-GAP-118 is resolved below.

# DIE-01 — Detection Baseline, Normalization Consistency, Funnel and Benchmark Audit

**Auditor role:** read-only subagent audit. **Date:** 2026-11-28.
**Repository:** `C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main` at commit `08e69769`.
**Scope constraints honored:** no changes to production code, tests, models, migrations, scoring, provider integrations or frontend; no Neon access; no live third-party DNS, scanning or restricted-data download; no new providers or paid subscriptions. Only local read-only inspection and offline scratch scripts under `C:\Users\hm\AppData\Local\Temp\opencode\die01\` were used.

**Critical interpretation rule used throughout:** a generated domain is **not** an independently discovered domain. `core/permutations.py::generate` is a pure, deterministic function of the protected brand string; it emits hypotheses, not observations. Consequently every "Recall@k" figure in this document is **generation/regeneration recall** — the fraction of known abuse domains that the generator could reproduce from the official domain — and **not** discovery recall, detection recall, or maliciousness accuracy.

---

## 0. Verified numbers and reproduction status (executive)

| Claim | Verified value | Where | Status |
|---|---|---|---|
| CP9.2A strict generation Recall@250 | **1/44 = 2.2727%**, Wilson 95% CI 0.4023%–11.8080% | `tests/cp92a/data/baseline_results.json:812-824`; `docs/validation/CP9_2A_DETECTION_QUALITY_BASELINE_REPORT.md:81-92` | **Supported by committed report + machine-readable result** |
| CP9.2A strict generation Recall@2000 | same 1/44 = 2.2727%; MRR 0.020408 (0-based rank 48, i.e. 49th place) | `baseline_results.json:394-404,799-811` | Supported |
| CP9.2A final *classified* recall (escalation HIGH/CRITICAL) | **0/44 = 0.00%**; 0/0/108/44 TP/FP/TN/FN | `baseline_results.json:832-852`; CP9.2A report `:98-114` | Supported under missing reputation/behaviour evidence |
| Independent (CP9.2C) strict generation Recall@250, **production** generator | **0/22 = 0.00%** | `tests/cp92c/data/benchmark_results.json` (`cohorts/strict_lookalikes/variants/A_production/summary`); `docs/validation/CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md:41-43,49` | Supported |
| Independent broader Recall@250, production | **0/411 = 0.00%** in `cp92c` JSON; CP9.2C report and `cp92d` JSON use **0/410** after the one-domain leakage exclusion | `tests/cp92c/data/benchmark_results.json` (`broader_brand_targeted/variants/A_production/summary`); CP9.2C report `:18-20,35-43`; `tests/cp92d/data/benchmark_results.json` (`cp92c_broader`) | Supported (0 either way); **denominator inconsistency — DIE-GAP-118** |
| Independent strict recall, **experimental** frozen generator | 1/22 = 4.55% (not a production result) | `tests/cp92c/data/benchmark_results.json` (`B_frozen_full`/`C_frozen_generation`); CP9.2C report `:41,49` | Supported; exploratory only |
| Real-world maliciousness precision | **not measured** (undefined: no escalations) | `baseline_results.json:3-9`; CP9.2A report `:98-114`, `:124-131` | Explicitly unmeasured |
| Reproduction of the two datasets in this checkout | **BLOCKED** | No `brands.csv`, `phishing.csv`, `not-phishing.csv`, PhreshPhish snapshot or `PROTEUS_CP92*` env vars; `glob **/*.csv` returns only `findings.csv` (synthetic demo output). `tests/cp92a/dataset.py:22-27` defaults to absent `data/cp92a/raw`; `tests/cp92a/test_cp92a_benchmark.py:184-187` skips the real-data test when absent. | Raw data deliberately not committed (`docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:34-36`; CP9.2C validation `:100`) |

**Reproduction blocker, exactly stated:** the committed JSON files contain only aggregate metrics and per-case domain strings/hashes, not the labeled CSV inputs or the PhreshPhish metadata snapshot. The runners require the raw files and verify their SHA-256 before computing metrics (`tests/cp92a/dataset.py:48-59,118-212`; `tests/cp92a/runner.py:35-90`). Without an owner-supplied, hash-matching local copy, `python -m tests.cp92a.runner` cannot run and the real-data test is skipped. Downloading restricted data is out of scope and was not attempted. Therefore the historical numbers are **verified as reported**, not **independently recomputed** in this audit.

**Generality warning:** 44 positives from 12 brands (CP9.2A) and 22 strict positives from **one** brand (CP9.2C) are small, historical (2022–2023 / 2024–2025), development-informing cohorts. They are not universal effectiveness evidence. Multiple reports say so explicitly (`docs/research/CP9_2B_CANDIDATE_DISCOVERY_FAILURE_ANALYSIS.md:101-105`; CP9.2C validation `:23,78`; CP9.2F validation `:41-43`).

---

## 1. Permutation technique inventory (implemented algorithms only)

Source of truth: `core/permutations.py`. No algorithm was added or proposed as implemented. Eighteen techniques are declared at `core/permutations.py:11-33` and wired in generation order at `:415-434`; `generate()` is at `:438-477`.

### 1.1 Global budgets and mechanics

- `GLOBAL_CANDIDATE_CAP = 2000`, `TECHNIQUE_CANDIDATE_CAP = 250`, `CONTEXT_CANDIDATE_CAP = 24`, `LANGUAGE_CANDIDATE_CAP = 0`, `TLD_CANDIDATE_CAP = 32`, `VERIFICATION_REQUEST_CAP = 8` — `core/permutations.py:35-42`.
- Each candidate is validated with strict `is_valid_domain()` and invalid output is **dropped, never truncated** — `core/permutations.py:459-462`; validator at `core/normalize.py:137-172`.
- Per-technique cap is applied **before** dedup (`core/permutations.py:463-468`); dedup keys on `to_ascii(domain).lower()` and merges provenance, retaining the highest-weight transformation as canonical (`core/discovery/deduplication.py:7-52`, especially `:15,30-47`).
- Ranking is applied **before** the global cap when `rank_by_similarity=True` (`core/permutations.py:472-476`); the parameter defaults to `False` at `:442`, but both the benchmark (`tests/cp92a/candidate_eval.py:98-102`) and production (`app.py:607-611`, `core/discovery/pipeline.py:92-96`) pass `True`.
- Ranking score = max(Damerau–Levenshtein ratio on brand labels, skeleton ratio), tie-break by technique weight then ASCII form — `core/discovery/similarity.py:60-82`, `core/similarity.py:5-35`. Skeleton comparison there uses `aggressive=False` (`:52-55`).
- Documented generation-order constraint: repetition must precede insertion or repetition loses unique output — `core/permutations.py:410-414`.

### 1.2 Technique-by-technique table

`n` = brand label length. Volume bounds in the "bound" column are from `docs/validation/CP9_1C_1_PERMUTATION_INTELLIGENCE_IMPLEMENTATION_REPORT.md:15-33` where available, otherwise from the implementation. "Measured real hits" means committed benchmark positives regenerated by that technique across CP9.2A/B/C; it is 0 unless noted.

| # | Technique (TECHNIQUES line) | Function / line | Rule and algorithm | Bound | Dedup / ranking contribution | Coverage limitation | Measured real hits | False-positive burden | Overlap |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `character_substitution` (`:12`) | `_gen_substitution` `:139-148` | digit-for-letter map `a→4,e→3,i→1,l→1,o→0,s→5,g→9,t→7,b→8` (`:49-52`) | ≤ n (map-limited) | Added before dedup; weight 70 | Digit-only map; no letter-to-letter or multi-edit | 0 | Letter-digit strings collide with legitimate brand names (CP9.1C-1 class IMPROVE, `:17`) | With `brand_typo_keyword` (same digit substitutions plus keyword) |
| 2 | `character_omission` (`:13`) | `_gen_omission` `:151-158` | delete each single character | n | weight 50 | Single deletion only | 0 | Benign brand abbreviations (`CP9_1C_1`:18 KEEP) | `brand_abbreviation` (`drop_inner_letter`) — measured 1 colliding key/brand |
| 3 | `character_insertion` (`:14`) | `_gen_insertion` `:161-171` | insert one of `aeioulnrst` at every position | 10(n+1) | weight 50; largest raw branch, runs last | Highest volume; near-63-byte labels mostly invalid and dropped (`CP9_1C_1`:96) | 0 | Highest-volume branch; collides with repetition (`:19`) | `character_repetition` — measured 4/5/10 colliding keys for example/pashabank/kuronekoyamato |
| 4 | `character_repetition` (`:15`) | `_gen_repetition` `:174-181` | double one character | n | weight 45; ordered before insertion (`:410-414`) | Only adjacent doubling | 0 | Common in real words | Measured overlap with insertion (above) |
| 5 | `character_transposition` (`:16`) | `_gen_transposition` `:184-194` | swap adjacent unequal characters | n−1 | weight 55 | Adjacent only; equal neighbours skipped | 0 | — | `brand_typo_keyword` transposition branch |
| 6 | `hyphenation` (`:17`) | `_gen_hyphenation` `:197-204` | insert hyphen at each interior position | n−1 | weight 45 | Generic positions not research-supported (`CP9_1C_1`:22 IMPROVE) | 0 | Hyphenated legitimate brands | `suffix_addition`/`brand_service` for token-like splits |
| 7 | `prefix_addition` (`:18`) | `_gen_prefix` `:207-214` | 10 fixed credential tokens (`:65-68`) | 10 | weight 65 | Fixed English lexicon; `LANGUAGE_CANDIDATE_CAP=0` (`:40`) | 0 | `my-`/`official-` are hypotheses (`CP9_1C_1`:23) | `combosquatting` (`token_plus_brand`) |
| 8 | `suffix_addition` (`:19`) | `_gen_suffix` `:217-224` | 10 fixed tokens (`:70-73`) | 10 | weight 70 | Same fixed lexicon | 0 | Exact collision with `brand_service` for `-billing`, `-support` — measured 2 keys/brand (`CP9_1C_1`:24,32) | `brand_service`, `brand_geography` |
| 9 | `combosquatting` (`:20`) | `_gen_combosquat` `:227-238` | 25 curated lure tokens × prefix/suffix (`:75-80`) | 50 | weight 75 | 25-token set broader than research support (`CP9_1C_1`:25 RESTRICT); no single-char/digit affixes | 0 | Legitimate `brand+service` names | `prefix_addition`, `suffix_addition`, `brand_service` |
| 10 | `tld_substitution` (`:21`) | `_gen_tld_sub` `:241-252` | brand label on all curated/curated-typo/base TLDs except own | 28–29 | weight 70; **only production technique with a measured real hit** | Fixed curated set; misses `cn, cc, fr, fit, plus, vip, bond, services, shop, live, buzz...` (`CP9_2B` research `:35,103`) | **1** (`kuronekoyamato.top`, rank 48) | Legitimate regional brand domains (CP9.2B benign overlap: `ebay.ca/.de/.es/.fr/.it` from experimental TLD swap, not this generator) | `brand_geography` (country-like tokens), experimental `exp_tld_swap` |
| 11 | `homoglyph` (`:22`) | `_gen_homoglyph` `:255-264` | single-character Cyrillic/Greek/Latin-letter substitutions from hardcoded map (`:54-63`) | ≤ 2n | weight 90; dominates top ranks in offline probes | Heuristic map, **not** full UTS#39; no mixed-script restriction | 0 | Mixed-script IDNs are generated and rank first (`probe_normalize.py`, `example.com` top 10 all homoglyphs) | `idn_punycode`, `homoglyph_context` |
| 12 | `idn_punycode` (`:23`) | `_gen_idn` `:267-297` | full-label (≥2 eligible positions) and partial-label (≥3 eligible) homograph substitution | 0–2 | weight 90 | Requires ≥2/≥3 eligible characters; only first alternative per position | 0 | Punycode labels are legitimate in IDN TLDs | `homoglyph`; full/partial duplication was fixed in CP9.1C-1 (`:43`) |
| 13 | `subdomain_impersonation` (`:24`) | `_gen_subdomain` `:331-338` | brand as subdomain of 4 fixed hostile parents (`:92-97`) | 4 | weight 65 | Hardcoded parent set; no discovery of new parents | 0 | Brand-in-subdomain is a scoring signal, not proof of abuse | `prefix_addition` when token resembles parent |
| 14 | `brand_abbreviation` (`:25`) | `_gen_abbreviation` `:341-361` | drop inner letter; first+last-two; initial+3 keywords | ≤5 (n≥4) | weight 45 | No research catalog row (`CP9_1C_1`:30 RESTRICT) | 0 | High accidental-word rate | Measured 1 key/brand with `character_omission` |
| 15 | `brand_geography` (`:26`) | `_gen_geography` `:364-375` | 11 country/region tokens × concat/hyphen (`:87-90`) | 22 | weight 50 | Research explicitly declines country/language rules (`CP9_1C_1`:31 CONTRAINDICATED) | 0 | Legitimate regional domains | `suffix_addition`, experimental geo tokens |
| 16 | `brand_service` (`:27`) | `_gen_service` `:378-385` | 8 service tokens hyphenated (`:82-85`) | 8 | weight 70 | Fixed tokens | 0 | Legitimate `brand-support/billing` | Measured 2 keys/brand with `suffix_addition` |
| 17 | `brand_typo_keyword` (`:28`) | `_gen_typo_keyword` `:388-407` | digit substitution + `secure/login/verify`; transposition + `secure/verify` | 3s+2(n−1) | weight 90 | Same digit-only map; fixed keyword set | 0 | Combined typo+lure increases benign collision | `character_substitution`, `character_transposition`, `brand_service` |
| 18 | `homoglyph_context` (`:32`) | `_gen_homoglyph_context` `:300-328` | homoglyph substitution of ≤4 positions × `login/verify/secure` × prefix/suffix | ≤24 | weight 85 | Combination of two documented mechanisms, **not** a standalone published pattern (`core/permutations.py:29-31`); synthetic-only coverage measured (`CP9_1C_1`:124) | 0 | Competes with `homoglyph`/`brand_typo_keyword` | `homoglyph`, `brand_typo_keyword` |

**Measured technique effectiveness conclusion:** across CP9.2A/CP9.2B/CP9.2C, exactly **one** production technique (`tld_substitution`) has ever regenerated a labeled positive. The other 17 have **zero** measured real hits. In the independent cohort the only recovered positive came from the **experimental** `exp_adjacent_affix`, which is not production code (`CP9_2C` validation `:49`). The CP9.1C-1 "24 newly covered examples" for `homoglyph_context` are synthetic patterns, not detections (`:124`).

### 1.3 Offline volume, dedup and rank-distribution probe (synthetic brands, this audit)

Single-process probe (`C:\Users\hm\AppData\Local\Temp\opencode\die01\probe_permutations.py`), read-only imports:

| Brand | Raw valid emitted | Unique after dedup | Multi-technique keys | Runtime (single run, not benchmark-grade) | Techniques emitted |
|---|---:|---:|---:|---:|---:|
| `example.com` | 309 | 298 | 7 | 55 ms | 18/18 |
| `pashabank.az` | 346 | 333 | 8 | 73 ms | 18/18 |
| `kuronekoyamato.co.jp` | 442 | 419 | 13 | 115 ms | 18/18 |
| `bücher.de` | — | 272 | — | 59 ms | 18/18 |
| `xn--bcher-kva.de` (A-label input) | — | 234 | — | 65 ms | 14/18 |
| `a`×60 + `.com` | — | 387 uncapped | — | 945 ms | 9/18 |

- Dedup collisions are small but real: 2.3%–3.1% of unique keys. Collision pairs observed: `character_insertion ↔ character_repetition`, `suffix_addition ↔ brand_service`, `character_omission ↔ brand_abbreviation`.
- Global cap 2000 was never reached; per-technique caps were never reached for these brands. For near-63-byte labels, insertion/hyphenation output is largely invalidated by the 63-octet label rule, so volume collapses.
- Rank composition problem: with `example.com`, the top 10 ranked candidates were all homoglyph/IDN variants; this is discovery priority, not maliciousness, but it pushes token/affix techniques below the top ranks. The single real CP9.2A hit ranked 49th (0-based 48), so it would survive Top 50 but not Top 25.

---

## 2. Domain normalization audit (offline standards-based synthetic cases)

### 2.1 Observed behavior matrix

Probe: `C:\Users\hm\AppData\Local\Temp\opencode\die01\probe_normalize.py`; Python 3.14.7, `idna` 3.20. No network.

| Synthetic input | `normalize` | `to_ascii` | `is_valid_domain` | `registrable_domain` | Observation |
|---|---|---|---|---|---|
| `Example.COM` | `example.com` | `example.com` | True | `example.com` | Case folded as documented (`core/normalize.py:111-118`) |
| `example.com.` / `example.com...` | `example.com` | `example.com` | True | `example.com` | `rstrip(".")` removes **all** trailing dots; multiple root dots silently accepted (`:116`) |
| `  EXAMPLE.COM.  ` | `example.com` | `example.com` | True | `example.com` | Leading/trailing whitespace stripped |
| `bücher.de` (U-label) | `bücher.de` | `xn--bcher-kva.de` | True | `xn--bcher-kva.de` | UTS#46 encoding (`idna.encode(..., uts46=True, std3_rules=True)`, `:127-131`) |
| `xn--bcher-kva.de` (A-label) | unchanged | same | True | same | U/A-label round-trip works; skeleton equal for both |
| `faß.de` | `faß.de` | `xn--fa-hia.de` | True | `xn--fa-hia.de` | Non-transitional UTS#46 preserves ß; skeleton folds to `fass.de` via `casefold()` |
| `pаypal.com` (Cyrillic а) | unchanged | `xn--pypal-4ve.com` | True | `xn--pypal-4ve.com` | Mixed script accepted; `has_mixed_script` True; skeleton `paypal.com` |
| `pаypal-вank.com` (Latin+Cyrillic) | unchanged | `xn--pypal-ank-0yh1a.com` | True | same | **UTS#39 mixed-script restriction not enforced anywhere** |
| `ｅｘａｍｐｌｅ.com` (fullwidth) | unchanged | `example.com` | True | `example.com` | UTS#46 width mapping applied |
| `e\u0301xample.com` | `éxample.com` (NFC) | `xn--xample-9ua.com` | True | `xn--xample-9ua.com` | NFC + IDNA composition |
| `paysafe💰.com` | unchanged | **unchanged (non-ASCII)** | False | unchanged | `to_ascii` silently falls back to lowercased label on IDNA error (`:133-134`); strict validator rejects |
| `https://example.com/login?x=1` | unchanged | unchanged | False | **whole string** | `core.normalize` does not parse URLs; path/query/userinfo are not stripped |
| `user@example.com` | unchanged | unchanged | False | whole string | Same |
| `example..com` | unchanged | unchanged | False | **`example.com`** | `registrable_domain` silently drops empty labels (`:227`) while validator rejects |
| `-example.com`, `example-.com`, `exa_mple.com`, `example.123` | unchanged | unchanged | False | unchanged | Validator rejects hyphen edges, STD3 violations and numeric TLD (`:137-172`) |
| `shop.example.co.uk` | unchanged | unchanged | True | `example.co.uk` | Curated multi-label suffix handled (`:13-64`) |
| `shop.example.com.gt` / `shop.example.com.ph` | unchanged | unchanged | True | **`com.gt` / `com.ph`** | PSL "starter list" incomplete; registrable domain becomes the public suffix |
| `shop.example.az` / `.ru` | unchanged | unchanged | True | `example.az` / `example.ru` | Intentional contract: az/ru multi-label suffixes removed (`core/normalize.py:14-17`; `tests/test_normalization.py:71-93`) |

### 2.2 Specific findings

- **Case / trailing dot.** Case handling is consistent (`.lower()` plus NFC). Trailing-dot handling is lenient beyond DNS semantics (multiple dots accepted). URL-risk parsing strips exactly the root dot with `rstrip(".")` after `urlparse` (`core/url_risk.py:105`) — a different, slightly stricter path.
- **IDNA2008 / U-labels / A-labels.** `to_ascii_label` uses UTS#46 with STD3 rules (`core/normalize.py:121-134`) and `from_ascii_label` decodes with UTS#46 (`:175-190`). Round-trips verified for `bücher.de`, `пример.рф`, `faß.de`. However: (a) on IDNA error `to_ascii` returns a non-ASCII string instead of failing, so downstream consumers of `to_ascii` alone can hold invalid values; only `is_valid_domain` is strict; (b) UTS#46 transitional/non-transitional policy is implicit in the `idna` library default, not declared in code; (c) no registry-policy awareness, despite research recommendation to implement full U/A-label normalization and registry policy awareness (`docs/research/CP9_1_INTERNATIONAL_DOMAIN_ABUSE_PATTERN_RESEARCH.md:11,31`).
- **Unicode confusables / UTS#39.** `core/confusables.py:11-14` explicitly says the single-character map "is not a complete UTS #39 table". `ASCII_MULTI` (`:100-106`) is described as aggressive and can create false positives. The skeleton pipeline maps confusables, applies NFKC, folds accents, case-folds, then optionally multi-character folding (`:109-136`). `lexical_similarity` uses `aggressive=False` (`core/discovery/similarity.py:52-55`) but `compute_similarity_pct` and `_similarity_signals` call `skeleton()` with its default `aggressive=True` (`core/scoring.py:70-71,95-98`; `core/confusables.py:139`). There is no whole-label skeleton restriction, no Bidi/mixed-script rejection, and no UTS#39 RESERVED/RESTRICTED handling. Mixed-script homographs pass `is_valid_domain` and are generated with weight 90.
- **PSL handling.** Curated `MULTI_PART_SUFFIXES` at `core/normalize.py:13-64`; `load_psl()` can merge a local PSL-style file (`:262-283`) but no production caller was found. Private suffixes (`blogspot.com`, `github.io`, `pages.dev`, …) appear in the benchmark's quarantined conflict list (`tests/cp92a/data/baseline_results.json:12-58`), i.e. they are detected only as label conflicts, not as PSL rules. The missing `com.gt` rule produced benchmark rows whose "official domain" is `com.gt` (`baseline_results.json:1492-1539`), which then drives lexical `high_lexical_similarity` scoring against `com.bo`, `com.bz`, `com.cy`, etc. This is a real, committed artifact of PSL incompleteness, not a hypothetical.
- **Registrable domain vs FQDN.** `registrable_domain` always converts to ASCII first (`:225-237`), so `Candidate.registrable` is an A-label eTLD+1 while `Candidate.domain` may be a U-label (`core/permutations.py:111-114`). `brand_in_subdomain_only` (`:240-259`) compares labels after ASCII conversion. This asymmetry is intentional but must be handled at every comparison boundary.
- **URLs with paths/queries.** `core.normalize` treats a URL as a malformed domain string; `is_valid_domain` rejects it, but `to_ascii`/`registrable_domain` do not, returning the whole string. `core/url_risk.py:105-129` is the only path that properly parses a URL with `urlparse` and discards userinfo before navigation. Persistence/ownership/API boundaries rely on domain strings, not URLs; `domain_ownership/service.py::normalize_domain` (`:102-135`) is the strictest boundary (rejects IP, wildcard, localhost, reserved names, invalid IDNA).
- **Invalid input.** `generate()` returns `[]` for empty label or non-positive cap (`core/permutations.py:452-453`); all generated candidates are filtered by strict validation (`:459-462`). `verify_domain()` applies its own label grammar and raises `ValueError("Invalid domain")` (`core/discovery/verification.py:62-79`). There is no single shared "parse + validate + canonicalize" entry point.
- **Cross-layer consistency matrix:** generation uses `normalize`, `to_ascii`, `registrable_domain`, `is_valid_domain` (`core/permutations.py:8,111-121,459-462`); scoring uses `normalize`, `to_ascii`, `skeleton(aggressive=True)`, `has_mixed_script` (`core/scoring.py:10,61-123`); dedup/persistence identity uses `to_ascii().lower()` (`core/discovery/deduplication.py:15`; `core/intelligence/evidence.py:127`); providers/CT use `registrable_domain`, `from_ascii`, skeleton `aggressive=False` (`core/discovery/certificate_transparency.py:95-147`); ownership uses strict `normalize_domain` (`domain_ownership/service.py:102-135`); the scan allowlist uses bare `to_ascii(name)` with no validation (`app.py:612-613,639-641`); UI/findings receive `ascii_form`/`registrable` from the Candidate. The main divergences are: lenient `to_ascii` vs strict `is_valid_domain`, aggressive vs non-aggressive skeleton, incomplete PSL vs ownership's reserved-name list, and unvalidated allowlist vs validated ownership inventory.

---

## 3. Historical benchmark verification

### 3.1 Datasets, snapshots and label definitions

- **CP9.2A/B:** Zenodo 8041387 v1, DOI `10.5281/zenodo.8041387`, CC BY 4.0, cutoff `2023-07-02T00:00:00+00:00`. Three CSVs only: `brands.csv` SHA-256 `038b324c…fac61`, `phishing.csv` `3869a4e0…cd23dc`, `not-phishing.csv` `af07ef04…00e195b`, derived snapshot `255b3fbb…a0112bb` (`tests/cp92a/data/baseline_results.json:59-65,284-293`; `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:19,34-36`). Labels are publisher folder labels (`PHISHING`/`BENIGN`), never passed to production (`baseline_results.json:854`; CP9.2A report `:38-40`). Official domains come from `brands.csv::website` via `urlparse().hostname` and `registrable_domain` (`tests/cp92a/dataset.py:62-73`).
- **Strict eligible set rule, fixed before generation:** publisher PHISHING label + named brand + registrable domain (not a shared-hosting subdomain) + pre-registered Damerau–Levenshtein label similarity ≥ 0.70 — `tests/cp92a/candidate_eval.py:32-74`; `tests/cp92a/dataset.py:29-32`; CP9.2A report `:37,81-92`. Counts: 10,395 raw → 7,289 accepted (2,806 phishing, 4,483 benign); 1,185 shared-hosting subdomains, 80 without brand mapping, 1,497 branded non-lookalikes, 0 official-domain rows excluded; **44 lookalike-eligible** (`baseline_results.json:75-92`; CP9.2A report `:73-79`).
- **CP9.2C:** PhreshPhish v1.0.1, HF commit `eca603e0…39`, CC BY 4.0 for anti-phishing research, metadata-only acquisition, snapshot `54ab4d4b…929d50` (`docs/research/CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:10,20-26`; CP9.2C validation `:12-14`). 543 raw → 411 accepted → 410 after excluding `github.com` overlap; broader 410 across 17 unseen brands; strict 22 from one brand (`kleinanzeigen.de`) using the same 0.70 rule (`CP9_2C` validation `:18-23`).
- **Harnesses present:** `tests/cp92a/{dataset,schema,metrics,candidate_eval,evidence_eval,runner}.py`, `tests/cp92b/{benchmark,experimental_generator,ranking,failure_analysis,metrics}.py`, `tests/cp92c/{acquire,snapshot,benchmark,freeze,brand_reference,failure}.py`, `tests/cp92d/{benchmark,config,freeze,optimization,taxonomy,source_interface}.py`, `tests/cp92e/{source,brand,hybrid,models,benchmark,live_probe}.py`, `tests/cp92f/{capability,ownership,association,zonefile,cost,benchmark}.py`. No restricted data or harness output beyond aggregate JSON is present.

### 3.2 Verification of the two headline claims

1. **Strict Recall@250 ≈ 2.27% (1/44): SUPPORTED.** `tests/cp92a/data/baseline_results.json:812-824` records `eligible=44, hits=1, generated=1, recall=0.022727272727272728, recall_ci95=[0.004023148385637013, 0.11807979131537633]`. CP9.2A report `:88` states the same. CP9.2B report `:18` states the baseline was reproduced exactly (hashes, counts, 44/1, 2.27%, MRR 0.0204). CP9.2D report `:13` reproduces 2.27% again. The single hit is `kuronekoyamato.top` vs `kuronekoyamato.co.jp`, technique `tld_substitution`, 0-based rank 48 (`baseline_results.json:394-404`).
   - Caveat: the metric is `recall_at(ranks, k)` over generated rank indices (`tests/cp92a/metrics.py:70-86`), i.e. **generation coverage within top k**, not a detection decision. Final classified recall is 0% (`baseline_results.json:832-852`).
2. **Independent strict recall 0%: SUPPORTED for the production generator.** `tests/cp92c/data/benchmark_results.json` (`cohorts/strict_lookalikes/variants/A_production/summary`) records 0 hits / 22 eligible at every k (50/100/250/500/1000/2000); CP9.2C validation report `:41-43` prints "Strict Recall@250 0.00% (A Production)" and `:49` says production recovered none. The 4.55% figure is the **frozen experimental** generator (1/22), explicitly not production (`:41,49`).
   - Broader independent production recall is also 0/411 (`CP9_2C` validation `:35-39`).

### 3.3 Reproduction status

**DIE-02 reconciliation:** 411 accepted samples were reduced to **410** evaluation samples by excluding one benign domain (`github.com`) that overlapped the CP9.2A benign cohort; this is the rule behind the CP9.2C report/`cp92d` denominator. `tests/cp92c/data/benchmark_results.json` retains the pre-exclusion count 411 (`dataset.leakage.excluded_domains`, `snapshot.py:126-148`). Both denominators are zero-recall, so no published metric changes; DIE-GAP-118 is a reporting inconsistency, not a result error.

**Initial audit status (historical): BLOCKED.** Concretely:
- `glob **/*.csv` in the checkout returns only `findings.csv`, a synthetic demo export (`findings.csv:1-387`, all `acmecorp*` permutations) — not benchmark data.
- No `data/cp92a/raw/` or PhreshPhish snapshot directory; no `PROTEUS_CP92A_DATA_DIR` / `PROTEUS_CP92C_SNAPSHOT_DIR` environment variables set.
- `tests/cp92a/runner.py:35-90` reads raw CSVs and `dataset.py:48-59,118-212` computes/ verifies hashes; the real-data test is skipped when `phishing.csv` is absent (`tests/cp92a/test_cp92a_benchmark.py:184-187`). CP9.2A report `:135` states "12 passed, 1 skipped without it".
- Raw data is intentionally not committed (`docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:36`; CP9.2C validation `:100`). The acquirer script `tests/cp92c/acquire.py` requires network metadata access and is out of scope.
- Therefore no number in this document was recomputed from raw labels; all are read from committed aggregate reports/JSON and from offline synthetic probes only.

---

## 4. Funnel loss analysis

### 4.1 Attributed losses (evidence available)

| Stage | Evidence | Loss attribution |
|---|---|---|
| Input normalization | Synthetic probes §2; no benchmark instrumentation | Multiple trailing dots and URL-like strings are accepted by `to_ascii`/`registrable_domain` but rejected by `is_valid_domain`; no labeled case was lost this way in CP9.2A/B because all 44 scoped domains passed `is_valid_domain` (`CP9_2B` research `:18`) |
| Brand association / official mapping | `tests/cp92a/dataset.py:62-73`; CP9.2B research `:95,35` | 30 brand identifiers differ from their official registrable label; one (`square` → `squareup.com`) affects a scoped positive and caused `squarea.services` to be unrecoverable from the mapped official label (CP9.2B research category 6, `:35`) |
| Candidate not generated | `tests/cp92b/data/failure_analysis.json`; `CP9_2B` research `:22-35`; `baseline_results.json:836-842` | **43/44** scoped positives never generated. CP9.2A coarse categories: 25 lexical variants, 16 affix/combosquat, 2 TLD outside generator set. CP9.2B fine categories: 20 missing bounded lexical, 13 missing affix/combosquat, 9 missing TLD, 1 brand mapping, 0 defects, 0 cap/ranking losses. 0/43 were emitted by any generator; 12/43 would be produced if the same transformation were applied at the observed TLD (composition gap) |
| No independent discovery | `docs/research/CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:12-16,33-39`; `docs/validation/CP9_2F_DISCOVERY_DECISION_REPORT.md:41-43`; CP9.2E report `:32-41` | No licensed unknown-domain discovery source is integrated. CT exact-domain search cannot find misspellings; all hybrid scheduling variants left Recall@250 unchanged (2.27% / 0%). **All benchmark positives are known abuse domains fed in as ground truth, not independently discovered** |
| Dedup | `core/discovery/deduplication.py:7-52`; probe §1.3 | Merges 7–13 keys/brand in synthetic probes; CP9.2B traced 0/43 losses to dedup (`CP9_2B` research `:16`) |
| Ranking below budget | `core/permutations.py:472-476`; `baseline_results.json:394-404` | The only real hit ranked 49th; survives Top 50/250/2000 but would be lost at Top 25. CP9.2B traced 0/43 losses to ranking. In the independent cohort, the one experimental recovered positive ranked 75 (CP9.2C report `:49`); CP9.2D optimization moved it to rank 34 but reduced CP9.2A recall (`CP9_2D` report `:64`) |
| Verification request budget | `app.py:632-636,647-662`; `core/intelligence/orchestrator.py:87-95`; `core/verification.py:321-339` | In live mode only **8 of 2000** candidates receive verification; the other 1992 become `DISCOVERY_CANDIDATE`, with only the first 250 persisted (`app.py:626,652`). Benchmarks do **not** apply this budget, so reported recall@250 cannot be read as end-to-end production recall |
| Evidence unavailable | `baseline_results.json:833-843`; CP9.2A report `:94-114,124-131` | The dataset has no reputation feed observations and no inspected-page behaviour observations. All 44 positives stayed LOW; 0 escalations; 49/201 benign hard negatives abstained. This accounts for the 1 generated-but-not-escalated positive |
| Collection failure | `core/verification.py:179-201,233-241`; `budget_exhausted_assessment()` `:321-339` | Timeouts/outages are INCONCLUSIVE and ineligible; no benchmark counts were attributed to provider failure (offline replay only) |
| Classification | CP9.2A report `:120-122`; `baseline_results.json:836-842` | Stage attribution is mutually exclusive: 43 failed generation, 0 failed verification, 1 failed classification, 0 detected/escalated |
| Ownership suppression | `app.py:639-641`; `domain_ownership/service.py:102-135`; CP9.2F report `:24-35` | In the scan, allowlisted registrable domains are skipped. CP9.2F showed 6 lexical STRONG → 1 investigation-eligible after ownership gating (5 unjustified triggers removed). **No benchmark instrumentation counts ownership-suppressed positives** |
| Persistence | `app.py:652-661` (250-candidate cap); `core/intelligence/evidence.py:127` | No counters for persistence failures or dropped discovery candidates beyond the 250 cap |
| Output / UI | `core/triage.py:10-31`; `core/intel.py:27-46` (`synthetic: True`, "display only") | No measured output-stage loss. Synthetic brand-DNA fields are explicitly tagged; no evidence in the reports that synthetic cases were counted as real detections |

### 4.2 Instrumentation limit — explicitly stated

Per-candidate funnel counters (candidate → dedup → rank → ownership gate → verification selected → observation obtained → finding eligible → classified → persisted → shown) **do not exist**. CP9.2A/B provide a coarse three-stage attribution (generation/verification/classification) and CP9.2D explicitly marks source-assisted simulation "NOT MEASURABLE" (`:74`). Any finer attribution would be invented and is not provided here.

---

## 5. Candidate ranking behavior on available offline data

### 5.1 Committed cutoff table (aggregate JSON, not recomputed from raw labels)

Production generator, unless noted. "Coverage" = generated anywhere within the cap; "ranked recall@k" = generated at 0-based rank < k; "classified recall" = escalation to HIGH/CRITICAL.

| Cohort | n | Top 25 | Top 50 | Top 100 | Top 250 | Top 500 | Top 1000 | Uncapped / @2000 | MRR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CP9.2A strict, production generation | 44 | 0/44* | 1/44 | 1/44 | 1/44 | 1/44 | 1/44 | 1/44 | 0.0204 |
| CP9.2A strict, frozen experimental generation | 44 | unavailable | 2/44 | 3/44 | 10/44 | 14/44 | 14/44 | 14/44 | 0.0097 |
| CP9.2A strict, optimized (CP9.2D) | 44 | unavailable | 0/44 | 1/44 | 7/44 | 11/44 | 11/44 | 11/44 | 0.0048 |
| CP9.2C independent strict, production | 22 | unavailable | 0/22 | 0/22 | 0/22 | 0/22 | 0/22 | 0/22 | undefined |
| CP9.2C independent strict, experimental | 22 | unavailable | 0/22 | 1/22 | 1/22 | 1/22 | 1/22 | 1/22 | 0.0132 |
| CP9.2C broader, production | 411 (410 in CP9.2D/report) | unavailable | 0/411 | 0/411 | 0/411 | 0/411 | 0/411 | 0/411 | undefined |
| CP9.2C broader, experimental | 411 (410 in CP9.2D/report) | unavailable | 0/411 | 1/411 | 1/411 | 1/411 | 1/411 | 1/411 | 0.0132 |

\* Derived from the committed 0-based rank 48 of the only hit (`baseline_results.json:394-404`); Top 25 was not a committed metric in any report.

Sources: `tests/cp92a/data/baseline_results.json:799-824`; `tests/cp92b/data/benchmark_results.json` (`variants/*/summary`); `tests/cp92c/data/benchmark_results.json` (`cohorts/*/variants/*/summary`); `tests/cp92d/data/benchmark_results.json` (`cohorts/*/strategies/*/summary`); CP9.2B report `:57-77`; CP9.2C report `:35-51`; CP9.2D report `:46-64`.

**Candidate coverage ≠ ranked recall ≠ classified recall.** CP9.2A strict: candidate coverage 1/44 (2.27%), ranked recall@250 1/44 (2.27%, because the only hit ranks 49th), final classified recall 0/44 (0%). Independent strict: coverage 0/22, ranked recall 0/22, classified recall not measured (no reputation/behaviour evidence). Marked unavailable: Top 25 across all reports; per-brand rank distributions for production in the independent cohort; classified recall for CP9.2C.

### 5.2 Volume, runtime and enrichment burden (committed + offline probe)

| Measure | Production | Experimental / optimized |
|---|---|---|
| CP9.2A strict candidates (total over cohort) | 3,629 | 5,555 experimental (+53%); 4,907 optimized |
| CP9.2C broader candidates | 4,817 | 7,774 (+61.4%); 6,856 optimized |
| CP9.2C strict candidates | 401 | 480 (+19.7%); 426 optimized |
| Benign overlap, CP9.2A strict | 1 (`cp92b` JSON `:16`) / 2 (`cp92d` JSON `:570`) | 5 experimental, 0 optimized |
| Benign overlap, CP9.2C broader/strict | 0 | 0 |
| Generation median / P95 | 140.81/273.55 ms (CP9.2C), 181.63/352.73 ms (CP9.2B), 147.38/280.48 ms (CP9.2D) | 114.02/166.43 ms; 129.60/201.02 ms; 267.15/391.86 ms |
| Ranking overhead median / P95 | 141.27/212.90 ms (CP9.2C) | 211.25/349.29 ms (CP9.2B) |
| Peak traced memory | — | 2,027.5 KiB (CP9.2C), 1,793.7 KiB (CP9.2B), 2,298.7 KiB (CP9.2D) |
| Verification requests | 8 per brand (unchanged) | 8 per brand (unchanged) |

All timings are local offline measurements, explicitly "not production latency" in the reports. Offline probe runtimes in §1.3 are single-run and not comparable to benchmark medians.

Uncapped generation is safely feasible in this environment: 298–419 unique candidates for typical brands; 387 for a 60-byte label; global cap 2000 was never reached. The only uncapped figures in committed reports are totals over whole cohorts (3,629 / 5,555 / 4,817 / 7,774), not per-brand maxima.

Enrichment burden: the live scan verifies at most 8 candidates per brand and stores at most 250 discovery candidates (`app.py:626,632-636,647-662`); benign-overlap increases are investigation-workload measures, not measured maliciousness FPR (CP9.2B report `:79-81`; CP9.2C report `:57`).

---

## 6. Evaluation leakage audit

| Item | Finding | Evidence |
|---|---|---|
| Train/test overlap | No model training occurred (`baseline_results.json:8`: `trained_or_tuned_on_this_dataset: false`). But CP9.2A/B used the same 44 positives for diagnosis and prototyping; `CP9_2B` report `:101-103` calls them a "development/diagnostic cohort, not a fresh held-out set". | `CP9_2B` report `:101-103`; `baseline_results.json:8` |
| Duplicate domains | CP9.2A: 2,007 duplicates removed after registrable normalization; 45 label-conflicting registrable domains quarantined; 72 invalid domains rejected. CP9.2C: 132 duplicates removed; 1 `github.com` overlap excluded and counted. | `baseline_results.json:60,66-283`; CP9.2C report `:18-22`; `tests/cp92a/schema.py` |
| Campaign grouping | No campaign-level grouping in the benchmark. CP9.2B used a brand-level split by SHA-256(official domain) mod 4 (10 development / 2 evaluation brands) but reports that brand-specific templates can recur across partitions. CP9.2E/F campaign clustering is fixture-based and not part of benchmark scoring. | CP9.2B report `:77,101-103`; `core/intel.py:706-1038` |
| Brand reuse | 30 brand identifiers differ from their official registrable label; `square`→`squareup.com` affects one scoped positive. Official domains are static `brands.csv` values, not time-versioned. | `CP9_2B` research `:35,95`; `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:44` |
| Future observations | Schema rejects `observed_at` after the frozen cutoff and missing timestamps (`tests/cp92a/test_cp92a_benchmark.py:62-65,66-68`); cutoff `2023-07-02`. PhishVN v4 (2026 observations) and continuously updated feeds were rejected for this reason. | `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:24,32`; `tests/cp92a/schema.py` |
| Feed labels reused as evidence | Dataset PHISHING/BENIGN labels are **not** passed to production (`baseline_results.json:854`). However historical WHOIS/IP/TLS columns from the **same** labeled dataset are replayed as observations (CP9.2A report `:38`), so evidence and labels share a source even though the label itself is not an evidence field. CP9.2D `:74` refused to simulate source-assisted discovery because doing so would require label leakage. | CP9.2A report `:38-40`; `baseline_results.json:854`; CP9.2D report `:74` |
| Ground-truth seeding | The generator is seeded with `official_domain` taken from the labeled dataset's brand map; recall therefore measures regeneration of known labels, not independent discovery. Eligibility similarity ≥0.70 is a scope rule, never a label rule. | `tests/cp92a/candidate_eval.py:97-107`; `tests/cp92a/dataset.py:62-73`; `docs/research/CP9_2A_REAL_WORLD_DATASET_EVALUATION.md:30` |
| Synthetic counted as real detections | No report does this. Synthetic fixtures are confined to framework tests; CP9.2E's six live `example.*` CT observations were explicitly blocked from association-based investigation after ownership gating; `core/intel.py:43-46` tags generated brand DNA `synthetic: True` and "display only". Caveat: `findings.csv`/`findings.json` at repo root are synthetic `acmecorp*` demo exports and must never be used as labeled data. | CP9.2E report `:22,62-66`; CP9.2F report `:24-35`; `core/intel.py:43-46`; `findings.csv:1-387` |
| Independent-data protocol | CP9.2C eligibility rule and brand-reference map were authored **after** the dataset was discovered; strict cohort has one brand; no true held-out set exists. | `docs/research/CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:34-38`; CP9.2C report `:23` |

---

## 7. Gap register (DIE-GAP-100 onward)

Severity is relative to detection-baseline credibility, not a production vulnerability rating. Proposed improvements are recommendations only; none were implemented.

| ID | Title | Evidence | Impact | Severity | Proposed improvement | Validation method |
|---|---|---|---|---|---|---|
| DIE-GAP-100 | Benchmark reproduction blocked: raw datasets absent | `glob **/*.csv` → only `findings.csv`; env vars unset; `tests/cp92a/dataset.py:22-27,48-59`; `tests/cp92a/test_cp92a_benchmark.py:184-187` | Historical numbers cannot be independently recomputed; only report/JSON verification possible | **High** | Owner-supplied hash-matching local snapshot, kept outside the repo; document checksum gate | Run `python -m tests.cp92a.runner --data-dir …` and `tests/cp92c/benchmark`; assert snapshot hash and every published metric |
| DIE-GAP-101 | Generated domains presented as detection recall | `core/permutations.py:438-477`; `docs/research/CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:12-16`; CP9.2F report `:41-43` | 2.27% can be misread as discovery/detection performance; it is regeneration of known labels | **High** | Rename metric everywhere to "generation recall@k"; add a separate independently-observed discovery metric with provenance | Require an `EvidenceObservation`-backed source before counting a domain as discovered |
| DIE-GAP-102 | Small, historical, brand-poor benchmark used as effectiveness evidence | CP9.2A report `:73-79`; CP9.2C report `:20-23,78` | No universal effectiveness claim is defensible; wide CIs (0.40%–11.81%, 0%–14.87%) | **High** | Larger multi-brand, multi-year, licensed held-out dataset with pre-registered protocol | Pre-register scope before data access; report brand-clustered bootstrap CIs |
| DIE-GAP-103 | CP9.2A/B cohort used for diagnosis then reported as benchmark | CP9.2B report `:101-103`; experimental TLD/token lists include observed values | Development leakage inflates apparent improvement (22.73% experimental) | **High** | Re-run all generator experiments on a fresh unseen-brand dataset; keep the 44-case cohort only as a regression fixture | Freeze generator hash before dataset inspection; compare on held-out brands |
| DIE-GAP-104 | CP9.2C eligibility/brand map authored after dataset discovery; strict cohort one brand | `docs/research/CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:34-38`; CP9.2C report `:23` | Paired CI touches zero; no inferential weight for strict 4.55% | Medium-High | Freeze eligibility and brand reference before acquisition; require ≥3 independent brands per strict cohort | Re-acquire under frozen manifest; recompute brand-clustered CI |
| DIE-GAP-105 | Benign hard negatives selected by lexical similarity | `tests/cp92a/dataset.py:102-115`; CP9.2A report `:116-118` | FP measure is asymmetric; benign overlap is workload, not FPR | Medium | Add random and popularity-matched negatives; report true FPR with defined denominator | Confusion matrix over an independent benign label set |
| DIE-GAP-106 | Incomplete PSL / private-suffix handling | `core/normalize.py:13-64,262-283`; `tests/test_normalization.py:71-93`; `baseline_results.json:1492-1539`; probe `shop.example.com.gt → com.gt` | Wrong eTLD+1 corrupts brand association, ownership suppression and benchmark official domains | Medium-High | Adopt a full PSL (wildcards + private suffixes) behind a versioned loader; keep intentional az/ru contract explicit | PSL conformance vectors + benchmark re-run comparing brand-label extraction |
| DIE-GAP-107 | Lenient `to_ascii` vs strict `is_valid_domain`; no URL parsing in domain path | `core/normalize.py:121-134,137-172`; `core/discovery/deduplication.py:15`; `app.py:612-613`; probe URL path → whole-string registrable | Invalid strings can enter dedup/allowlist keys; identity inconsistencies across layers | Medium | Single canonical parse→validate→canonicalize entry point used by all layers; reject URL/userinfo at API boundary | Property-based tests over malformed Unicode/URL inputs; cross-layer key equality |
| DIE-GAP-108 | UTS#39 only partial; mixed-script IDNs generated and top-ranked | `core/confusables.py:11-14,100-106`; `core/permutations.py:54-63,255-264`; probe mixed-script valid/probe top-10; research `:31` | Homoglyph branches dominate ranking and carry weight 90 without script-policy screening | Medium | Use full UTS#39 skeleton + RESERVED/RESTRICTED and Bidi rules; separate generation permissiveness from detection policy | UTS#39 conformance vectors; rank-distribution regression |
| DIE-GAP-109 | Skeleton aggressiveness differs between ranking and scoring | `core/discovery/similarity.py:52-55`; `core/scoring.py:70-71,95-98`; `core/confusables.py:139` | A candidate can rank low but score high for the same label; inconsistent explanations | Medium | Explicit `aggressive=` at every call site with one documented policy | Parity test asserting identical skeleton for identical input across paths |
| DIE-GAP-110 | Multiple trailing root dots silently accepted | `core/normalize.py:116`; probe `example.com...` → valid | Non-DNS syntax enters the pipeline | Low | Strip at most one root dot; reject the rest | Syntax unit tests |
| DIE-GAP-111 | Benchmark budget (2000) and verification budget (8) not modeled end-to-end | `tests/cp92a/candidate_eval.py:18`; `core/discovery/pipeline.py:44`; `app.py:607-634`; `core/intelligence/orchestrator.py:87-95` | Reported recall@250 overstates what a live scan can emit; 1992/2000 candidates are unverified | Medium-High | Add budget-aware end-to-end metric (recall@8, eligible-finding recall) alongside generation recall | Replay with the real `VerificationScheduler(max_requests=8)` and report all stages |
| DIE-GAP-112 | Benign-overlap metric definition drift across harnesses | `tests/cp92b/data/benchmark_results.json:16` (1) vs `tests/cp92d/data/benchmark_results.json:570` (2); `tests/cp92b/benchmark.py:175-178` vs `tests/cp92d/benchmark.py:73,157` | Same cohort/generator yields different published burden numbers | Low-Medium | One shared benign-overlap implementation with explicit grouping rule | Cross-harness equality assertion on frozen cohort |
| DIE-GAP-113 | Documentation drift: CP9.1A report describes stale technique count and fixed defects | `docs/validation/CP9_1A_DETECTION_BASELINE_REPORT.md:57,111-112`; `core/permutations.py:11-33`; `core/discovery/deduplication.py:34-47`; `core/normalize.py:137-172` | Reviewers may rely on obsolete inventory/defect status | Low | Regenerate baseline report from current code with hash stamping | Doc-to-code inventory check in CI |
| DIE-GAP-114 | `bootstrap.py` embeds divergent older copies of normalization/confusables/permutations | `bootstrap.py:159-303,379+` (raw punycode, no IDNA/STD3 validation) | Running the bootstrap would overwrite production with weaker logic | Medium | Remove or quarantine the embedded file writers; add a guard against overwrite | Diff each embedded source hash against production; assert mismatch is detected |
| DIE-GAP-115 | No per-candidate funnel instrumentation beyond coarse 3-stage attribution | `app.py:639-662`; `core/verification.py:321-339`; CP9.2D report `:74` | Ownership suppression, persistence drops and output-stage loss cannot be attributed | Medium | Emit stage counters keyed by scan and candidate with sum-to-total invariant | Replay a scan and assert sum of stage exits equals candidates generated |
| DIE-GAP-116 | Synthetic demo outputs at repo root can be mistaken for labeled data | `findings.csv:1-387` (`acmecorp*`), `findings.json` | Risk of counting synthetic fixtures as real detections | Low | Move under `data/fixtures/` with explicit `synthetic: true` metadata | Check no report or benchmark imports these files |
| DIE-GAP-117 | Dedup keeps one canonical technique label although provenance merges several | `core/discovery/deduplication.py:30-47`; probe measured 7–13 multi-technique keys/brand | Technique attribution understates overlap; precision of "which technique worked" is reduced | Low | Report a list of contributing techniques alongside canonical | Multi-label attribution test for insertion/repetition, suffix/service, omission/abbreviation |
| DIE-GAP-118 | Independent broader cohort denominator differs between harnesses | `tests/cp92c/data/benchmark_results.json` `positive_samples=411` and eligible=411; CP9.2C report `:18-20` says 410 after excluding `github.com`; `tests/cp92d/data/benchmark_results.json` `cp92c_broader positive_samples=410` | Published recall denominators disagree by one sample; conclusions unaffected here (0 either way) but reproducibility is weakened | Low-Medium | Single cohort-definition module shared by all harnesses; record exclusion count in the results payload | Cross-harness assertion that cohort size and exclusion accounting match |

---

## 8. Bottom line

- The two cited historical numbers are **supported by the committed reports and machine-readable results**: strict generation Recall@250 = **1/44 = 2.27%** and independent strict production generation recall = **0/22 = 0%**. The 4.55% independent figure is experimental, not production.
- **Initial reproduction was BLOCKED** because the raw labeled datasets are not in the repository; **final DIE-01 reconciliation reproduced them offline** from hash-matching local snapshots outside the repo. No restricted data was downloaded.
- **Generated domains are not independently discovered**, and **a 44-case / 12-brand (or 22-case / 1-brand) benchmark is not universal effectiveness evidence**. The measured funnel loss is dominated by transformation-coverage gaps (43/44), with the remaining case failing for lack of reputation/behaviour evidence (1/44), under a live 8-request verification budget that the benchmark does not model.
