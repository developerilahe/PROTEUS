# DIE-03 — Canonical Entity Identity Specification

**Status:** target contract for DIE-03; documentation only. No production code, tests, CI or other docs were changed by this file. No Neon, network access or live scan was used.

**Evidence convention:** statements marked **CURRENT** were verified by reading the cited file/line at git HEAD `3ca4ecc4`; statements marked **TARGET** are contract requirements. When authoring began `core/identity.py` was absent; an additive implementation appeared **concurrently** during authoring. §12 records a verified snapshot of that implementation. Contract text remains the target of record; where the snapshot differs, reconcile explicitly at the final commit rather than silently treating either side as authoritative.

**Governing documents:** `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:15,51,57`; `DIE_01_CAPABILITY_MATRIX.md:104-137,180-191`; `DIE_02_BASELINE_RESULTS.md:31-48`; `DIE_02_BENCHMARK_IMPLEMENTATION_REPORT.md:5,50-56`. Gate G1 requires a stable identity/evidence contract with no cross-layer drift (roadmap `:15`); it is not a product-effectiveness claim.

---

## 1. Why a canonical identity layer is required

Current domain handling is split across three layers with different semantics:

| Layer | CURRENT behaviour | Evidence |
|---|---|---|
| `core/normalize.py` | NFC + trim + lower (`:111-118`); per-label UTS46 IDNA with `std3_rules=True` but **no explicit `transitional=False`** and a lossy fallback to the lower-cased label on IDNA error (`:121-134`); strict validation with 63-octet label / 253-octet domain checks (`:137-172`); ~50-entry hardcoded multi-label suffix list, `.az`/`.ru` multi-label rules explicitly removed (`:11-17`); `load_psl()` exists but is never called in production (`:262-283`). | read directly |
| `core/confusables.py` | heuristic single-character map declared **not a complete UTS #39 table** (`:11-13`), multi-character substitutions flagged "more aggressive" (`:97-106`), skeleton generation via NFKC/NFKD/casefold (`:109-172`). | read directly |
| `domain_ownership/service.py` | independent `normalize_domain()` with its own reason codes (`WILDCARD`, `IP_ADDRESS`, `PUBLIC_SUFFIX_ONLY`, `INVALID_DOMAIN`, `IDNA_INVALID`, `RESERVED_NAME`) and apex/subdomain scope (`:102-135`); `effective_status()` enforces expiry on reads (`:138-149`); cross-tenant conflict check via DB function (`:152-158`). | read directly |

Consequences recorded in DIE-01: partial PSL → wrong eTLD+1 for some ccTLDs/private suffixes (`DIE_01_CAPABILITY_MATRIX.md:109,191`); no full IDNA/U-label/A-label or registry-policy awareness (`:154`); generated-only candidates and confusable lookalikes can be mistaken for observed/authorized entities (`DIE_01_CORE_INTELLIGENCE_AUDIT.md:41`). **TARGET:** one typed identity model that all three layers consume, with normalization and suffix data versioned.

## 2. Entity types (TARGET)

All identity objects are immutable, ASCII-keyed, JSON-serializable, and carry `identity_version` (initially `die03-identity-v1`, from `data/identity/MANIFEST.json:2`).

| Type | Required fields | Canonical key | Notes |
|---|---|---|---|
| `DomainIdentity` | `kind ∈ {HOST, REGISTRABLE, SUFFIX}`, `a_label`, `u_label`, `suffix_kind`, `suffix_rule`, `suffix_section`, `data_version` | `kind + ":" + a_label` | `a_label` is validated IDNA ASCII; `u_label` is the NFC Unicode form. `registrable` is derived via the versioned PSL, never by "last two labels". |
| `URLIdentity` | `scheme`, `host: DomainIdentity \| IPIdentity`, `port`, `path`, `query` (normalized/ordered), `fragment` excluded | serialized tuple of normalized components | Used for inspection/URL-risk scope; **never** authorizes navigation by itself — `core/inspection/network.py:63-114,153-207` remains the SSRF guard. |
| `IPIdentity` | `address`, `version ∈ {4,6}`, `canonical` (compressed IPv6 / numeric IPv4), `public_unicast` | `canonical` | Must reuse the guard at `core/enrichment/infrastructure.py:13-25`; IPv4-mapped IPv6 keeps a distinct canonical form. Addresses are entity identities, not domain registrations. |
| `CertificateIdentity` | `issuer`, `san_names` (sorted), `not_before`, `not_after`, `logged_at`, `fingerprint?` | stable digest of observed fields | CT rows are **historical observations** (`core/intelligence/freshness.py:99`, `core/verification.py:230,274-276`), not proof of a live handshake. Live `tls_fingerprint` is absent (`DIE_01_CAPABILITY_MATRIX.md:113,169`). |
| `SuffixRule` | `rule`, `kind ∈ {ICANN, PRIVATE, WILDCARD, EXCEPTION, UNKNOWN}`, `section` | `rule` | See §4. `UNKNOWN` is a first-class outcome, never an implicit two-label guess. |

Two identities are equal **only** when their canonical keys and `data_version` match. Equality across versions requires an explicit migration decision (§10).

## 3. Domain normalization pipeline (TARGET)

1. **Reject, do not repair.** Strip whitespace and at most one trailing root dot; reject empty, wildcard `*`, IP literals, reserved/special-use names and non-string input. The reason-code style of `domain_ownership/service.py:104-135` is retained for compatibility.
2. **NFC** on the remaining Unicode string (successor of `core/normalize.py:111-118`). Preserve the NFC `u_label` alongside the ASCII form.
3. **UTS #46, non-transitional:** encode each label with `idna.encode(label, uts46=True, transitional=False, std3_rules=True)`, lower-case and validate the A-label; decode with `idna.decode(..., uts46=True)` for display. This makes the currently implicit default explicit and removes the lossy fallback of `core/normalize.py:126-134`. `data/identity/MANIFEST.json:3-7` pins `idna >= 3.7`; bidi/contextual validation is delegated to that library.
4. **DNS wire limits:** label ≤ 63 octets, whole name ≤ 253 octets, no leading/trailing hyphen, no numeric-only final label — matching the strict path already present at `core/normalize.py:137-172`.
5. **Suffix classification** (§4), then derive `registrable` = matched suffix + exactly one left-hand label; for `EXCEPTION`, the exception rule itself is the suffix (`!www.ck` ⇒ suffix `www.ck`, registrable `www.ck`).
6. **No confusable folding in the key** (§6). `core/permutations.py:437-477` and `core/discovery/deduplication.py:7-52` keep generating/dedup semantics; they consume identity, they do not define it.

`to_ascii`/`from_ascii`/`normalize`/`registrable_domain`/`is_valid_domain`/`load_psl` in `core/normalize.py` remain callable for legacy callers (§8). New code must call the typed identity API, not these helpers directly.

## 4. Public Suffix List snapshot policy

**CURRENT vendored artifacts** (read during authoring; untracked, so hashes must be re-verified at the final commit):

| Artifact | Version / date | SHA-256 (verified locally) | Source / licence |
|---|---|---|---|
| `data/identity/public_suffix_list.dat` | `2026-11-27_12-48-40_UTC`, commit `73edc270543c9a079e6a21f310adc5744ee7c20d` | `e2ec22b08f0ea2104c850e8d52be113ec3729621696356b7436e96ca67ec6837` | `publicsuffix.org/list/public_suffix_list.dat`, MPL 2.0 (`data/identity/MANIFEST.json:10-20`; file header lines 1-13) |
| `data/identity/confusables.txt` | UTS #39 / Unicode `18.0.0`, data date `2026-08-06` | `6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059CD57B2E2CE18F5B92` | `unicode.org/Public/security/latest/confusables.txt`, Unicode Terms of Use (`MANIFEST.json:22-33`; file header lines 1-8) |

**Parsing rules (TARGET):**

- Parse both `// ===BEGIN ICANN DOMAINS===` and `// ===BEGIN PRIVATE DOMAINS===` sections at runtime from the vendored file; no runtime network fetch, no DNS-based suffix inference.
- **ICANN:** normal rules define registrable boundaries. **PRIVATE:** parsed and recorded (`suffix_section=PRIVATE`) for display/dedup correctness, but a private suffix **never** expands an authorization boundary. `foo.github.io` is not "owned" by `foo` merely because `github.io` is a suffix.
- **WILDCARD** (`*.ck`): matches exactly one arbitrary left-hand label; the suffix rule keeps the wildcard form and `suffix_kind=WILDCARD`.
- **EXCEPTION** (`!www.ck`): takes precedence over any wildcard/longer match; negation is stripped from the stored rule; `suffix_kind=EXCEPTION`.
- Longest matching rule wins; the implicit default ICANN rule `*` makes an unlisted single-label suffix a suffix, never a registrable domain.
- **UNKNOWN:** if the vendored file is missing, unreadable, hash-mismatched or the match is ambiguous, suffix classification is `UNKNOWN` and registrable extraction fails closed. It must not silently fall back to the legacy ~50-entry list in `core/normalize.py:13-64`.
- The deliberate removal of `.az`/`.ru` multi-label rules (`core/normalize.py:14-17`) is **superseded** by the snapshot. DIE-01's `shop.az → shop.az` result (`DIE_01_CAPABILITY_MATRIX.md:21-24`) remains true under the snapshot because `.az` is an ICANN single-label suffix; this must be regression-tested.

**Update procedure:** download from the two declared source URLs outside the application; verify the header version/commit/Unicode version; record SHA-256 and retrieval date in `data/identity/MANIFEST.json`; review the diff for ICANN/PRIVATE/wildcard/exception changes; update `policy_version` only when semantics change; run identity/PSL and B3/B10 regression tests; commit data + manifest together. A data-only hash change without a semantic review is not an acceptable update.

## 5. IDNA, NFC and U-label/A-label contract

- `u_label` = NFC Unicode display form; `a_label` = lowercase validated Punycode/ASCII form. Both are stored; consumers must not recompute one from the other at read time.
- Non-transitional UTS46 is mandatory: transitional processing rewrites characters such as `ß`/`ẞ`, which would collapse distinct registrable names. The current helper's implicit default (`core/normalize.py:127-131`) must be made explicit.
- A-label validity is the strict rule of `core/normalize.py:137-172`; an IDNA failure yields a rejection reason, never a lower-cased raw label.
- UTS #39 confusables (§6) are a **separate** table from IDNA validation: a confusable skeleton is never an alias of an identity.

## 6. Confusables and the similarity-not-identity rule

The vendored `confusables.txt` (Unicode 18.0.0) replaces the heuristic map at `core/confusables.py:13-106`. Skeleton generation remains a derived, versioned function: map code points via the UTS #39 table, apply NFC/NFKC/casefold, retain aggressive multi-character folding only as an explicitly labelled mode (successor of `core/confusables.py:119-172`).

**Similarity-not-identity rule (hard invariant, cross-referenced by `DIE_03_UNIFIED_EVIDENCE_CONTRACT.md` INV-06):**

1. Two domains with the same skeleton but different A-labels are **different entities**. They may be candidates for a brand-association review, never merged into one identity or one dedup key.
2. Skeleton or permutation similarity (`core/discovery/similarity.py:60-82`) is a discovery-priority/heuristic signal and must be labelled as generated/heuristic (`core/permutations.py:437-477`, `DIE_01_CAPABILITY_MATRIX.md:104-108`); it can never create an OBSERVED entity or count as an independent observation.
3. Skeleton output carries `confusables_version`. Changing that version changes derived values only; it never rewrites stored identity keys.

## 7. URL, IP and certificate identities

- **URL:** canonical scheme/host/port plus evidence-preserving path/query/fragment. SSRF and scheme policy stay in `core/inspection/network.py:63-114,153-207` and `app.py:1221-1312` — identity parsing must not bypass them. Current inspection navigates `http://{domain}` only (`core/inspection/orchestrator.py:89-96`; `DIE_01_GAP_REGISTER.md:194`). As verified in §12, the implemented `URLIdentity.dedup_key` deliberately **preserves exact** path/query/fragment; redaction exists only in `display_url()`, and `security_policy_target()` is a separate egress-allowlist projection.
- **IP:** canonical address + version + public-unicast decision. IP identity is the entity for `IP_INFRASTRUCTURE` observations (`core/intelligence/adapters.py:192-206`); those observations are **currently collected but discarded by the live facts projection** (`core/resolver.py:243-368` vs `403-463`, snapshot; DIE-GAP-001). ASN/org/country/role values that are hash-synthesized by `core/resolver.py:465+` must remain labelled synthetic and must never be represented as IPIdentity attributes.
- **Certificate:** observed metadata only. `Certificate` currently has `names/issuer/not_before/not_after/logged_at` and no fingerprint (`core/enrichment/models.py:102-108`); live `DnsFacts.tls_fingerprint` is unset (`core/resolver.py:403-463`). `not_before` is metadata, never an observation timestamp (`core/resolver.py:419-430`). A shared certificate is a weak correlation pivot, not proof of common control (`core/intel.py:1031-1035`).

## 8. Compatibility with legacy `core/normalize.py`

1. Existing functions and signatures remain; no caller in `app.py`, `core/`, `evaluation/` or `domain_ownership/` is required to change in DIE-03. This preserves B1/B8 historical reproduction (`DIE_02_BASELINE_RESULTS.md:9-29`).
2. `load_psl()` (`:262-283`) and `MULTI_PART_SUFFIXES` (`:13-64`) stay as legacy compatibility data; they are not the DIE-03 authority. The target identity layer may delegate to `normalize()`/`is_valid_domain()` but must add versioned suffix classification and reject IDNA errors rather than fall back.
3. `domain_ownership.service.normalize_domain()` reason codes (`:102-135`) are preserved for API clients. It should migrate to the typed identity API **without** changing accepted/rejected sets or apex/subdomain scope.
4. Persisted findings created before CP9.1B/DIE-03 carry `LEGACY_UNKNOWN` / `LEGACY` values (`core/schemas.py:87-107`, `core/verification.py:48-64`); they are never rewritten into observed identities.
5. Generated candidates remain generated: `assess_verification()` currently returns `GENERATED_ONLY` with `eligible=False` for empty enrichment (`core/verification.py:204-242,268-270`; `DIE_01_CAPABILITY_MATRIX.md:22`), and the gate at `app.py:703` must keep that behaviour.

## 9. Authorization boundaries

- An identity is a naming fact, **not** an authorization. A canonical domain identity must not by itself allow a scan, inspection, takedown draft or cross-tenant read.
- Scan allowlisting is currently client-supplied only (`app.py:612,639-641`; DIE-GAP-005). Any future ownership-driven allowlist must come from `OrganizationDomain` rows scoped by the request's organization and RLS, with `effective_status()` (`domain_ownership/service.py:138-149`) and `conflict_exists()` (`:152-158`); never from a generated permutation, a PSL private-suffix guess, a confusable skeleton or another tenant's evidence.
- Ownership proof covers the exact name and descendants; delegated subdomains require separate proof (`docs/security/CP9_2G_DOMAIN_VERIFICATION_THREAT_MODEL.md:15`). Public suffixes, IPs, wildcards and reserved names remain rejected (`domain_ownership/service.py:104-135`).
- Verification is DNS control at observation time, not legal brand ownership (`docs/security/CP9_2H_DOMAIN_OWNERSHIP_SECURITY_CLOSURE.md:37`). Expired/revoked/conflicting evidence must abstain (`evaluation/runners/ownership.py:14-26`).
- AI output is not evidence (`app.py:1315-1399`; `docs/intelligence/PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:51`).

## 10. Versioning and change control

| Version field | Value at authoring | Scope of change |
|---|---|---|
| `identity_version` / `policy_version` | `die03-identity-v1` (`data/identity/MANIFEST.json:2`) | Entity fields, normalization steps, suffix algorithm |
| PSL version / commit / SHA-256 | as in §4 | Re-classification of suffixes; may change registrable keys |
| confusables Unicode version / SHA-256 | as in §4 | Changes derived skeletons only |
| `idna` minimum version | `3.7` (`MANIFEST.json:5`) | UTS46 behaviour; requires full IDNA regression |

A semantic change increments `identity_version` and requires: (a) a migration/dual-read plan for persisted keys, (b) re-run of B3/B10 plus IDNA and PSL unit regression, (c) an explicit statement that historical frozen artifacts were produced under the old version. Data-only refreshes keep the version but record new hashes. Because no temporal evidence store exists yet (`DIE_01_GAP_REGISTER.md` DIE-GAP-411; roadmap DIE-09 `:31`), identity-key changes must not silently rewrite historical observations.

## 11. Acceptance checks (DIE-03 / G1)

- UTS46 non-transitional: ASCII and Unicode forms are stable and invertible for the documented corpus; invalid IDNA is rejected, never lower-cased-and-accepted.
- PSL: ICANN/PRIVATE/WILDCARD/EXCEPTION/UNKNOWN cases each have a test; `shop.az → shop.az` and `!www.ck` behave as specified; private suffix does not grant authorization.
- Confusables: homoglyph pair produces the same skeleton but **different** identity keys; similarity never enters an observation fingerprint.
- No cross-layer drift: `core/normalize.py`, `domain_ownership.service.normalize_domain()` and the identity API agree on the accepted/rejected set; legacy persisted findings stay `LEGACY_UNKNOWN`.
- Offline only: all checks use frozen fixtures; no live DNS/RDAP/CT/browser call and no database connection is required for G1 evidence.

## 12. Concurrent implementation snapshot (verified, not frozen)

Read during authoring while another agent was still editing; re-verify at the final commit. `core/identity.py:1-32` declares an additive, offline module that deliberately does not import the legacy normalization/confusable modules.

| Contract area | Verified implementation |
|---|---|
| Entity types | `EntityType{DOMAIN, URL, IP, CERTIFICATE, SERVICE_RECORD}` (`identity.py:74-82`) — `SERVICE_RECORD` is an addition to §2; `_` labels are routed here, not silently accepted as hostnames (`:557-565`, `:665-741`). |
| Status / reasons | `ValidationStatus{VALID, REJECTED, UNKNOWN_SUFFIX}` (`:84-88`); structured `RejectionReason`/`RejectionCode` (`:90-113,142-149`). Invalid input yields a rejected identity object, not an exception. |
| PSL | `PslMatch{ICANN, PRIVATE, WILDCARD, EXCEPTION, UNKNOWN}` (`:115-121`); both sections parsed at `:203-239`; exception-wins and wildcard matching at `:250-298`; both ICANN and PRIVATE registrable values are computed and retained independently (`:618-652`). No rule match → `ValidationStatus.UNKNOWN_SUFFIX` with `registrable=None` (`:648-651`), which is stricter than silently guessing. |
| IDNA | `_idna_pair()` uses `idna.encode(..., uts46=True, std3_rules=True, transitional=False)` plus A-label round-trip validation (`:420-460`); guard requires `idna>=3.7` (`:49-54`); limits 63/253/127 labels (`:60-62`, `:596-616`). |
| Confusables | `confusable_skeleton()` uses the vendored table with bounded transitive closure (`:301-318,367-412`); docstring states it is observational only, never an identity/equality/ownership key (`:383-389`). |
| `DomainIdentity` | frozen slots dataclass (`:469-517`) with `identity_key = (entity_type, canonical_hostname, validation, policy_version)`; skeleton and scripts are attributes, not key inputs. |
| `IPIdentity` | `IpClassification` including `CGNAT`/`METADATA_ENDPOINT` (`:123-134,748-852`); prohibited addresses remain valid observations but `collection_target_allowed=False` (`:815,850`). |
| `URLIdentity` | `dedup_key` preserves exact path/query/fragment (`:895-902`); `display_url()` redacts sensitive parameters (`:860-868,904-918`); `security_policy_target()` is explicitly **not** an evidence identity (`:1069-1082`). |
| `CertificateIdentity` | explicit `observation_source` (`CT_LOG`/`LIVE_TLS_HANDSHAKE`/`UNKNOWN`) with cross-field validation that a CT record is not a handshake (`:136-140,1095-1153`). |

**Known divergence for final reconciliation:** §2/§3 describe a single `kind + a_label` key; the implementation uses per-type `identity_key` tuples that include validation state and `policy_version`, and rejects rather than repairs. Treat the implemented tuple as authoritative for any DIE-04 caller, and update this spec at the final commit if the implementation is still current. `tests/test_identity.py` was also present (untracked) at snapshot time.
