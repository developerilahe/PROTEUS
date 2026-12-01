# CP9.1 Domain Intelligence Improvement Plan

**Status:** planning only. No code, migration, database, infrastructure or deployment changes are authorized by this document.

## 1. Executive summary

PROTEUS generates permutations and immediately turns lexical similarity into customer-visible findings. Offline mode gives most generated domains no real facts; online mode checks only a limited number of candidates. The result is an evidence-rich UI containing many hypotheses that are not verified domain entities. The fix is not more permutations: it is a verification-first pipeline that separates generated hypotheses from observed domains, enriches observed domains with independently attributed evidence, and correlates evidence without double-counting.

## 2. Existing pipeline (traced)

```text
POST /api/scan                         app.py:778
  -> create_scan (persistence)          persistence/service.py
  -> BackgroundTasks.run_scan_job       app.py:796
  -> normalize brand / permutations      core/normalize.py, core/permutations.py:381
  -> for each candidate:
       DynamicResolver.resolve          core/resolver.py:163
         offline: FixtureResolver only for known keys
         online: DNS/TLS/RDAP-ish enrichment (LIVE_CAP=8)
       analyze_candidate                core/scoring.py:183
         calculate_risk -> signals -> Finding (if any signals)
  -> inspect websites (opt-in)           core/inspection/orchestrator.py
  -> final assess_domain for inspected   core/analysis/__init__.py
  -> cluster / geo / impact              core/intel.py
  -> persist findings/summary/clusters   persistence/service.py
  -> status/results API                  app.py:808,826
  -> React workbench + dossier           ProteusWorkbench.tsx, DossierPane.tsx
```

Stage status: scan request, brand normalization, permutations, risk, clustering, persistence, API and frontend are **fully integrated**. DNS/TLS enrichment is **partial** (fixture default, live cap). RDAP (`core/discovery/registration.py`) and crt.sh (`core/discovery/certificate_transparency.py`) are **implemented but unused** in the API. Website inspection is **fully integrated but opt-in**. Threat reputation is **implemented but opt-in**. Automated cross-scan comparison and scheduled monitoring are **missing**.

## 3. Confirmed root cause of low-quality findings

`app.py:500` generates up to 2,000 candidates. `app.py:508-527` calls `analyze_candidate()` for every non-allowlisted candidate. `core/scoring.py:183` returns a `Finding` whenever risk has at least one signal; technique similarity signals are commonly present regardless of DNS facts. In offline scans, `FixtureResolver.lookup()` (`core/resolver.py:139`) returns facts only for fixture keys; most candidates get `facts=None`. `app.py:344-354` classifies them as `UNRESOLVED`, not as verified. The frontend still renders a risk tier and the takeaway "No active hosting is currently observed" (`presentation.ts:81`), so generated-only hypotheses appear in the main findings list with modeled risk. This is the precise point where unverified permutations become customer-visible findings.

## 4. Permutation technique inventory (17 implemented)

| Technique | Implementation | Safe illustrative example | False-positive risk | Attack relevance | Cost | Action |
|---|---|---|---|---|---|---|
| Character substitution | `_gen_substitution` | `examp1e.com` | Medium-high | Direct (MITRE/ICANN) | O(n·subs) | Keep, gate on existence |
| Character omission | `_gen_omission` | `example.com` -> `exmple.com` | Medium-high | Direct (USENIX) | O(n) | Keep, gate |
| Character insertion | `_gen_insertion` | `exampple.com` | Medium-high | Direct | O(n·10) | Keep, gate |
| Character repetition | `_gen_repetition` | `exampple.com` | Medium | Direct | O(n) | Keep, gate |
| Transposition | `_gen_transposition` | `exmaple.com` | Medium | Direct | O(n) | Keep, gate |
| Hyphenation | `_gen_hyphenation` | `ex-ample.com` | High | Direct (CISA/Mimecast) | O(n) | Keep, require evidence |
| Prefix addition | `_gen_prefix` | `secure-example.com` | High | Direct | O(tokens) | Limit tokens, gate |
| Suffix addition | `_gen_suffix` | `example-login.com` | High | Direct | O(tokens) | Limit tokens, gate |
| Combosquatting | `_gen_combosquat` | `example-support.com` | High | Direct | O(2·tokens) | Keep auth/payment, research others |
| TLD substitution | `_gen_tld_sub` | `example.co` | High | Direct | O(tlds) | Keep curated set, gate |
| Homoglyph | `_gen_homoglyph` | Cyrillic `а` for `a` | Medium | Direct (MITRE/ICANN) | O(n·subs) | Keep with U/A-label normalization |
| IDN/Punycode | `_gen_idn` | `xn--...` | Medium | Direct | O(2) | Keep, registry policy aware |
| Subdomain impersonation | `_gen_subdomain` | `example.login-parent.com` | Medium | Direct | O(parents) | Keep, higher weight |
| Abbreviation | `_gen_abbreviation` | `exmp.com` | High | Weak/inferred | O(tokens) | Research before expansion |
| Geography tokens | `_gen_geography` | `example-az.com` | High | Unverified regional specificity | O(geos) | Limit pending benchmark |
| Service tokens | `_gen_service` | `example-support.com` | High | Direct | O(services) | Keep with evidence gate |
| Typo + keyword | `_gen_typo_keyword` | `examp1e-verify.com` | High | Inferred from impersonation patterns | O(n·subs·keywords) | Limit/gate |

Generation is deterministic and capped at 2,000. More permutations are not recommended; precision and verification are.

**CP9.1C-1 implementation note (2026-11-26):** the engine now emits 18 techniques. One addition, `homoglyph_context`, composes two already-documented mechanisms (IDN homograph substitution and credential-lure branding) with a bounded 24-candidate cap; it is not a claim of an independently published pattern. Per-technique (250) and context (24) budgets were added, strict encoded-domain validity is enforced before dedup, deduplication now retains the highest-weight transformation as canonical, and similarity ranking is applied before the global cap. Localized/country-specific rules remain excluded because the research catalog provides no supporting evidence. See `docs/validation/CP9_1C_1_PERMUTATION_INTELLIGENCE_IMPLEMENTATION_REPORT.md`.

## 5. International threat-pattern research findings

See `docs/research/CP9_1_INTERNATIONAL_DOMAIN_ABUSE_PATTERN_RESEARCH.md`. Directly documented patterns: typosquatting, homoglyph/IDN, TLD substitution, subdomain/structural impersonation, and login/verification tokens. ICANN/IETF clarify U-label/A-label and registry variance. APWG confirms impersonation remains prevalent. USENIX research supports the key inference that lexical generation alone overproduces. No credible source supports country-specific rules; they are excluded.

## 6. Verification model (proposed states)

Domains are not assigned a single "malicious" flag. Four independent axes:

| Axis | States | Evidence requirement |
|---|---|---|
| Registration | `REGISTERED`, `NOT_REGISTERED`, `UNKNOWN` | Authoritative RDAP match / 404; timeout or missing bootstrap => UNKNOWN. NXDOMAIN is not non-registration |
| DNS | `RESOLVING`, `NON_RESOLVING`, `UNKNOWN` | A/AAAA/MX/NS answer vs authoritative NODATA/NXDOMAIN; timeout => UNKNOWN |
| Website | `ACTIVE`, `INACTIVE`, `NOT_CHECKED`, `UNKNOWN` | Successful safe fetch with content; HTTP failure alone is UNKNOWN; NOT_CHECKED means no attempt |
| Intelligence | `REPORTED_ABUSE`, `NO_KNOWN_REPORT`, `UNAVAILABLE`, `CONFLICTING` | Provider-specific verified observation; no match != safe; historical reports carry observation time |

Certificate issuance is a separate `CERT_OBSERVED` observation, not website activity or maliciousness.

Frontend must show these axes separately with explicit "unknown" and "not checked" labels.

## 7. Candidate filtering decision table

| Generation / evidence state | Main findings list? | Unverified area? | Label |
|---|---|---|---|
| Generated, no registration/DNS/cert/abuse evidence | No by default | Yes | "Generated hypothesis — not observed" |
| RDAP registered, DNS non-resolving, no abuse | Yes, low priority | No | "Registered, inactive" |
| DNS resolving, no suspicious page/abuse | Yes | No | "Observed infrastructure, no suspicious evidence" |
| Cert observed only | Yes, separate badge | No | "Certificate observed — activity unknown" |
| Abuse report from one provider | Yes | No | "Reported by <provider>" |
| Two independent providers same observation | Yes | No | "Corroborated" |
| Conflicting observations | Yes | No | "Conflicting evidence" |
| Provider outage / timeout | No positive finding | Yes | "Verification incomplete" |
| Historical evidence only | Yes, distinct | No | "Historical observation — current state unknown" |

Users can opt to show the unverified candidate area; it must never be mixed with observed findings or counted in risk summaries.

## 8. Multi-source enrichment architecture

```text
EnrichmentOrchestrator
  -> ProviderAdapter(protocol): normalize evidence -> EvidenceObservation
  -> budgets: per-scan provider call caps, timeout, backoff, cache
  -> partial success: each provider isolated
  -> evidence store: provider_id, evidence_type, indicator, value,
     source_ref, observed_at, retrieved_at, expires_at, status, reliability
```

No Redis/Kafka/Celery. Single-process budgets and process-local TTL cache remain; persistence stores normalized observations with tenant ownership. Provider adapters are configured via server-side env secrets and never exposed to the browser.

## 9. Evidence correlation rules

- Independent corroboration requires different source types (DNS vs CT vs abuse feed), not two feeds repeating one upstream report.
- Duplicate upstream reports are collapsed by source reference/fingerprint; count once.
- Contradictions are preserved, not averaged away.
- Temporal disagreement is resolved by recency only for current-state claims; older observations remain historical.
- Missing coverage reduces completeness, not risk.
- Provider agreement is supporting evidence, never proof of maliciousness.

Examples: (1) RDAP registered + DNS resolving + login form + Web Risk match = corroborated active impersonation candidate; (2) crt.sh certificate only = preparation hypothesis; (3) VirusTotal and URLhaus both reporting same URLhaus-sourced report = one evidence item; (4) DNS resolves but CT stale and abuse no-result = observed with no suspicious evidence.

## 10. Risk assessment redesign

Keep distinct fields: `verification_state`, `evidence_quality`, `risk_score`, `confidence`, `confirmed_abuse`. Generated-only candidates receive no customer-visible risk tier. Scores use weighted evidence categories with caps, not averages: similarity contributes lexical context; existence/activity contributes observation; abuse reports and suspicious page behavior contribute concern; corroboration multiplies confidence, not risk by itself. Absence of findings lowers confidence, not risk to "safe". Calibrate thresholds with benchmark labels, not arbitrary values. Preserve API compatibility by adding fields and keeping existing fields where feasible.

**CP9.1D implementation note (2026-11-26):** provisional policy weights were
implemented for deterministic evidence-aware scoring because no approved
labeled real-world dataset exists. They are explicitly NOT statistically
calibrated. Existing `score`/`tier` fields remain for compatibility; the new
additive `threat_assessment` carries separate threat risk, evidence confidence
and structured explanations. See
`docs/validation/CP9_1D_EVIDENCE_AWARE_SCORING_IMPLEMENTATION_REPORT.md`.

**CP9.1E implementation note (2026-11-26):** `threat_assessment` is the primary
analyst-facing classification for modern findings; legacy `score`/`tier` remain
as explicitly labelled compatibility values. `primary_threat_tier`,
`assessment_basis`, `evidence_tier_counts` and additive cluster fields implement
this policy across API, frontend and exports without a migration. See
`docs/validation/CP9_1E_END_TO_END_DETECTION_QUALITY_REPORT.md`.

**CP9.1F closure note (2026-11-26):** final consistency work added additive
modern geo fields, evidence-aware AI prompt semantics, persisted discovery-candidate
totals with an exactness flag, primary-tier use across remaining frontend/static
surfaces, and a single timestamp-based freshness policy. No new architecture was
introduced; see `docs/validation/CP9_1F_FINAL_DETECTION_CONSISTENCY_CLOSURE_REPORT.md`.

## 11. Database/API changes (paper only)

- New org-owned tables: `domain_verification`, `evidence_observations`, `enrichment_provider_state`, `domain_risk_assessments`, `verification_history`.
- RLS/FORCE RLS on all tenant-owned tables; runtime role gets SELECT/INSERT/UPDATE, no DELETE on observations; migration-owner only for DDL.
- Add verification/evidence fields to `ScanHistoryItem` / `FindingDto`; keep existing fields for compatibility.
- Add `GET /api/findings/{id}/evidence` and `GET /api/scan/{id}/candidates?unverified=true` (opt-in).
- No migration is created or executed in CP9.1.

**CP9.1B implementation note (2026-11-26):** the five tenant-owned tables above were
not created. Verification state is additive to `FindingSchema` and is stored inside
the existing `scan_findings.payload` JSONB column, so no Alembic revision is
required and historical scans remain readable with a `LEGACY_UNKNOWN` default.
`discovery_candidates` reuse `scan_findings` rows with a payload-level
discriminator (`status = DISCOVERY CANDIDATE`, no score/tier) and are partitioned
out on load. This deviates from the paper design's dedicated tables to satisfy
the CP9.1B constraint that database-backed migration validation is mandatory for
schema changes and shared Neon must not be modified. Dedicated tables remain the
recommended CP9.1C+ direction if query volume warrants them.

**CP9.1C-2 implementation note (2026-11-26):** normalized `EvidenceObservation`
records and correlation results are additive fields inside the existing
`FindingSchema` payload; dedicated evidence tables remain deferred. No new live
provider was enabled. Verification scheduling is a deterministic, budget-aware
layer over the existing resolver rather than a new background platform. See
`docs/validation/CP9_1C_2_MULTI_SOURCE_INTELLIGENCE_IMPLEMENTATION_REPORT.md`.

## 12. Frontend changes

Small, high-value changes: verification badges, "unverified candidates" separate filter, evidence source panel with provider/freshness/confidence, contradiction warning, risk explanation showing which evidence contributed, provider coverage indicator, no raw provider dumps. Preserve fixture/live/stale labels and CP6 URL state.

## 13. Performance and cost

Measured: current generator capped at 2,000 candidates; live resolver cap 8; cache TTL 300s found/60s empty. Assumptions (to validate): RDAP + DNS cheap, crt.sh slow/rate-limited, Web Risk free to 100k/month then paid, Shodan/Censys paid beyond free, screenshot storage grows. Budget: max 2 RDAP + 2 DNS + 1 CT + 1 reputation provider call per verified candidate; batch candidates; revalidate on expiry. Do not buy providers before owner approval.

## 14. Security and privacy

Preserve SSRF/DNS-rebinding protections, HTTPS-only provider calls, allowlisted provider hosts, response size caps, timeouts, no secrets in frontend/logs, browser sandbox, tenant RLS, rate limits. Malicious provider responses are untrusted data; sanitize before display. Data minimization: send only candidate domains, never customer prompts or credentials. No third-party scans triggered.

## 15. Detection-quality benchmark

Build a licensed dataset with: registered malicious lookalikes, registered benign lookalikes, legitimate brand domains, unregistered candidates, registered non-resolving, cert-only, conflicting evidence, IDN, regional tokens, provider outages, stale evidence, fixture-only. Report precision, false-positive rate, verification coverage, evidence completeness, latency, cost/scan; recall only with representative labeled sampling. No real-world accuracy claim from synthetic fixtures. Split train/validation by brand to avoid leakage.

## 16. Implementation checkpoints

| Checkpoint | Objective | Dependencies | Complexity | Acceptance |
|---|---|---|---|---|
| CP9.1A Baseline | Regression fixtures and pipeline instrumentation | none | S | Existing behavior captured; no shared DB writes |
| CP9.1B Domain Verification | Verification states and separate unverified candidates | A | M | Generated-only domains absent from main findings; states explainable |
| CP9.1C Multi-source Enrichment | Approved adapters with normalized evidence | B, owner provider approval | M-L | Partial success, budgets, no double counting |
| CP9.1D Correlation & Risk | Evidence-aware scoring and calibration | C, benchmark | L | Risk distinguishes observation from maliciousness |
| CP9.1E Analyst Findings Quality | Frontend badges/filters/explanations | B-D | M | Analysts can see source, freshness, confidence, conflicts |

Each checkpoint requires focused tests, security regression, no shared-Neon destructive tests, and owner approval before any migration or provider activation.

## 17. Open decisions

1. Which providers are licensed for commercial MVP (Web Risk, URLhaus commercial, Censys plan, Shodan)?
2. Is crt.sh acceptable as a polite community source under expected volume?
3. Benchmark data source and licensing.
4. Unverified candidates: default hidden or visible in separate area?
5. Which verification states are contract-visible in exports?
6. Whether to add new tenant-owned tables now or extend existing scan payload JSON first (recommend tables for queryability).

## 18. Plan conclusion

The plan is implementation-ready technically, but owner decisions on provider licensing, benchmark data and UI defaults remain. No implementation is authorized.
