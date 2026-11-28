# DIE-05 — Discovery Experiment Handoff (from DIE-04)

**Status:** documentation only; no code, CI, provider account, purchase, Neon, network or live scan. DIE-05 is **E only** under Gate G3 (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:17,28`). Line numbers are working-tree reads at verification time; DIE-04 wiring is marked **PENDING integration** where unverified.

## 1. Corrected pipeline interfaces

DIE-05 adapters must attach to the verified production sequence in `app.py:533-944`: claim with job org RLS context (`:535-544`) → generate cap 2,000 (`:607-611`) → client allowlist (`:612-613`) → scheduler cap 8 with 250-candidate retention (`:626,632-636`) → `resolver.resolve` (`:666-668`) → `analyze_candidate` (`:672-674`) → `assess_verification` (`:675-677`) → observation projection/correlation (`:682-694`) → `should_emit_finding` (`:703`) → inspection (`:745-756`) → final reassessment (`:758-811`) → persist (`:937-944`). Intended DIE-04 changes still **PENDING**: ownership snapshot before the allowlist skip, inspection before eligibility, and IP-infrastructure promotion into `DnsFacts`. Do not assume they are live; re-read `app.py` at implementation time.

**Discovery injection point:** a DIE-05 source adds *candidate entities*, not findings. Preserve `DiscoveryCandidateSchema` provenance fields (`technique`, `rule`, `importance`, `weight`, `provenance_dict`; `app.py:653-661,713-724`) and mark external origin distinctly from `gen:` prefixes used by B7's independence check (`evaluation/runners/ownership.py:30,58-59`). Never bypass the allowlist/ownership gate or the emission gate. **Concurrent snapshot:** helper-level DIE-04 work appeared in `core/enrichment/infrastructure.py:262-330`, `core/inspection/orchestrator.py:271`, `core/intelligence/adapters.py:192-199` and `domain_ownership/integration.py`; `app.py` was still unwired. Re-read `app.py` before integrating DIE-05.

## 2. Identity and evidence utilities to reuse (no new I/O)

- Identity: `core/identity.py` — `DomainIdentity :492`, `URLIdentity :894`, `IPIdentity :776`, `CertificateIdentity :1118`, `parse_domain_identity :541`, `registrable_domain_identity :677`, `parse_ip_identity :807`, `parse_url_identity :951`, `confusable_skeleton :405`, `security_policy_target :1091`; versioned keys, strict IDNA/PSL, reject-not-repair. Skeleton is observational, never an alias or ownership proof (`DIE_03_CANONICAL_ENTITY_IDENTITY.md:74,88,102`).
- Evidence: `core/intelligence/evidence.py` — `make_observation`, `compute_fingerprint`, `correlate()`, `CollectionStatus :51`, `CollectionOutcome :76`, `ObservationPolarity :88`, `ObservationFreshness :97`, `Provenance :107`, `EntityScope :120`, `NegativeKind :131`, `FailureReason :140`, `EvidenceType :29` (includes `IP_INFRASTRUCTURE :39`, `WEBSITE_INSPECTION :38`, `OWNERSHIP_VERIFICATION :40`). Freshness: `core/intelligence/freshness.py` (`freshness_for_evidence`) — never recompute from `collected_at`.
- Observation adapters: `core/intelligence/adapters.py:135-294` (`IP_INFRASTRUCTURE :192-206`, `WEBSITE_INSPECTION :256-273`); serialized through `core/schemas.py:129-175` with optional DIE-03/04 fields (uncommitted at verification) and a 20-observation/domain cap (`app.py:690-693`). `cached_from` is still absent — lineage target only (`DIE_03_UNIFIED_EVIDENCE_CONTRACT.md:56,102`).
- Ownership helper: `domain_ownership/integration.py` (`load_ownership_context :181-317`, `ownership_adjustment :319-362`, `EvidenceState :49`); **not wired into `app.py`** at verification.

## 3. Ownership safety gates

Gate G2 requires an owner-signed inventory and safety review before promotion (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md:16,28`). Rules for DIE-05: verified-owned/authorized → `PROTECTED`; unknown/expired/revoked/conflicted → `ABSTAIN`; independent compromise → `ESCALATE` and must never be suppressed (`evaluation/runners/ownership.py:17-33,45-59,65,82-83,165-168`). Ownership is not a benignness verdict; DNS control is not ownership (`CP9_2H_DOMAIN_OWNERSHIP_SECURITY_CLOSURE.md:37`). SSLMate CT enrichment stays behind the ownership-safety layer (`CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:35`).

## 4. Scheduler limits and observation adapters

Preserve 2,000 candidates / 8 live requests / 250 retained discovery candidates / 20 inspections / 20 observations (`app.py:626,632-636,690-693`; `core/inspection/orchestrator.py:34`; `core/resolver.py:183-184`), plus 12 s whole-scan / 3 s per-domain / 2 s per-provider budgets (`core/resolver.py:34-35,236-239`) and 15/10/10 s browser timeouts (`core/inspection/models.py:61-67`). DIE-05 spikes must use `offline_boundary()` / `assert_no_live_collection()` (`evaluation/offline.py:18-48`) unless the owner explicitly authorizes a bounded provider evaluation. No new adapter may emit a positive finding from a failure, cache hit, no-match or staleness (B4 invariants; `DIE_04_IMPLEMENTATION_HANDOFF.md:131`).

## 5. Independent discovery definition and benchmark support

**Definition:** a domain enters the funnel *without being generated first* by the permutation generator. Measure unique contribution and overlap with generation at equal budget; a CT re-observation of a known domain is **enrichment**, not discovery (`CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:12,35`; roadmap `:37`). Generation Recall@250 is 2.27% historical / 0% independent strict (`DIE_02_BASELINE_RESULTS.md:13,19`); those are regeneration numbers, not discovery coverage.

Benchmark state: B2 **BLOCKED**, B5 **BLOCKED**, B7 **FAIL 0.667 (4/6)** pending owner numbers, B8 `production_equivalent=False` with seven documented differences (`DIE_02_BASELINE_RESULTS.md:37-46`; `evaluation/runners/pipeline.py:23-39,151-155`). Uncommitted DIE-04 CLI work adds versioned `run_v2` dispatch and DIE-04 provenance markers (`evaluation/cli.py` diff; `evaluation/contracts.py` diff) — re-verify before scripting commands.

## 6. Required datasets, licensing blockers, owner approvals

- **Datasets:** PhreshPhish v1.0.1 (CC BY 4.0, research use) is approved for exploratory evaluation only; it is a partial test-split subset with one strict brand and publisher labels, not independently audited legal ownership (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:10,20,30,38,50`). OpenPhish terms prohibit commercial product use (`CP9_2C_INDEPENDENT_DATASET_RESEARCH.md:14`). A new independently labelled dataset with unseen brands is required before any incremental-coverage claim (`CP9_2F_DISCOVERY_PROVIDER_SELECTION.md:49`). Frozen manifests must be verified; raw feed data must never be committed (`DIE_02_BASELINE_RESULTS.md:7`; roadmap `:17`).
- **Licensing blockers:** SSLMate CT Search exact-domain query is approved for the current evaluation but cannot discover unknown domains (`CP9_2F:12`); crt.sh brand wildcard has no published licence/terms → PoC only (`:15,37`); SSLMate Firehose ~USD 1,000/month and SecurityTrails DSL USD 500/month need accounts/terms (`:13,17,39`); ICANN CZDS needs per-TLD approval and retention terms (`:16,47`); Farsight DNSDB ToS bars product/ML use absent agreement (`:18`); WhoisXMLAPI needs an MSA and prohibits AI/ML without consent (`:19-20`); CIRCL partner-only (`:21`). All discovery-capable sources remain untested (`:30,53`).
- **Owner approvals:** (1) approve any account/trial/purchase; (2) verify crt.sh commercial/redistribution rights; (3) approve per-TLD CZDS agreements and retention policy; (4) supply/approve the authoritative owned/authorized inventory; (5) approve an independent unseen-brand dataset (`CP9_2F:43-49`). No account or purchase is authorized by these docs.

## 7. Incremental coverage criteria

Run the spike offline first; a domain counts only if it is not generated by the frozen generator and passes the same ownership/evidence gates. Report, with explicit denominators: unique discovered names, overlap with generation, recall delta at equal request budget, candidate-volume delta, freshness and provider failure/staleness rates, and cost per unique name. Use the CP9.2C cost gate as precedent (candidate-volume +61.4% on the broader cohort failed; no promotion authorized; `CP9_2C_INDEPENDENT_COVERAGE_VALIDATION_REPORT.md:70,104`). Keep raw feed data out of the repo, throttle all requests, and leave discovery disabled by default (`DIE_05` boundary: E only, no production detection change).


## DIE-04 completion note

The corrected pipeline, canonical identity utilities, evidence contracts and ownership gate are now production-wired. DIE-05 must treat generation as one input, define independent discovery as entry without generation/supply, measure equal-budget incremental coverage, and obtain owner authorization for any provider account or licensed dataset. No provider was activated in DIE-04.
