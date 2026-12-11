# PIC-01 Improvement Backlog

Prioritized from measured PIC-01 findings only (`baseline-results.json`,
`pipeline-resource-profile.json`, `assessment-error-analysis.json`,
`evidence-completeness.json`, `dataset-suitability.json`). No expected
percentage improvements are claimed; benefits are stated as the measured
quantity that would change and how it will be re-measured on the development
partition (held-out used once, after freezing, for confirmation only).

| Rank | ID | Category | Title |
|---|---|---|---|
| 1 | PIC01-B01 | Resource efficiency | Verification budget starvation (budget-8) |
| 2 | PIC01-B02 | Assessment correctness | Existence evidence counted as risk points |
| 3 | PIC01-B05 | Evaluation infrastructure | No independent brand-mapped corpus exists |
| 4 | PIC01-B03 | Assessment correctness | Lexical baseline has no mitigating-evidence offset |
| 5 | PIC01-B04 | Evidence quality | Website/visual dimensions absent from evaluation |
| 6 | PIC01-B06 | Provider integration | Production providers default-off; live readiness stale |
| 7 | PIC01-B07 | Resource efficiency | Repeated assessment computation in scan path |
| 8 | PIC01-B08 | Historical intelligence | Historical dimension is certificate-only in corpus |
| 9 | PIC01-B09 | Visual intelligence | Inspection-driven score categories unexercised offline |
| 10 | PIC01-B10 | Evaluation infrastructure | Corpus template domains unreachable by generator |

---

## PIC01-B01 — Verification budget starvation under budget-8

- **Root cause (measured):** `VerificationScheduler` admits the first
  `VERIFICATION_REQUEST_CAP = 8` ranked candidates per brand
  (`core/intelligence/orchestrator.py:49-107`, `core/permutations.py:42`).
  PIC-01 measured 1,632 unique candidates across the 5 corpus brands
  (291–352/brand) but only 40 planned (8/brand); of 80 development records
  only **2 were evaluated, 76 deferred_budget, 2 not_generated**. Full-corpus
  historical budget-8: 2/120 evaluated, held-out 0/40 (DEMO-03C, preserved).
- **Affected:** `core/intelligence/orchestrator.py`, `core/discovery/similarity.py`
  (ranking), `app.py:1448-1452` (cap applied only when `online_enrich`).
- **Direction:** Owner decision required — that is why this is a backlog item,
  not a PIC-01 change (PIC-01 §6 forbids implementing collection scheduling).
  Candidate directions to experiment on development only: (a) staged batches
  persisted across scans so deferred candidates are eventually verified;
  (b) cheap existence pre-screen before full verification spend;
  (c) ranking objective measured against evaluation coverage, not similarity alone.
- **Expected benefit:** measured as development evaluated count and
  deferred rate at fixed cap; no percentage claimed in advance.
- **Dependencies:** B05 (independent corpus) for any effectiveness claim;
  owner decision on live-request budget.
- **Risks:** raising the cap multiplies live provider fan-out per scan
  (one scheduler request = one resolver call fanning out to DNS/RDAP/
  reputation/certificates); staged persistence adds state-lifecycle complexity.
- **Acceptance:** on development partition, evaluated count at the chosen cap
  is reported with the same corrected metrics; totals reconcile; held-out run
  once after freeze; unlimited behaviour unchanged.
- **Effort:** L. **Checkpoint:** PIC-02 (owner decision gate first).

## PIC01-B02 — Existence observations contribute positive risk points

- **Root cause (measured):** `a_record` (+5) and `mx_present` (+4) signals
  (`core/scoring.py:_infra_signals`, consumed by
  `core/analysis/risk.py:calculate_risk`) are scored as risk although they
  only establish existence. In 10 of 11 elevated-priority development
  negatives, infra points (9–11) are the marginal contributor over the
  HIGH threshold (55): e.g. scores 58–62 with breakdown
  technique 32–37 + similarity 12 + infra 9–11
  (`assessment-error-analysis.json`).
- **Affected:** `core/scoring.py`, `core/analysis/risk.py`.
- **Direction:** separate existence/eligibility contribution from risk
  contribution (existence already gates emission via
  `core/verification.py:should_emit_finding`); experiment on development
  partition only, per-signal ablation first (report, don't retune weights
  to fixture labels).
- **Expected benefit:** elevated-negative count on development partition,
  reported with breakdown; tier semantics change is a product decision.
- **Dependencies:** B03 (same scoring surface); B05 for external validity.
- **Risks:** positives lose the same points — positive-tier distribution
  must be reported alongside, from the same run.
- **Acceptance:** ablation table (per-signal removal) on development;
  no invariant broken (missing evidence still neither guilt nor safety).
- **Effort:** M. **Checkpoint:** PIC-02 experiment, PIC-03 decision.

## PIC01-B03 — No mitigating credit for established legitimate evidence

- **Root cause (measured):** all 11 elevated development negatives carry
  established evidence (age ≈2500d and/or SPF+DMARC in fixture facts) that
  contributes **0 offsetting points**; scoring is additive-positive only
  (`calculate_risk` sums capped positive categories). One of 11 elevates on
  lexical+technique+lure alone (53) + infra; the rest need B02's infra points.
  All 11 simultaneously carry confidence 15/LOW
  (`calculate_confidence` gives fixtures no corroboration), so tier and
  confidence tell opposite stories with no reconciling surface in the
  offline path.
- **Affected:** `core/analysis/risk.py`, `core/analysis/confidence.py`,
  `app.py:1663-1696` (presentation of both).
- **Direction:** design experiment: mitigating-evidence category (age,
  SPF/DMARC presence as *observed* facts, not absence-of-risk) with explicit
  caps, evaluated by ablation on development; keep similarity-alone-does-not-
  establish-maliciousness invariant.
- **Expected benefit:** measured elevated-negative rate on development,
  with positive-tier impact reported from the same run.
- **Dependencies:** B02; owner acceptance of tier-semantics change.
- **Risks:** fitting fixture labels — explicitly forbidden by PIC-01 §7;
  mitigation must be justified by evidence semantics, not label fitting.
- **Acceptance:** pre-registered rule + ablation on development; held-out
  untouched until freeze; invariants list re-verified.
- **Effort:** M. **Checkpoint:** PIC-03.

## PIC01-B04 — Website-behaviour and visual dimensions entirely absent offline

- **Root cause (measured):** 78/78 evaluated development records have
  `website_behavior = not_collected` and `visual = not_collected`
  (`evidence-completeness.json`); the corpus supplies no inspection input
  and `analyze_candidate` never receives one. Production inspection exists
  (`app.py:1517-1537`, orchestrator-capped) but is exercised only on live
  findings, so branding/form/redirect score categories
  (`risk.py:extract_*_signals`) have zero offline coverage.
- **Affected:** `evaluation/demo03a_corpus.py` (fixture), `core/scoring.py:201`
  (no inspection parameter forwarded), `core/inspection/*`.
- **Direction:** corpus-v2 fixtures carrying recorded inspection payloads
  (title/branding/forms/redirects) for a subset of records; measure category
  contributions offline through `assess_domain`.
- **Expected benefit:** dimension coverage counts move from 0/78; category
  ablation becomes measurable.
- **Dependencies:** B05 corpus work; fixture-inspection loader already exists
  in production path (`load_inspection_fixture`, `app.py:1520`).
- **Risks:** archived/live website content must not be executed (PIC-01 §9
  constraint carries forward); use synthetic recorded payloads only.
- **Acceptance:** recorded-payload fixtures replay offline deterministically;
  no network in evaluation (socket-block test pattern already in repo).
- **Effort:** M. **Checkpoint:** PIC-03.

## PIC01-B05 — No independent brand-mapped evaluation corpus

- **Root cause (measured):** see `dataset-suitability.json` —
  LegitPhish V2 (101,219 rows) and PhiUSIIL V2 (235,795 rows) are URL-feature
  datasets with no brand identity; PhreshPhish shard (1,000 records) has
  453 phish-with-target and **0 benign-with-target**, so FPR/precision are
  not evaluable; every infrastructure dimension is UNAVAILABLE by adapter
  design. Historical effectiveness is therefore NOT EVALUABLE, unchanged
  since DEMO-03A.
- **Affected:** `datasets/`, `evaluation/phreshphish_adapter.py`,
  `evaluation/datasets.py`.
- **Direction:** acquire/build a corpus meeting the minimum requirements in
  `dataset-suitability.json` (brand-mapped both classes, recorded evidence
  bundle, independent labels, local license manifest, family partition,
  leakage audit). $0 constraint: public CC-licensed sources only.
- **Expected benefit:** enables precision/FPR/recall with denominators —
  currently impossible outside synthetic fixtures.
- **Dependencies:** none for acquisition design; B01/B02/B03 decisions
  should not be tuned until it exists.
- **Risks:** label leakage (target field must stay out of assessment inputs —
  adapter already separates the three representations); licensing.
- **Acceptance:** manifest validates with existing loader; adapter tests;
  both classes brand-mapped; evidence-completeness non-trivial.
- **Effort:** L. **Checkpoint:** PIC-02 (design) / PIC-04 (acquisition).

## PIC01-B06 — Provider integration: default-off and stale live evidence

- **Root cause (measured/documented):** DEMO-03C §2 matrix — WhoisJSON and
  IPinfo are production adapters but default-off; WhoisFreaks/DNSniffer are
  offline-contract only (blocked sinks / unresolved customer rights);
  AbuseIPDB/Pulsedive/OTX have HCD operations only; URLhaus blocked by
  licensing (`URLHAUS_AUTH_KEY` blank). Live validation evidence is
  PDEI-01 (2026-12-09, historical); PIC-01 made no external requests and
  credential presence/mocked suites were not treated as live validation.
- **Affected:** `core/providers/*`, `core/resolver.py` (policy-gated
  enricher injection), `.env` keys (names only).
- **Direction:** owner-gated activation decision for WhoisJSON/IPinfo
  (attribution/GDPR/quota prerequisites already listed in DEMO-03C §5);
  fresh bounded live probe only under explicit owner authorization.
- **Expected benefit:** registration/IP-ASN dimensions become live-available
  instead of fixture/native-only; measured as dimension coverage on a
  development run with providers on (offline fixtures cannot show this).
- **Dependencies:** owner decision; budget (B01) interacts — provider
  fan-out per verified candidate.
- **Risks:** quota cost (must stay $0 until owner approves spend); licence
  attribution duties.
- **Acceptance:** contract suites green (DEMO-03C recorded 303 passed in the
  combined provider batch); activation behind existing env gates; no
  behaviour change when off.
- **Effort:** S (decision) / M (activation+.attribution). **Checkpoint:** PIC-04.

## PIC01-B07 — Repeated assessment computation in the production scan path

- **Root cause (measured):** per planned domain `app.py` calls
  `analyze_candidate` (1485), `assess_verification` twice (1488, 1555) and
  `assess_domain`→`calculate_risk` again (1560), with a
  `calculate_confidence` fallback (1679). PIC-01's offline diagnostic
  mirrors the redundancy explicitly: 78 calls each of analyze/assess/
  breakdown/confidence for 78 records. Offline CPU is small
  (scoring ≈41 ms, verification ≈3 ms over 78 records), so this is a
  correctness-clarity issue more than a performance one: the initial
  finding tier can be silently replaced by the final assessment tier
  (`app.py:1653-1657`).
- **Affected:** `app.py:1485-1614, 1638-1657`.
- **Direction:** when no inspection ran, reuse the initial assessment
  instead of recomputing; keep a single authoritative assessment object
  per domain. Characterisation tests first (existing suites pin
  score/tier parity between paths).
- **Expected benefit:** fewer divergent score surfaces; quantified by
  call counts, not wall-clock claims.
- **Dependencies:** none.
- **Risks:** changing which tier is displayed — must be covered by
  existing parity tests (`STAGE_4` H-004: identical inputs ⇒ identical score).
- **Acceptance:** existing scoring/assessment suites green; PIC-01
  diagnostic totals unchanged (it measures production interfaces, not app wiring).
- **Effort:** S–M. **Checkpoint:** PIC-03.

## PIC01-B08 — Historical-intelligence dimension is certificate-only

- **Root cause (measured):** 66/78 evaluated dev records:
  `historical = available_historical_certificate_only`; 3 stale (stale-dns
  scenario), 6 unavailable, 3 not_collected. No corpus scenario exercises
  durable temporal comparison (`core/temporal/*`, DIE-09) or change
  detection on replayed observations; stale handling is tested only via
  the fixture `stale` flag and one LIVE-PUBLIC-source stale DNS record.
- **Affected:** `core/temporal/*`, `evaluation/demo03a_corpus.py`,
  `app.py:1798-1886` (durable write path, failure-isolated).
- **Direction:** temporal replay fixtures (two observation epochs per
  domain) in a corpus v2; measure stale/conflicting classification.
- **Expected benefit:** historical dimension coverage with real
  before/after pairs instead of certificate presence.
- **Dependencies:** B04/B05 corpus work.
- **Risks:** time-dependent tests (confidence staleness uses wall clock,
  `confidence.py:_is_stale`) — fixtures must pin observation times.
- **Acceptance:** replay deterministic offline; stale evidence never
  counted as fresh corroboration (existing invariant tests).
- **Effort:** M. **Checkpoint:** PIC-04.

## PIC01-B09 — Inspection-driven score categories unexercised offline

- **Root cause (measured):** `calculate_risk` branding/credential-form/
  redirect categories contributed **0 points across all 78 evaluated dev
  records** (breakdown in `assessment-error-analysis.json` and profile
  rows); `analyze_candidate` forwards no inspection
  (`core/scoring.py:201`), so the offline harness cannot reach them.
  Threat-intel category likewise 0 on all except fixture conflict/stale
  scenarios (correctly suppressed: `risk.py:366-373`).
- **Affected:** `core/analysis/risk.py:422-563`, `core/scoring.py`.
- **Direction:** recorded inspection payloads (B04) routed through
  `assess_domain` in evaluation; per-category ablation.
- **Expected benefit:** the three categories become measurable; currently
  any weight change there is untestable offline.
- **Dependencies:** B04.
- **Risks:** DNA hash-generated fields must stay excluded from signals
  (already the documented rule, `risk.py:429-431`).
- **Acceptance:** category contributions non-zero on fixture records
  designed for them; zero on records without inspection (parity test).
- **Effort:** S (once B04 exists). **Checkpoint:** PIC-03.

## PIC01-B10 — Corpus template domains unreachable by the generator

- **Root cause (measured):** 2/80 dev records `not_generated`
  (`p0ashabank.az`, `u0mibank.net` — DEMO-03A baseline rows): the corpus
  charsub template substitutes `o→0`, falling back to inserting `0` after
  the first character when the label has no `o`
  (`demo03a_corpus.py:160-163`), while production substitutions map
  `a→4` etc. (`core/permutations.py:49-52`) and never generate those
  strings. This is a corpus-construction mismatch, not evidence of a
  production generation defect.
- **Affected:** `evaluation/demo03a_corpus.py:_templates`.
- **Direction:** corpus v2 templates derived from the production
  substitution map (or mark unreachable templates explicitly so coverage
  denominators exclude them by design).
- **Expected benefit:** generation-coverage denominator becomes meaningful;
  currently 78/80 evaluated conflates template error with generator coverage.
- **Dependencies:** none; do **not** edit the frozen corpus — v2 only.
- **Risks:** any corpus change invalidates comparability with DEMO-03
  baselines; keep v1 frozen and report v2 separately.
- **Acceptance:** v2 manifest + checksum; v1 untouched (PIC-01 verified
  `bf79bd94…` matches manifest).
- **Effort:** S. **Checkpoint:** PIC-03 (with B04 corpus v2).
