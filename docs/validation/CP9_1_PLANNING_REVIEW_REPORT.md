# CP9.1 Planning Review Report

**Initial SHA:** `b6d98e30fd84bf0abb5dfea09cc0581bd24cb161`
**Publication SHA:** `1f38c67d419b243e2f38ffc1c22b2097b86afea2` (four planning documents; pushed normally to `main`)
**Mode:** planning only — no application code, migration, database, provider account, deployment or security-control changes.

## Files inspected

`app.py` scan pipeline and status mapping; `core/permutations.py`, `core/confusables.py`, `core/normalize.py`; `core/resolver.py`, `core/enrichment/*`; `core/discovery/{certificate_transparency,registration,secure_http,history}.py`; `core/scoring.py`, `core/analysis/*`, `core/intel.py`; `core/inspection/*`; `core/exporters.py`; `core/ai_analyst.py`; `persistence/*`; `core/schemas.py`, `db/models.py`; frontend `ProteusWorkbench.tsx`, `DossierPane.tsx`, `presentation.ts`; CP9 audit/roadmap, earlier validation reports and tests.

## Research sources

12 traceable sources in `docs/research/CP9_1_INTERNATIONAL_DOMAIN_ABUSE_PATTERN_RESEARCH.md` (MITRE ATT&CK, ICANN, IETF RFC 9224, UK NCSC, US CISA, APWG, USENIX, M³AAWG). 17 provider entries in `docs/research/CP9_1_ENRICHMENT_PROVIDER_EVALUATION.md`, prioritizing official documentation and marking unclear licensing/pricing as unknown.

## Confirmed findings

- Generated permutations enter the main findings list via `app.py:500-527` and `core/scoring.py:183` whenever lexical/technique signals exist, even when no DNS/registration evidence exists (`UNRESOLVED` status).
- Offline fixture resolution supplies facts only for fixture keys; most generated candidates have no observed facts.
- RDAP and crt.sh modules exist but are not used by the primary scan pipeline.
- Reputation adapters (VirusTotal/URLhaus) are opt-in and key-dependent; cache and rate-limit handling exist.
- 17 permutation techniques are implemented; several high-noise token techniques need benchmark evidence before expansion.
- OpenPhish community terms, Google Safe Browsing public API and VirusTotal public API are not suitable for a commercial product without licensing changes.

## Unverified assumptions

Real-world precision/false-positive rates; provider coverage and commercial terms where not explicitly published; regional token relevance; cost per scan at production volume; analyst preference for unverified-candidate visibility; CT issuance as an early warning signal.

## Proposed architecture

Verification-first pipeline with independent registration/DNS/website/intelligence states; separate unverified candidate area; normalized `EvidenceObservation` records; provider orchestration with budgets, timeouts, backoff, caching and partial success; correlation that preserves source independence, freshness and contradictions; risk score separated from confidence and confirmed abuse; tenant-owned RLS tables; small frontend badges/filters/explanation changes.

## Prioritized implementation sequence

CP9.1A baseline regression fixtures → CP9.1B domain verification → CP9.1C approved multi-source enrichment → CP9.1D evidence correlation and risk calibration → CP9.1E analyst findings quality. Provider licensing and benchmark data require owner decisions before CP9.1C/D.

## Tests performed

Frontend `npm test`: 86 passed, 0 failed; `npm run lint`: exit 0. Focused backend deployment tests: 5 passed. No external scans, provider calls, database changes or destructive tests were performed.

## Owner decisions

Provider licensing (Web Risk, URLhaus commercial, Censys/Shodan plans); crt.sh usage policy; benchmark dataset source/license; unverified candidate UI default; which verification states appear in API/export contracts; whether to add tenant-owned tables now.

## Final readiness assessment

**PLAN COMPLETE WITH OPEN DECISIONS.** The architecture, root cause, research catalog, provider evaluation, benchmark strategy and staged roadmap are sufficiently specified to begin CP9.1A. CP9.1C/D cannot begin until owner decisions on provider licensing and benchmark data are resolved. Deployment remains paused and CP10–CP14 remain paused.

## GitHub CI

Verified for publication SHA `1f38c67d419b243e2f38ffc1c22b2097b86afea2` via the GitHub Checks API:

- Frontend Tests, Lint and Build — `success`, check run `139801491000` (https://github.com/developerilahe/PROTEUS/actions/runs/45788562770/job/139801491000)
- Backend Tests — `success`, check run `139801490469` (https://github.com/developerilahe/PROTEUS/actions/runs/45788562621/job/139801490469)

Both required checks passed. No deployment artifacts or infrastructure changes were produced.
