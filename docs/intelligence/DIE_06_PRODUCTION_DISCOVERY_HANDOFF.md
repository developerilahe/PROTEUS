# DIE-06 — Production Discovery Handoff (RESEARCH HANDOFF — NOT A PROMOTION)

**Status:** research handoff documentation only. It transfers constraints and interfaces for future, owner-authorized work; it makes no code, test, CI, account, credential, purchase, download, live request, deployment or gate-pass change. **Date:** 2026-11-29. **Repository baseline at writing:** `379eaacffb62f15de4345247645a0d4f2abf1661`.

**Classification:** because G3-B, G3-C and G4 are all **NOT PASSED**, this is a **RESEARCH handoff**, not a production promotion. DIE-06 owns G4 (“equal-budget production improvement”, plus the preserved “lineage/idempotency verified” wording — stricter reading applies). DIE-05C does not pass G4 and does not authorize production discovery. Authoritative order: DIE-07C → DIE-05C → **DIE-06** → DIE-08 → DIE-09 → DIE-10 → DIE-11 → DIE-12 → DIE-13–16.

## 1. Handoff premise

`DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md` records **NO SELECTION** (0 of 15 qualified sources), a benchmark population **BLOCKED / NOT ESTABLISHED** with **0** independent labels of **20–30** required unseen brands, **0** instantiated partitions and **0** equal-budget labelled comparison arms, and **0** live requests. All empirical effectiveness metrics are `UNKNOWN`/`NOT MEASURED`/`BLOCKED` with the denominators given there. This handoff therefore defines *what must exist before production work can be proposed*, not a plan to activate anything now.

## 2. Selected / conditional sources

There is no `SELECTED FOR G3-C` source. Sources are carried forward only as **conditional research candidates**:

| Source | Carry-forward role | Governing decision |
|---|---|---|
| DNSniffer CT/subdomain observation | Conditional research-only discovery candidate; brand-conditioned `/subdomains/search` (`q ≥ 3`) and `/domains` under the frozen 24-brand research scope | OD-01 — written display/derived/retention rights unresolved |
| WhoisJSON Basic | Conditional WHOIS fallback / on-demand NSLOOKUP enrichment; not a discovery source | OD-02/03 — ToS acceptance, attribution, GDPR/ICANN, no OEM/resale |
| IPinfo Lite | Conditional infrastructure-label enrichment with CC BY-SA 4.0 attribution | OD-04/05 — SaaS display decision; no city/VPN/proxy claim |
| Native DNS / RDAP / TLS | Public-protocol enrichment of known names; cannot alone discover unknown names | Benchmark publication sign-off unresolved |
| Direct public CT logs (RFC 6962) / Chrome log list v3 | `CONDITIONALLY QUALIFIED` — broad log ingestion with local brand filter; no account/key | Storage, derived, customer display, publication rights UNRESOLVED; OD-D3 |
| SSLMate Issuance Firehose | `CONDITIONALLY QUALIFIED` — discovery-capable, subscription required | REQUIRES AGREEMENT; $1,000/month outside budget tiers; OD-D7 |
| ICANN CZDS gTLD zones | `CONDITIONALLY QUALIFIED` — broad zone ingestion; one download/TLD/24 h | No account; per-TLD agreements, derived/redistribution UNRESOLVED; OD-D2 |
| WhoisDS free domain-only NRD | `CONDITIONALLY QUALIFIED` — broad daily registration list; no account/key | Product-page commercial reuse conflicts with ToS "NO REDISTRIBUTION"; OD-D1 |
| Common Crawl CDXJ index | `CONDITIONALLY QUALIFIED` — internal research only | Commercial/AI use and third-party content rights UNRESOLVED |
| WhoisFreaks NRD sample / API | Deferred — credits 0, licensing insufficient | OD-06 / OD-D6 |
| VirusTotal / URLhaus | Retained research-only adapters; no commercial activation | OD-07 |
| ThreatFox / AbuseIPDB / OTX / SSLMate | Unresolved terms; no adapter activation | OD-07 |
| crt.sh / DomainTools NOD / OpenPhish / CIRCL pDNS | `BLOCKED` — licensing/access; not carried forward | OD-D5, OD-D7 |
| PhishTank / PhreshPhish | Evaluation labels only — **held out** from every discovery arm | OD-D4 |
| Google Web Risk | Excluded | — |

Source qualifications are from `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md` and `die05c_source_manifest.json` (15 sources, 17 dimensions, **NO SELECTION**). None of these sources is activated or authorized by this handoff.

## 3. Exact permitted use (do not exceed)

- **DNSniffer:** internal research / “legitimate business purposes” only; scraper/harvesting **PROHIBITED**; SaaS display, persistent storage, derived intelligence, redistribution and benchmark publication **UNRESOLVED** — none may be implemented. Raw bodies stay outside Git under restricted access; deletion status unverified; financial cost $0. No further DNSniffer request is authorized by this handoff.
- **WhoisJSON:** Basic `$0`, 1,000 requests/month shared, 20/min; commercial SaaS/internal/client-dashboard use with ToS and attribution "where feasible"; OEM/resale/raw export requires a written agreement; external AI and benchmark publication **UNRESOLVED**.
- **IPinfo Lite:** country/continent/ASN/`as_name`/`as_domain` only; CC BY-SA 4.0 attribution on every use; resale/OEM requires written consent; city/VPN/proxy fields do not exist in Lite.
- **Native protocols:** public-registry personal data still subject to GDPR/ICANN duties and the repo retention policy; benchmark publication needs owner/legal sign-off.
- Evidence: `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md §§2–4`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md §§1,3`.

## 4. Adapter interfaces (research contracts only)

- **Discovery candidate contract:** observation-level `DiscoveryCandidate` eligibility; typed outcomes `success / negative / unavailable / failed / not attempted / stale`; `NO_THREAT_VERDICT` means “no threat classification”, never benign and never a positive. Provenance fields required: `license_ref`, `snapshot_id`, `content_fingerprint`, `source_record_id`, `transformation_version`, entity/observation/collection time. Incomplete provenance is inadmissible, not silently upgraded (`DIE_03_UNIFIED_EVIDENCE_CONTRACT.md`, `DIE_05C_RESUMPTION_HANDOFF.md §1`).
- **Matcher:** M1–M4 matching with exhaustive `match_reference`, frozen hashed brand representations and a sound-superset prefilter; 400/400 `match`/`match_reference` equivalence at 2,000 records × 16 brands is a **synthetic** demonstration, not real effectiveness.
- **Provider adapters:** experimental `whoisfreaks`, `whoisjson`, `ipinfo` and `dnsniffer` adapters plus replay clients exist under `experiments/`; all are offline/owner-gated by default. Production-path WhoisJSON/IPinfo adapters carry policy enforcement (eleven downstream cells, `enforce_sink`/`require_sink`, `INCOMPLETE_LINEAGE`/`TENANT_MISMATCH` denials, nine-condition activation gate) — all default-off (`DIE_07A_PROVIDER_INTEGRATION_REPORT.md`, `DIE_07B_PROVIDER_SECURITY_VALIDATION.md`).
- **No adapter may be added or enabled** for ThreatFox/AbuseIPDB/OTX/SSLMate/Google Web Risk under this handoff.

## 5. Ingestion

Bounded NDJSON streaming with checkpoints, resume, cancellation and explicit `COMPLETE / INCOMPLETE / CANCELLED / FAILED` state; 1M-record streaming was `INCOMPLETE` at ~993 rec/s in the DIE-05B synthetic run. Raw provider bodies remain **outside Git** under restricted access with no reuse/redistribution; proposed retention is **7-day raw TTL / 12-month normalized**, not yet approved; deletion proof is **BLOCKED / unverified**. Cache/dedup must preserve original observation time and source, never relabel a cached record as freshly observed. No raw provider data may be committed.

## 6. Identity and provenance

Three layers must never be conflated (`DIE_05C_RESUMPTION_HANDOFF.md §4`):

1. **Canonical hostname** — A-label form, no root dot; the 1,248 observed entities are boundary-spanning observations, not registrable domains.
2. **ICANN registrable domain (eTLD+1)** — the unit for exact brand-domain matching under the ICANN PSL; a hostname must be reduced here before any exact-match or ownership claim.
3. **Private hosted-tenant identity** — hostname under a private PSL suffix where eTLD+1 identifies a hosted platform tenant; a token found only there is `hosted_subdomain_ambiguous` and scored **0.0**, never an exact registrable-domain or ownership match.

Provider observations carry `PROVIDER_REPORTED` provenance; external-AI forwarding of provider data is a separate `UNRESOLVED` activity. IPinfo CC BY-SA 4.0 attribution and WhoisJSON "where feasible" attribution must travel with any derived value.

## 7. Candidate union

- Prior set `P`: generation at a pinned SHA, pinned brand map and pinned budget (**2,000 generated / 8 verified / 250 retained**).
- Provider set `S`: only from an explicitly licensed, bounded pull (none exists for the target use).
- Union `P ∪ S` must preserve per-record source attribution, unique contribution `U = S − P` and overlap `O = S ∩ P`; no double counting across providers, and no relabelling of generated entities as discovered.
- Observed bounded numbers: `S` = **1,250** records → **1,248** unique valid canonical hostnames; `U` = **1,248 / 1,248** unique entities; `O` = **0 / 1,248**; 113 matcher-relevant candidates of 1,248 observed entities. These are **coverage only**, not labelled effectiveness.
- The 250-entity D1 pool is a **bounded retention/candidate cap** (`retention_cap=250`, 8 verification slots), not a loss of source records. Production caps remain **2,000 generated / 8 live requests / 250 retained candidates / 20 inspections / 20 observations**; any other budget is a named variant.

## 8. Matcher / scheduler recommendation (research, not implementation)

- Use the frozen hashed brand representations, sound-superset prefilter and M1–M4 matcher with exhaustive `match_reference`; keep matcher relevance distinct from ownership/threat relevance.
- **Do not treat D0/D1/D2 as equal-budget evidence.** D0 (`existing_lexical`, 6,990), D1 (`evidence_aware_relevance`, 250) and D2 (`combined_allocation`, 7,240) used **different schedulers**; **0 of 3** arms share a scheduler, so the comparison is strategy-level, not a clean source-only ablation.
- A future scheduler must run reference and optimized arms at the **same** production caps, with frozen inputs, offline replay from manifests with SHA-256, and separate discovery candidates from enrichment. Discovery never establishes maliciousness.
- Reuse cached evidence before lexical truncation; keep inspection placement relative to the eligibility gate; preserve stale/missing-value semantics (`PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §5`).

## 9. Equal-budget results

**No equal-budget labelled result exists.** Denominators: independent label set **0 / 20–30** brands; benchmark partitions instantiated **0**; leakage checks run **0 / 12** (`NOT_RUN — NO ELIGIBLE POPULATION`); equal-budget labelled arms **0 / 2**; live requests **0**; replica runs **0**. All label-dependent metrics (incremental precision, recall contribution, cost per labelled true positive, novel-brand count, false-positive burden) are `UNKNOWN` / `NOT MEASURED` with those denominators — never `0`. A frozen comparative harness is present (`experiments/discovery/die05c_config.py`, `die05c_scheduler.py`, `die05c_metrics.py`, `die05c_runner.py`): source-contribution arms D0/D1/D2 and scheduler arms D2–D5 run at identical effective budgets (2,000 generation / 250 retention / 8 verification / 20 inspection / 20 observation / 4 IP) over the **synthetic controlled** corpus with source-neutral M4 ranking; K=8 is production-relevant, larger K values are offline diagnostics only. It yields **coverage/volume/overlap/abstention metrics only**, no independent labels. Re-read result artifacts (all `result_kind: synthetic`, frozen config SHA `b64b247e6…`): D0 **2,001** distinct entities, D1 **1,557**, incremental D1-not-D0 **1,539**, overlap **18 / 3,540** (Jaccard 0.00508), D2-minus-D0 / D2-minus-D1 matched **1,032 / 802**, D0 displaced by D2 at K=8 **6 / 8 = 0.75**, per-brand example coverage **2 / 285** and abstention **63 / 285**; all label-dependent metrics `UNKNOWN` (`undefined_reason: independent_labels_blocked`); local timings only with `extrapolation: NOT_PERFORMED`; `die05c_source_selection.json` records `NO_SELECTION`, `empirical_status: BLOCKED`, G3-B/C/G4 `NOT_PASSED`. These are synthetic-controlled values, **not** production or labelled effectiveness. Controlled DIE-07C benchmark wall times (10 scenarios × 2 profiles, synthetic fixtures, fixed 1–4 ms latencies) are **not** production latency estimates and imply no detection improvement.

## 10. Storage and runtime

- No production discovery integration exists (`DIE-GAP-006/402`); production caps unchanged; single-worker deployment guard retained.
- Screenshots are process-local and not durable across restart/replica (`DIE-GAP-225`); durable evidence store/lineage (`DIE-GAP-411`) remains deferred to this checkpoint's own prerequisite work.
- `die07c_clean_performance.json` / `die07c_clean_validation.json` record clean post-fix controlled results; `die07c_budget_reconciliation.json` explains the benchmark-only ledger scope. Production latency, cache-hit rate and replica quota correctness remain **NOT MEASURED**.

## 11. Durable quota integration

- Migration `0012_provider_accounting` (four RLS/FORCE-RLS tables, three SECURITY DEFINER functions, NOLOGIN owner, app `EXECUTE` only) and `core/provider_accounting.py` are present; reservations are tenant-scoped and durable before transport, idempotent across retry, and fail closed on denied policy/unknown mode/missing store.
- **Verified on disposable PostgreSQL** (mode B, loopback, no Neon): downgrade to `0011_domain_ownership` then upgrade head; **9/9** accounting DB tests, **46** combined DB integration tests, **2/2** persistence tests, **1/1** orphan-browser test; clean post-fix benchmark **0 integrity errors**, **63 charged**, **27.399 s** wall over 32 processes; `tests/test_die07c_accounting_clean.py` **10 passed** (0 xfail). No live request; no deployment.
- A zero-debit duplicate reservation suppresses the second transport, so two adapter instances produce **one** transport and **one** charge.
- **Replica / multi-worker quota behaviour is NOT MEASURED — 0 replica runs.** No clean full post-fix CI pass is recorded; do not claim one.
- Any durable-quota change must remain default-disabled and owner-approved before use.

## 12. Ownership and tenant boundaries

- RLS/FORCE RLS with tenant key and `db_safety.py` boundary apply; cross-tenant denial exercised in a real-browser E2E run whose artifact is marked `PASSED` (15 checks). Qualification from `die05c_correction_record.json` (DIE05C-C6): that artifact's execution payload belongs to commit `9043f0b7…`, `379eaacf…` only refreshed `implementation_sha256` entries, an uncaught `loopGate` pageerror was recorded, and `PASSED` is **superseded for JS-error acceptance** by the DIE-07C fix; no committed browser E2E artifact records a full run at final integrated HEAD `379eaacf…`. Do not claim a clean full-run browser acceptance on the final SHA.
- HMAC domain ownership verification and tenant-scoped ownership snapshot retained; reserved sibling TLDs and verified-owned names are ineligible; **zero false suppression and zero auto-flagging** are hard invariants.
- `DIE-GAP-016/405`: owner-signed authoritative inventory and G2 safety sign-off remain **OPEN**. DNS control is not ownership.

## 13. Activation blockers

1. **G3-B** — licensed source and exact permission cell for the named activity, in writing (OD-01…OD-08, OD-D1…OD-D7, B-01…B-15 PENDING; 0 of 15 qualified sources resolved for the target use).
2. **G3-C** — benchmark population BLOCKED / NOT ESTABLISHED; independent label set (0 / 20–30), salt `die05c-v1` UNFROZEN, leakage checks NOT_RUN (0 / 12), frozen denominators and equal-budget labelled incremental coverage (0 / 2 arms).
3. **G4** — equal-budget production improvement and lineage/idempotency; owned by DIE-06, not passed here.
4. Owner acquisition decisions B-01…B-15 (exact URL variant, cost ceiling, window/volume, brand population, labelling party, inventory sign-off, negative sampling, freeze, retention 7-day raw / 12-month normalized, security boundary, two-stage Go/No-Go).
5. Raw-data deletion proof; replica/multi-worker behaviour; cost per accepted unique name; production integration — all `NOT MEASURED`/absent.
6. Live validation **BLOCKED — 0 requests**, pending one consolidated approval (exact population, provider, purpose, retention, display/export rights). No blocked provider is active.

## 14. Rollback and feature-disable

- All provider flags and policy cells are **default-disabled** and fail closed; the nine-condition activation gate plus `enforce_sink`/`require_sink` call sites provide immediate feature-disable without schema change.
- Rollback: disable provider flags and sinks, retain existing evidence and ledger records, do not auto-flag or suppress; no production schema destructive migration. Migration `0012` downgrade was tested only on disposable PostgreSQL, not in production.
- Historical DIE-07B prose preserved; where it conflicts, `DIE_07C_OPERATIONAL_CLOSURE_REPORT.md` and the JSON artifacts are authoritative.
- Nothing in this handoff authorizes the enabling action; a future production change must be separately owner-approved and re-validated on the final SHA.

## 15. Evidence inventory

`DIE_05C_COMPARATIVE_DISCOVERY_RESULTS.md`, `DIE_05C_RESUMPTION_HANDOFF.md`, `DIE_05C_PROVIDER_SELECTION_HANDOFF.md`, `DIE_05C_DISCOVERY_SOURCE_QUALIFICATION.md`, `DIE_05C_BENCHMARK_AND_LABEL_INTEGRITY.md`, `die05c_source_manifest.json`, `die05c_dataset_manifest.json`, `die05c_label_partitions.json`, `die05c_leakage_checks.json`, `die05c_frozen_config.json`, `die05c_candidate_funnel.json`, `die05c_per_brand_metrics.json`, `die05c_source_ablations.json`, `die05c_scheduler_ablations.json`, `die05c_performance.json`, `die05c_source_selection.json`, `die05c_correction_record.json`, `experiments/discovery/die05c_config.py`, `die05c_scheduler.py`, `die05c_metrics.py`, `die05c_runner.py`, `die05c_experiment.py`, `tests/evaluation/test_die05c.py`, `DIE_05BR_PROVIDER_COMMERCIAL_LICENSING_MATRIX.md`, `DIE_05BR_INCREMENTAL_INTELLIGENCE_RESULTS.md §6`, `DIE_05BR_REAL_PROVIDER_EVALUATION.md §5`, `DIE_07_ENRICHMENT_IMPLEMENTATION_HANDOFF.md §§1,3,6`, `DIE_07C_OPERATIONAL_CLOSURE_REPORT.md §§3,5,8`, `DIE_01_GAP_REGISTER.md`, `PROTEUS_INTELLIGENCE_EXCELLENCE_ROADMAP.md §§0,3`, `docs/intelligence/benchmarks/artifacts/die07c_clean_performance.json`, `die07c_clean_validation.json`, `die07c_budget_reconciliation.json`.
