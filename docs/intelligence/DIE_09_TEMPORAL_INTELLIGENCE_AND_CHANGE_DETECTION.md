# DIE-09 — Temporal Intelligence and Change Detection

**Baseline:** `c24d68e8e87cc42ed8f6eff4ef75ffb440e3067f`.
**Status:** architecture/status record; no code, test, CI, acquisition, provider activation, human annotation, scoring change or gate pass is made by this document. **Date:** 2026-11-29. Final SHA/tests/CI are verified by the parent on the final integrated SHA (`docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §1`).

DIE-09 turns a stored observation history into an **explainable change summary**. It is an on-demand, deterministic comparison over caller-supplied/stored observations — it is **not** a detector, a scorer, a monitor, or a claim that a change implies malice.

## 1. Temporal semantics

| Concept | Rule |
|---|---|
| PROTEUS time | `investigation_timestamp`, `first_seen_at` and `last_seen_at` are **PROTEUS-side** times (when PROTEUS investigated/observed). They order the displayed timeline. |
| Source time | `source_reported_at` is source-reported and display-only; it never silently reorders PROTEUS observations. The frontend test asserts timeline ordering by investigation time even when source-reported times are later/earlier. |
| Availability | `AVAILABLE / UNAVAILABLE / EXPIRED / STALE / NOT COLLECTED` (and states such as `TIMEOUT`, `POLICY_DENIED`, `OUTAGE`) are preserved as first-class states. A failed or absent collection is **not** an observed empty set, a removal, or proof of safety. |
| Lineage | Every field-level result carries previous/current observation IDs, timestamps, sources, method, version and uncertainty; no comparison result contains a `score`, `risk`, `points` or `verdict` field (`tests/test_die09_change_detection.py::test_uncertainty_is_carried_and_there_is_no_verdict_or_score_field`). |
| Idempotency | Repeated comparisons of the same inputs are equal and do not mutate either input (`test_comparison_is_idempotent_and_does_not_mutate_inputs`). Unknown comparison kinds are rejected rather than guessed (`test_unknown_kind_is_rejected`). |

`NO_THREAT_VERDICT` is preserved verbatim from the provider contract and is **not** a benign verdict; the change engine neither produces nor weakens it.

## 2. Comparison model (controlled, deterministic)

`core/temporal/` compares observation mappings by declared semantic field specs, not raw JSON diffs. Declared kinds in the change-detection tests are **`dns`, `rdap`, `tls`, `visual`, `infrastructure`, `behavioral`**; each kind has explicit normalization (order-insensitive sets, case-insensitive hosts/ASN/country/network, SPF/DMARC token normalization, redaction-safe registrant handling, timestamp normalization) and an explicit reason string. Examples verified by controlled tests:

- DNS A/AAAA/MX/NS/TXT record order and case are `UNCHANGED`; an added address is `ADDED`; authoritative `NXDOMAIN`/`AUTHORITATIVE_ABSENT` is the only path to `REMOVED_AUTHORITATIVE`; timeout/unavailable/policy-denied/outage is `UNAVAILABLE` in both directions.
- RDAP redacted registrant values are `UNCHANGED`; a registrar change is `CHANGED` with method, version, sources and uncertainty carried; expiry/status/nameservers normalize, while `dnssec` change is reported with an explicit “no verdict” reason.
- TLS issuer/ SAN normalization and validity changes are reported as `UNCHANGED`/`CHANGED` with a renewal explanation, and the combined reason text contains no maliciousness/score wording. CT-log and live TLS sources are `INCOMPARABLE` (not interchangeable).
- Visual exact SHA-256 identity (case-insensitive digest form) is `UNCHANGED`, changed bytes `CHANGED`; a reference/algorithm/capture/preprocessing version mismatch is `INCOMPARABLE`; missing/expired/permission-denied artifacts yield `UNAVAILABLE`/`STALE`.
- Infrastructure normalizes ASN/country/network/IP order; conflicting provider values yield `CONFLICTED` with both providers named.
- Behavioral form categories and destinations are set-compared; redirect-count differences are `CHANGED` with a “static signals” explanation. No legitimacy or maliciousness inference is drawn.

## 3. The eight change outcomes

`ChangeOutcome` (exact enum values) and the frontend's non-speculative labels:

| Outcome | Analyst-facing meaning |
|---|---|
| `ADDED` | Added (observed) |
| `REMOVED_AUTHORITATIVE` | Removed — authoritative evidence only |
| `CHANGED` | Changed |
| `UNCHANGED` | Unchanged |
| `UNAVAILABLE` | Unavailable — not a clean result |
| `INCOMPARABLE` | Incomparable — no conclusion |
| `STALE` | Stale — not current |
| `CONFLICTED` | Conflicted — sources disagree |

Anything else is displayed as `Unclassified outcome (…)`, never mapped onto one of the eight by guesswork. `UNAVAILABLE` results are explicitly rendered as “no result collected, not a removal or safety finding”; visual differences are shown only when both captures are `AVAILABLE`; unavailable/expired references never become a removal or a threat probability (`frontend/tests/die09-history.test.mjs`).

## 4. Application and presentation integration

The implemented backend surface is a set of tenant-authenticated, bounded read routes in `persistence/routes.py` — `/api/durable/observations`, `/api/durable/observations/latest`, `/api/durable/investigations`, `/api/durable/investigations/compare`, `/api/durable/artifacts/{artifact_id}` and `/api/durable/references/{reference_id}/versions` — plus an additive `durable_evidence` status on scan and URL-inspection results from `prepare_durable_evidence()`. The finding DTO additionally declares a `historical_intelligence` field with four groups (**evidence timeline**, **change summary**, **visual history**, **reference management**) that the frontend consumes read-only. `app.py` now projects a bounded `HistoricalIntelligenceSchema` onto each finding (`status`, `reason`, one durable-observation timeline entry and `change_summary` from the durable comparison) alongside the additive `durable_evidence` status; this is a projection of the **current durable outcome**, not a full multi-investigation history view, and the `/api/durable/*` routes supply stored history on demand. Unavailable groups still render as explicit `NOT COLLECTED` / “backend supplied no …” states rather than invented history (bounded-projection and screenshot-wiring limits are reported separately in `DIE_09_IMPLEMENTATION_REPORT.md §5`). Absence is never an empty-but-clean result. The UI adds a read-only “History” tab and a domain panel section, both carrying the scope note that PROTEUS times are distinct from source-reported times, that unavailable/expired/stale/conflicted observations are not removals or proof of safety, that change labels are not attack claims, and that visual similarity is not a threat probability. Reference identifiers are opaque: path-like or URL-like values (including Windows paths) are withheld as `WITHHELD — opaque reference only`; no raw filesystem path, tenant identifier or storage URL is rendered.

**Provider-policy sink enforcement:** stored history is not an egress bypass. Provider-attributed observations remain subject to the existing typed downstream sinks (display, export, derived intelligence, reports, external AI); incomplete lineage or tenant mismatch is denied at the sink whether the value came from a live call or from a stored row. Reference approvals carry permission/licence/provenance metadata, and a denied or expired permission produces `UNAVAILABLE`/`STALE` rather than a cross-tenant fallback or silent reuse. No provider is activated and no live request is made by DIE-09.

## 5. Explicit non-claims

- No scoring weight, tier, confidence, budget or `NO_THREAT_VERDICT` semantics change.
- No “continuous monitoring”: DIE-09 is on-demand stored comparison; alerting/scheduling remains DIE-11/12.
- No empirical detection effectiveness: 0 independent threat labels; precision/recall remain `UNKNOWN`, never 0; controlled tests are synthetic/local, not field validation.
- No licenced discovery, acquisition, human annotation, deployment or gate pass (G3-B/C/G4 remain NOT PASSED; DIE-06 promotion DEFERRED).

## 6. DIE-10 handoff — inputs for future calibrated risk assessment

DIE-10 (unified risk/calibration) may consume the following DIE-09 observations **as candidate evidence only**, with their provenance, availability, uncertainty and comparison lineage intact. DIE-09 assigns **no new scoring weights** and makes no calibration claim:

| Observation family | What DIE-09 may hand forward | Constraint for DIE-10 |
|---|---|---|
| Historical / temporal | PROTEUS first-seen/last-seen and investigation timelines; added/changed authoritative-removal outcomes; staleness and conflict states. | Time provenance must remain split; `UNAVAILABLE`/`STALE`/`CONFLICTED` are not clean or benign observations. |
| DNS | Order/case-normalized A/AAAA/MX/NS/TXT sets; semantic SPF/DMARC normalization; authoritative-absence vs failed-lookup distinction. | Set changes are observations, not risk points; authoritative negatives only. |
| RDAP | Redaction-safe registrant handling; registrar/status/expiry/nameserver/dnssec changes with source and uncertainty. | Redaction is not a registrant change; no ownership inference from registration data. |
| TLS | Fingerprint/validity/issuer/SAN changes and renewal explanations; CT-vs-live source separation. | Renewal is not suspicion; CT and live observations are not interchangeable. |
| Infrastructure | Normalized ASN/org/country/network/IP sets; explicit `CONFLICTED` outcomes naming disagreeing providers. | Common infrastructure is not common control; conflicted values need adjudication before any use. |
| Visual (DIE-08 seam) | Exact SHA-256 identity, controlled perceptual comparisons, DOM-signature, favicon and form-destination changes with reference-version lineage. | Reference-version mismatch is `INCOMPARABLE`; similarity is not a threat probability; no scoring credit. |
| Behavioral | Form categories, external destinations and redirect-count observations from passive inspection. | Static signals only; no maliciousness inference, no field validation. |

Any future weighting or calibration belongs to DIE-10 and later gates; it is not created here.

## 7. Evidence inventory

`core/temporal/` (`change.py` plus kind-specific modules), `tests/test_die09_change_detection.py`, `core/artifacts/storage.py`, `migrations/versions/0013_durable_evidence.py`, `frontend/src/lib/presentation.ts`, `frontend/src/types/proteus-api.ts`, `frontend/src/components/DomainAiPanel.tsx`, `frontend/src/components/workbench/DossierPane.tsx`, `frontend/tests/die09-history.test.mjs`, `docs/validation/DIE_09_IMPLEMENTATION_REPORT.md §4`, `docs/architecture/DIE_09_DURABLE_EVIDENCE_ARCHITECTURE.md`, `docs/security/DIE_09_ARTIFACT_RETENTION_AND_TENANT_SECURITY.md`.
