# Stage 4 Final Targeted Remediation Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Scope:** ACC-4-001 (deterministic cluster summaries), ACC-4-002 (freshness/provenance gating), ACC-4-003 (fixture/live core provenance)
**Mode:** targeted remediation. No commit, push, amend, or stage. No prior report modified.
**Status:** remediation complete; **Stage 4 remains NOT READY pending independent acceptance review**.

---

## 1. Repository preflight

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | 16 modified tracked files + 12 untracked (10 Stage 4 reports including this one, 2 Stage 4 test files); no unrelated changes |
| Code changed after the acceptance-corrections report | Yes — this task: `core/intel.py`, `core/schemas.py`, `static/app.js`, plus the Stage 4 tests |
| Original audit | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Prior remediation report | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` (unchanged) |
| Final remediation report | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` (unchanged) |
| Final independent review | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` (unchanged) |
| Targeted remediation report | `683E6E08198F84A3A126081606C8BC296B625F8EA5C7699F355F2BAFD06119FD` (unchanged) |
| Targeted final independent review | `AC83E8BCFB706350CB35154AF9A1FB6357D94417FBB0C27C66DFBEFE59985210` (unchanged) |
| Acceptance corrections report | `620C48434C4E579A314EC8E4693A77886BA30D4AF0133EDA6BB9AAE719A6BBB0` (unchanged) |
| Acceptance corrections final review | `D6A4BE5A3B362AB8A36DB903F7F30B591C6F99338336F756206EF8B40F08A10E` (unchanged) |
| Stage 3 closure / follow-up | present, untouched |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

---

## 2. ACC-4-001 — deterministic cluster summaries

### Root cause

- `indicator_best` kept the first edge encountered for each indicator type. For multi-core clusters with two TLS values and two IPs, the selected `value` depended on finding order.
- The headline `ip` fallback used `sample["a"][0]` where `sample = members[0]` in component order, so it also depended on order.
- The aggregate `evidence` values therefore changed with input order, and the UI's "Aggregate indicators" line could show one core's evidence.

The assessment-bearing fields (`cores`, `bridges`, `cohesion`, `confidence`, `members`, `edges`) were already invariant; only the summary fields were not.

### Deterministic rules

`core/intel.py::_cluster_evidence`:

1. For each indicator type, keep the highest-weight candidates (weight unchanged).
2. If multiple candidates tie on weight, retain **all** distinct `values` and `strengths`; the canonical `value` is the lexicographically smallest.
3. Order evidence by `(-weight, indicator, value)`.
4. Each evidence entry exposes `value`, `values`, `strength`, `strengths`, and `provenance`.

Headline and pivot:

- `pivot` is `evidence[0]` under the deterministic ordering; it carries `value`, `values`, `strength`, `strengths`, and `provenance`.
- `ips` is the sorted distinct A/AAAA set of all cluster members.
- `ip` = the pivot value when the pivot is an IP; otherwise the lexicographically smallest observed IP; otherwise `"N/A"`.
- Multiple IPs are never collapsed into one arbitrary representative: the full sorted list is in `ips`, and the UI shows it when there is more than one.
- No summary field affects cores, bridges, cohesion, member classification, or confidence.

Additional deterministic ordering: pairwise `edges` are sorted by pair and indicator; `members` by `(-score, domain)`; `cores` by group; `bridges` by core/endpoints; evidence by the rule above. The cluster list remains sorted by `(-confidence, ip, first_member)`.

### UI

- The cluster header shows the canonical `ip` and an `IPs:` line when multiple IPs exist.
- "Aggregate indicators" renders every tied value (`indicator=AA | CC`), not just the first.
- Edge lines include the edge `provenance` (`current`/`fixture`).
- Core lines show the core source (`LIVE`/`FIXTURE`).
- The cluster data label is now explicit for every mode: `LIVE DATA`, `FIXTURE DATA`, or `MIXED DATA`.

### Before / after

Bridge example (A/B strong AA + 203.0.113.10; C/D strong CC + 198.51.100.20; B–C weak NS):

| Field | Before | After |
|---|---|---|
| Headline `ip` | changed with input order (`203.0.113.10` or `198.51.100.20`) | `198.51.100.20` (canonical) |
| `ips` | absent | `["198.51.100.20", "203.0.113.10"]` |
| Pivot TLS | first encountered (`AA` or `CC`) | `value=AA`, `values=["AA","CC"]` |
| Aggregate IP/TLS | one core's value | both values retained |
| Permutations (24 bridge, 120 tie-prone) | 12/24 and 60/120 mismatched | **0/24 and 0/120 mismatched** |

The full JSON output, including headline IP, pivot, evidence, cores, bridges, cohesion, members, and edges, is identical across permutations.

---

## 3. ACC-4-002 — freshness-gated cluster evidence

### Root cause

`build_campaign_clusters` used `a_records`, `ns_records`, `tls_fingerprint`, and `asn` without reading `observed_at`, `tls_observed_at`, `dns_status`, or `source`. A stale live fact with current records could therefore form a strong core. Fixture and live facts could also be paired without a current-strength distinction.

### Freshness policy

The clusterer reuses the existing confidence freshness rule: `core.analysis.confidence._is_stale` with the default **7 days** (`(now - observed).days > 7`). No second threshold was invented. Missing timestamps follow the existing policy (not stale; the records are still an observation), while fixture records are classified separately.

Per-indicator classification (`_evidence_class`):

- **fixture** — `source == "OFFLINE FIXTURE"` (usable for deterministic fixture clusters; never live strength).
- **unavailable** — any other source, or a live DNS observation whose `dns_status != "resolved"`.
- **stale** — a live observation older than 7 days.
- **current** — live, resolved/observable, and within 7 days.

Indicator timestamps:

- IP / nameserver / ASN: `facts.observed_at` and `facts.dns_status`.
- TLS fingerprint: `facts.tls_observed_at`.

Pair eligibility (`_pair_provenance`):

- A pair contributes an indicator only when **both** ends are `current`, or **both** ends are `fixture`.
- Mixed live/fixture, one-stale, one-unavailable, and failed observations are not used for current relationship strength.
- A pair may still use a fresh TLS indicator when its DNS observation is stale; the stale DNS indicators are excluded individually.

Edge provenance is recorded on every edge (`current` or `fixture`), including bridge/membership evidence.

### Stale / historical handling

- Stale observations are **not** converted into negative evidence or a claim that a relationship does not exist; the cluster simply has no current edge from them.
- The original facts remain on the finding (`observed_at`, `tls_observed_at`, records), remain in API/JSON facts, and remain visible in the dossier timeline/confidence-missing text. They are historical context, not current strength.
- A fixture-only pair remains fully usable for deterministic demonstrations and tests; its cluster is labelled `FIXTURE DATA` and its cores carry `source="fixture"`.

### Before / after

| Scenario | Before | After |
|---|---|---|
| Fresh live IP+TLS+ASN pair | strong 48% | strong 48%, edges `current` |
| Same pair with both observations 10 days old | strong 48% | **no cluster** (stale DNS and TLS excluded) |
| Stale DNS + fresh TLS pair | strong (IP+TLS) | TLS-only 25 → `potential_operational_relationship` 22%, `core_confidence=null` |
| Live `dns_status=timeout` + live resolved pair | could use any manually supplied records | no current edges → no cluster |
| Fixture IP+TLS pair | fixture cluster | fixture cluster, `data_source="fixture"`, core `source="fixture"`, edges `fixture` |
| Live + fixture sharing IP/TLS | mixed cluster could form | **no cross-source edge**; separate live and fixture clusters |
| One fresh indicator + stale rest | could appear strong via other stale data | only the fresh indicator counts; strong threshold not met |

The 7-day boundary is deterministic: a 7-day-old observation is current, an 8-day-old observation is stale. Equal timestamps and reversed input order produce identical output.

---

## 4. ACC-4-003 — mixed fixture/live provenance

### Disposition: addressed with a narrow provenance change

- Every strong core now carries `source`: `live`, `fixture`, `mixed`, or `unknown`.
- Every edge carries `provenance`: `current` or `fixture`.
- The cluster still carries `data_source`: `live`, `fixture`, or `mixed`.
- The UI shows `LIVE DATA` / `FIXTURE DATA` / `MIXED DATA`, plus per-core `(LIVE)` / `(FIXTURE)` labels and per-edge provenance.
- Fixture-only pairs remain clusterable for demonstrations/tests, but their cores/edges are unambiguously fixture and cannot be read as live corroboration.
- Live/fixture **pairs are not eligible** for current edges. A mixed input therefore separates into live and fixture components rather than creating a mixed strong core. The `MIXED DATA` label and `source="mixed"` branch remain for any future mixed member set, but normal inputs no longer produce a mixed core.
- This is intentionally narrow: no global provenance redesign, no change to the strong-core/bridge/cohesion model, no fixture fallback in the live resolver.

---

## 5. Files changed

- `core/intel.py` — `_evidence_class`, `_pair_provenance`, `_pair_edges` eligibility + provenance, `_cluster_evidence` deterministic summaries, `_record_view` timestamps/status/source, core `source`, `ips`/headline IP, pivot values.
- `core/schemas.py` — `ClusterSchema.ips`.
- `static/app.js` — `LIVE DATA`/`FIXTURE DATA`/`MIXED DATA`, `IPs` display, multi-value aggregate evidence, per-core source, edge provenance.
- `tests/test_stage4_remediation.py` — 9 new tests (permutation determinism, freshness, fixture/mixed provenance, stale retention, boundary); helper freshness fields.
- `tests/test_frontend_dossier.py` — multi-core summary/`LIVE` provenance, `IPs`, multi-value evidence, moderate variant, fixture-core variant.

No prior report was modified. `core/exporters.py` was not changed in this task; the earlier `past_ips`/cluster-export corrections remain intact.

---

## 6. Tests and results

| Run | Result |
|---|---|
| Stage 4 remediation + frontend dossier | **77 passed** (2.95 s) |
| Focused (Stage 4, frontend, analysis, engine, pipeline, API) | **145 passed** (10.08 s) |
| Full suite | **322 passed, 1 skipped, 8 subtests** (37.09 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (Uvicorn, current code) | 262 findings; FIXTURE badge; impact MODERATE/LOW; no N/A; no aggregate dollars in dossier; empty genuine timeline; FIXTURE DATA clusters with classes/edges; no PRECRIME; no page/JS errors |

Baseline comparison:

- Stage 4 + frontend: 68 → **77** (+9 new tests).
- Focused: 136 → **145** (+9).
- Full: 313 → **322** (+9), same 1 skip (opt-in live DNS), same 8 subtests.

The headless run logged one external Google Fonts request failure (`fonts.googleapis.com`, `ERR_NAME_NOT_RESOLVED`) because the sandbox has no DNS for that host; `pageerror` was empty and the application rendered and scanned normally. The first headless attempt used `wait_until="load"` and timed out on that external font request; rerunning with `domcontentloaded` (the correct wait for an offline sandbox) passed.

New regression coverage:

- 24 bridge permutations and 120 tie-prone permutations compare the full cluster JSON, including headline IP, `ips`, pivot, evidence, cores, bridges, cohesion, members, and edges.
- API and JSON export cluster equality is asserted as a whole object.
- Fresh strong pair; stale pair; mixed fresh/stale indicators; failed/unavailable; fixture core; mixed live/fixture isolation; stale fact retention in export; 7/8-day boundary; equal timestamps and reversed order.
- Frontend: `LIVE DATA`, `IPs:`, `tls_certificate=AA | CC`, per-core `(LIVE)`, moderate variant, and fixture core/edge provenance.

No test was weakened, deleted, or skipped.

---

## 7. Remaining limitations and follow-up

| Limitation | Severity |
|---|---|
| The 7-day freshness threshold is the existing confidence policy, not a campaign-specific validation. Missing timestamps are treated as not stale per that policy; a caller could supply timestamp-less live records. | LOW/MEDIUM — documented |
| `observed_at` is shared by A/AAAA/MX/NS; per-record DNS timestamps remain flattened. TLS has its own `tls_observed_at`. | LOW — pre-existing |
| Mixed live/fixture **pairs** are excluded from current strength, so mixed clusters are split rather than represented as a composite. The `MIXED DATA` label/source branch remains for future use. | LOW — deliberate isolation |
| Stale indicators are excluded from the cluster edge list but retained in finding facts/timeline/confidence-missing; there is no separate cluster-level stale-edge list. | LOW — historical context retained at finding level |
| The `ips`/pivot `values`/evidence `values` fields are additive API extensions; consumers that ignore them still receive the canonical single value. | LOW |
| Live TLS fingerprints remain unavailable, so the strong/core tier is demonstrated with fixture/test TLS; live-only pairs top out at `connected`. | MEDIUM — pre-existing, under-claims |
| Live drift remains inert; JSON still omits the timeline/status arrays; CSV remains finding-level. | LOW/MEDIUM — pre-existing |
| No real-world/live-provider validation; controlled doubles and fixtures only. | Limitation, not a defect |

No new HIGH defect was identified. The strong-core/bridge/cohesion model accepted by the previous review is unchanged; no transitive promotion, scoring, confidence, PreCrime, synthetic history, or fixture-derived live evidence was introduced.

---

## 8. Confirmation

- **ACC-4-001: fully remediated** — all cluster summary fields are permutation-invariant across the required 24/120 cases; API/JSON cluster structures are identical.
- **ACC-4-002: fully remediated for cluster current strength** — stale, unavailable, failed, missing, and mixed fixture/live evidence cannot contribute to current strong relationships; fresh evidence still can; stale historical facts remain identifiable.
- **ACC-4-003: addressed as a narrow provenance clarification** — per-core source, per-edge provenance, explicit live/fixture/mixed labels; fixture cores cannot be mistaken for live corroboration; mixed pairs are isolated rather than merged.

**Stage 4 is not accepted by this report.** It remains **awaiting a separate independent acceptance review**. No commit, push, amend, or stage was performed; no previous report was changed; no real-world accuracy or production-readiness claim is made.
