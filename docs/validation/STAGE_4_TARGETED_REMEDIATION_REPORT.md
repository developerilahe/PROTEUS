# Stage 4 Targeted Remediation Report

**Date:** 2026-11-21
**Repository:** `C:\Users\hm\PROTEUS` — branch `main`, HEAD `697a78dc44da926f0da387710a63c25b67767d9c`, 8 commits ahead of origin
**Scope:** target the two remaining HIGH defects and one MEDIUM finding from `STAGE_4_FINAL_INDEPENDENT_REVIEW.md`
**Mode:** implementation remediation. No commit, no push, no prior report modified.
**Status:** remediation complete; **Stage 4 remains NOT READY until an independent re-review**.

---

## 1. Repository preflight

| Item | Verified |
|---|---|
| Branch / HEAD | `main` / `697a78d` |
| Ahead of origin | 8 (no push) |
| Working tree | 16 modified tracked files + 5 untracked Stage 4 reports/tests; no unrelated changes |
| Code changed since final independent review | **Yes** — this task: `core/intel.py`, `core/models.py`, `core/schemas.py`, `core/resolver.py`, `core/exporters.py`, `static/app.js`, plus the two Stage 4 test files |
| Final independent review mtime | 2026-11-21 09:29:21 |
| Original Stage 4 audit | `400A705B1861F721BE270398C647596618642E5F311D3D7234F548D4FD1B18C0` (unchanged) |
| Prior remediation report | `C419E8A60FE18610E50DB163309C9B82413ABC249C5B356FC76D2576F2DEC6C9` (unchanged) |
| Prior independent review | `2A9741C564C58A9F653D9FEBF0FC6EEFC7494E0E421193C17BA9C5F2E7AEC0AB` (unchanged) |
| Final remediation report | `B8075E56EC5DD894FD260C5A149CA46FECDAE62EBF22772A6EAB5C479669889A` (unchanged) |
| Final independent review | `F2D4C4CC2C82ABA58CD5B82580717DB1BF5C83D460A9A39A2330B8ECF35151BE` (unchanged) |
| Stage 3 closure | `1515FAC4E93AE85EC946C4B28B9227ACDB9ECC2F33D37C012D109CCDF1871C93` (untouched) |
| Stage 3 follow-up register | `D7D90D398134A206F2E3E0C5355D0944DE6C61205674ED24B02C3E4E93DD5407` (untouched) |
| Secrets / artifacts | no `.env`, keys, certificates, or screenshots tracked |

No previous report was overwritten. The Stage 3 closure and follow-up register were read for consistency: the open Stage 3 items (blocked-redirect reason, browser recovery, sandbox limitations, SSRF DNS, service worker interception, in-memory screenshots, TLS certificate errors, screenshot privacy, frontend evidence, stale local server) are unrelated to this remediation and remain open.

---

## 2. REVIEW-4-012 — TLS timeline timestamp semantics

### Root cause

`get_historical_timeline()` emitted:

- `time = facts.tls_not_before`
- event text `"TLS certificate issued by …"`
- source `"TLS certificate"`

under a section titled **“Observed Timeline (timestamped)”**, with no observation time. `not_before` is the start of certificate validity, not the time PROTEUS collected the certificate, and not necessarily the issuance moment. That conflated validity metadata with observation history.

### Fix (data model → API → UI)

1. **Collection timestamp is explicit.** `DnsFacts.tls_observed_at` was added (and mirrored in `DnsFactsSchema`). The live resolver sets it from the certificate lookup’s `LookupResult.checked_at` — the provider collection time produced by `checked_now()` — only when the certificate lookup succeeded.
2. **Validity remains metadata.** The live resolver now also populates `tls_issuer`, `tls_sans`, `tls_not_before`, and `tls_not_after` from the newest certificate by `not_before` (deterministic tie-break on `logged_at`). These are never used as timeline times.
3. **Timeline uses observation time.** The TLS event is emitted only when `tls_observed_at` exists:
   ```json
   {
     "time": "<tls_observed_at>",
     "kind": "tls",
     "event": "TLS certificate observed (valid <not_before> → <not_after>)",
     "source": "certificate lookup",
     "synthetic": false,
     "observed_at": "<tls_observed_at>",
     "valid_from": "<not_before>",
     "valid_to": "<not_after>"
   }
   ```
4. **No invented timestamps.** A certificate with `not_before`/`not_after` but no `tls_observed_at` produces **no TLS event**. Fixtures (`source != "LIVE PUBLIC"`) produce **no timeline at all**.
5. **DNS/MX/scan semantics.** DNS and MX events use `facts.observed_at`, which is derived from the DNS lookup’s `checked_at`. The scan event is labelled “Last checked (provider observation time)” and uses the same collection time; it is not presented as a scan wall-clock timestamp.
6. **UI separation.** The dossier timeline displays the full observation timestamp (not only the date), with the ISO value in `title`. The TLS panel was relabelled **Observed At**, **Valid From**, **Valid Until**, keeping validity visibly separate from collection.
7. **Exports.** JSON `facts.tls.observed_at` and `facts.observed_at` already existed; CSV now includes `observed_at` and `tls_observed_at` columns.

### Examples (executed)

| Case | Result |
|---|---|
| `not_before=2020-01-01`, no `tls_observed_at` | timeline `[]`; no TLS event |
| `not_before=2020-01-01`, `tls_observed_at=2026-11-21T05:30:00+00:00` | TLS event `time=2026-11-21T05:30:00+00:00`, `valid_from=2020-01-01`, `valid_to=2021-01-01` |
| Stale validity (2015–2016), recent collection | TLS event time = recent collection time |
| Fixture certificate with both dates and an observation time | timeline `[]` |
| Live DNS + MX with `observed_at` | DNS/MX/scan events all at `observed_at`, source `DNS lookup`/`scan` |
| Live facts with no timestamps | timeline `[]` |

**Verdict: corrected at data model, API, and UI.**

---

## 3. REVIEW-4-013 — Weak cluster member inheriting strong confidence

### Root cause

`build_campaign_clusters()` union-find produced connected components, then aggregated the **strongest evidence per indicator type across the whole component** and assigned one `confidence` and one `relationship_level` to every member. A third domain attached to a strong pair by one private-NS edge (15) plus shared ASN (3) therefore shared the pair’s 61% confidence and `strong_evidence_of_common_control` label. The API exposed pairwise `edges`, but the cluster-level summary erased their weakness.

### Aggregation model

Three distinct quantities are now computed and exposed:

1. **Pairwise edge evidence** — unchanged: `ip` 20 (5 for shared CDN/shared hosting), `tls_certificate` 25, private `nameserver` 15, public `nameserver` 8, `asn` 3. Every pair’s edges are listed in `edges` and repeated in each member’s `membership_evidence`.
2. **Member membership** — a member’s strength is its **best pairwise link** to another member (not the component aggregate):
   - `strong` / `core`: total ≥ 40, ≥ 2 independent indicator types, at least one non-weak indicator.
   - `moderate` / `connected`: total ≥ 20.
   - `weak` / `peripheral`: below 20.
   - `membership_confidence = min(90, int(total × 0.9) + 5 if ≥ 2 types)`.
   Each member carries `membership_level`, `membership_class`, `membership_confidence`, `membership_strength`, `connected_to`, and `membership_evidence`.
3. **Cluster coherence**:
   - `confidence` = **minimum member `membership_confidence`** — the whole cluster is bounded by its weakest member.
   - `core_confidence` = maximum confidence among `strong` members (or `null` when no strong core).
   - `relationship_level`:
     - all members `strong` → `strong_evidence_of_common_control`
     - some `strong`, some weaker → `strong_core_with_peripheral_members`
     - all `moderate` → `potential_operational_relationship`
     - otherwise → `infrastructure_cooccurrence`

Rationale: the cluster no longer claims a single confidence for heterogeneous members. A strong pair keeps its strength (`core_confidence`), the whole cluster is honestly bounded by the weakest link, and the label distinguishes a cohesive strong core from a mixed cluster. Cluster size is never used as evidence. The existing caveat (“co-location does not prove common ownership; a confirmed campaign requires independent supporting evidence”) is retained.

### UI representation

Each cluster member now shows its class and its own confidence (`CORE 48%`, `CONNECTED 25%`, `PERIPHERAL 21%`) and the peer it links through. The cluster confidence is labelled `weakest member` for mixed/weak clusters and `evidence confidence` for homogeneous ones. `Core confidence: N%` is shown when a weaker member is present. Every pairwise edge is rendered as `Edge: from → to · indicator=value (+weight, strength)`. The aggregate evidence line remains for compatibility.

### Determinism

Membership selection sorts by `(-total, -indicator_count, from, to)`; cluster ordering remains `(-confidence, ip, first_member_domain)`. Repeated calls produce byte-identical JSON.

**Verdict: corrected at data model, API, and UI.**

---

## 4. Medium — unavailable DNS provenance badge

### Root cause

The dossier badge derived only from `facts.source`. A live scan with `dns_status=source_unavailable` and no A/MX data was displayed as `LIVE DNS (NO INSPECTION)`, implying evidence that did not exist.

### Fix

The badge now considers `facts.source`, `dns_status`, and the presence of DNS records:

| Condition | Badge |
|---|---|
| Live, `resolved`, records present, no inspection | `LIVE DNS (NO INSPECTION)` |
| Live, `resolved`, records present, inspected | `LIVE DNS + LIVE INSPECTION` |
| Live, `nxdomain` | `LIVE DNS: NXDOMAIN` (+ `+ LIVE INSPECTION`) |
| Live, `nodata` | `LIVE DNS: NO RECORD` (+ `+ LIVE INSPECTION`) |
| Live, `source_unavailable` | `LIVE LOOKUP UNAVAILABLE` (+ `+ LIVE INSPECTION`) |
| Live, `timeout` | `LIVE DNS INCONCLUSIVE (TIMEOUT)` (+ `+ LIVE INSPECTION`) |
| Live, `servfail` / `refused` / `lookup_failed` | `LIVE DNS INCONCLUSIVE (SERVFAIL/REFUSED)` / `LIVE DNS FAILED` |
| Live, `not_collected` | `NO DNS COLLECTION` |
| Fixture DNS | `FIXTURE MODEL` / `FIXTURE DNS + LIVE INSPECTION` |
| No facts | `NO ENRICHMENT` / `LIVE INSPECTION (NO DNS EVIDENCE)` |

Only a real live observation (records, NXDOMAIN, or NODATA) receives the green live badge.

---

## 5. Controlled graph tests

Executed through `build_campaign_clusters()` and, for the weak-member case, through the real API with a fake resolver (no public network).

| Case | Scenario | Result |
|---|---|---|
| **A — strong pair** | A/B share non-CDN IP (20) + TLS (25) + ASN (3) | one cluster; both `core`; `confidence=48`; `core_confidence=48`; `strong_evidence_of_common_control` |
| **B — weak third member** | A/B strong as above; C shares private NS (15) + ASN (3) with B only | one cluster; A/B `core 48%`; C `peripheral 21%`; cluster `confidence=21` (weakest), `core_confidence=48`; level `strong_core_with_peripheral_members`; C’s edges max weight 15; C’s `membership_evidence` lists `nameserver` + `asn` |
| **C — shared CDN** | three unrelated domains on one Cloudflare IP | **no cluster** (weight 5 + ASN 3 < 15) |
| **D — independent pairs** | A/B and C/D each IP+TLS; all four share only ASN | **two separate clusters**, each `core 48%`; no merge (cross ASN 3 < 15) |
| **E — missing evidence** | no shared indicator | **no cluster**; missing evidence is not converted into corroboration |
| **E — single weak indicator** | one private NS only | one cluster, `infrastructure_cooccurrence`, `confidence=13`, both members `peripheral`, no core |

API reproduction (fake resolver, real `TestClient`/`run_scan_job`): the returned `/api/scan/{id}/results` cluster contained `confidence=21`, `core_confidence=48`, `relationship_level=strong_core_with_peripheral_members`, per-member `membership_class/confidence/evidence`, and all five pairwise `edges`.

---

## 6. API / export / UI consistency

- **API:** `FindingSchema.facts` includes `tls_observed_at`; `ClusterSchema` includes `core_confidence`; `ClusterSchema.members` preserves per-member membership fields. Timeline events are returned as `list[dict]` and preserve `observed_at`, `valid_from`, `valid_to`.
- **CSV:** now includes `observed_at` and `tls_observed_at` in addition to the prior `dns_status`, confidence, and impact columns. Values match the API facts (verified for `resolved`, `source_unavailable`, `timeout`, `nxdomain`, `nodata`, `fixture`).
- **JSON:** `facts.tls.observed_at` and `facts.observed_at` are present. The timeline array itself is still not embedded in the JSON export (LOW, see §8).
- **UI:** per-finding impact, aggregate separation, confidence factors/missing, per-member cluster classes/confidence, per-edge evidence, observation timestamps, and provenance badges all render from the schema fields.
- **Headless dashboard (current code):** 262 findings; FIXTURE badge; impact MODERATE/LOW per selection with no N/A and no aggregate dollars in the dossier; empty genuine-timeline message; FIXTURE DATA clusters showing `CONNECTED 25%`, `Edge: …`; no PRECRIME; no console/page errors.

---

## 7. Tests executed

| Run | Result |
|---|---|
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py -q` | **58 passed** (2.43 s) |
| `pytest tests/test_stage4_remediation.py tests/test_frontend_dossier.py tests/test_analysis.py tests/test_engine.py tests/test_inspection_pipeline.py tests/test_api.py -q` | **126 passed** (9.10 s) |
| `pytest tests/ -q` | **303 passed, 1 skipped, 8 subtests** (34.28 s) |
| `node --check static/app.js` | exit 0 |
| Headless dashboard (port 8002, current code) | 262 findings; all targeted UI assertions true; 0 console/page errors; 0 leftover listeners |

The only skip is the opt-in `tests/test_live_dns.py` (public DNS). New coverage added in this task:

- TLS validity without observation → no history; observation + validity; stale validity + recent observation; fixture certificate; DNS/MX collection times; empty history; resolver certificate metadata mapping.
- Cluster cases A–E, including weak-member confidence/level/edges and independent-pair non-merge.
- DNS status propagation through `DnsFactsSchema` and CSV for resolved/unavailable/timeout/NXDOMAIN/NODATA/fixture.
- Playwright badge matrix (live resolved, live unavailable, timeout, NXDOMAIN, NODATA, fixture, not collected, no facts, inspection variants) and cluster UI per-member/per-edge rendering.

No existing assertion was weakened and no test was skipped.

---

## 8. Remaining limitations and severity

| Limitation | Severity |
|---|---|
| `tls_observed_at` is the certificate provider’s `checked_at`; when the enrichment cache is used it is the original collection time, not the current request time. It is still a genuine collection time, never a validity date. | LOW — documented semantics |
| crt.sh exposes no SHA-256 fingerprint, so live TLS-based clustering remains unavailable (only fixture fingerprints are used). Pre-existing limitation. | LOW |
| Cluster confidence is the weakest member; in a component containing two strong pairs joined by a moderate link, the cluster-level number is lower than either core. `core_confidence` preserves the core strength, but a consumer must read both fields. | LOW — intentional |
| Chain topologies where every member has only moderate links are labelled `potential_operational_relationship`, never strong. Conservative, not a defect. | LOW |
| JSON export still omits the timeline array (facts include the observation timestamps). REVIEW-4-016 remains partially open. | LOW |
| Offline fixtures remain a labelled demo scoring path; they are excluded from live confidence credit and marked `FIXTURE`/`FIXTURE DATA`. | MEDIUM — explicit boundary |
| Campaign edges remain circumstantial; “strong evidence of common control” is not proof of ownership. | MEDIUM — documented caveat |
| Only one reputation provider is selected; confidence wording says “single provider; not multi-vendor independence”. | MEDIUM — documented |
| Inspection per-observation status/timestamp remains flattened in `InspectionResultSchema`. | MEDIUM — deferred |
| No real-world/live provider validation was performed; controlled fake resolver only. | Limitation, not a defect |

---

## 9. Implementation vs real-world validation

- **Implementation validation:** complete for the changed behavior — 126 focused tests, 303 full-suite tests, `node --check`, headless dashboard, controlled graph cases A–E, and an API-level weak-member reproduction.
- **Real-world validation:** **not performed.** Public DNS, crt.sh, reputation providers, and browser inspection credentials were not exercised. No detection-accuracy claim is made.

## 10. Status

Both remaining HIGH defects are corrected at the data model, API, and UI levels, and the MEDIUM DNS provenance badge is corrected with a tested status matrix. **Stage 4 is not accepted by this report.** Stage 4 remains **AWAITING INDEPENDENT REVIEW**; acceptance requires a subsequent independent review. No commit or push was performed, and all previous reports remain byte-identical.
