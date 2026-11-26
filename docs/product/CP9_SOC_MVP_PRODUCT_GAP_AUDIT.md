# CP9 SOC MVP Product Gap Audit

## 1. Executive assessment

PROTEUS is a credible **one-time lookalike-domain investigation tool**, not yet a continuous SOC workflow product. The engineering foundation is strong: authentication/tenancy/RLS, persistent scans, explainable risk scoring, careful fixture/live provenance, safe browser inspection, AI grounding, exports and deployment safeguards are implemented and tested. The analyst workflow breaks after *review*: there is no way to record a decision, suppress a false positive, assign work, monitor a target over time, or produce a shareable investigation report.

The highest-risk commercial problem is not detection quality; it is workflow incompleteness. A SOC analyst can generate evidence but cannot close the loop. The next MVP investment should finish triage, monitoring and reporting before adding more detection channels or integrations.

## 2. Target SOC persona

A security analyst responsible for brand impersonation and phishing domains. They need to triage lookalike candidates, verify evidence, decide whether a domain is actionable, document the decision, hand it off, and detect meaningful changes later. They value provenance and low false positives over breadth of channels.

## 3. Capability inventory

| Capability | Classification | Evidence |
|---|---|---|
| Username/password auth, sessions, CSRF, orgs, roles, invitations, RLS | COMPLETE | `auth/routes.py`, `tenancy/routes.py`, `tests/test_auth.py`, `tests/test_tenancy_rls.py` |
| Scan creation, status, results, persistence, history | COMPLETE | `app.py:778,808,826`, `persistence/routes.py:37`, `tests/test_persistence.py` |
| Deterministic lookalike generation | COMPLETE | `core/permutations.py`, `tests/test_permutation_integration.py` |
| Risk, confidence, impact, clustering | COMPLETE (backend) | `core/analysis/{risk,confidence,impact,clustering}.py`, `tests/test_analysis.py` |
| Website inspection, SSRF, redirect evidence, sandbox | COMPLETE | `core/inspection/{browser,orchestrator,network}.py`, `tests/test_inspection_*` |
| Fixture/live/stale/synthetic provenance | COMPLETE | `core/intel.py`, `frontend/src/lib/presentation.ts`, `tests/test_p3a001_provenance_security.py` |
| AI explain-domain and assistant | COMPLETE (bounded) | `app.py:1111,1198`, `core/ai_analyst.py`, `tests/test_ai_*` |
| CSV/JSON/MISP/takedown exports | COMPLETE | `core/exporters.py`, `app.py:855,867,879,922`, `DossierPane.tsx:272,979` |
| User preferences, settings page | COMPLETE | `persistence/preferences.py`, `persistence/preferences_routes.py`, `SettingsPage.tsx` |
| Protected routes, F-2 URL state, F-3 scan context | COMPLETE | `ProtectedRoute.tsx`, `ScanPage.tsx`, `CP6_1...REPORT.md` |
| URL risk evaluation + history | COMPLETE | `app.py:1017`, `persistence/routes.py:68`, `UrlRiskEvaluator.tsx:36` |
| Health/readiness and production config guard | COMPLETE | `app.py:1238,1244`, `core/deployment.py` |
| CT discovery, history comparison, registration verification modules | PARTIAL / BACKEND ONLY | `core/discovery/*` exists; `app.py:500` uses only `generate()` — these modules are not wired into the API |
| Live enrichment (DNS/RDAP/TLS/reputation) | PARTIAL | `core/enrichment/*`, `DynamicResolver(online=...)`; provider keys optional; fixture fallback |
| Change/drift evidence | PARTIAL | `core/intel.py:get_drift_status` requires live source + past IPs; UI "Check for Changes" triggers pass=2 rescan, not a stored cross-scan diff |
| OSINT matrix / news | PARTIAL | `core/intel.py:get_osint_intel` returns fixture-derived rows and outbound links; not collected intelligence |
| Brand DNA | PARTIAL | `core/intel.py:get_brand_dna` hash-derived, explicitly `synthetic: true` |
| Screenshots | PARTIAL | `app.py:949` serves live browser artifacts by reference; not durable after restart |
| Risk trend chart | PARTIAL → COMPLETE for repeated same-brand scans | `RiskTrendChart.tsx:307` reads `/api/scans?limit=24` and fetches stored results; depends on repeat scans |
| NIST qualitative module | BACKEND ONLY / UNUSED | `core/analysis/nist_risk.py`; no app route or UI reference |
| 3D walkthrough / marketing visuals | UI ONLY | `frontend/src/proteus/scenario-data.js`, `scene3d.js` — explanatory visual, no workflow action |
| Investigation status, notes, ownership, assignment | MISSING | no fields in `core/models.py:Finding` or `db/models.py` scan/finding tables; no API routes |
| False-positive classification, resolution, reopen | MISSING | no lifecycle endpoints or persistence |
| Analyst audit history | MISSING | only `ai_quota_audit_events`; no general investigation audit log |
| Monitored targets, scheduled rescans, alerts, notifications | MISSING | only `_schedule_scan` for current job; no scheduler/alert tables/routes |
| Scan diff / compare endpoint | MISSING | risk chart approximates by aggregating repeated scans; no domain-level before/after diff |
| PDF/executive report, report library, sharing | MISSING | `core/exporters.py` only CSV/JSON/MISP/takedown text |
| Email/webhook/Slack/SIEM/SOAR/ticket integrations | MISSING | no integration modules or routes |
| Data deletion/retention for scans | MISSING | only URL inspection retention cleanup (`persistence/config.py`) |
| Representative detection benchmark | MISSING / UNVERIFIED | `tests/validation/dataset.json` is a small fixture set, not a labeled real-world benchmark |

## 4. End-to-end analyst workflow assessment

| Step | Current state | Where it breaks |
|---|---|---|
| Submit suspicious domain/target | PARTIAL — brand string via `POST /api/scan`; no direct suspicious-domain submission separate from brand scan | Analysts must frame everything as a brand scan |
| Discover related domains | COMPLETE for permutations; PARTIAL for external discovery | CT/registration/history modules not wired into main scan |
| Understand why | COMPLETE — permutation rule and signals surfaced in dossier | Explanation is engine-centric, not investigation-centric |
| Review risk + evidence | COMPLETE — risk tier, confidence, impact, provenance | High-volume triage still requires many clicks |
| Investigate infrastructure | COMPLETE — DNS/TLS/ASN/redirect/website evidence | Live data depends on network/providers |
| Distinguish facts from inference | COMPLETE — strongest existing asset | Must be preserved in any report UI |
| Compare related findings | PARTIAL — clusters + risk trend from repeated scans | No explicit scan/domain diff endpoint |
| Decide / record decision | MISSING | No status, notes, owner, resolution |
| Export/share | PARTIAL — CSV/JSON/MISP/takedown text | No PDF/executive report or report library |
| Track investigated domains | PARTIAL — scan history by brand | No per-domain investigation history |
| Detect changes over time | PARTIAL — drift requires live+past IPs; "Check for Changes" rescan | No scheduled watchlist or alerting |

The workflow breaks at step 9 (decision) and never returns to monitoring.

## 5. Detection and evidence limitations

- Permutations are deterministic and explainable, but no evidence of precision/recall against real lookalike datasets exists.
- `run_discovery()` in `core/discovery/pipeline.py` is not used by the main API; CT and registration verification are effectively offline utilities.
- Drift/history/timeline fields are conservative and frequently empty unless live evidence with past IPs exists.
- OSINT rows are fixture-derived and tagged; brand DNA is synthetic. These are honestly labeled but not customer-grade intelligence feeds.
- Risk scores can be driven by lexical similarity; without analyst decisions, false positives cannot be suppressed permanently.
- Screenshots are ephemeral, so evidence links can break after restart.
- No audit trail for analyst actions means decisions cannot be defended later.

## 6. Investigation interface assessment

Strengths: provenance labels, tabbed dossier, filters, search, tier badges, aggregate impact clearly marked "modeled", scan-aware URL state, organization switching, responsive layouts at 1440/768/390.

Limitations: no cross-finding triage state, no bulk actions, no sort control in the main findings list, no per-domain investigation timeline, excessive component size (`ProteusWorkbench.tsx` ~1.5k lines, `DossierPane.tsx` ~1k), and the "Changes" view is a rescan trigger rather than a diff viewer. Small high-value changes should focus on triage controls and evidence hierarchy, not a redesign.

## 7. AI and reporting assessment

Analysts can request grounded explanations and follow-up answers through `DomainAiPanel` and `FloatingAiAssistant`. AI is quota-limited, rate-limited, provenance-grounded and fails closed without a key. However: no structured report generation, no PDF, no report library or sharing, no reproducible saved AI analysis, and no explicit "recommended next action" artifact beyond prose. AI is useful as an assistant, not yet as a reporting product.

Recommended sequence: **Option C, incremental** — first package existing evidence into a deterministic, provenance-preserving report (Option B), then add an AI-written executive summary with citations as a follow-up (Option A). This keeps cost and hallucination risk low while delivering customer value.

## 8. Monitoring and alerting assessment

PROTEUS is primarily a one-time scanner. There are no saved monitoring targets, schedules, alerts, deduplication, notifications, acknowledgment or alert history. The single-process architecture can support a simple in-process scheduler later, but the first MVP step should be explicit watchlists plus on-demand comparison; scheduling can follow without introducing a distributed queue.

## 9. Findings management assessment

No investigation lifecycle exists. `status` on scan/finding records describes evidence state or scan state, not analyst workflow. There are no notes, assignment, severity override, false-positive flag, resolution, reopening or audit history. Minimum MVP lifecycle: `NEW → INVESTIGATING → CONFIRMED / FALSE_POSITIVE → RESOLVED`, kept distinct from domain risk tier and from "verified malicious activity".

## 10. Team workflows

Organization creation, roles, invitations and switching are complete. Shared scan results are visible to the organization, but shared decisions are not representable. Preferences are user-scoped and correctly separate from organization data. A small SOC team can collaborate around scans but not around cases or decisions.

## 11. Security and trust gaps

Strong: auth, CSRF, tenant RLS, SSRF, browser sandbox, AI grounding, rate limits, deployment guard.

Customer-trust gaps: no investigation audit log, no scan deletion/retention policy, ephemeral screenshot evidence, no data-export controls beyond downloads, no documented AI data-handling policy for customer deployments, and no hosted sandbox verification yet. These affect analyst confidence, procurement and operational reliability. No compliance certification is claimed.

## 12. Competitive positioning

Current public brand-protection offerings emphasize continuous domain/social monitoring, newly registered domain detection, page cloning/logo matching, real-time risk assessment, false-positive filtering, and managed takedown. PROTEUS should not attempt to be a full SIEM, EDR, SOAR or global brand-protection suite. A credible narrow position: **explainable lookalike-domain investigation for SOC analysts**, with server-authoritative evidence and no fabricated live claims. Differentiation should come from provenance honesty, self-hostable architecture and a fast triage-to-report loop, not channel breadth.

## 13. Recommended initial product offering

**PROTEUS helps SOC analysts discover suspicious lookalike domains, investigate supporting evidence, prioritize threats, and produce actionable investigation reports with defensible provenance.**

Primary user: SOC analyst / brand-protection analyst at a small-to-medium team.

Core workflow: brand scan → evidence review → decision → report → watch for changes.

Minimum capabilities (3–5):
1. Finding triage and decision records with audit history.
2. Saved watchlist and scan/domain comparison for change detection.
3. Provenance-preserving investigation report export.
4. Analyst-focused triage UX (bulk decisions, sorting, false-positive controls).
5. Minimal alerting (email/webhook) only after the above.

Features that can wait: multi-channel social/dark-web monitoring, SIEM/SOAR integrations, SSO/MFA, automated takedown, billing, advanced AI report writing, distributed workers.

Success metrics: median time from scan to decision; percentage of findings with a recorded decision; false-positive suppression rate; repeat scans per watched brand; report downloads/shares; analyst-reported confidence in evidence labels.

## 14. Prioritized feature matrix

Scoring: 1–5, higher is better. For **implementation efficiency**, 5 means smallest effort, 1 means largest effort. Weighted score = 0.30·value + 0.25·criticality + 0.20·trust + 0.15·efficiency + 0.10·differentiation.

| Feature | Value | Criticality | Trust | Efficiency | Diff. | Weighted | Priority |
|---|---:|---:|---:|---:|---:|---:|---|
| Finding triage + decision history | 5 | 5 | 5 | 4 | 4 | 4.75 | P0 |
| Watchlist + scan/domain comparison | 5 | 4 | 4 | 3 | 5 | 4.35 | P0 |
| Evidence report export (HTML/PDF + JSON provenance) | 5 | 4 | 4 | 4 | 4 | 4.40 | P0 |
| Analyst triage UX: bulk actions, sort, false-positive controls | 4 | 4 | 4 | 4 | 3 | 3.90 | P0 |
| Minimal alerting (email/webhook) | 4 | 4 | 3 | 3 | 4 | 3.70 | P1 |
| Wire CT/registration discovery into scans | 4 | 3 | 3 | 3 | 4 | 3.35 | P1 |
| Durable screenshot evidence | 3 | 3 | 5 | 2 | 3 | 3.20 | P1 |
| AI executive summary with citations | 3 | 2 | 3 | 3 | 4 | 2.85 | P1 |
| SIEM/SOAR/ticket integrations | 3 | 3 | 3 | 1 | 3 | 2.70 | P2 |
| Multi-channel brand monitoring | 4 | 2 | 3 | 1 | 3 | 2.65 | OUT OF SCOPE for MVP |

Scores support judgment: P0 items close the workflow loop with existing architecture; P2 items require external accounts and are premature before customer validation.

## 15. Evidence references

- `docs/architecture/FRONTEND_PRODUCT_AUDIT.md` — prior product gaps and provenance strengths.
- `docs/validation/CP6_3_END_TO_END_ACCEPTANCE_REPORT.md` — real browser/database evidence.
- `docs/validation/CP7_MVP_DEPLOYMENT_READINESS_REPORT.md` — runtime and deployment limitations.
- `docs/deployment/MVP_DEPLOYMENT_GUIDE.md` — single-process topology and screenshot limitation.
- `app.py`, `persistence/routes.py`, `auth/routes.py`, `tenancy/routes.py`, `core/analysis/*`, `core/inspection/*`, `core/exporters.py`, `core/ai_analyst.py`, `frontend/src/app/*`, `frontend/src/components/*`, `tests/*`.
