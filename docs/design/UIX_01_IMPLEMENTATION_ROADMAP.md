# UIX-01 — Implementation Roadmap

**Checkpoint:** audit + design only. **No phase below starts until D1–D6 are approved.** Order is deliberate: foundations → shell → workspace → ops pages → polish. Each phase ends with `npm --prefix frontend test` green + screenshot diffs; backend untouched throughout.

## Decisions requiring owner approval

| ID | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Nav grouping + labels (IA §2) | (a) adopt IA grouping as-is (b) keep flat bar, only fix "More" contents | (a) |
| D2 | `/dashboard` label/route | keep route, relabel "Overview" (rollout-safe) vs rename route now | relabel only; route rename deferred |
| D3 | Font fix (F8) | load Syne+Manrope vs repoint tokens to Plus Jakarta Sans/JetBrains Mono | load token fonts (matches design intent; one `<link>`) |
| D4 | Threat Map/Relationships as top-level nav | now (needs cross-scan endpoint = backend work, out of scope) vs investigation sections only | sections now; nav later if endpoint funded |
| D5 | Experimental Discovery visibility | nav under Intelligence (badged) vs flag-hidden vs remove route | badged nav item |
| D6 | Landing de-duplication (remove repeated 4-stage grid, unify CTA verb) | approve copy/layout deletion vs keep landing pixel-identical | approve de-dupe; hero/specimen/scanner untouched |

## Phase 0 — Foundations (no visible change except fonts)
1. Font fix per D3. Verify hero/screenshots unchanged except intended typefaces.
2. Confirm Tailwind is truly unused in the built CSS (search dist output); if unused, remove `@tailwindcss/vite` plugin + tailwind deps in a standalone commit. If used anywhere, stop and report.
3. Add shared primitives in `frontend/src/app/ui/`: `Table`, `EmptyState` (title/reason/action), `StatusBanner`, `Chip`, `Section`. Migrate **one** page (Cases) as proof.
4. Add `?view=` alias map (old values → new sections) in scanViewState.
- **Exit:** tests green; landing screenshot diff reviewed.

## Phase 1 — Shell & navigation (D1, D2)
1. Re-group SiteHeader nav per IA §2 (Workspace/Intelligence/Management), relabel History→Investigations, Dashboard→Overview (route unchanged). Promote Mail Shield; add Alerts (→ Monitoring alerts section), Reports (→ new list page over `/api/reports`), Research (D5).
2. Split Organizations page: org admin stays; AI settings/credential/usage + integrations move to Settings sections (components moved, endpoints unchanged, old anchors redirect).
3. Replace session flash with skeleton (`Checking session…` → shell skeleton) — ProtectedRoute/AppLayout only.
4. Login error mapping fix (F13): non-credential failures ≠ "Invalid email or password".
- **Exit:** every old URL still resolves; nav screenshot set per route at 1440/390.

## Phase 2 — Investigation workspace (largest; F1–F5, F10)
1. Findings table (State column, candidate naming fix F2) replacing domain rail; coverage line appears once.
2. Workspace tabs per IA §3.1: Summary / Findings / Evidence / Relationships / Reports. Map OSINT→Evidence, Changes+History merged, URL Check extracted to Tools page (component untouched).
3. Dossier de-duplication: each block once; shadow assessment collapses to summary + reason row when all-unavailable; single score/tier/confidence rendering.
4. Reports tab absorbs Report view + Actions&Links exports + header Export menu buttons (one menu).
5. Threat Map becomes Relationships → Map sub-view (WorldThreatMap/D3 components untouched).
- **Exit:** scan-page screenshot set incl. mobile; deep links with old `?view=` values verified; demo scan + a real (non-fixture) scan both walked.

## Phase 3 — AI consolidation (F9)
1. AI drawer (dialog element, focus trap, Esc) hosting existing conversation logic from ProteusBottomRightChat; org-state header from one state machine (kills "checking…" limbo).
2. Repoint all "Ask AI about…" buttons to drawer-prefilled prompts; move AI Analyst actions into drawer; delete dossier AI tab shell.
3. Unmount floating widget from App.tsx routes (component retained until Phase 5 verification).
- **Exit:** conversation persistence across pages verified; disabled-AI org shows correct banner everywhere.

## Phase 4 — Ops pages & Overview (F7, F11, F14)
1. Rebuild Overview widgets on existing endpoints (attention queue).
2. Monitoring: single alert inbox + category filter; entities table → responsive cards.
3. Assets page (thin aggregator: protected domains + watches, editors stay in their homes).
4. Mobile passes: organizations/settings long pages get section anchors/nav chips.

## Phase 5 — Verification & cleanup (only with approval)
1. Verify suspected-unmounted components (FloatingAiAssistant, AIConversationPanel, ProteusBottomLeftChat, AnalyticsLauncher) — delete only if confirmed unmounted in build **and** owner accepts.
2. Landing de-dupe per D6 (if approved).
3. Full screenshot suite re-capture; visual diff vs `docs/design/uix01/screenshots/` baseline; update OWNER report.

## Risks & mitigations
| Risk | Mitigation |
|---|---|
| Working tree is dirty & `/dashboard` diverges from prod | Land/commit current WIP first (owner call, outside UIX-01); audit already baselined against working tree. |
| Deep links/shared scan URLs break on tab rename | `?view=` alias map (Phase 0.4); route paths unchanged in Phases 1–4. |
| Three.js scenes regress from CSS/font changes | Screenshot-diff gate each phase; hero/briefing/map components untouched until Phase 2.5-equivalent review. |
| AI drawer loses conversation state | Keep ProteusBottomRightChat data layer; only presentation moves; test turns persistence explicitly. |
| Tenancy regression | ScanPage gate + X-Organization-Id untouched (matrix §6); foreign-org scan screenshot test in Phase 2 exit. |
| Scope creep into backend | Hard constraint: any missing endpoint (Assets aggregation, cross-scan map) ships as frontend-only composition or is deferred (D4). |

## Feature-preservation risks (top 5)
1. **Floating-chat conversation continuity** across the drawer move (Phase 3) — mitigate with persistence test before unmounting widget.
2. **Landing uncontrolled workbench** (second chrome) — deleting the "duplicate" nav would break the landing scanner; matrix flags KEEP.
3. **Report download semantics** (frozen evidence vs AI draft) — one menu must keep labels distinct (F10 fix is grouping, not merging artifacts).
4. **Shadow-assessment honesty labels** — collapsing all-UNAVAILABLE states must keep the "not a clean result" semantics (F4 component carries reason code).
5. **Org AI settings move** — bookmarks/deep links; add anchor redirects from old Organizations blocks.

## Acceptance criteria (per phase)
- `npm --prefix frontend test` green; `tsc --noEmit` green where configured.
- No route returns 404 that resolved before; old `?view=` values resolve.
- 390px: no horizontal overflow (scrollWidth == innerWidth) on all routes.
- Screenshot diff reviewed by owner before next phase.
