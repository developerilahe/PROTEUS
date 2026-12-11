# UIX-01 — Proposed Information Architecture

**Status:** proposal for owner approval (decisions D1–D6 in roadmap). No routes change until approved.

## 1. Validation of the brief's proposed structure

The brief's starting point (WORKSPACE / INTELLIGENCE / MANAGEMENT) is broadly right, but checked against actual functionality it needs four adjustments:

1. **"Assets"** — there is no Assets page today; the nearest equivalents are *Protected domains* (Organizations page) and *Monitored entities* (Monitoring). Renaming either to "Assets" without a page would be a lie. Proposal: **Assets = Protected domains + monitored entities combined view** (new thin page aggregating two existing endpoints; both underlying managers preserved under Management/Settings detail). Interim: label the nav item "Domains & watches" until the combined page exists.
2. **"Relationships" and "Threat Map" as top-level nav** — today both exist *only inside* a scan. A global Relationships page has no endpoint (relationships are per-finding, `/api/ai/operations` readback). Threat Map data is per-scan too. Making them top-level nav items would create empty placeholders. Proposal: keep them as **investigation sections**; add nav items only when a cross-investigation endpoint exists (roadmap Phase 4, optional).
3. **"Reports" top-level** — reports today are per-scan (saved report) + an org-level builder block on Organizations. A top-level Reports page is an aggregation list over existing `/api/reports` — feasible, no backend change. Included below.
4. **URL Check** (a tool, not an investigation section) and **Experimental Discovery** (orphan route) are missing from the brief's structure. URL Check becomes **Tools**, Experimental Discovery goes under Intelligence as **Research (experimental)** with an explicit badge — or is hidden behind a feature flag (decision D5).

## 2. Proposed navigation

```
WORKSPACE
  Overview            /dashboard        (rebuilt: attention queue — see §6.1)
  Assets              /assets            (NEW thin aggregator: protected domains + watches;
                                          interim: links to the two existing managers)
  Investigations      /history           (label change only: "Investigations"; same page,
                                          same /api/scans data; row opens /scan/{id})
  Monitoring          /monitoring        (watches + jobs + quota; alerts move to Alerts)
  Alerts              /monitoring#alerts (anchor/section of Monitoring until API split;
                                          badge = new-alert count; NO new endpoint in phase 1)

INTELLIGENCE
  Threat Map          (no top-level route phase 1 — section inside investigation;
                       nav item added only with cross-scan endpoint, decision D4)
  Reports             /reports           (NEW list over existing /api/reports + per-scan
                                          report links; downloads reuse existing endpoints)
  Research            /experimental-discovery (existing route, finally in nav, badged
                                          "Experimental"; decision D5)

MANAGEMENT
  Organization        /organizations     (orgs, members, invitations, domains,
                                          danger zone — org admin ONLY)
  Settings            /settings          (preferences + AI provider/credential/usage
                                          + integrations — moved off Organizations page)

TOOLS (inside Workspace views, not main nav)
  URL Check           standalone tool page /tools/url-check (existing UrlRiskEvaluator,
                      existing /api/inspect-url; today buried as a scan "view")
  Mail Shield         /mail-shield       (promoted from "More" — daily-use auditor;
                                          could move to Tools group on the same terms)
```

Principles applied:
- **One home per concept.** AI configuration leaves Organizations (F6) → Settings. Report builder leaves Organizations → Reports. Alerts leave Monitoring's triple-table (F14) → one inbox with category filter.
- **No nav item without a page.** Threat Map/Relationships stay investigation sections until cross-scan data exists.
- **Labels match the object:** "Investigations" (was "Scan history"), "Overview" (was "Dashboard" — keep route `/dashboard`, change label only in phase 1 to avoid link churn; full rename is decision D2).

## 3. Investigation workspace (the core redesign)

Route unchanged: `/scan/{id}`. One workspace nav replaces the current 3 layers (F1):

```
┌ Header (existing app bar, unchanged) ───────────────────────────────┐
│ [Org switcher] Overview Investigations Cases Monitoring More…       │
├ Investigation header (one row, always visible) ─────────────────────┤
│ acme-updates.example.test · Complete · 8 Dec 2026   [Export ▾] [⋯] │
│ Coverage: 128 generated · 42 evaluated · 6 findings   ← one line    │
├ Tabs:  Summary | Findings | Evidence | Relationships | Reports     │
│ ┌──────────────────────────────┬─────────────────────────────────┐ │
│ │ LEFT: findings table (§6.3)  │ RIGHT: dossier panel (§6.4)     │ │
│ │ (selection drives dossier)   │ tabs: Overview/Evidence/...     │ │
│ └──────────────────────────────┴─────────────────────────────────┘ │
│ [AI button fixed right] → contextual AI drawer (§5)                 │
└─────────────────────────────────────────────────────────────────────┘
```

### 3.1 Where each current view goes
| Current | New home | Rationale |
|---|---|---|
| Domains (triage) | **Findings tab** (table, §6.3) | F2 |
| Threat Map (geo/clusters/matrix) | **Relationships tab** has two sub-views: Graph / Map; map also reachable from Findings filter "has IP geo" | one concept (infrastructure), two renderings — today split across views *and* dossier tab |
| OSINT | **Evidence tab** section "External checks" | it is evidence, not a peer of findings |
| Changes + Domain history tab | **Evidence tab** section "History & changes" (deduplicated) | F3 |
| URL Check | **Tools** page (outside investigation) | it's an ad-hoc tool; needs no scan context |
| Report view | **Reports tab** | F10 |
| Actions & Links tab | merged into **Reports tab** (exports) + dossier header actions (takedown) | F10 |
| Dossier Overview | dossier default section "Finding summary" | one score/tier/confidence rendering (F5) |
| Evidence→Assessment (shadow) | Evidence section "Assessment (experimental)" — collapsed by default, one-line summary when values exist; hidden entirely when all-unavailable (replaced by reason line) | F4 |
| Evidence→Server & DNS / Brand Check | Evidence sections "Infrastructure" / "Brand & visual" | same content, plain labels |
| AI Analyst tab | → AI drawer (§5); its unique content (explain prompts, takedown draft) moves there | F3, F9 |
| Relationships tab | **Relationships tab** (graph + list table + explanation, rendered once) | F1 |

### 3.2 Progressive disclosure rules
1. **Summary level (first screen):** verdict line (tier + one-sentence why), coverage counts, findings table top rows, attention items (live site? takedown recommended?). No raw DNS/TLS/JSON.
2. **Finding level:** everything about the selected finding (dossier) — identity, technique, distinct candidate/evaluated/confirmed state badges.
3. **Evidence level:** raw observations, provenance, freshness, gaps — tables and expandable rows, never prose walls. Unavailable collapses to one reason row (F4 component).
4. **Prohibitions:** no block rendered in two sections; no score shown more than once per screen; "legacy/shadow/experimental" qualifiers appear once per label, in a caption — not per row.

### 3.3 Candidate / finding / evidence separation (F2 fix)
- **Generated candidates:** lexical variants (typosquat/homoglyph/subdomain) with technique + similarity method label. Count from coverage line. Table state = `Candidate`.
- **Evaluated findings:** candidates with ≥1 observation (DNS/TLS/RDAP/browser). State = `Evaluated`.
- **Observed infrastructure:** IPs/ASNs/certs/nameservers attached to findings — shown in Relationships/Evidence, never as pseudo-findings.
- **Confirmed malicious evidence:** only browser-capture/threat-intel backed items; badge `Confirmed` requires evidence-type proof, otherwise `Active site — unconfirmed`.
The findings table carries a **State** column with exactly these values; filters default to `Evaluated + Confirmed`, candidates one click away.

## 4. AI integration (F9 fix)
One **contextual AI drawer** (right slide-over, existing conversation components reused):
- Header always shows org AI state from one state machine: `Enabled — <provider> · quota …` / `Disabled by organization` / `Not configured`. **No "checking…" limbo** (state comes from the already-loaded org settings; loading shows skeleton).
- Context chip = current page object ("Finding: acme-updates.example.test · Watch").
- Existing per-section "Ask AI about…" buttons become drawer-openers with a prefilled prompt — preserved, consolidated.
- Floating bottom-right widget is **removed** (its `AIConversationPanel`/assistant endpoint kept; only the always-on mount goes). This kills the badge-`0` dead widget.
- AI Analyst tab's unique actions (Explain domain, suggested questions, local takedown draft) move into the drawer's empty state / actions row.
- Rule (unchanged semantics): AI output labelled advisory, never rendered as evidence; drawer says so once in header, not per message.

## 5. Public pages (preserve, lightly de-duplicate)
- Landing + Three.js bust hero + specimen + scanner: **preserved as-is** (brief §8). Only change proposed: remove the duplicated 4-stage grid in `ProteusLandingSections` (capabilities repeats architecture section) and unify CTA label to one primary verb ("Run a scan"). Both are copy/layout deletions needing owner sign-off (D6) — zero functional risk.
- Briefing (`/how-it-works`): unchanged.
- Auth pages: unchanged except error-message mapping (F13: show server detail class — invalid credentials vs unavailable vs rate-limited are already distinguished in code paths 429/503; add 403/500 → "temporarily unavailable", never "invalid password" for non-credential failures).

## 6. Wireframes (text form; full mock requirement is owner's call)

### 6.1 Dashboard → Overview
```
┌ App bar ─────────────────────────────────────────────────────────┐
│ [Org ▾] Overview Investigations Cases Monitoring Alerts(2) More▾ │
├──────────────────────────────────────────────────────────────────┤
│ Overview — Demo Analyst Org A                                    │
│ ┌─ Needs attention ─────────┐ ┌─ New scan ───────────────────┐  │
│ │ • 2 new alerts      →     │ │ [domain____________] [Scan]  │  │
│ │ • 1 watch overdue   →     │ │ ○ Pass 1  ○ Live lookups     │  │
│ │ • 3 cases open      →     │ └───────────────────────────────┘  │
│ └───────────────────────────┘ ┌─ Recent investigations ──────┐  │
│ ┌─ Monitoring ──────────────┐ │ brand · date · n findings  │  │
│ │ global: ON · 4 watches    │ │ … (5 rows)    View all →   │  │
│ │ next run 14:00            │ └───────────────────────────────┘  │
│ └───────────────────────────┘                                    │
└──────────────────────────────────────────────────────────────────┘
```
All widgets read existing endpoints (`/api/monitoring/overview`, `/api/monitoring/alerts`, `/api/cases`, `/api/scans`). Empty org → single onboarding card (New scan + "no watches yet → create").

### 6.2 Investigation workspace
See §3 diagram. Mobile: tabs become horizontal scroll row; findings table becomes stacked cards; dossier below selection (accordion), AI drawer full-screen.

### 6.3 Findings table
```
┌ Findings ────────────────────────────────────────────────────────┐
│ [All|Evaluated|Candidates|Confirmed]  Search…  Technique ▾      │
│ COVERAGE 128 generated · 42 evaluated · 6 findings               │
├──────────────┬───────────┬──────────┬───────┬───────┬───────────┤
│ Domain       │ Technique │ State    │ Tier  │ Live  │ Updated   │
├──────────────┼───────────┼──────────┼───────┼───────┼───────────┤
│ аcme.com     │ HOMOGLYPH │ Evaluated│ Watch │ Yes   │ 8 Dec     │ ← selected
│ acme-l0gin.… │ TYPOSQUAT │ Candidate│  —    │  —    │  —         │
└──────────────┴───────────┴──────────┴───────┴───────┴───────────┘
```
Each row: generated domain name (not the root brand), technique chip, state chip (candidate=outline, evaluated=filled neutral, confirmed=filled accent + lock icon), tier chip w/ text. Sort: tier ↓, then state, then updated.

### 6.4 Evidence dossier (right panel, per selected finding)
```
┌ Finding — аcme.com ───────────────────────────────[State: Evaluated]┐
│ Technique: Homoglyph (1 char) · Tier: Watch · Score 65/100          │
│ "Brand-similar domain with resolved DNS. No confirmed phishing."    │
│ [Explain with AI]  [Create takedown]  [Open in Relationships]       │
├ Tabs: Summary | Evidence | History | Brand check ─────────────────┤
│ Summary: 2×2 fact grid (IP/ASN · Registrar · Cert · Mail)          │
│ Evidence: observation table (Field|Value|Source|Freshness)         │
│           gaps collapsed: "4 fields not collected  ▸ why"          │
│ History: timeline (observations, changes) — one row per event      │
│ Brand check: visual/behaviour status or one-line reason            │
└─────────────────────────────────────────────────────────────────────┘
```

## 7. Design-system direction (detail in roadmap Phase 0)
- **Keep:** dark theme, `tokens.css` palette/severity ramp/text-label rule, hand-written CSS cascade, no new framework.
- **Fix:** load Syne+Manrope (or repoint tokens to loaded families) — D3. One font stack everywhere; JetBrains Mono for data only.
- **Add (small, shared):** Table, EmptyState (reason-code based), StatusBanner (one AI/org state template), Chip (state/tier), Tabs (link-based, header-owned), Drawer (AI), Section (titled block with optional "About" caption). These five primitives kill F4/F5/F14 recurring classes of bugs.
- **Remove:** Tailwind deps/plugin if confirmed unused in build (verify first — Phase 0 check), duplicated landing grid (D6), floating chat mount.
- **Rules:** max 3 nav levels; every screen one primary action; severity = colour + text + icon; tables scroll within card; mobile = stacked cards, tables → card lists under 640px.
- **Accessibility:** keep skip-link/labels/focus tokens; tabs are links (URL state = existing pattern); drawer = dialog with focus trap + Esc (native `<dialog>` or existing pattern); contrast already AA-audited in tokens — unchanged.
