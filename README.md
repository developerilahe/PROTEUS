# PROTEUS — Brand Impersonation, Lookalike Domain & Phishing Intelligence Engine

PROTEUS is a full-stack cybersecurity platform for detecting lookalike domains, phishing staging infrastructure, and brand impersonation campaigns. It combines deterministic domain permutation generation, live public infrastructure enrichment (DNS, RDAP, TLS, GeoIP/ASN, and threat intelligence), live website inspection, multi-factor risk scoring, global threat visualization, takedown & SIEM/MISP exporting, and Google Gemini-powered AI analysis.

---

## Core Capabilities

- **17-Technique Lookalike Domain Discovery**: Deterministically generates up to 2,000 candidate variations per scan across typosquatting, Unicode homoglyphs / IDN Punycode, character substitution, combosquatting, prefix/suffix additions, TLD swaps, subdomain impersonation, brand abbreviations, geography combos, service tokens, and typo+keyword hybrids.
- **Offline Fixture & Live Public Enrichment (`Live Enrich`)**:
  - **Fixture Mode**: Fast, deterministic offline DNS/infra evaluation using `data/fixtures/dns_fixture.json`.
  - **Live Enrich Mode**: Queries public DNS (`A`, `AAAA`, `MX`, `NS`, `SPF`, `DMARC`), domain RDAP registration & age, TLS/SSL certificate handshakes, GeoIP/ASN network registration, and optional VirusTotal / URLhaus reputation lookups.
- **Live Website Inspection**: Optionally fetches live HTTP/HTTPS targets (with SSRF protections and redirect-hop limits) to extract page titles, metadata, brand mentions, redirect chains, and credential/login forms.
- **Risk Scoring, Confidence & Business Impact**:
  - **Risk Score (`0–100`)**: Aggregates technique baseline, similarity percentage (Damerau-Levenshtein & confusable skeleton matching), lure tokens, infrastructure signals, threat intelligence, branding, credential forms, and redirects into `CRITICAL`, `HIGH`, `WATCH`, and `LOW` tiers.
  - **Confidence Score**: Separately measures telemetry completeness (`factors` vs. `missing` evidence).
  - **Business Impact**: Evaluates financial exposure, reputation damage potential, affected stakeholders, and remediation steps.
- **Single-URL Risk & Severity Evaluator**: Evaluates arbitrary suspicious URLs (`POST /api/inspect-url`) against an optional reference brand with live DNS/RDAP/TLS/HTTP inspection.
- **Global Threat Map & Infrastructure Clustering**: Interactive `d3-geo` world threat map, shared IP/ASN campaign clusters, and OSINT enrichment matrix.
- **Takedown & Threat Intel Exports**: One-click **CSV**, **JSON**, **MISP Event JSON**, and **Registrar / Hosting Abuse Takedown Reports**.
- **Google Gemini AI Security Analyst (`gemini-4-hydrogen`)**:
  - **Domain-Scoped Dossier Analyst (`POST /api/ai/explain-domain`)**: Explains risk drivers, DNS/RDAP/TLS posture, and next steps grounded strictly in a finding's telemetry.
  - **Global Floating AI Assistant (`POST /api/ai/assistant`)**: Persistent bottom-right assistant across all routes for platform guidance and security Q&A.
- **3D Architectural Walkthrough & Interactive Hero**: Three.js voxel typing hero on `/` and interactive 3D intelligence pipeline walkthrough on `/how-it-works`.
- **Accounts & Persistence**: Firebase Authentication (Google Sign-In) paired with PostgreSQL + Drizzle ORM for persistent scan history and user scanner preferences.

---

## Architecture & Project Structure

```text
.
├── server.ts                       # Express API server, scan job runner, Vite dev/prod static host
├── tsconfig.server.json            # TypeScript config for server/ and src/
├── package.json                    # Scripts and dependencies (Express, Vite, React, Drizzle, GenAI)
├── .env.example                    # Environment variable template (no secrets)
├── firebase-applet-config.json       # Firebase client configuration
├── data/
│   └── fixtures/
│       └── dns_fixture.json        # Deterministic offline DNS/RDAP/TLS fixture dataset
├── server/
│   ├── ai-analyst.ts               # Google GenAI (@google/genai) domain analyst & global assistant
│   ├── confusables.ts              # Unicode confusable skeleton normalization
│   ├── exporters.ts                # CSV, JSON, MISP event, and takedown report generators
│   ├── inspection.ts               # Live HTTP/HTML inspection with SSRF guards
│   ├── intel.ts                    # Geo map data, campaign clusters, Brand DNA, OSINT matrix
│   ├── lures.ts                    # Risky/typo TLD sets and phishing lure token matchers
│   ├── normalize.ts                # Domain/URL normalization and Punycode conversion
│   ├── permutations.ts             # 17 deterministic lookalike domain generators
│   ├── resolver.ts                 # Fixture + live DNS, RDAP, TLS, GeoIP, and cache engine
│   ├── scoring.ts                  # Multi-factor risk scoring, tiers, confidence, business impact
│   ├── similarity.ts               # Damerau-Levenshtein similarity engine
│   ├── types.ts                    # Shared backend TypeScript schemas
│   └── url-risk.ts                 # Single-URL risk and severity evaluator
├── src/
│   ├── db/
│   │   ├── drizzle.config.ts       # Drizzle Kit PostgreSQL configuration
│   │   ├── index.ts                # pg Pool + Drizzle ORM client
│   │   ├── schema.ts               # PostgreSQL tables: users, scans, user_preferences
│   │   ├── users.ts                # User upsert helpers
│   │   ├── scans.ts                # Saved scan CRUD helpers
│   │   └── preferences.ts          # User scanner preference helpers
│   ├── lib/
│   │   └── firebase-admin.ts       # Firebase Admin SDK initialization for token verification
│   └── middleware/
│       └── auth.ts                 # Express optionalAuth / requireAuth Bearer middleware
└── frontend/
    ├── index.html                  # SPA HTML entry point
    ├── vite.config.ts              # Vite config (port 3000, /api proxy, Tailwind v4)
    ├── tsconfig.json               # Frontend TypeScript configuration
    ├── tests/                      # Contract, Vite proxy, and integration tests
    └── src/
        ├── App.tsx                 # Client-side router (/, /how-it-works, /demo, /signin, /dashboard)
        ├── index.css               # Global Tailwind v4 & PROTEUS stylesheet imports
        ├── api/normalize.ts        # API request/response normalizers
        ├── data/demoExampleScan.ts # Interactive landing-page demo dataset
        ├── lib/                    # Auth context, account context, Firebase, filters, presentation
        ├── proteus/                # Three.js 3D scenes & scoped stylesheets
        ├── types/proteus-api.ts    # Frontend API DTO types
        └── components/
            ├── FloatingAiAssistant.tsx     # Persistent bottom-right AI chat widget
            ├── DomainAiPanel.tsx           # Dossier domain-scoped AI analyst
            ├── ProteusWorkbench.tsx        # Main security workbench & launch scanner
            ├── UrlRiskEvaluator.tsx        # Single-URL risk calculator view
            ├── DemoDashboardPreview.tsx    # Interactive homepage preview
            ├── ProteusVoxelHero.tsx        # 3D voxel hero section
            ├── ProteusBriefing3D.tsx       # 3D architectural briefing
            ├── ProteusLandingSections.tsx  # Executive summary, capabilities, licensing
            ├── ProteusAboutUs.tsx          # Platform overview & mission
            ├── SignInPage.tsx              # Google Sign-In flow
            ├── SiteStickyHeader.tsx        # Global navigation header
            ├── UserProfileControl.tsx      # Account profile & saved settings modal
            └── workbench/
                ├── DossierPane.tsx         # Finding dossier tabs (Overview, AI, Infra, DNA, OSINT)
                ├── TakedownModal.tsx       # Registrar/host takedown packet & MISP modal
                ├── WorldThreatMap.tsx      # Interactive d3-geo global threat map
                └── shared.tsx              # Shared workbench formatting helpers
```

---

## Tech Stack

- **Backend**: Node.js, Express 4, TypeScript (`tsx`)
- **Frontend**: React 19, Vite 8, Tailwind CSS v4, Three.js, `d3-geo` + `topojson-client` (`world-atlas`), `lucide-react`, `motion`
- **AI**: Google GenAI SDK (`@google/genai`) using `gemini-4-hydrogen`
- **Database**: PostgreSQL with `pg` & Drizzle ORM (`drizzle-orm`, `drizzle-kit`)
- **Authentication**: Firebase Authentication (client) + `firebase-admin` (server Bearer token verification)

---

## Environment Configuration

Create a `.env` file in the project root (or configure secrets in your deployment environment). See `.env.example` for the template:

| Variable | Required | Description |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | Required for AI features | Server-side Google Gemini API key used by `POST /api/ai/explain-domain` and `POST /api/ai/assistant`. Never exposed to the browser. |
| `PORT` | Optional (default `3000`) | HTTP port for the Express + Vite server. |
| `VIRUSTOTAL_API_KEY` | Optional | Enables VirusTotal domain reputation lookups during `Live Enrich` scans (takes priority over URLhaus when both are set). |
| `URLHAUS_AUTH_KEY` | Optional | Enables URLhaus reputation lookups during `Live Enrich` scans. |
| `PROTEUS_API_TARGET` | Optional | Upstream API proxy target when running `frontend` standalone with Vite dev proxy (defaults to `http://127.0.0.1:8000`). |
| `SQL_HOST` | Required for DB persistence | PostgreSQL host for saved scans and user preferences. |
| `SQL_USER` | Required for DB persistence | PostgreSQL runtime user. |
| `SQL_PASSWORD` | Required for DB persistence | PostgreSQL runtime password. |
| `SQL_DB_NAME` | Required for DB persistence | PostgreSQL database name. |
| `SQL_ADMIN_USER` | Required for migrations | PostgreSQL admin user for `drizzle-kit` schema updates. |
| `SQL_ADMIN_PASSWORD` | Required for migrations | PostgreSQL admin password for `drizzle-kit` schema updates. |

---

## Getting Started

### 1. Install Dependencies

```bash
npm install
```

### 2. Push Database Schema (if using PostgreSQL persistence)

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts
```

### 3. Run in Development Mode

Starts the Express API server with Vite middleware mounted on port `3000`:

```bash
npm run dev
```

Open `http://localhost:3000`.

### 4. Build & Run in Production

```bash
npm run build
NODE_ENV=production npm start
```

### 5. Typecheck & Test

```bash
npm run lint
npm test
```

---

## API Reference

### Domain Scanning & Enrichment
- `POST /api/scan` — Start a brand scan job (`brand`, `scan_pass`, `online_enrich`, `inspect_websites`, `allowlist`). Returns `{ scan_id, status }`.
- `GET /api/scan/:scan_id/status` — Poll scan progress, current step, and finding count.
- `GET /api/scan/:scan_id/results` — Retrieve completed scan results, findings, geo data, impact summary, and campaign clusters.
- `POST /api/inspect-url` — Evaluate risk and infrastructure telemetry for a single URL (`url`, optional `brand`).

### AI Security Analyst
- `POST /api/ai/explain-domain` — Domain-scoped Gemini 4 Hydrogen explanation grounded in a finding's telemetry (`domain`, `finding`, optional `question`, `history`).
- `POST /api/ai/assistant` — Global Gemini 4 Hydrogen assistant endpoint for the persistent bottom-right chat widget (`message`, optional `history`, `context`).

### Exports & Takedown Packets
- `GET /api/export/csv?scan_id=...` — Download findings as CSV.
- `GET /api/export/json?scan_id=...` — Download findings and clusters as JSON.
- `GET /api/export/misp/:domain?scan_id=...` — Download a MISP-compatible threat event JSON for a finding.
- `GET /api/takedown/:domain?scan_id=...&channel=...` — Generate a registrar/hosting abuse takedown report and MISP event.

### User Accounts, Preferences & Scan History (Firebase Bearer Auth)
- `POST /api/auth/sync` — Upsert authenticated user record in PostgreSQL.
- `GET /api/preferences` / `PUT /api/preferences` — Read or update saved scanner defaults and allowlist.
- `GET /api/history/scans` — List saved scans for the signed-in user.
- `GET /api/history/scans/:scan_id` — Load and hydrate a previously saved scan.
- `DELETE /api/history/scans/:scan_id` — Delete a saved scan.

---

## Security Controls

- **Server-Side Secret Isolation**: `GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`, and database credentials are read exclusively on the server via `process.env` and never bundled into client assets.
- **AI Guardrails & Rate Limiting**: Both `/api/ai/explain-domain` and `/api/ai/assistant` enforce per-IP sliding-window rate limits (25 requests/60s), prompt-injection/abuse pattern filtering, and structured output constraints.
- **SSRF Prevention**: `server/inspection.ts` blocks private, loopback, link-local, and `.local`/`.internal` targets and caps redirect hops (`MAX_REDIRECTS = 5`) and response timeouts.
- **Authenticated Persistence**: User history and preference endpoints require verified Firebase ID tokens via `requireAuth` (`src/middleware/auth.ts`).
