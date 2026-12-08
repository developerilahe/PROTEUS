# FINAL-02B — Operational Runbook (Hosted Demo)

## 1. Environment

- Public app: https://proteus-vo4g.onrender.com (same origin for SPA + API)
- Render service: `srv-dcc4h840916s73eg9blg` (`PROTEUS`), plan free, region frankfurt
- Neon project: `proteus-demo-db` (`icy-recipe-41627670`), PG16, branch `br-cold-feather-bg6ejmmz`
- Runtime role: `proteus_app`; migration role: `proteus_owner`

## 2. Wake / health checks (before presenting)

1. Open https://proteus-vo4g.onrender.com/health/ready — expect
   `{"status":"ready","database":"ok"}` (first request after ~15 idle minutes may take ~1 min).
2. Open the landing page and confirm the Evidence Architecture 3D/marble-bust section renders.
3. Sign in with a demo account (see §3) and confirm the demo organization is active.
4. Open the seeded investigation and confirm 4 domains and evidence load.

## 3. Demo accounts and organization

- Org A (brand impersonation): `8264782d-fb3c-48c7-beff-0a21ace552ac`
- Org B (ambiguous): `f1b1cdf4-2b99-4d53-b27f-6cc7925bfe3a`
- Seeded users: `demo-analyst-a@example.test`, `demo-analyst-b@example.test`
- Password: the value used by `scripts/create_demo_data.py` (not printed here).
- Seeded scans: A `96aedad4-e25d-44bd-a52e-e32155244346`, B `64c63611-88ab-4f6c-9e86-7d19b9d2a93a`

## 4. Presentation flow (no live AI/provider calls required)

1. Landing page + 3D Evidence Architecture.
2. Sign in; open Organizations; select "Demo Analyst Org A".
3. Open the seeded investigation; review domains, evidence, risk/confidence.
4. Open History and Relationships tabs (stored synthetic observations).
5. Show the AI Investigation Assistant panel (status AI AVAILABLE). Do not send a
   question unless live inference is separately approved.
6. Show the Saved investigation report / Generate AI report controls (do not generate).
7. Organization AI settings page (provider-independent slots preserved).

## 5. If the external provider is needed

Live AI is NOT executed by default. If the owner grants separate approval
(max 4 attempts), use the real hosted UI for: investigation analysis, first and
follow-up assistant questions, and one report generation. Otherwise present the
saved local outputs and clearly say they are saved, not newly generated.

## 6. Local fallback (validated)

```powershell
# Disposable PostgreSQL 16 (Docker) on 127.0.0.1:55440, then:
docker start peep05a-test-db
cd C:\Users\hm\Desktop\PROTEUS
$env:PROTEUS_DATABASE_URL="postgresql+asyncpg://proteus_owner:…@127.0.0.1:55440/proteus"
$env:PROTEUS_MIGRATION_DATABASE_URL=$env:PROTEUS_DATABASE_URL
python -m alembic upgrade head
# backend + frontend as documented in PEEP_05_DEMO_RUNBOOK.md
```

Local synthetic investigations, saved AI outputs, conversation history, reports and
exported PDFs are retained. If hosting or provider access fails, switch to local and
disclose that results are saved.

## 7. Rollback

- Application: redeploy a previous validated commit from Render (manual deploy of a
  known-good SHA). The current validated code SHA is `9b699b52a4d08585c54ab65852cb8c1e62bc95bf`.
- Database: do NOT downgrade `0024_nullable_investigation` if standalone URL evidence
  rows exist (the downgrade re-adds NOT NULL). Use Neon PITR/branch restore where needed.
- No destructive database operations are performed by this runbook.
