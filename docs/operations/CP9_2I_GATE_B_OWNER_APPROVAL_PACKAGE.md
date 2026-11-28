# CP9.2I Gate B — Owner Approval Package (B1)

Anything not marked APPROVED with explicit owner evidence is **PENDING**. Silence is not approval. No deployment, cloud resource, DNS change or migration has occurred.

## A. Decision items

| ID | Decision | Proposed decision | Alternatives | Risks | Cost | Exact action requiring authorization | Status |
|---|---|---|---|---|---|---|---|
| B-01 | Staging hosting provider | Fly.io backend + Cloudflare Pages frontend | Small VPS; local disposable Docker (not shareable) | Fly Chromium sandbox unverified; shared IPv4; single-machine SPOF | Fly ~$6.70/mo; Pages $0 | Create provider apps only after approval | PENDING |
| B-02 | Estimated monthly cost | Approve ~$6.70–$26.70/mo ceiling (Fly + Free Neon; Launch database if needed) | Lower-cost VPS ~$7–9/mo but higher ops burden; higher-cost managed platforms | Usage-based Neon billing; dedicated IPv4 +$2/mo; egress $0.02/GB | See B-01 | Set billing ceiling and payment method | PENDING |
| B-03 | Staging backend identity | `proteus-staging-<owner-suffix>` in Fly `iad`, one machine | Another region/provider | Wrong-tenant deployment | Included | Replace `app = "proteus-staging-REPLACE"` in `fly.toml` | PENDING |
| B-04 | Staging frontend identity | Cloudflare Pages project with owner-controlled HTTPS hostname | VPS-hosted static site | CORS/origin mismatch | $0 | Create Pages project and set `PROTEUS_API_ORIGIN` | PENDING |
| B-05 | Isolated staging PostgreSQL | Separate Neon project (or explicitly isolated branch), fresh credentials | Fly Managed Postgres (~$38/mo verified); VPS-local PostgreSQL | Accidental reuse of shared dev/prod data | $0 Free tier, ~$5–20 Launch estimate | Create the isolated database and supply resource ID | PENDING |
| B-06 | Staging secrets | Provider secret stores; HMAC active ≥32 chars, key ID, optional previous key; rate-limit secret ≥16 chars | Owner-managed KMS | Weak/forgotten keys; token forgery | $0 | Generate and inject secrets; never commit or print | PENDING |
| B-07 | Migration execution | Run `alembic upgrade head` on verified staging DB after backup/PITR confirmation | Forward-only deployment with schema pre-provisioning | Wrong-target migration; destructive downgrade | $0 | Authorize exact migration window and operator | PENDING |
| B-08 | HTTPS/CORS/cookies | HTTPS-only, explicit staging origins, Secure SameSite=Lax cookies | None acceptable | Session/CSRF failures | $0 | Confirm exact origins and cookie settings | PENDING |
| B-09 | DNS test domain | Project-controlled domain/subdomain supplied by owner | Controlled fixture only (no live DNS) | Unauthorized DNS impact | Domain renewal only | Name the exact domain and zone | PENDING |
| B-10 | TXT record create/remove | Bounded window, named operator, cleanup after test | No live test | External DNS change | $0 | Grant TXT edit permission and window | PENDING |
| B-11 | Retention policy | 12-month audit retention; destructive cleanup disabled | Shorter retention | Privacy/operational uncertainty | $0 | Approve policy and any future deletion job | PENDING |
| B-12 | Conflict adjudication | Manual evidence-based review by named operator; no automatic takeover | Automated takeover (rejected) | Cross-tenant takeover risk | $0 | Name adjudicator and escalation path | PENDING |
| B-13 | Monitoring thresholds | 5xx >2%/10 min, ready 503 twice, any HMAC/browser launch failure | Provider defaults | Blind operations or alert noise | $0 | Approve provisional thresholds and alert channel | PENDING |
| B-14 | Rollback strategy | Redeploy previous image/feature-disable; forward-fix schema; PITR/branch restore only if catastrophic | Destructive Alembic downgrade (rejected) | Downtime, data loss | $0 | Approve rollback decision authority | PENDING |
| B-15 | Gate B2 deployment | Separate explicit authorization with change window and named operator | Remain at B1 | Unauthorized deployment | As above | Issue written Go/No-Go after all above are resolved | PENDING |

## B. Owner decisions needed to unblock

1. Choose B-01 primary/fallback and confirm the cost ceiling.
2. Supply backend and frontend identities (B-03/B-04) and isolated database resource ID (B-05).
3. Provision secrets (B-06) and approve migration window (B-07).
4. Confirm HTTPS/CORS/cookie values (B-08).
5. Supply the authorized DNS domain and TXT permission (B-09/B-10) only if live DNS validation is desired.
6. Approve operational policies (B-11–B-14).
7. Issue separate Gate B2 authorization (B-15).

## C. Prepared artifacts available for B2

`Dockerfile`, `.dockerignore`, `fly.toml`, `deploy/staging.env.example`, `scripts/write_pages_redirects.mjs`, `scripts/verify_staging.py`, `tests/test_cp8_deployment_manifest.py`, `docs/architecture/CP9_2I_GATE_B_STAGING_ARCHITECTURE.md`, `docs/validation/CP9_2I_GATE_B1_PREPARATION_REPORT.md`, `docs/operations/CP9_2I_STAGING_DEPLOYMENT_RUNBOOK.md`.

All contain placeholders or offline checks only. None have been executed against external infrastructure.
