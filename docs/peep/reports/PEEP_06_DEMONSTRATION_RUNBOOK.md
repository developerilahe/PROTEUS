# PEEP-06 — Capstone Demonstration Runbook

## Demonstration goal

Show one coherent PROTEUS workflow: login → synthetic suspicious-brand investigation → evidence and risk → history/relationships → AI analysis → contextual assistant → AI report creation/edit → executive and detailed PDFs → existing export/provider configuration → benign/ambiguous contrast.

**Estimated duration:** 12–15 minutes for the primary flow; 5 minutes for the benign contrast and close.

## Preconditions

- Validated code commit and hosted CI green.
- Disposable PostgreSQL 16 with restricted roles and migration head `0023_demo_pool_function_owner`.
- Synthetic demo organization/accounts only.
- No live provider request unless separately approved. The default rehearsal uses the controlled transport and is labelled as controlled, never as newly generated live AI.
- Executive and detailed PDFs from the saved report are available offline.

## Required environment

Use a local `.env`/shell file that is **not committed**. Required categories:

```text
PROTEUS_DATABASE_URL=postgresql+asyncpg://proteus_app:...@127.0.0.1:<port>/proteus
PROTEUS_MIGRATION_DATABASE_URL=postgresql+asyncpg://proteus_owner:...@127.0.0.1:<port>/proteus
PROTEUS_DB_SSLMODE=disable
PROTEUS_MAILER=unconfigured
PROTEUS_ALLOWED_ORIGINS=http://127.0.0.1:<frontend-port>
PROTEUS_RATE_LIMIT_SECRET=<local-random>
PROTEUS_DOMAIN_VERIFICATION_KEY=<local-random>
PROTEUS_COOKIE_SECURE=false
PROTEUS_ORG_AI_ACTIVE_KEY_ID=<local-key-id>
PROTEUS_ORG_AI_KEYS={"<local-key-id>":"<base64-32-byte-key>"}
```

For the controlled rehearsal, use the deterministic fixture harness. For an approved live demo, add only the approved provider credentials and label the output as live.

## Database preparation

```bash
docker run -d --name proteus-demo-db \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=<local> \
  -e POSTGRES_DB=proteus -p 127.0.0.1:55434:5432 postgres:16
```

Run the three role bootstrap scripts from `deploy/dev/init/` with the local passwords, then:

```bash
python -m alembic upgrade head
```

Verify the restricted roles are not superuser and do not have `BYPASSRLS`. Do not connect to shared Neon or production.

## Demo account and investigation preparation

- Use `scripts/create_demo_data.py` only against the disposable database. It marks observations `data_provenance: synthetic_fixture`.
- Alternatively create the account and investigation through the UI; the controlled harness does this through real API/browser flows.
- Confirm the demo organization is explicitly allowlisted only if demonstrating anonymous Kilo mode. Demo mode must remain off by default for ordinary organizations.
- Keep a saved investigation, report, conversation and both PDFs for offline contingency.

## Startup

Terminal 1 (backend):

```bash
uvicorn app:app --host 127.0.0.1 --port 8000
```

Terminal 2 (frontend):

```bash
cd frontend
PROTEUS_API_TARGET=http://127.0.0.1:8000 npm run dev -- --host 127.0.0.1 --port 3000
```

Open `http://127.0.0.1:3000`. Check `/health/live` and `/health/ready` before presenting.

## Navigation sequence

1. **Login** with the demo account. Confirm the organization in the header.
2. **Launch scan** for the synthetic brand/domain (or open the prepared scan).
3. **Wait for completion**; open the scan dossier.
4. **Review candidates**: similarity, DNS, RDAP, TLS, IP/ASN, website/visual/behavioral evidence, risk, confidence, business impact.
5. Point out observed vs derived vs unavailable/contradictory labels. State that unavailable is not a clean result.
6. Open **History/Infrastructure**; explain why shared hosting is not common ownership.
7. Open **AI Analyst**. Request analysis. Verify citations and the advisory label; authoritative scores do not change.
8. Ask one approved synthetic question and one follow-up in the assistant; show context and uncertainty.
9. Open the **Saved investigation report** card; click **Generate AI report**. Wait for “AI report generated and saved.”
10. Edit one narrative field; **Save draft version**; show version history.
11. Select **Executive**, click **Download selected PDF**; select **Detailed**, download again.
12. Show JSON/CSV/STIX export or the integration settings page; clarify that SIEM is structured export unless a live connector is configured.
13. Show organization AI provider/model configuration without revealing secrets.
14. Switch to the **benign/ambiguous** case; explain why similarity and valid TLS do not prove maliciousness.

## Expected screen states

- Login succeeds; no unhandled console error.
- Scan page shows findings and evidence, not an infinite loader.
- AI panel shows availability and citations; errors are visible, not silent.
- Report card shows version/status and both download controls.
- PDFs open and contain the expected executive/detailed narrative.
- Foreign-tenant URL is denied; no cached organization data appears after switching.

## Provider availability check

Before a live segment, verify the exact free model/access conditions and remaining budget. Reconcile the historical attempt ledger. The approved live smoke would be at most four external inference attempts, no retries/fallback, synthetic evidence only, $0 spend. **This runbook does not itself authorise live inference.**

If the provider is unavailable, say so and use saved historical outputs. Do not silently substitute controlled output for live output.

## Troubleshooting

| Symptom | Check |
|---|---|
| Backend won't start | DB URL, migration head, port, env file, health log |
| 500 on report creation | Tenant/RLS context, org AI config, controlled provider fixture |
| Report generation disabled | Organization AI mode/credential state; demo allowlist/synthetic provenance |
| PDF fails | Report version exists, snapshot present, authorized tenant |
| Empty AI citations | Evidence context missing or provider fixture mismatch; do not present as success |
| Foreign tenant appears accessible | Stop; treat as P0 and investigate immediately |
| Frontend can't reach API | `PROTEUS_API_TARGET`, allowed origins, CORS/CSRF |

## Safe shutdown

Stop frontend and backend, then the disposable container. Do not delete the saved offline report/PDF evidence until after the presentation. Never commit the local env file.

## Offline contingency

Open the saved investigation, saved report, conversation transcript and both PDFs from `docs/peep/artifacts/peep06_pdf/` or the presentation cache. Label them **saved historical/controlled** results. Do not claim they were generated live during the session.
