# FINAL-02B — Zero-Cost Hosting Assessment

Verified 2026-12-09. Goal: $0.00 recurring, no payment method, no auto-overage.

## Selected architecture

| Layer | Provider / plan | Cost |
|---|---|---|
| Application (frontend + backend, same origin) | Render Free Web Service, `PROTEUS`, frankfurt | $0.00 |
| PostgreSQL | Neon Free, `proteus-demo-db`, PG16, aws-eu-central-1 | $0.00 |

Render serves the static SPA and FastAPI on one origin, so Cloudflare Pages was not
required for the demonstration.

## Candidate evaluation (current terms)

| Provider | Free offering | Verdict |
|---|---|---|
| Render | Free web service: 512 MB, 0.1 CPU, sleeps after 15 min idle, 750 instance-hours/month | **Selected** (no paid upgrade; sleeps/suspends rather than bills) |
| Neon | Free: 0.5 GB storage/project, 100 CU-hours/month, scale-to-zero | **Selected** |
| Fly.io | No free tier for accounts created after Oct 2024 | Excluded |
| Koyeb | Free Starter closed to new signups since 2026-02-17 | Excluded |
| Railway | Free tier removed (one-off trial credit) | Excluded |
| Vercel Hobby | Free but non-commercial-only terms | Excluded (licence risk for capstone/startup) |
| Cloudflare Pages | Free static hosting | Not used (same-origin Render already serves SPA) |

## Overage / billing safeguards

- No payment method was added and no paid plan/trial activated during this work.
- Render free has no paid overage: it sleeps and is suspended when the 750 h allowance ends.
- Neon free caps storage (0.5 GB/project) and compute (100 CU-hours/month); no paid plan.
- The owner must keep the workspace on the free plan; do not upgrade to remove sleep.

## Resource fit notes

- Local backend startup RSS ~125 MB; Render free has 512 MB. Chromium live URL
  inspection was not exercised; it may be constrained by 512 MB.
- Neon PG16 project logical size is small (well under 0.5 GB) for the synthetic demo.

## Actual expenditure

**$0.00** to date; expected recurring **$0.00**.
