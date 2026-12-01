# PEEP Prospective Discovery Evaluation Protocol

## Purpose

Define the protocol for a prospective (forward-looking) discovery effectiveness
evaluation that avoids the temporal incompatibility problems of retrospective
replay.

## Study Lifecycle

1. **Initialize** — Create study with brand list and configuration.
2. **Freeze brands** — Brand profiles become immutable (hash recorded).
3. **Freeze config** — Discovery strategy configuration becomes immutable.
4. **Import observations** — Dated observation snapshots imported (append-only).
5. **Generate predictions** — Candidate generation and ranking executed.
6. **Seal predictions** — Predictions become immutable (hash recorded). No further
   observations or configuration changes allowed.
7. **Import outcomes** — Independently obtained outcome labels imported.
   Predictions are NOT modified.
8. **Evaluate** — Matured cohorts evaluated against sealed predictions.

## Key Invariants

- Predictions are sealed BEFORE outcome labels are available.
- Outcome ingestion does NOT modify historical predictions.
- Configuration changes require a new study version.
- Every prediction preserves: canonical identity, brand reference, observation
  timestamp, prediction timestamp, source attribution, config version, rank,
  selection budget, evidence availability.
- Hash-linked manifests prevent tampering.
- Temporal compatibility validated (observation timestamp <= prediction timestamp).

## Observation Sources

### WhoisDS NRD (Free)
- URL: https://www.whoisds.com/newly-registered-domains
- Cost: $0
- Frequency: Daily (~70,000 domains)
- Retention: 3 days (free tier)
- Permissions: Free reuse including commercial
- Download: `https://www.whoisds.com//whois-database/newly-registered-domains/{base64_date}.zip/nrd`

### Outcome Sources (Requires Owner Approval)
- PhishTank: https://phishtank.org/ (API key required, free, research use)
- OpenPhish: https://openphish.com/ (community feed, research use)

## Budget

- Max new transfers: 2 GB
- Max extracted data: 8 GB
- Max acquisition requests: 300
- Max metadata records: 100,000 (PROPOSED INCREASE: 2,500,000 for 30-day study)
- Financial expenditure: $0

## Constraints

- No shared Neon access
- No live AI requests
- No active website inspections
- No production scoring changes
- No production discovery activation
- No deployment
- Continuous external collection requires separate owner approval
- Reserved 10,995 final test samples remain sealed (no predictions)

## Retention

WhoisDS free tier provides 3 days of historical data. For a 30-day study with
14-30 day outcome follow-up, candidate identities and metadata must be persisted
locally for at least 44-60 days. Local storage is permitted (outside Git).

## Commands

```bash
# Initialize study
python evaluation/prospective_runner.py init --study-id my_study --brands brand1 brand2

# Freeze brand profiles
python evaluation/prospective_runner.py freeze-brands --study-id my_study --brands brand1 brand2

# Freeze configuration
python evaluation/prospective_runner.py freeze-config --study-id my_study --config config.json

# Import observations
python evaluation/prospective_runner.py import-obs --study-id my_study --date 2026-12-01 --file obs.json

# Generate predictions
python evaluation/prospective_runner.py gen-preds --study-id my_study --brand brand1 --candidates cands.json

# Seal predictions (immutable)
python evaluation/prospective_runner.py seal --study-id my_study

# Import outcomes (after follow-up period)
python evaluation/prospective_runner.py import-outcomes --study-id my_study --date 2026-12-15 --file outcomes.json

# Evaluate
python evaluation/prospective_runner.py evaluate --study-id my_study
```
