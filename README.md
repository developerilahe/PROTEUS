# PROTEUS — Enterprise Brand Abuse & Lookalike Domain Intelligence Engine

FastAPI backend + vanilla HTML/CSS/JS frontend. 100% offline-first,
deterministic fixtures, optional read-only live DNS enrichment.

## Run

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload --port 8000