"""FastAPI backend serving the UI and scanning endpoint."""
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from core.permutations import generate
from core.resolver import FixtureResolver
from core.scoring import analyze_candidate
from core.triage import sort_findings, tier_counts

app = FastAPI(title="Lookalike Sentinel")

# Paths
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
FIXTURE = BASE_DIR / "data" / "fixtures" / "dns_fixture.json"

STATIC_DIR.mkdir(exist_ok=True)

class ScanRequest(BaseModel):
    brand: str
    allowlist: list[str] = ["acmecorp.com", "acmecorp.net"]

@app.post("/api/scan")
def scan_brand(req: ScanRequest):
    resolver = FixtureResolver(FIXTURE)
    candidates = generate(req.brand, max_candidates=1200)
    findings = []
    
    for c in candidates:
        facts = resolver.lookup(c.registrable)
        f = analyze_candidate(req.brand, c, facts, allowlist=set(req.allowlist))
        if f is not None:
            findings.append(f)
            
    ordered = sort_findings(findings)
    
    # Serialize for frontend
    results = []
    for f in ordered:
        results.append({
            "domain": f.candidate.domain,
            "ascii_form": f.candidate.ascii_form,
            "registrable": f.candidate.registrable,
            "family": f.candidate.family,
            "tier": f.tier,
            "score": f.score,
            "signals": [
                {"key": s.key, "label": s.label, "points": s.points, "evidence": s.evidence}
                for s in f.signals
            ]
        })
        
    return {
        "brand": req.brand,
        "generated": len(candidates),
        "total_findings": len(ordered),
        "tiers": tier_counts(ordered),
        "findings": results
    }

# Serve static files
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.get("/")
def read_index():
    return FileResponse(STATIC_DIR / "index.html")