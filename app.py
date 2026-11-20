from pathlib import Path
from fastapi import FastAPI, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from core.permutations import generate
from core.resolver import FixtureResolver
from core.scoring import analyze_candidate
from core.triage import sort_findings, tier_counts
from core.intel import get_brand_dna, get_precrime_risk, get_drift_status, build_constellation_graph
from core.exporters import export_csv, generate_takedown_report, generate_exec_summary

app = FastAPI(title="Lookalike Sentinel")
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
FIXTURE = BASE_DIR / "data" / "fixtures" / "dns_fixture.json"
STATIC_DIR.mkdir(exist_ok=True)

class ScanRequest(BaseModel):
    brand: str
    scan_pass: int = 1
    allowlist: list[str] = ["acmecorp.com", "acmecorp.net"]

@app.post("/api/scan")
def scan_brand(req: ScanRequest):
    resolver = FixtureResolver(FIXTURE)
    candidates = generate(req.brand, max_candidates=1500)
    allowlist = set(a.lower() for a in req.allowlist)
    allowlist.add(req.brand.lower())

    findings = []
    for c in candidates:
        if c.registrable.lower() in allowlist: continue
        facts = resolver.lookup(c.registrable)
        f = analyze_candidate(req.brand, c, facts, allowlist=allowlist)
        if f: findings.append(f)
            
    ordered = sort_findings(findings)
    graph = build_constellation_graph(ordered)
    
    results = []
    for f in ordered:
        dna = get_brand_dna(f, req.scan_pass)
        precrime = get_precrime_risk(f)
        drift, drift_data = get_drift_status(f, req.scan_pass)
        
        results.append({
            "domain": f.candidate.domain,
            "punycode": f.candidate.ascii_form,
            "tier": f.tier,
            "score": f.score,
            "signals": [{"key": s.key, "label": s.label, "points": s.points, "evidence": s.evidence} for s in f.signals],
            "dns": {
                "a": f.facts.a_records if f.facts else [],
                "mx": f.facts.mx_records if f.facts else [],
            },
            "dna": dna.__dict__ if dna else None,
            "precrime": precrime,
            "drift": drift,
            "drift_data": drift_data,
        })

    app.state.last_scan = {
        "brand": req.brand,
        "generated": len(candidates),
        "tiers": tier_counts(ordered),
        "findings": results,
        "graph": graph,
        "raw_findings": ordered
    }
    return app.state.last_scan

@app.get("/api/export/csv")
def get_csv():
    scan = getattr(app.state, "last_scan", None)
    if not scan: return Response("No data", status_code=404)
    csv_data = export_csv(scan["raw_findings"])
    return Response(csv_data, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=triage_report.csv"})

@app.get("/api/export/summary")
def get_summary():
    scan = getattr(app.state, "last_scan", None)
    if not scan: return Response("No data", status_code=404)
    summary = generate_exec_summary(scan["brand"], scan["raw_findings"], scan["generated"])
    return Response(summary, media_type="text/markdown", headers={"Content-Disposition": "attachment; filename=executive_summary.md"})

@app.get("/api/takedown/{domain}")
def get_takedown(domain: str):
    scan = getattr(app.state, "last_scan", None)
    if not scan: return {"error": "No scan"}
    for f in scan["raw_findings"]:
        if f.candidate.domain == domain:
            return {"report": generate_takedown_report(f)}
    return {"error": "Not found"}

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
@app.get("/")
def read_index(): return FileResponse(STATIC_DIR / "index.html")