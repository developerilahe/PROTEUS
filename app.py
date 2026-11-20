from pathlib import Path
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from core.permutations import generate
from core.resolver import DynamicResolver
from core.scoring import analyze_candidate
from core.triage import sort_findings, tier_counts
from core.intel import (
    get_brand_dna, get_precrime_risk, get_drift_status, get_historical_timeline,
    get_osint_intel, build_geo_data, build_campaign_clusters, calculate_aggregate_impact
)
from core.exporters import export_csv, export_json, generate_takedown_report, generate_misp_event

app = FastAPI(title="PROTEUS - Threat Intel")
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
FIXTURE = BASE_DIR / "data" / "fixtures" / "dns_fixture.json"
STATIC_DIR.mkdir(exist_ok=True)

class ScanRequest(BaseModel):
    brand: str
    scan_pass: int = 1
    online_enrich: bool = False
    allowlist: list[str] = ["acmecorp.com", "acmecorp.net"]

@app.post("/api/scan")
def scan_brand(req: ScanRequest):
    resolver = DynamicResolver(FIXTURE)
    candidates = generate(req.brand, max_candidates=2000)
    allowlist = set(a.lower() for a in req.allowlist)
    allowlist.add(req.brand.lower())

    findings = []
    for c in candidates:
        if c.registrable.lower() in allowlist: continue
        facts = resolver.lookup(c.registrable)
        f = analyze_candidate(req.brand, c, facts, allowlist=allowlist)
        if f: findings.append(f)
            
    ordered = sort_findings(findings)
    geo = build_geo_data(ordered)
    clusters = build_campaign_clusters(ordered)
    impact = calculate_aggregate_impact(ordered)
    
    results = []
    now = datetime.now(timezone.utc)
    
    for f in ordered:
        dna = get_brand_dna(req.brand, f, req.scan_pass)
        precrime = get_precrime_risk(f)
        drift, drift_data = get_drift_status(f, req.scan_pass)
        osint = get_osint_intel(req.brand, f, req.online_enrich)
        timeline = get_historical_timeline(f)
        
        is_live = f.facts and f.facts.is_live
        if drift: status = "DRIFT DETECTED"
        elif precrime: status = "PRECRIME"
        elif is_live: status = "LIVE INFRA"
        else: status = "UNRESOLVED"
        
        results.append({
            "domain": f.candidate.domain,
            "punycode": f.candidate.ascii_form,
            "registrable": f.candidate.registrable,
            "tier": f.tier,
            "score": f.score,
            "similarity_pct": f.similarity_pct,
            "mutation_type": f.mutation_type,
            "status": status,
            "osint": osint,
            "timeline": timeline,
            "signals": [{"key": s.key, "label": s.label, "points": s.points} for s in f.signals],
            "dns": {
                "a": f.facts.a_records if f.facts else [],
                "aaaa": f.facts.aaaa_records if f.facts else [],
                "mx": f.facts.mx_records if f.facts else [],
                "ns": f.facts.ns_records if f.facts else [],
                "spf": bool(f.facts and f.facts.spf),
                "dmarc": bool(f.facts and f.facts.dmarc),
                "asn": f.facts.asn if f.facts and f.facts.asn else "N/A",
                "asn_org": f.facts.asn_org if f.facts and f.facts.asn_org else "N/A",
                "country": f.facts.country if f.facts and f.facts.country else "N/A",
                "infra_role": f.facts.infra_role if f.facts and f.facts.infra_role else "N/A",
                "netblock": f.facts.netblock if f.facts and f.facts.netblock else "N/A",
                "rdns": f.facts.rdns if f.facts and f.facts.rdns else "N/A",
                "abuse_contact": f.facts.abuse_contact if f.facts and f.facts.abuse_contact else "N/A",
            },
            "rdap": {
                "registrar": f.facts.registrar if f.facts and f.facts.registrar else "N/A",
                "created_days_ago": f.facts.created_days_ago if f.facts and f.facts.created_days_ago is not None else None,
                "first_seen": (now - timedelta(days=f.facts.created_days_ago)).isoformat() if f.facts and f.facts.created_days_ago is not None else None,
                "last_checked": now.isoformat(),
            },
            "tls": {
                "issuer": f.facts.tls_issuer if f.facts and f.facts.tls_issuer else "N/A",
                "subject": f.facts.tls_subject if f.facts and f.facts.tls_subject else "N/A",
                "sans": f.facts.tls_sans if f.facts else [],
                "not_before": f.facts.tls_not_before if f.facts and f.facts.tls_not_before else "N/A",
                "not_after": f.facts.tls_not_after if f.facts and f.facts.tls_not_after else "N/A",
                "fingerprint": f.facts.tls_fingerprint if f.facts and f.facts.tls_fingerprint else "N/A",
            },
            "dna": dna,
            "precrime": precrime,
            "drift": drift,
            "drift_data": drift_data,
        })

    app.state.last_scan = {
        "brand": req.brand,
        "generated": len(candidates),
        "tiers": tier_counts(ordered),
        "impact": impact,
        "findings": results,
        "geo": geo,
        "clusters": clusters,
        "raw_findings": ordered,
    }
    return app.state.last_scan

@app.get("/api/export/csv")
def get_csv():
    scan = getattr(app.state, "last_scan", None)
    if not scan: return Response("No data", status_code=404)
    return Response(export_csv(scan["raw_findings"]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=proteus_triage.csv"})

@app.get("/api/export/json")
def get_json():
    scan = getattr(app.state, "last_scan", None)
    if not scan: return Response("No data", status_code=404)
    return Response(export_json(scan["raw_findings"], scan["brand"]), media_type="application/json", headers={"Content-Disposition": "attachment; filename=proteus_triage.json"})

@app.get("/api/takedown/{domain}")
def get_takedown(domain: str, channel: str = "Domain Registrar"):
    scan = getattr(app.state, "last_scan", None)
    if not scan: return {"error": "No scan"}
    for f in scan["raw_findings"]:
        if f.candidate.domain == domain:
            if not f.facts or not f.facts.is_live:
                return {"error": "No active hosting observed. Takedown not applicable."}
            return {"report": generate_takedown_report(f, channel), "misp": generate_misp_event(f)}
    return {"error": "Not found"}

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
@app.get("/")
def read_index(): return FileResponse(STATIC_DIR / "index.html")