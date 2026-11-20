from pathlib import Path
from datetime import datetime, timezone, timedelta
from fastapi.staticfiles import StaticFiles

from fastapi import FastAPI, Response, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from core.permutations import generate
from core.resolver import DynamicResolver
from core.scoring import analyze_candidate
from core.triage import sort_findings, tier_counts
from core.intel import (
    get_brand_dna,
    get_precrime_risk,
    get_drift_status,
    get_historical_timeline,
    get_osint_intel,
    build_geo_data,
    build_campaign_clusters,
    calculate_aggregate_impact,
    build_osint_matrix,
)
from core.exporters import (
    export_csv,
    export_json,
    generate_takedown_report,
    generate_misp_event,
)

app = FastAPI(title="PROTEUS - Threat Intel")

BASE_DIR = Path(__file__).parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
FIXTURE = BASE_DIR / "data" / "fixtures" / "dns_fixture.json"
STATIC_DIR.mkdir(exist_ok=True)


class ScanRequest(BaseModel):
    brand: str
    scan_pass: int = 1
    online_enrich: bool = False
    allowlist: list[str] = Field(
        default_factory=lambda: ["acmecorp.com", "acmecorp.net"]
    )


@app.post("/api/scan")
def scan_brand(req: ScanRequest):
    resolver = DynamicResolver(FIXTURE, online=req.online_enrich)
    candidates = generate(req.brand, max_candidates=2000)
    allowlist = set(a.lower() for a in req.allowlist)
    allowlist.add(req.brand.lower())

    findings = []
    for c in candidates:
        if c.registrable.lower() in allowlist:
            continue
        facts = resolver.lookup(c.registrable)
        f = analyze_candidate(req.brand, c, facts, allowlist=allowlist)
        if f:
            findings.append(f)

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
        osint_matrix = build_osint_matrix(req.brand, f)

        is_live = bool(f.facts and f.facts.is_live)
        if drift:
            status = "DRIFT DETECTED"
        elif precrime:
            status = "PRECRIME"
        elif is_live:
            status = "LIVE INFRA"
        else:
            status = "UNRESOLVED"

        facts = f.facts
        results.append({
            "domain": f.candidate.domain,
            "punycode": f.candidate.ascii_form,
            "registrable": f.candidate.registrable,
            "family": f.candidate.family,
            "rule": f.candidate.rule,
            "tier": f.tier,
            "score": f.score,
            "similarity_pct": f.similarity_pct,
            "mutation_type": f.mutation_type,
            "technique": f.candidate.technique,
            "technique_label": f.candidate.technique.replace("_", " ").title(),
            "initial_importance": f.candidate.importance,
            "initial_weight": f.candidate.weight,
            "status": status,
            "osint": osint,
            "osint_matrix": osint_matrix,
            "timeline": timeline,
            "signals": [
                {"key": s.key, "label": s.label, "points": s.points, "evidence": s.evidence}
                for s in f.signals
            ],
            "dns": {
                "a": list(facts.a_records) if facts else [],
                "aaaa": list(facts.aaaa_records) if facts else [],
                "mx": list(facts.mx_records) if facts else [],
                "ns": list(facts.ns_records) if facts else [],
                "spf": bool(facts and facts.spf),
                "spf_raw": facts.spf if facts else None,
                "dmarc": bool(facts and facts.dmarc),
                "dmarc_raw": facts.dmarc if facts else None,
                "asn": facts.asn if facts and facts.asn else "N/A",
                "asn_org": facts.asn_org if facts and facts.asn_org else "N/A",
                "country": facts.country if facts and facts.country else "N/A",
                "region": facts.region if facts and facts.region else "N/A",
                "infra_role": facts.infra_role if facts and facts.infra_role else "N/A",
                "netblock": facts.netblock if facts and facts.netblock else "N/A",
                "rdns": facts.rdns if facts and facts.rdns else "N/A",
                "abuse_contact": facts.abuse_contact if facts and facts.abuse_contact else "N/A",
                "past_ips": [{"ip": ip, "seen": ts} for ip, ts in (facts.past_ips if facts else ())],
                "source": facts.source if facts else "NO DATA",
            },
            "rdap": {
                "registrar": facts.registrar if facts and facts.registrar else "N/A",
                "created_days_ago": facts.created_days_ago
                if facts and facts.created_days_ago is not None
                else None,
                "first_seen": (now - timedelta(days=facts.created_days_ago)).isoformat()
                if facts and facts.created_days_ago is not None
                else None,
                "last_checked": now.isoformat(),
            },
            "tls": {
                "issuer": facts.tls_issuer if facts and facts.tls_issuer else "N/A",
                "subject": facts.tls_subject if facts and facts.tls_subject else "N/A",
                "sans": list(facts.tls_sans) if facts else [],
                "not_before": facts.tls_not_before if facts and facts.tls_not_before else "N/A",
                "not_after": facts.tls_not_after if facts and facts.tls_not_after else "N/A",
                "fingerprint": facts.tls_fingerprint if facts and facts.tls_fingerprint else "N/A",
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
    if not scan:
        return Response("No scan data available", status_code=404)
    return Response(
        export_csv(scan["raw_findings"]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=proteus_triage.csv"},
    )


@app.get("/api/export/json")
def get_json():
    scan = getattr(app.state, "last_scan", None)
    if not scan:
        return Response("No scan data available", status_code=404)
    return Response(
        export_json(scan["raw_findings"], scan["brand"]),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=proteus_triage.json"},
    )


@app.get("/api/export/misp/{domain}")
def get_misp(domain: str):
    scan = getattr(app.state, "last_scan", None)
    if not scan:
        return Response("No scan data available", status_code=404)
    for f in scan["raw_findings"]:
        if f.candidate.domain == domain:
            misp = generate_misp_event(f)
            import json as _json
            return Response(
                _json.dumps(misp, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=proteus_misp_{domain}.json"
                },
            )
    raise HTTPException(status_code=404, detail="Domain not found in current scan")


@app.get("/api/takedown/{domain}")
def get_takedown(domain: str, channel: str = "Domain Registrar"):
    scan = getattr(app.state, "last_scan", None)
    if not scan:
        return {"error": "No scan data available"}
    for f in scan["raw_findings"]:
        if f.candidate.domain == domain:
            if not f.facts or not f.facts.is_live:
                return {
                    "error": "No active hosting observed. Takedown not applicable."
                }
            return {
                "report": generate_takedown_report(f, channel),
                "misp": generate_misp_event(f),
            }
    return {"error": "Domain not found in current scan"}


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def read_index():
    return FileResponse(STATIC_DIR / "index.html")