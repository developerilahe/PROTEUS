import asyncio
from dataclasses import asdict
from pathlib import Path
from datetime import datetime, timezone, timedelta
from uuid import UUID
from typing import Any
from enum import Enum

from fastapi import FastAPI, Response, HTTPException, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from core.enrichment.cache import EnrichmentCache
from core.enrichment.models import LookupStatus
from core.normalize import to_ascii
from core.permutations import generate
from core.resolver import DynamicResolver
from core.scoring import analyze_candidate
from core.triage import sort_findings, tier_counts
from core.models import TIER_ORDER
from core.intel import (
    get_brand_dna,
    get_drift_status,
    get_historical_timeline,
    get_osint_intel,
    build_geo_data,
    build_campaign_clusters,
    calculate_aggregate_impact,
    build_osint_matrix,
)
from core.analysis import assess_domain, calculate_confidence, assess_business_impact
from core.exporters import (
    export_csv,
    export_json,
    generate_takedown_report,
    generate_misp_event,
)
from core.inspection.orchestrator import create_inspection_orchestrator
from core.schemas import (
    ScanRequest,
    ScanResponse,
    ScanProgress,
    ScanResults,
    FindingSchema,
    ScanStatus,
    Tier,
    Status,
    SignalSchema,
    CandidateSchema,
    DnsFactsSchema,
    GeoPointSchema,
    ClusterSchema,
    ImpactSchema,
    TakedownChannel,
    ExportRequest,
    new_scan_id,
    InspectionResultSchema,
)

app = FastAPI(title="PROTEUS - Threat Intel")

BASE_DIR = Path(__file__).parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
FIXTURE = BASE_DIR / "data" / "fixtures" / "dns_fixture.json"
ENRICHMENT_CACHE = EnrichmentCache()
STATIC_DIR.mkdir(exist_ok=True)

# Dedicated inspection service (lifecycle managed by app startup/shutdown).
# Kept separate from the HTTP layer so app.py stays a thin routing layer.
browser_service = None  # type: ignore
inspection_orchestrator = None  # type: ignore


from contextlib import asynccontextmanager


@asynccontextmanager
async def app_lifespan(app: FastAPI):
    global browser_service, inspection_orchestrator
    browser_service = None
    inspection_orchestrator = None
    try:
        from core.inspection.browser import BrowserService
        from core.inspection.models import InspectionConfig

        browser_service = BrowserService(config=InspectionConfig())
        await browser_service.start()
        inspection_orchestrator = create_inspection_orchestrator(
            config=InspectionConfig(),
            max_inspections=20,
        )
        yield
    finally:
        if browser_service is not None:
            try:
                await browser_service.stop()
            except Exception:  # noqa: BLE001
                pass
        browser_service = None
        inspection_orchestrator = None


app.router.lifespan_context = app_lifespan


class ScanJobState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"


class ScanJob(BaseModel):
    scan_id: UUID
    request: ScanRequest
    state: ScanJobState = ScanJobState.PENDING
    progress_pct: int = 0
    current_step: str = "initializing"
    domains_total: int = 0
    domains_processed: int = 0
    findings_so_far: int = 0
    results: ScanResults | None = None
    error: str | None = None
    started_at: datetime | None = None
    updated_at: datetime | None = None
    completed_at: datetime | None = None


scan_jobs: dict[UUID, ScanJob] = {}

# WARNING: In-memory job store for MVP only.
# Do NOT run with multiple workers (uvicorn --workers > 1) or behind a load balancer.
# Scan state is lost on server restart. For production, replace with Celery + Redis.


def _to_candidate_schema(c) -> CandidateSchema:
    return CandidateSchema(
        domain=c.domain,
        ascii_form=c.ascii_form,
        registrable=c.registrable,
        family=c.family,
        rule=c.rule,
        technique=c.technique,
        importance=c.importance,
        weight=c.weight,
        provenance=c.provenance_dict,
    )


def _to_dns_facts_schema(facts) -> DnsFactsSchema | None:
    if facts is None:
        return None
    return DnsFactsSchema(
        a_records=list(facts.a_records),
        aaaa_records=list(facts.aaaa_records),
        mx_records=list(facts.mx_records),
        ns_records=list(facts.ns_records),
        spf=facts.spf,
        dmarc=facts.dmarc,
        created_days_ago=facts.created_days_ago,
        registrar=facts.registrar,
        asn=facts.asn,
        asn_org=facts.asn_org,
        country=facts.country,
        region=facts.region,
        netblock=facts.netblock,
        infra_role=facts.infra_role,
        rdns=facts.rdns,
        abuse_contact=facts.abuse_contact,
        past_ips=[{"ip": ip, "seen": ts} for ip, ts in facts.past_ips],
        tls_issuer=facts.tls_issuer,
        tls_subject=facts.tls_subject,
        tls_sans=list(facts.tls_sans),
        tls_not_before=facts.tls_not_before,
        tls_not_after=facts.tls_not_after,
        tls_fingerprint=facts.tls_fingerprint,
        tls_observed_at=facts.tls_observed_at,
        source=facts.source,
        is_live=facts.is_live,
        is_mail_enabled=facts.is_mail_enabled,
        dns_status=facts.dns_status,
        observed_at=facts.observed_at,
    )


def _to_signal_schema(s) -> SignalSchema:
    return SignalSchema(
        key=s.key, label=s.label, points=s.points, evidence=s.evidence,
        provenance=getattr(s, "provenance", ""),
    )


def _to_finding_schema(
    f: FindingSchema,
    brand: str,
    scan_pass: int,
    online_enrich: bool,
    inspection_result: InspectionResultSchema | None = None,
    initial_score: int | None = None,
    initial_tier: Tier | None = None,
    initial_signals: list[SignalSchema] | None = None,
    final_score: int | None = None,
    final_tier: Tier | None = None,
    final_signals: list[SignalSchema] | None = None,
    confidence_score: int | None = None,
    confidence_level: str | None = None,
    confidence_factors: list[str] | None = None,
    confidence_missing: list[str] | None = None,
    business_impact: dict[str, Any] | None = None,
) -> FindingSchema:
    dna = get_brand_dna(brand, f, scan_pass)
    drift, drift_data = get_drift_status(f, scan_pass)
    osint = get_osint_intel(brand, f, online_enrich)
    timeline = get_historical_timeline(f)
    osint_matrix = build_osint_matrix(brand, f)

    is_live = bool(f.facts and f.facts.is_live)
    if drift:
        status = Status.DRIFT_DETECTED
    elif f.facts and f.facts.source != "LIVE PUBLIC":
        status = Status.FIXTURE
    elif is_live:
        status = Status.LIVE_INFRA
    else:
        status = Status.UNRESOLVED

    # Use final assessment values if available, otherwise fall back to initial.
    final_score_val = final_score if final_score is not None else f.score
    final_tier_val = final_tier if final_tier is not None else f.tier
    final_signals_val = (
        [_to_signal_schema(s) for s in final_signals]
        if final_signals is not None
        else [_to_signal_schema(s) for s in f.signals]
    )
    initial_signals_val = (
        [_to_signal_schema(s) for s in initial_signals]
        if initial_signals is not None
        else None
    )

    return FindingSchema(
        brand=brand,
        candidate=_to_candidate_schema(f.candidate),
        facts=_to_dns_facts_schema(f.facts),
        signals=final_signals_val,
        tier=final_tier_val,
        score=final_score_val,
        similarity_pct=f.similarity_pct,
        mutation_type=f.mutation_type,
        status=status,
        osint=osint,
        osint_matrix=osint_matrix,
        timeline=timeline,
        dna=dna,
        drift=drift,
        drift_data=drift_data,
        inspection=inspection_result,
        confidence_score=confidence_score,
        confidence_level=confidence_level,
        confidence_factors=confidence_factors or [],
        confidence_missing=confidence_missing or [],
        business_impact=business_impact,
        signal_total=sum(s.points for s in final_signals_val),
        score_capped=sum(s.points for s in final_signals_val) > final_score_val,
        initial_score=initial_score if initial_score is not None else f.score,
        initial_tier=initial_tier if initial_tier is not None else f.tier,
        initial_signals=initial_signals_val,
    )


def _threat_intel_from_enrichment(enrichment) -> dict[str, Any] | None:
    """Translate a reputation lookup into attributable threat-intel evidence.

    Unavailable/failed lookups return None (missing evidence), never a clean
    result. Stale hits are flagged and excluded from scoring.
    """
    reputation = enrichment.reputation
    if reputation.status == LookupStatus.FOUND and reputation.data is not None:
        intel: dict[str, Any] = {
            "malicious_votes": reputation.data.malicious or 0,
            "suspicious": reputation.data.suspicious or 0,
            "source": reputation.source or "reputation provider",
            "checked_at": reputation.checked_at,
            "status": "found",
        }
        if reputation.checked_at:
            try:
                observed = datetime.fromisoformat(
                    reputation.checked_at.replace("Z", "+00:00"))
                if observed.tzinfo and (
                    datetime.now(timezone.utc) - observed
                ) > timedelta(days=7):
                    intel["stale"] = True
            except ValueError:
                intel["stale"] = True
        return intel
    if reputation.status == LookupStatus.NO_RECORDS:
        return {
            "source": reputation.source or "reputation provider",
            "checked_at": reputation.checked_at,
            "status": "no_records",
        }
    return None


async def _run_scan_job(scan_id: UUID):
    job = scan_jobs[scan_id]
    req = job.request
    job.state = ScanJobState.RUNNING
    job.started_at = datetime.now(timezone.utc)
    job.updated_at = job.started_at
    job.current_step = "generating candidates"

    resolver = DynamicResolver(FIXTURE, online=req.online_enrich)
    candidates = generate(req.brand, max_candidates=2000)
    allowlist = {to_ascii(name) for name in req.allowlist}
    allowlist.add(to_ascii(req.brand))

    job.domains_total = len(candidates)
    job.updated_at = datetime.now(timezone.utc)

    findings = []
    threat_intel_by_domain: dict[str, dict[str, Any] | None] = {}
    for i, c in enumerate(candidates):
        if c.registrable.lower() in allowlist:
            continue
        job.current_step = f"analyzing {c.registrable}"
        job.domains_processed = i + 1
        job.progress_pct = int((i + 1) / len(candidates) * 100)
        job.updated_at = datetime.now(timezone.utc)

        # Live enrichment performs blocking DNS/HTTP work. Run it in a worker
        # thread so status polling and the UI remain responsive during a scan.
        facts, enrichment = await asyncio.to_thread(
            resolver.resolve, c.registrable, c.registrable
        )
        threat_intel = _threat_intel_from_enrichment(enrichment)
        threat_intel_by_domain[c.domain] = threat_intel
        threat_intel_by_domain.setdefault(c.registrable, threat_intel)
        finding = analyze_candidate(
            req.brand, c, facts, allowlist=allowlist, threat_intel=threat_intel
        )
        if finding:
            findings.append(finding)
            job.findings_so_far = len(findings)

    job.current_step = "enriching findings"
    job.updated_at = datetime.now(timezone.utc)

    ordered = sort_findings(findings)
    geo = build_geo_data(ordered)
    clusters = build_campaign_clusters(ordered)

    # Domain -> cluster size, used for per-finding impact context.
    domain_cluster_count: dict[str, int] = {}
    for cluster in clusters:
        members = cluster.get("members", [])
        cluster_size = len(members)
        for m in members:
            m_domain = m.get("domain", "") if isinstance(m, dict) else str(m)
            domain_cluster_count[m_domain] = cluster_size

    # Inspect websites if requested and a browser service is available.
    inspection_results: dict[str, InspectionResultSchema] = {}
    if req.inspect_websites and inspection_orchestrator is not None and ordered:
        job.current_step = "inspecting websites"
        job.updated_at = datetime.now(timezone.utc)
        try:
            inspection_results = await inspection_orchestrator.inspect_findings(
                findings=ordered,
                brand=req.brand,
            )
        except Exception as exc:  # noqa: BLE001 - inspection failure must not kill scan
            job.error = f"Inspection orchestration failed: {exc}"
            job.current_step = "inspection failed"
            job.updated_at = datetime.now(timezone.utc)

    # Evidence-aware final reassessment: call assess_domain() for findings
    # that were inspected, using actual InspectionResultSchema observations.
    # Findings without inspection keep their initial assessment.
    final_assessments: dict[str, dict[str, Any]] = {}
    if req.inspect_websites and inspection_results:
        for f in ordered:
            insp = inspection_results.get(f.candidate.domain)
            if insp is None:
                continue
            assessment = assess_domain(
                brand=req.brand,
                candidate=f.candidate,
                dns_facts=f.facts,
                inspection=insp.model_dump(),
                threat_intel=threat_intel_by_domain.get(f.candidate.domain),
                dna=get_brand_dna(req.brand, f, req.scan_pass.value),
                related_domains_count=domain_cluster_count.get(
                    f.candidate.domain, 0
                ),
            )
            final_assessments[f.candidate.domain] = assessment

    # Re-sort findings by final scores (assessment-adjusted where available).
    def _final_score(finding: FindingSchema) -> int:
        return final_assessments.get(finding.candidate.domain, {}).get(
            "risk_score", finding.score
        )

    ordered_final = sorted(
        ordered,
        key=lambda f: (
            TIER_ORDER.get(
                final_assessments.get(f.candidate.domain, {}).get("severity", f.tier),
                TIER_ORDER.get(f.tier, 3),
            ),
            -_final_score(f),
            f.candidate.registrable,
        ),
    )

    # Recalculate aggregate impact from final assessment tiers/scores.
    # Build updated Finding objects with final tiers so calculate_aggregate_impact
    # reflects post-inspection tier distribution.
    from dataclasses import replace

    final_findings = []
    for f in ordered_final:
        assessment = final_assessments.get(f.candidate.domain)
        if assessment and assessment.get("severity"):
            final_findings.append(replace(f, tier=assessment["severity"]))
        else:
            final_findings.append(f)

    impact = calculate_aggregate_impact(final_findings)

    # Per-finding confidence and business impact (distinct from the aggregate).
    confidence_by_domain: dict[str, dict[str, Any]] = {}
    impact_by_domain: dict[str, dict[str, Any] | None] = {}
    for f in ordered_final:
        domain = f.candidate.domain
        assessment = final_assessments.get(domain)
        if assessment:
            breakdown = assessment["confidence_breakdown"]
            confidence_by_domain[domain] = {
                "score": assessment["confidence_score"],
                "level": breakdown["confidence_level"],
                "factors": breakdown["corroborating_factors"],
                "missing": breakdown["missing_evidence"],
            }
            impact_by_domain[domain] = assessment.get("business_impact")
        else:
            conf = calculate_confidence(
                f.candidate, f.facts, None, threat_intel_by_domain.get(domain)
            )
            confidence_by_domain[domain] = {
                "score": conf.confidence_score,
                "level": conf.confidence_level,
                "factors": conf.corroborating_factors,
                "missing": conf.missing_evidence,
            }
            impact_by_domain[domain] = asdict(assess_business_impact(
                req.brand,
                f.score,
                f.signals,
                f.similarity_pct,
                inspection=None,
                threat_intel=threat_intel_by_domain.get(domain),
                related_domains_count=domain_cluster_count.get(domain, 0),
            ))

    finding_schemas = []
    for f in ordered_final:
        assessment = final_assessments.get(f.candidate.domain)
        insp_result = inspection_results.get(f.candidate.domain)
        confidence = confidence_by_domain.get(f.candidate.domain, {})
        finding_schemas.append(
            _to_finding_schema(
                f,
                req.brand,
                req.scan_pass.value,
                req.online_enrich,
                inspection_result=insp_result,
                initial_score=f.score,
                initial_tier=f.tier,
                initial_signals=f.signals,
                final_score=assessment.get("risk_score") if assessment else None,
                final_tier=(
                    Tier(assessment["severity"])
                    if assessment and assessment.get("severity")
                    else None
                ),
                final_signals=[
                    SignalSchema(
                        key=s["key"],
                        label=s["label"],
                        points=s["points"],
                        evidence=s.get("evidence", ""),
                        provenance=s.get("provenance", ""),
                    )
                    for s in assessment.get("signals", [])
                ]
                if assessment
                else None,
                confidence_score=confidence.get("score"),
                confidence_level=confidence.get("level"),
                confidence_factors=confidence.get("factors"),
                confidence_missing=confidence.get("missing"),
                business_impact=impact_by_domain.get(f.candidate.domain),
            )
        )

    # Rebuild clusters after reassessment so they reflect final tiers/scores.
    final_clusters = build_campaign_clusters(finding_schemas)

    job.results = ScanResults(
        scan_id=scan_id,
        brand=req.brand,
        scan_pass=req.scan_pass,
        online_enrich=req.online_enrich,
        inspect_websites=req.inspect_websites,
        generated=len(candidates),
        tiers=tier_counts(finding_schemas),
        impact=impact,
        findings=finding_schemas,
        geo=geo,
        clusters=final_clusters,
        completed_at=datetime.now(timezone.utc),
    )

    job.state = ScanJobState.COMPLETE
    job.progress_pct = 100
    job.current_step = "complete"
    job.completed_at = datetime.now(timezone.utc)
    job.updated_at = job.completed_at


async def run_scan_job(scan_id: UUID):
    """Run a scan and always leave a terminal state if it fails unexpectedly."""
    try:
        await _run_scan_job(scan_id)
    except Exception as exc:  # noqa: BLE001 - surface unexpected scan failures
        job = scan_jobs.get(scan_id)
        if job is not None:
            job.state = ScanJobState.FAILED
            job.error = f"{type(exc).__name__}: {exc}"
            job.current_step = "failed"
            job.updated_at = datetime.now(timezone.utc)
            job.completed_at = job.updated_at
        raise


@app.post("/api/scan", response_model=ScanResponse)
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    scan_id = new_scan_id()
    job = ScanJob(scan_id=scan_id, request=req)
    scan_jobs[scan_id] = job
    background_tasks.add_task(run_scan_job, scan_id)
    return ScanResponse(
        scan_id=scan_id,
        status=ScanStatus.PENDING,
        message="Scan started. Poll /api/scan/{scan_id}/status for progress.",
    )


@app.get("/api/scan/{scan_id}/status", response_model=ScanProgress)
async def get_scan_status(scan_id: UUID):
    job = scan_jobs.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanProgress(
        scan_id=job.scan_id,
        status=ScanStatus(job.state.value),
        progress_pct=job.progress_pct,
        current_step=job.current_step,
        domains_total=job.domains_total,
        domains_processed=job.domains_processed,
        findings_so_far=job.findings_so_far,
        started_at=job.started_at or datetime.now(timezone.utc),
        updated_at=job.updated_at or datetime.now(timezone.utc),
        error=job.error,
    )


@app.get("/api/scan/{scan_id}/results", response_model=ScanResults)
async def get_scan_results(scan_id: UUID):
    job = scan_jobs.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if job.state != ScanJobState.COMPLETE:
        raise HTTPException(status_code=409, detail=f"Scan not complete (state: {job.state.value})")
    if not job.results:
        raise HTTPException(status_code=500, detail="Scan complete but no results")
    return job.results


@app.get("/api/export/csv")
def get_csv(scan_id: UUID):
    job = scan_jobs.get(scan_id)
    if not job or not job.results:
        return Response("No scan data available", status_code=404)
    raw_findings = job.results.findings
    return Response(
        export_csv(raw_findings),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=proteus_triage_{scan_id}.csv"},
    )


@app.get("/api/export/json")
def get_json(scan_id: UUID):
    job = scan_jobs.get(scan_id)
    if not job or not job.results:
        return Response("No scan data available", status_code=404)
    return Response(
        export_json(job.results.findings, job.results.brand,
                    clusters=job.results.clusters),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=proteus_triage_{scan_id}.json"},
    )


@app.get("/api/export/misp/{domain}")
def get_misp(scan_id: UUID, domain: str):
    job = scan_jobs.get(scan_id)
    if not job or not job.results:
        return Response("No scan data available", status_code=404)
    for f in job.results.findings:
        # Match by either Unicode domain or ASCII form (Punycode)
        if f.candidate.domain == domain or f.candidate.ascii_form == domain:
            # Use the finding's candidate object directly (handles encoding)
            candidate_obj = type('obj', (object,), {
                'domain': f.candidate.domain,
                'ascii_form': f.candidate.ascii_form,
                'technique': f.candidate.technique,
            })()
            facts_obj = None
            if f.facts:
                facts_obj = type('obj', (object,), {
                    'a_records': f.facts.a_records,
                    'asn': f.facts.asn,
                    'tls_fingerprint': f.facts.tls_fingerprint,
                })()
            finding_obj = type('obj', (object,), {
                'candidate': candidate_obj,
                'facts': facts_obj,
                'tier': f.tier,
                'score': f.score,
            })()
            try:
                misp = generate_misp_event(finding_obj)
            except Exception as e:
                import traceback
                traceback.print_exc()
                raise HTTPException(status_code=500, detail=str(e))
            import json as _json
            # Use ASCII-safe filename (use ascii_form or sanitized domain)
            safe_domain = f.candidate.ascii_form.replace(".", "_")
            return Response(
                _json.dumps(misp, indent=2),
                media_type="application/json",
                headers={"Content-Disposition": f"attachment; filename=proteus_misp_{safe_domain}.json"},
            )
    raise HTTPException(status_code=404, detail="Domain not found in current scan")


@app.get("/api/takedown/{domain}")
def get_takedown(scan_id: UUID, domain: str, channel: str = "Domain Registrar"):
    job = scan_jobs.get(scan_id)
    if not job or not job.results:
        raise HTTPException(status_code=404, detail="Scan not found")
    for f in job.results.findings:
        if f.candidate.domain == domain:
            if not f.facts or not f.facts.is_live:
                return {"error": "No active hosting observed. Takedown not applicable."}
            finding_obj = type('obj', (object,), {
                'candidate': f.candidate,
                'facts': f.facts,
                'tier': f.tier,
                'score': f.score,
                'similarity_pct': f.similarity_pct,
                'mutation_type': f.mutation_type,
                'signals': f.signals,
            })()
            return {
                "report": generate_takedown_report(finding_obj, channel),
                "misp": generate_misp_event(finding_obj),
            }
    raise HTTPException(status_code=404, detail="Domain not found in current scan")
    return {"error": "Domain not found in current scan"}


@app.get("/api/screenshot/{scan_id}/{reference_id}")
async def get_screenshot(scan_id: UUID, reference_id: str):
    """Retrieve a stored screenshot by reference_id.

    Access is allowlisted: the reference_id must belong to a finding in the
    specified scan job, and the resolved path must live under the configured
    screenshot directory. Arbitrary filesystem paths cannot be requested.
    """
    job = scan_jobs.get(scan_id)
    if not job or not job.results:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Allowlisted lookup: the reference must belong to this scan's findings.
    # ``ScreenshotRefSchema`` stores the opaque reference in ``path`` (never a
    # filesystem path), so compare against that field.
    authorized = any(
        ref.path == reference_id
        for f in job.results.findings
        if f.inspection
        for _kind, ref in f.inspection.screenshots.items()
    )

    if not authorized:
        # Distinguish a reference owned by another scan (403) from one that
        # does not exist at all (404).
        belongs_elsewhere = any(
            ref.path == reference_id
            for other in scan_jobs.values()
            if other.scan_id != scan_id and other.results is not None
            for f in other.results.findings
            if f.inspection
            for _kind, ref in f.inspection.screenshots.items()
        )
        if belongs_elsewhere:
            raise HTTPException(
                status_code=403,
                detail="Screenshot not authorized for this scan",
            )
        raise HTTPException(status_code=404, detail="Screenshot not found")

    if browser_service is None:
        raise HTTPException(status_code=503, detail="Inspection service unavailable")

    file_path = browser_service.get_screenshot_path(reference_id)
    if file_path is None or not file_path.exists():
        raise HTTPException(status_code=404, detail="Screenshot file not found")

    # Defense in depth: ensure the resolved path is under the screenshot directory.
    screenshot_dir = Path(browser_service._config.screenshot_dir).resolve()
    try:
        file_path.resolve().relative_to(screenshot_dir)
    except ValueError:
        raise HTTPException(status_code=403, detail="Screenshot path outside authorized directory")

    return FileResponse(
        path=str(file_path),
        media_type="image/png",
        filename=f"{reference_id}.png",
    )


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def read_index():
    return FileResponse(STATIC_DIR / "index.html")
