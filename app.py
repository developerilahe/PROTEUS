import asyncio
import base64
import hashlib
import inspect
import json
import logging
import os
import time

try:
    from dotenv import load_dotenv

    load_dotenv(os.environ.get("PROTEUS_ENV_FILE") or None, override=False)
except Exception:
    # Optional in some environments; explicit env vars always take precedence.
    pass
from dataclasses import asdict
from pathlib import Path
from datetime import datetime, timezone, timedelta
from uuid import UUID, uuid4
from typing import Any, Mapping

from fastapi import (
    FastAPI, Response, HTTPException, BackgroundTasks, Request, Depends,
    Query, Header,
)
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from core.deployment import validate_production_config
from core.enrichment.cache import EnrichmentCache
from core.enrichment.models import LookupStatus
from core.normalize import to_ascii
from core.permutations import generate, VERIFICATION_REQUEST_CAP
from core.progressive import (
    BudgetLedger,
    CollectionEligibility,
    ProgressiveConfig,
    ProgressivePolicy,
)
from core.resolver import DynamicResolver
from core.scoring import analyze_candidate
from core.verification import assess_verification, should_emit_finding, budget_exhausted_assessment
from core.analysis.evidence_finding import finding_from_evidence_assessment
try:
    from core.inspection.browser import load_inspection_fixture
except ImportError:  # integrated tree enforces eligibility in the orchestrator
    load_inspection_fixture = None

from domain_ownership.integration import (
    EvidenceState, load_ownership_context, ownership_adjustment,
)
from core.intelligence.adapters import (
    observations_from_enrichment,
    observations_from_url_evaluation,
)
from core.intelligence.assessment import (
    ASSESSMENT_VERSION,
    assess_evidence,
    legacy_assessment,
)
from core.intelligence.evidence import correlate as correlate_evidence
from core.intelligence.orchestrator import VerificationScheduler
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
from core.visual.config import VisualConfig
from core.visual.reference import ReferenceRegistry
from core.analysis import assess_domain, calculate_confidence, assess_business_impact
import core.exporters as exporters
from core.exporters import (
    export_csv,
    export_json,
    generate_takedown_report,
    generate_misp_event,
)
from core.inspection.orchestrator import create_inspection_orchestrator
from core.schemas import (
    DurableEvidenceStatusSchema,
    HistoricalIntelligenceSchema,
    ScanRequest,
    ScanResponse,
    ScanPass,
    ScanProgress,
    ScanResults,
    FindingSchema,
    ScanStatus,
    Tier,
    Status,
    SignalSchema,
    CandidateSchema,
    DnsFactsSchema,
    DiscoveryCandidateSchema,
    VerificationSchema,
    EvidenceObservationSchema,
    EvidenceCorrelationSchema,
    ThreatAssessmentSchema,
    InspectionResultSchema,
    VisualEvidenceSchema,
    BehavioralEvidenceSchema,
    VisualMetricSchema,
    ReferenceIdentitySchema,
    RelationshipAssociationSummary,
    UrlInspectRequest,
    UrlRiskEvaluation,
    AiExplainRequest,
    AiAssistantRequest,
    AiOperation,
    AiOperationRequest,
    AiOperationResponse,
    DomainAiExplanation,
    ProteusAssistantResponse,
    CaseAckResponse,
    CaseActivityListResponse,
    CaseAssignRequest,
    CaseCommentListResponse,
    CaseCommentRequest,
    CaseCommentResponse,
    CaseCreateRequest,
    CaseCreateResponse,
    CaseEvidenceListResponse,
    CaseEvidenceRequest,
    CaseEvidenceResponse,
    CaseListResponse,
    CaseResponse,
    CaseTaskCompletionRequest,
    CaseTaskListResponse,
    CaseTaskRequest,
    CaseTaskResponse,
    CaseTransitionRequest,
    CaseUpdateRequest,
    build_unified_assessment,
    shadow_disagreements,
)
from core.url_risk import UrlRiskError, evaluate_url_risk
import core.ai_analyst as ai_analyst_module
from core.ai_analyst import (
    AiConfigurationError,
    AiRateLimitError,
    AiUpstreamError,
    ask_assistant,
    explain_domain,
    run_operation,
    trusted_provenance,
    unverified_provenance,
)
from core.ai_context import (
    CallableEvidenceSource,
    ContextPermissions,
    EvidenceContextBuilder,
    EvidenceIdentifiers,
)
from core.cases import models as case_models
from core.cases.service import CaseService
from core.ratelimit import SharedRateLimiter, SlidingWindowLimiter
from core.ai_limits import AI_BODY_LIMITS, BodySizeLimitMiddleware
from core.ai_config import (
    AiSettings,
    DemoOrgAiResolver,
    is_demo_mode_enabled,
    is_demo_organization,
    is_demo_strict_synthetic_enabled,
    PROTEUS_AI_DEMO_MODEL,
    PROTEUS_AI_DEMO_PROVIDER,
)
from core.org_ai.routes import router as organization_ai_router
from core.integrations.routes import router as integration_router
from core.ai_quota_config import QuotaSettings
from core.ai_investigation import (
    build_package,
    ControlledProvider,
    GatewayDeniedError,
    GatewayRequest,
    GatewayAnalysisResult,
    REPORT_SYSTEM_PROMPT,
    build_report_prompt,
    run_report_analysis_via_gateway,
    run_analysis_via_gateway,
    to_report_view,
)
from core.ai_conversation import Conversation, ConversationTurn, run_conversation_turn
from core.ai_provider import AIGateway, InMemoryQuota
from core.org_ai.crypto import CredentialCrypto
from core.org_ai.resolver import OrgAiResolver
from persistence.ai_deps import get_ai_ledger
from persistence.ai_usage import AccountingError, IdempotencyConflict, QuotaExceeded, UsageLedger, read_organization_usage
from persistence.ai_conversation_store import AiConversationStore
from persistence.org_ai_store import OrgAiStore
from db.config import DatabaseSettings
from db.engine import DatabaseManager
from db.models import AiDomainAssessment, AiReport, AiReportVersion, Scan
from tenancy.db_context import set_user_context, set_organization_context
from auth.routes import router as auth_router
from auth.deps import require_csrf, require_trusted_origin
from tenancy.routes import router as tenancy_router
from persistence import service as persistence_service
from persistence.case_store import CaseStore
from core.providers.enforcement import DownstreamOperation, ProviderPolicyViolation
from persistence.config import PersistenceSettings
from persistence.deps import (
    get_header_tenant_context,
    get_scan_context,
    get_scan_context_query,
    load_authorized_scan,
    require_scan_creator,
)
from persistence.routes import router as persistence_router
from persistence.preferences_routes import router as preferences_router
from domain_ownership.routes import router as domain_ownership_router
from core.mail_security.routes import MAIL_AUDIT_PATH, router as mail_shield_router
from core.experimental.discovery import router as experimental_discovery_router
from tenancy.db_context import set_organization_context

logger = logging.getLogger(__name__)
WORKER_ID = uuid4().hex
PERSISTENCE_SETTINGS = PersistenceSettings.from_env()
_background_tasks: set[asyncio.Task] = set()

# Independent compromise is an external, corroborated abuse signal — not page
# content. A login/payment form, a brand mention/logo, an external form action
# or a common third-party auth destination are inspection context only. Reading
# any of those as compromise would let a generic form override verified
# ownership and emit a finding against a legitimately owned site.
COMPROMISE_SIGNAL_KEYS = frozenset({
    "blocklist_confirmed_hit", "threat_intel_flagged", "phishing_threat_tag",
})


def _independent_compromise(assessment: dict[str, Any]) -> bool:
    """True only when a corroborated external abuse signal is present."""
    return any(
        signal.get("key") in COMPROMISE_SIGNAL_KEYS
        for signal in assessment.get("signals", [])
        if isinstance(signal, Mapping)
    )


from fastapi.middleware.cors import CORSMiddleware
app = FastAPI(title="PROTEUS - Threat Intel")
app.add_middleware(BodySizeLimitMiddleware, limits={
    **AI_BODY_LIMITS, MAIL_AUDIT_PATH: 16384,
    "/api/experimental/discovery/detect": 2_100_000,
})
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://proteus-frontend-omega.vercel.app",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth_router)
app.include_router(organization_ai_router)
app.include_router(integration_router)
app.include_router(tenancy_router)
app.include_router(persistence_router)
app.include_router(preferences_router)
app.include_router(domain_ownership_router)
app.include_router(mail_shield_router)
app.include_router(experimental_discovery_router)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(
    request: Request, exc: RequestValidationError
):
    """Return validation details without echoing submitted values.

    Pydantic's default error payload includes the offending `input` value,
    which can contain investigation content (finding telemetry, questions).
    Only the location, message, and error type are exposed.
    """
    detail = [
        {
            "loc": list(error.get("loc", ())),
            "msg": error.get("msg", "Invalid value"),
            "type": error.get("type", "value_error"),
        }
        for error in exc.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)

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

# DIE-08: fallback method labels used only when the analyzer cannot be loaded.
# The analyzer itself reports honest per-method statuses; no unavailable state
# ever fails the investigation or becomes a guessed similarity.
_VISUAL_METRICS = (
    ("screenshot_hash", "screenshot_hash_enabled", "screenshot-sha256"),
    ("structural", "structural_similarity_enabled", "perceptual-hash-comparison"),
    ("logo", "logo_comparison_enabled", "logo-dhash"),
    ("favicon", "favicon_comparison_enabled", "favicon-sha256"),
    ("ocr", "ocr_enabled", "injectable-ocr"),
    ("dom_similarity", "dom_comparison_enabled", "dom-signature-sha256"),
)


def _visual_settings() -> tuple[VisualConfig, ReferenceRegistry]:
    """Application-level config/registry seam with inert defaults."""
    config = getattr(app.state, "visual_config", None)
    if config is None:
        config = VisualConfig.from_env()
        app.state.visual_config = config
    registry = getattr(app.state, "reference_registry", None)
    if registry is None:
        registry = ReferenceRegistry()
        app.state.reference_registry = registry
    return config, registry


def _visual_evidence(
    brand: str,
    config: VisualConfig,
    registry: ReferenceRegistry,
    inspection: InspectionResultSchema | None = None,
    tenant_id: str | None = None,
) -> VisualEvidenceSchema:
    """Run the opt-in analyzer on caller-supplied data only.

    No screenshot bytes or raw HTML are fetched here, so a missing reference
    or missing input is reported as unavailable evidence. With a tenant, only
    that tenant's exact profile version can be selected.
    """
    profile = (
        registry.select(brand, tenant_id) if tenant_id else registry.get(brand)
    )
    payload: dict[str, Any] = (
        inspection.model_dump(mode="json")
        if inspection is not None and hasattr(inspection, "model_dump")
        else {}
    )
    metrics: list[VisualMetricSchema] = []
    analysis = None
    try:
        from core.visual.analyzer import VisualAnalyzer

        analysis = VisualAnalyzer(config).analyze(
            screenshot_bytes=None,
            reference=profile,
            html=None,
            forms=payload.get("forms") or [],
            redirects=payload.get("redirects") or [],
            canonical_url=str(payload.get("final_url") or ""),
            now=datetime.now(timezone.utc),
        )
    except Exception:  # noqa: BLE001 - visual analysis must never fail a scan
        logger.warning("Visual analyzer unavailable; reporting evidence as unavailable")

    if analysis is not None:
        for method, result in sorted(analysis.methods.items()):
            metrics.append(VisualMetricSchema(
                name=method,
                algorithm=f"{result.algorithm} v{result.version}",
                status=result.status,
                value=result.similarity,
                reason=result.reason,
                reference_id=profile.reference_id if profile else None,
                reference_version=profile.version if profile else None,
            ))
    else:
        metrics = [
            VisualMetricSchema(
                name=name, algorithm=algorithm, status="UNAVAILABLE",
                reason="analyzer_unavailable",
            )
            for name, _flag, algorithm in _VISUAL_METRICS
        ]

    observed = [metric for metric in metrics if metric.status == "OBSERVED"]
    if profile is None:
        reason = "reference_not_registered"
    elif observed:
        reason = "computed from caller-supplied inputs"
    else:
        reason = "no collected comparison input supplied"
    ocr_metric = next((metric for metric in metrics if metric.name == "ocr"), None)
    return VisualEvidenceSchema(
        status="OBSERVED" if observed else "UNAVAILABLE",
        reason=reason,
        collection_status="OBSERVED" if observed else "NOT_COLLECTED",
        reference=(
            ReferenceIdentitySchema(
                brand=profile.brand,
                reference_id=profile.reference_id,
                version=profile.version,
            )
            if profile else None
        ),
        config=config.to_dict(),
        metrics=metrics,
        # The analyzer returns a digest, never raw OCR text; no text is invented.
        ocr_text=None,
        ocr_status=f"{ocr_metric.status} ({ocr_metric.reason})" if ocr_metric else "NOT_COLLECTED",
    )


def _behavioral_evidence(
    inspection: InspectionResultSchema | None, config: VisualConfig
) -> BehavioralEvidenceSchema:
    if not config.behavioral_analysis_enabled:
        return BehavioralEvidenceSchema(
            status="UNAVAILABLE", reason="feature_disabled"
        )
    if inspection is None:
        return BehavioralEvidenceSchema(
            status="UNAVAILABLE", reason="website_inspection_not_collected"
        )
    payload = (
        inspection.model_dump(mode="json")
        if hasattr(inspection, "model_dump") else dict(inspection)
    )
    forms = payload.get("forms") or []
    redirects = payload.get("redirects") or []
    categories = sorted({
        str(form.get("form_type") or "unknown") for form in forms
    })
    destinations = sorted({
        str(form.get("destination_domain"))
        for form in forms
        if form.get("external_destination") and form.get("destination_domain")
    })
    available = bool(forms or redirects)
    return BehavioralEvidenceSchema(
        status="AVAILABLE" if available else "UNAVAILABLE",
        reason=(
            "website inspection observations"
            if available else "no forms or redirects were collected"
        ),
        collection_status="OBSERVED" if available else "NOT_COLLECTED",
        form_categories=categories,
        forms=forms,
        external_destinations=destinations,
        redirects=redirects,
    )


def _build_provider_enricher(
    config: ProgressiveConfig,
    *,
    organization_id: str | None = None,
    investigation_id: str | None = None,
):
    """Construct the optional IP provider seam only under explicit opt-in.

    A token alone never activates: a flag, a non-empty owner authorization and
    a durable quota decision are all required, and the policy registry is still
    consulted per request before the enricher is invoked.
    """
    if not (
        config.ipinfo and config.authorized and config.quota_available()
    ):
        return None
    try:
        from core.providers.orchestration import IpinfoProviderEnricher

        injected_transport = getattr(app.state, "ipinfo_transport", None)
        live_enabled = bool(
            injected_transport is None
            and getattr(app.state, "ipinfo_enable_live_transport", True)
        )
        return IpinfoProviderEnricher(
            enabled=True,
            owner_authorization=config.owner_authorization,
            transport=injected_transport,
            enable_live_transport=live_enabled,
            environment=config.environment,
            accountant=getattr(app.state, "ipinfo_accountant", None),
            database_url=getattr(app.state, "ipinfo_database_url", None),
            organization_id=str(organization_id) if organization_id else None,
            investigation_id=str(investigation_id) if investigation_id else None,
            account_request_ceiling=getattr(app.state, "ipinfo_request_ceiling", None),
        )
    except Exception:  # noqa: BLE001 - missing/blocked credential stays inert
        logger.warning("IP provider seam could not be configured; staying inert")
        return None


def _build_whoisjson_fallback(
    config: ProgressiveConfig,
    *,
    organization_id: str | None = None,
    investigation_id: str | None = None,
):
    """Construct the opt-in WHOIS registration fallback for one request.

    Mirrors the IP provider seam: a flag, a non-empty owner authorization and a
    durable quota decision are all required. The transport and accountant are
    injected by the caller (controlled transports in tests, the durable backend
    in production); a credential alone never activates an external request.
    """
    if not (
        config.whoisjson_whois and config.authorized and config.quota_available()
    ):
        return None
    try:
        from core.providers.orchestration import WhoisJsonFallbackEnricher

        return WhoisJsonFallbackEnricher(
            enabled=True,
            transport=getattr(app.state, "whoisjson_transport", None),
            enable_live_transport=False,
            environment=config.environment,
            owner_authorization=config.owner_authorization,
            accountant=getattr(app.state, "whoisjson_accountant", None),
            database_url=getattr(app.state, "whoisjson_database_url", None),
            organization_id=str(organization_id) if organization_id else None,
            investigation_id=str(investigation_id) if investigation_id else None,
            account_request_ceiling=getattr(app.state, "whoisjson_request_ceiling", None),
        )
    except Exception:  # noqa: BLE001 - missing/blocked credential stays inert
        logger.warning("WHOISJSON fallback seam could not be configured; staying inert")
        return None


def _build_progressive_resolver(
    *,
    online: bool,
    cache: EnrichmentCache,
    eligibility: CollectionEligibility,
    budget: BudgetLedger | None = None,
    organization_id: str | None = None,
    investigation_id: str | None = None,
) -> DynamicResolver:
    """Single construction path shared by domain scans and URL inspection."""
    config = getattr(app.state, "progressive_config", None)
    if config is None:
        config = ProgressiveConfig.from_env()
    policy = getattr(app.state, "progressive_policy", None) or ProgressivePolicy()
    provider_enricher = getattr(app.state, "provider_enricher", None)
    if provider_enricher is None:
        provider_enricher = _build_provider_enricher(
            config, organization_id=organization_id, investigation_id=investigation_id
        )
    return DynamicResolver(
        FIXTURE,
        online=online,
        cache=cache,
        provider_enricher=provider_enricher,
        progressive_policy=policy,
        progressive_config=config,
        budget_ledger=budget if budget is not None else BudgetLedger(),
        eligibility=eligibility,
        whoisjson_fallback=_build_whoisjson_fallback(
            config, organization_id=organization_id, investigation_id=investigation_id
        ),
    )


from contextlib import asynccontextmanager


@asynccontextmanager
async def app_lifespan(app: FastAPI):
    global browser_service, inspection_orchestrator
    validate_production_config()
    AiSettings.from_env()
    QuotaSettings.from_env()
    browser_service = None
    inspection_orchestrator = None
    experimental_retention_task = None
    if (os.environ.get("PROTEUS_ENV") == "development"
            and os.environ.get("PROTEUS_ENABLE_EXPERIMENTAL_INSPECTION") == "1"
            and os.environ.get("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT")):
        from core.experimental.inspection_evidence import retention_worker
        experimental_retention_task = asyncio.create_task(retention_worker(
            os.environ["PROTEUS_EXPERIMENTAL_INSPECTION_ROOT"]))

    # Database lifecycle: create the engine during startup (never at import).
    # Missing configuration is allowed while features remain in-memory; an
    # unreachable database is logged and leaves the scanner available. Malformed
    # configuration raises and prevents startup.
    db_manager = DatabaseManager(DatabaseSettings.from_env())
    app.state.db = db_manager
    # DIE-07B: one progressive policy/config per process; budgets are per request.
    app.state.progressive_config = ProgressiveConfig.from_env()
    app.state.progressive_policy = ProgressivePolicy()
    app.state.provider_enricher = _build_provider_enricher(app.state.progressive_config)
    # DIE-08: inert by default; references are registered explicitly by the
    # application, never fetched from a database or external service.
    app.state.visual_config, app.state.reference_registry = _visual_settings()
    try:
        await db_manager.startup()
        browser_service = None
        try:
            try:
                from core.inspection.browser import BrowserService
                from core.inspection.models import InspectionConfig

                browser_service = BrowserService(config=InspectionConfig())
                try:
                    await browser_service.start()
                except Exception:
                    logger.exception("BrowserService failed to start; continuing without it")
                    browser_service = None
                inspection_orchestrator = create_inspection_orchestrator(
                    config=InspectionConfig(),
                    max_inspections=20,
                    browser_service=browser_service,
                )
            except Exception:
                inspection_orchestrator = create_inspection_orchestrator(
                    config=InspectionConfig(),
                    max_inspections=20,
                    browser_service=None,
                )
            if db_manager.available:
                try:
                    queued = await persistence_service.recover_on_startup(
                        db_manager, worker_id=WORKER_ID, limit=100
                    )
                    for scan_id, organization_id in queued:
                        _schedule_scan(scan_id, organization_id)
                    await persistence_service.cleanup_url_inspections(
                        db_manager, PERSISTENCE_SETTINGS, force=True
                    )
                except Exception:  # noqa: BLE001 - recovery must not block startup
                    logger.exception("CP4 startup recovery failed")
            yield
        finally:
            await _cancel_background_tasks()
            if browser_service is not None:
                try:
                    await browser_service.stop()
                except Exception:  # noqa: BLE001
                    pass
            if inspection_orchestrator is not None:
                try:
                    await inspection_orchestrator.stop()
                except Exception:  # noqa: BLE001
                    pass
            browser_service = None
            inspection_orchestrator = None
    finally:
        if experimental_retention_task is not None:
            experimental_retention_task.cancel()
            try:
                await experimental_retention_task
            except asyncio.CancelledError:
                pass
        await db_manager.shutdown()


app.router.lifespan_context = app_lifespan


SCAN_CREATE_LIMITER = SharedRateLimiter(
    "user", int(os.environ.get("PROTEUS_SCAN_CREATE_RATE_LIMIT", "10") or "10"), 3600
)

# The URL evaluator performs live lookups plus an optional browser inspection.
URL_RISK_LIMITER = SharedRateLimiter(
    "operation", int(os.environ.get("PROTEUS_URL_RISK_RATE_LIMIT", "10") or "10"), 60
)

# CP5.5: AI endpoints have their own shared counters, distinct from quotas and
# idempotency. Keys are HMAC-hashed inside SharedRateLimiter.
AI_EXPLAIN_LIMITER = SharedRateLimiter(
    "operation",
    int(os.environ.get("PROTEUS_AI_RATE_LIMIT_EXPLAIN_DOMAIN", "12") or "12"),
    60,
)
AI_ASSISTANT_LIMITER = SharedRateLimiter(
    "operation",
    int(os.environ.get("PROTEUS_AI_RATE_LIMIT_ASSISTANT", "12") or "12"),
    60,
)
# DIE-13 operations follow the same accounting conventions as the existing AI
# endpoints; this counter is independent of provider quotas and scan limits.
AI_OPERATIONS_LIMITER = SharedRateLimiter(
    "operation",
    int(os.environ.get("PROTEUS_AI_RATE_LIMIT_OPERATIONS", "12") or "12"),
    60,
)


def _apply_rate_headers(response: Response | None, decision, limiter: SharedRateLimiter) -> None:
    if response is None:
        return
    response.headers["X-RateLimit-Limit"] = str(limiter.limit)
    response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
    response.headers["X-RateLimit-Window"] = str(limiter.window_seconds)
    if decision.retry_after_seconds is not None:
        response.headers["Retry-After"] = str(decision.retry_after_seconds)


async def _enforce_ai_rate_limit(
    *, limiter: SharedRateLimiter, ledger: UsageLedger, key: str, response: Response
) -> None:
    tenant = getattr(ledger, "tenant", None)
    if tenant is None or getattr(tenant, "db", None) is None:
        return
    decision = await limiter.check(tenant.db, key)
    _apply_rate_headers(response, decision, limiter)
    if not decision.admitted:
        raise HTTPException(
            status_code=429,
            detail="AI request rate limit reached. Please retry after the window resets.",
            headers=(dict(response.headers) if response is not None else None),
        )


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
    from core.enrichment.infrastructure import infrastructure_facts_view

    view = infrastructure_facts_view(facts)
    lineage: dict[str, Any] = {}
    for labels in (getattr(facts, "provider_labels", None) or {}).values():
        if not isinstance(labels, dict):
            continue
        provenance = labels.get("provenance") or {}
        source = labels.get("source_id") or (
            provenance.get("source_id") if isinstance(provenance, dict) else None
        )
        license_ref = labels.get("license_ref") or (
            provenance.get("license_ref") if isinstance(provenance, dict) else None
        )
        attribution = labels.get("attribution") or (
            provenance.get("attribution") if isinstance(provenance, dict) else None
        )
        if source or license_ref or attribution:
            lineage = {
                "provider_source": source,
                "license_ref": license_ref,
                "attribution": attribution,
            }
            break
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
        provider_source=lineage.get("provider_source") or view.get("provider_source"),
        asn_basis=view.get("asn_basis"),
        country_basis=view.get("country_basis"),
        license_ref=lineage.get("license_ref") or view.get("license_ref"),
        attribution=lineage.get("attribution") or view.get("attribution"),
        provider_asn_domain=view.get("provider_asn_domain"),
        provider_country=view.get("provider_country"),
        provider_country_code=view.get("provider_country_code"),
        provider_continent=view.get("provider_continent"),
        provider_observed_at=view.get("provider_observed_at"),
        provider_collected_at=view.get("provider_collected_at"),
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
    verification: VerificationSchema | None = None,
    evidence_observations: list[EvidenceObservationSchema] | None = None,
    evidence_correlation: EvidenceCorrelationSchema | None = None,
    verification_budget: dict[str, int] | None = None,
    visual_config: VisualConfig | None = None,
    reference_registry: ReferenceRegistry | None = None,
    reference_tenant_id: str | None = None,
) -> FindingSchema:
    dna = get_brand_dna(brand, f, scan_pass)
    drift, drift_data = get_drift_status(f, scan_pass)
    osint = get_osint_intel(brand, f, online_enrich)
    timeline = get_historical_timeline(f)
    osint_matrix = build_osint_matrix(brand, f)
    if visual_config is None or reference_registry is None:
        default_config, default_registry = _visual_settings()
        visual_config = visual_config if visual_config is not None else default_config
        reference_registry = (
            reference_registry if reference_registry is not None else default_registry
        )
    visual_evidence = _visual_evidence(
        brand, visual_config, reference_registry, inspection_result,
        tenant_id=reference_tenant_id,
    )
    behavioral_evidence = _behavioral_evidence(inspection_result, visual_config)
    # DIE-08: carried inside the existing `dna` envelope so the documented
    # FindingSchema field contract (and persisted scans) stay unchanged.
    if dna is not None:
        dna["visual_evidence"] = visual_evidence.model_dump(mode="json")
        dna["behavioral_evidence"] = behavioral_evidence.model_dump(mode="json")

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
        verification=verification or VerificationSchema(),
        evidence_observations=evidence_observations or [],
        evidence_correlation=evidence_correlation,
        verification_budget=verification_budget or {},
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
            "last_analysis_at": reputation.data.last_analysis_at,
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


def _evidence_assessment_for(finding: FindingSchema, threat_intel: dict[str, Any] | None):
    """Build the evidence-aware assessment for one finding schema."""
    if finding.verification.observation.value == "LEGACY_UNKNOWN":
        return legacy_assessment()
    inspection = finding.inspection
    if inspection is not None and hasattr(inspection, "model_dump"):
        inspection = inspection.model_dump(mode="json")
    return assess_evidence(
        verification=finding.verification.model_dump(mode="json"),
        observations=[
            observation.model_dump(mode="json")
            for observation in finding.evidence_observations
        ],
        correlation=(
            finding.evidence_correlation.model_dump(mode="json")
            if finding.evidence_correlation is not None else None
        ),
        inspection=inspection,
        candidate=finding.candidate.model_dump(mode="json"),
        similarity_pct=finding.similarity_pct,
        threat_intel=threat_intel,
    )


def _shadow_assessment_for(
    finding: FindingSchema,
    *,
    observations: list[EvidenceObservationSchema],
    organization_id: str | None = None,
    investigation_id: str | None = None,
):
    """DIE-10 shadow projection from evidence already captured for legacy scoring.

    No provider call, collection or re-scoring occurs here. The engine receives
    the same canonical observations the legacy evidence-aware assessment used.
    """
    inspection = finding.inspection
    if inspection is not None and hasattr(inspection, "model_dump"):
        inspection = inspection.model_dump(mode="json")
    canonical = [observation.model_dump(mode="json") for observation in observations]
    restrictions = sorted({
        str(value)
        for observation in canonical
        for value in (observation.get("data_use_restrictions") or ())
    })[:12]
    envelope = build_unified_assessment(
        observations=canonical,
        context={
            "entity": finding.candidate.registrable,
            "canonical_entity": finding.candidate.registrable,
            "organization_id": organization_id,
            "investigation_id": investigation_id,
            "candidate": finding.candidate.model_dump(mode="json"),
            "verification": finding.verification.model_dump(mode="json"),
            "inspection": inspection,
            "similarity_pct": finding.similarity_pct,
            "legacy": {
                "score": finding.score,
                "tier": finding.tier.value,
                "primary_threat_tier": finding.primary_threat_tier,
            },
            "data_use_restrictions": restrictions,
        },
    )
    envelope.disagreements = shadow_disagreements(
        legacy_tier=finding.tier.value,
        legacy_score=finding.score,
        assessment=envelope,
    )
    return envelope


def _shadow_assessment_for_url(evaluation, records, *, organization_id: str):
    """DIE-10 shadow projection for URL inspection; no second collection."""
    canonical = list(records or [])
    restrictions = sorted({
        str(value)
        for record in canonical if isinstance(record, dict)
        for value in (record.get("data_use_restrictions") or ())
    })[:12]
    inspection = evaluation.inspection
    if inspection is not None and hasattr(inspection, "model_dump"):
        inspection = inspection.model_dump(mode="json")
    tier = evaluation.severity.value if hasattr(evaluation.severity, "value") else str(evaluation.severity)
    envelope = build_unified_assessment(
        observations=canonical,
        context={
            "entity": evaluation.hostname,
            "canonical_entity": evaluation.registrable,
            "organization_id": organization_id,
            "candidate": {
                "domain": evaluation.hostname,
                "registrable": evaluation.registrable,
                "technique": "url_risk_check",
            },
            "inspection": inspection,
            "similarity_pct": evaluation.similarity_pct,
            "legacy": {"score": evaluation.risk_score, "tier": tier},
            "data_use_restrictions": restrictions,
        },
    )
    envelope.disagreements = shadow_disagreements(
        legacy_tier=tier,
        legacy_score=evaluation.risk_score,
        assessment=envelope,
    )
    return envelope


def _durable_comparison_fields(finding: FindingSchema, evidence_type: str):
    """Structured, previously collected values for the temporal engine.

    Only explicit fields are supplied: display strings and source-reported
    times are never parsed into a new value. The engine makes no scoring change.
    """
    kind = {
        "DNS_A": "dns", "DNS_AAAA": "dns", "DNS_MX": "dns", "DNS_NS": "dns",
        "RDAP_REGISTRATION": "rdap", "CERTIFICATE_OBSERVATION": "tls",
        "IP_INFRASTRUCTURE": "infrastructure",
        "WEBSITE_INSPECTION": "behavioral",
    }.get(str(evidence_type).upper())
    if kind is None:
        return None, {}
    facts = finding.facts
    if kind == "dns":
        values = {} if facts is None else {
            "A": list(facts.a_records), "AAAA": list(facts.aaaa_records),
            "MX": list(facts.mx_records), "NS": list(facts.ns_records),
        }
    elif kind == "rdap":
        values = {} if facts is None else {"registrar": facts.registrar}
    elif kind == "tls":
        values = {} if facts is None else {
            "fingerprint": facts.tls_fingerprint, "issuer": facts.tls_issuer,
            "san": list(facts.tls_sans),
        }
    elif kind == "infrastructure":
        values = {} if facts is None else {
            "asn": facts.asn, "asn_org": facts.asn_org,
            "country": facts.country, "network": facts.netblock,
            "ips": list(facts.a_records),
        }
    else:
        inspection = finding.inspection
        payload = (
            inspection.model_dump(mode="json")
            if inspection is not None and hasattr(inspection, "model_dump") else {}
        )
        values = {
            "form_categories": [
                form.get("form_type") for form in payload.get("forms", [])
                if form.get("form_type")
            ],
            "external_destinations": [
                form.get("destination_domain") for form in payload.get("forms", [])
                if form.get("destination_domain")
            ],
            "redirect_count": len(payload.get("redirects") or []),
        }
    return kind, {key: value for key, value in values.items() if value not in (None, "", [])}


def _durable_records_from_findings(findings, *, organization_id, cap=20):
    records: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    for finding in findings:
        # Prioritize attributed provider and observed registration/infrastructure
        # records over arbitrary hex fingerprint ordering so WhoisJSON/IPinfo
        # evidence is never silently dropped by the durable cap.
        ordered_obs = sorted(
            finding.evidence_observations,
            key=lambda obs: (
                0 if getattr(obs, "license_ref", None) else 1,
                0 if getattr(obs, "evidence_type", "") in {"RDAP_REGISTRATION", "IP_INFRASTRUCTURE"} else 1,
                0 if getattr(obs, "status", "") in {"OBSERVED", "CACHE_HIT"} else 1,
                getattr(obs, "fingerprint", ""),
            ),
        )
        for observation in ordered_obs:
            if len(records) >= cap:
                break
            record = observation.model_dump(mode="json")
            record["tenant_id"] = str(organization_id)
            kind, fields = _durable_comparison_fields(
                finding, record.get("evidence_type") or ""
            )
            params = record.get("comparison_parameters") or {}
            if isinstance(params, Mapping):
                for extra_key in (
                    "registrar", "registrar_id", "created", "expires", "changed",
                    "asn", "asn_org", "asn_domain", "country", "country_code", "continent",
                ):
                    if params.get(extra_key) and extra_key not in fields:
                        fields[extra_key] = params[extra_key]
                if params.get("registration_created_at"):
                    record["source_times"] = {
                        "registration_created_at": params["registration_created_at"],
                    }
            record["comparison_kind"] = kind
            record["comparison_fields"] = fields
            records.append(record)
        if len(records) >= cap:
            break
        # Screenshots carry an opaque reference, never a filesystem path; their
        # verified bytes are copied into durable storage below when available.
        screenshots = (
            finding.inspection.screenshots
            if finding.inspection is not None
            and hasattr(finding.inspection, "screenshots") else {}
        )
        for _kind, ref in list(screenshots.items())[:1]:
            item = {
                "artifact_id": str(getattr(ref, "path", "") or "")[:128],
                "content_type": "image/png",
                "purpose": "screenshot",
                "status": "DURABLE_CANDIDATE",
                "data_use_restrictions": [
                    "NO_THREAT_VERDICT", "PASSIVE_OBSERVATION_ONLY",
                ],
            }
            # Copy actual BrowserService bytes into the durable artifact sink.
            # The path stays inside the authorized screenshot directory and is
            # never exposed; bytes are accepted only with a matching digest.
            path = (
                browser_service.get_screenshot_path(getattr(ref, "path", "") or "")
                if browser_service is not None else None
            )
            try:
                if path is not None and path.is_file():
                    screenshot_dir = Path(browser_service._config.screenshot_dir).resolve()
                    path.resolve().relative_to(screenshot_dir)
                    if path.stat().st_size > persistence_service.MAX_DURABLE_BYTES:
                        item["status"] = "TOO_LARGE"
                    else:
                        raw = path.read_bytes()
                        digest = hashlib.sha256(raw).hexdigest()
                        expected = str(getattr(ref, "sha256", "") or "").strip().lower()
                        if len(expected) == 64 and digest != expected:
                            item["status"] = "DIGEST_MISMATCH"
                        else:
                            item["data"] = raw
                            item["sha256"] = digest
            except (OSError, ValueError):
                item["status"] = "PROCESS_LOCAL_ONLY"
            artifacts.append(item)
    return records, artifacts[:2]


def _durable_reference(registry, brand: str, organization_id):
    if registry is None:
        return None
    try:
        # Tenant-scoped selection guarantees the durable comparison records the
        # exact version used by the visual analyzer, not another tenant's pick.
        profile = registry.select(brand, str(organization_id))
    except Exception:  # noqa: BLE001 - missing reference stays unavailable
        return None
    if profile is None or not getattr(profile, "permission", ""):
        return None
    if getattr(profile, "tenant_id", "") and str(profile.tenant_id) != str(organization_id):
        return None
    asset_hashes = dict(getattr(profile, "asset_hashes", {}) or {})
    identity = {
        "brand": profile.brand, "reference_id": profile.reference_id,
        "version": profile.version,
        "asset_hashes": dict(sorted(asset_hashes.items())),
    }
    fingerprint = hashlib.sha256(json.dumps(
        identity, separators=(",", ":"), sort_keys=True, default=str
    ).encode("utf-8")).hexdigest()
    return {
        **identity, "tenant_id": str(organization_id),
        "source": getattr(profile, "source", ""),
        "permission": profile.permission,
        "fingerprint": fingerprint,
    }


def _durable_context(findings, *, operation: DownstreamOperation, tenant_id: str):
    records = [
        observation.model_dump(mode="json")
        for finding in findings
        for observation in finding.evidence_observations[:4]
    ]
    return persistence_service.permitted_durable_context(
        records, operation=operation, tenant_id=tenant_id
    )


def _json_with_durable_context(payload: str, context: list[dict[str, Any]]) -> str:
    """Add permitted historical evidence to a JSON export without re-scoring."""
    if not context:
        return payload
    try:
        document = json.loads(payload)
        if not isinstance(document, dict):
            return payload
        document["durable_evidence_context"] = context[:20]
        return json.dumps(
            document, indent=2, sort_keys=True, ensure_ascii=False,
            default=exporters._json_default,
        )
    except (TypeError, ValueError):
        return payload


def _external_ai_safe_finding(finding: dict[str, Any], *, tenant_id: str):
    safe = persistence_service.external_ai_safe_finding(
        finding, tenant_id=tenant_id
    )
    if safe is None:
        return None
    context = persistence_service.permitted_durable_context(
        [finding], operation=DownstreamOperation.EXTERNAL_AI, tenant_id=tenant_id
    )
    if context:
        safe["durable_evidence_context"] = context
    return safe


def apply_primary_classification(finding: FindingSchema) -> str:
    """Single policy point for the analyst-facing threat classification."""
    if finding.threat_assessment.assessment_version == "legacy":
        finding.primary_threat_tier = finding.tier.value
        finding.assessment_basis = "legacy"
    else:
        finding.primary_threat_tier = finding.threat_assessment.threat_risk_tier
        finding.assessment_basis = "evidence_aware"
    return finding.primary_threat_tier


_EVIDENCE_TIER_ORDER = {
    "CRITICAL": 0, "HIGH": 1, "WATCH": 2, "LOW": 3, "UNDETERMINED": 4,
}


def _align_cluster_assessments(clusters: list[dict], findings: list[FindingSchema]) -> None:
    """Add evidence-aware presentation fields without rewriting legacy cluster values."""
    by_domain: dict[str, FindingSchema] = {}
    for finding in findings:
        by_domain.setdefault(finding.candidate.domain.lower(), finding)
        by_domain.setdefault(finding.candidate.registrable.lower(), finding)

    for cluster in clusters:
        versions: set[str] = set()
        tiers: list[str] = []
        for member in cluster.get("members", []) or []:
            domain = member.get("domain", "") if isinstance(member, dict) else str(member)
            finding = by_domain.get(str(domain).lower())
            if finding is None:
                continue
            versions.add(finding.threat_assessment.assessment_version)
            tier = finding.primary_threat_tier or finding.threat_assessment.threat_risk_tier
            if tier and tier != "UNDETERMINED":
                tiers.append(tier)
        cluster["assessment_versions"] = sorted(versions)
        if versions and all(version == ASSESSMENT_VERSION for version in versions):
            cluster["threat_tier_basis"] = "evidence_aware"
        elif versions and all(version == "legacy" for version in versions):
            cluster["threat_tier_basis"] = "legacy"
        elif versions:
            cluster["threat_tier_basis"] = "mixed"
        else:
            cluster["threat_tier_basis"] = "none"
        cluster["evidence_aware_highest_severity"] = (
            min(tiers, key=lambda tier: _EVIDENCE_TIER_ORDER.get(tier, 4))
            if tiers else None
        )


async def _run_scan_job(scan_id: UUID, organization_id: UUID, worker_id: str):
    manager = app.state.db
    visual_config, reference_registry = _visual_settings()
    async with manager.session() as claim_db:
        await set_organization_context(claim_db, organization_id)
        claimed = await persistence_service.claim_scan(
            claim_db,
            scan_id=scan_id,
            organization_id=organization_id,
            worker_id=worker_id,
            lease_seconds=PERSISTENCE_SETTINGS.lease_seconds,
        )
        await claim_db.commit()
    if claimed is None:
        return

    req = claimed.request
    lease_seconds = PERSISTENCE_SETTINGS.lease_seconds
    last_progress_at = 0.0
    last_step = ""
    last_pct = -1

    async def progress(
        *,
        step: str | None = None,
        pct: int | None = None,
        total: int | None = None,
        processed: int | None = None,
        found: int | None = None,
        force: bool = False,
    ) -> None:
        nonlocal last_progress_at, last_step, last_pct
        now = time.monotonic()
        step_changed = step is not None and step != last_step
        if (
            not force
            and not step_changed
            and now - last_progress_at
            < PERSISTENCE_SETTINGS.progress_min_interval_seconds
        ):
            return
        async with manager.session() as progress_db:
            await set_organization_context(progress_db, organization_id)
            applied = await persistence_service.update_progress_in_session(
                progress_db,
                scan_id=scan_id,
                organization_id=organization_id,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
                progress_pct=pct,
                current_step=step,
                domains_total=total,
                domains_processed=processed,
                findings_so_far=found,
            )
            await progress_db.commit()
        if applied:
            last_progress_at = now
            if step is not None:
                last_step = step
            if pct is not None:
                last_pct = pct

    await progress(step="starting", force=True)
    await progress(step="generating candidates", force=True)

    # Per-source freshness: registry data ages much more slowly than DNS.
    enrichment_cache = EnrichmentCache(
        source_ttl_overrides={"rdap": 86400, "crt.sh": 604800}
    )
    resolver = _build_progressive_resolver(
        online=req.online_enrich,
        cache=enrichment_cache,
        eligibility=CollectionEligibility(
            candidate_eligible=True,
            website_inspection_enabled=bool(
                req.inspect_websites and inspection_orchestrator is not None
            ),
        ),
        budget=BudgetLedger(),
        organization_id=str(organization_id),
        investigation_id=str(scan_id),
    )
    # CP9.1C-1: prioritize lexically relevant candidates before bounded
    # verification. Discovery priority is not a maliciousness score.
    candidates = generate(
        req.brand,
        max_candidates=2000,
        rank_by_similarity=True,
    )
    if req.online_enrich:
        candidates = _prioritize_live_candidates(candidates)
    allowlist = {to_ascii(name) for name in req.allowlist}
    allowlist.add(to_ascii(req.brand))

    await progress(
        step="analyzing candidates", total=len(candidates), force=True
    )

    findings = []
    verification_by_domain: dict[str, VerificationSchema] = {}
    observations_by_domain: dict[str, list[EvidenceObservationSchema]] = {}
    correlation_by_domain: dict[str, EvidenceCorrelationSchema] = {}
    discovery_candidates: list[DiscoveryCandidateSchema] = []
    discovery_candidates_total = 0
    DISCOVERY_CANDIDATE_CAP = 250
    threat_intel_by_domain: dict[str, dict[str, Any] | None] = {}
    planned_state: dict[str, dict[str, Any]] = {}
    final_assessments: dict[str, dict[str, Any]] = {}
    inspection_results: dict[str, InspectionResultSchema] = {}
    ownership_suppressed = 0
    independent_compromise_preserved = 0

    # DIE-04/GAP-005: ONE tenant-scoped ownership snapshot for the whole scan.
    async with manager.session() as ownership_db:
        await set_organization_context(ownership_db, organization_id)
        ownership_context = await load_ownership_context(
            ownership_db, organization_id, (c.domain for c in candidates)
        )

    scheduler = VerificationScheduler(
        max_requests=VERIFICATION_REQUEST_CAP if req.online_enrich else None,
    )
    plan = scheduler.plan(candidates)
    planned_domains = set(scheduler.selected_domains(plan))
    scan_started_at = datetime.now(timezone.utc).isoformat()

    for i, c in enumerate(candidates):
        if c.registrable.lower() in allowlist:
            continue
        await progress(
            pct=int((i + 1) / len(candidates) * 100) if candidates else 100,
            processed=i + 1,
        )
        if c.domain.lower() not in planned_domains:
            verification = VerificationSchema.from_assessment(
                budget_exhausted_assessment()
            )
            discovery_candidates_total += 1
            if len(discovery_candidates) < DISCOVERY_CANDIDATE_CAP:
                discovery_candidates.append(
                    DiscoveryCandidateSchema(
                        domain=c.domain, ascii_form=c.ascii_form,
                        registrable=c.registrable, technique=c.technique,
                        rule=c.rule, importance=c.importance, weight=c.weight,
                        provenance=dict(c.provenance_dict),
                        verification=verification,
                    )
                )
            continue

        facts, enrichment = await asyncio.to_thread(
            resolver.resolve, c.registrable, c.registrable
        )
        threat_intel = _threat_intel_from_enrichment(enrichment)
        threat_intel_by_domain[c.domain] = threat_intel
        threat_intel_by_domain.setdefault(c.registrable, threat_intel)
        finding = analyze_candidate(
            req.brand, c, facts, allowlist=allowlist, threat_intel=threat_intel
        )
        assessment = assess_verification(
            req.brand, c, facts, enrichment=enrichment, threat_intel=threat_intel
        )
        observations = observations_from_enrichment(
            c.registrable, enrichment=enrichment, facts=facts,
            threat_intel=threat_intel, scan_started_at=scan_started_at,
        )
        correlation = correlate_evidence(observations)
        observations_by_domain[c.domain] = [
            EvidenceObservationSchema.from_observation(obs)
            for obs in sorted(correlation.observations, key=lambda item: item.fingerprint)[:20]
        ]
        correlation_by_domain[c.domain] = EvidenceCorrelationSchema.from_result(correlation)
        plan.counters.successful_observations += sum(
            1 for obs in correlation.observations
            if obs.status.value in {"OBSERVED", "CACHE_HIT"}
        )
        plan.counters.failures += sum(
            1 for obs in correlation.observations if obs.error_class
        )
        planned_state[c.domain] = {
            "candidate": c, "facts": facts, "enrichment": enrichment,
            "finding": finding, "assessment": assessment,
            "threat_intel": threat_intel,
            "decision": ownership_context.decision_for(c.domain),
        }

    # DIE-04/GAP-002: inspect eligible candidates BEFORE the final finding
    # decision. Inspection does not imply maliciousness and keeps all caps.
    if req.inspect_websites and inspection_orchestrator is not None and planned_state:
        await progress(step="inspecting websites", force=True)
        try:
            fixture_targets = (
                load_inspection_fixture() if load_inspection_fixture is not None else None
            )
            # The integrated orchestrator accepts prioritized Finding objects
            # and enforces live-address/SSRF eligibility and its own cap.
            items = [
                state["finding"]
                for state in planned_state.values()
                if state["finding"] is not None
                # Controlled fixture mode, when available, restricts targets.
                and (not fixture_targets or state["candidate"].domain in fixture_targets)
            ]
            inspection_results = await inspection_orchestrator.inspect_findings(
                items, req.brand
            )
        except Exception:  # noqa: BLE001 - inspection failure must not kill scan
            logger.exception("Inspection orchestration failed for scan %s", scan_id)
            await progress(step="inspection failed", force=True)

    for domain, state in planned_state.items():
        c = state["candidate"]
        insp = inspection_results.get(domain)
        insp_payload = insp.model_dump() if insp is not None else None
        if insp_payload:
            # DIE-09C: inspection is an observation channel, not just an
            # assessment input. Persist it so historical comparisons have a
            # comparable, source-attributed observation kind.
            inspected_observations = observations_from_enrichment(
                c.registrable, inspection=insp.model_dump(mode="json"),
                scan_started_at=scan_started_at,
            )
            observations_by_domain.setdefault(c.domain, []).extend(
                EvidenceObservationSchema.from_observation(obs)
                for obs in inspected_observations[:4]
            )
        assessment = assess_verification(
            req.brand, c, state["facts"], enrichment=state["enrichment"],
            threat_intel=state["threat_intel"], inspection=insp_payload,
        )
        verification = VerificationSchema.from_assessment(assessment)
        final = assess_domain(
            brand=req.brand, candidate=c, dns_facts=state["facts"],
            inspection=insp_payload, threat_intel=state["threat_intel"],
            dna=(
                get_brand_dna(req.brand, state["finding"], req.scan_pass.value)
                if state["finding"] is not None else None
            ),
        )
        finding = state["finding"]
        if finding is None:
            finding = finding_from_evidence_assessment(
                brand=req.brand, candidate=c, facts=state["facts"],
                assessment=final,
            )
        compromise = _independent_compromise(final)
        evidence_state = (
            EvidenceState.INDEPENDENT_COMPROMISE if compromise
            else EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
            if finding is not None else EvidenceState.NONE
        )
        adjustment = ownership_adjustment(state["decision"], evidence_state)
        if compromise and adjustment.preserve_compromise:
            independent_compromise_preserved += 1
        if adjustment.suppress_self_impersonation and not adjustment.preserve_compromise:
            ownership_suppressed += 1
            discovery_candidates_total += 1
            if len(discovery_candidates) < DISCOVERY_CANDIDATE_CAP:
                discovery_candidates.append(
                    DiscoveryCandidateSchema(
                        domain=c.domain, ascii_form=c.ascii_form,
                        registrable=c.registrable, technique=c.technique,
                        rule=c.rule, importance=c.importance, weight=c.weight,
                        provenance=dict(c.provenance_dict),
                        verification=verification,
                    )
                )
            continue
        if should_emit_finding(finding is not None, assessment):
            findings.append(finding)
            verification_by_domain[domain] = verification
            verification_by_domain.setdefault(c.registrable, verification)
            final_assessments[domain] = final
            await progress(found=len(findings))
        else:
            discovery_candidates_total += 1
            if len(discovery_candidates) < DISCOVERY_CANDIDATE_CAP:
                discovery_candidates.append(
                    DiscoveryCandidateSchema(
                        domain=c.domain, ascii_form=c.ascii_form,
                        registrable=c.registrable, technique=c.technique,
                        rule=c.rule, importance=c.importance, weight=c.weight,
                        provenance=dict(c.provenance_dict),
                        verification=verification,
                    )
                )

    cache_stats = enrichment_cache.stats()
    plan.counters.cache_hits = cache_stats["hits"]
    budget_snapshot = plan.counters.to_dict()

    await progress(step="enriching findings", force=True)

    ordered = sort_findings(findings)
    clusters = build_campaign_clusters(ordered)

    # Domain -> cluster size, used for per-finding impact context.
    domain_cluster_count: dict[str, int] = {}
    for cluster in clusters:
        members = cluster.get("members", [])
        cluster_size = len(members)
        for m in members:
            m_domain = m.get("domain", "") if isinstance(m, dict) else str(m)
            domain_cluster_count[m_domain] = cluster_size

    # Assessments were computed once above from completed evidence using the
    # authoritative assess_domain path; do not recompute or double-count.
    from dataclasses import replace

    ordered_final = sorted(
        findings,
        key=lambda f: (
            TIER_ORDER.get(
                final_assessments.get(f.candidate.domain, {}).get("severity", f.tier),
                TIER_ORDER.get(f.tier, 3),
            ),
            -int(
                final_assessments.get(f.candidate.domain, {}).get(
                    "risk_score", f.score
                )
            ),
            f.candidate.registrable,
        ),
    )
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
                verification=verification_by_domain.get(f.candidate.domain),
                evidence_observations=observations_by_domain.get(f.candidate.domain, []),
                evidence_correlation=correlation_by_domain.get(f.candidate.domain),
                verification_budget=budget_snapshot,
                visual_config=visual_config,
                reference_registry=reference_registry,
                reference_tenant_id=str(organization_id),
            )
        )

    # CP9.1D: attach deterministic, evidence-aware assessments. The legacy
    # score/tier/confidence fields remain unchanged for API compatibility.
    evidence_tier_counts: dict[str, int] = {}
    for finding in finding_schemas:
        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(
            _evidence_assessment_for(
                finding, threat_intel_by_domain.get(finding.candidate.domain)
            )
        )
        tier = apply_primary_classification(finding)
        evidence_tier_counts[tier] = evidence_tier_counts.get(tier, 0) + 1
        # DIE-10: shadow-only. Never feeds the tier above, the finding gates or
        # the legacy score; disagreements are recorded, not promoted.
        finding.unified_assessment = _shadow_assessment_for(
            finding,
            observations=observations_by_domain.get(finding.candidate.domain, []),
            organization_id=str(organization_id),
            investigation_id=str(scan_id),
        )

    # CP9.1F: build geography after classification so map severity agrees with
    # the findings list and the final inspected tiers.
    geo = build_geo_data(
        finding_schemas,
        primary_tier_by_domain={
            finding.candidate.domain: finding.primary_threat_tier
            for finding in finding_schemas
        },
    )

    # Rebuild clusters after reassessment so they reflect final tiers/scores.
    final_clusters = build_campaign_clusters(finding_schemas)
    _align_cluster_assessments(final_clusters, finding_schemas)

    results = ScanResults(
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
        discovery_candidates=discovery_candidates,
        discovery_candidates_total=discovery_candidates_total,
        evidence_tier_counts=evidence_tier_counts,
        completed_at=datetime.now(timezone.utc),
    )

    # DIE-09: durable evidence is additive. The assessment above is already
    # final; no durable write or comparison changes tier, score or confidence.
    durable_records, durable_artifacts = _durable_records_from_findings(
        finding_schemas, organization_id=organization_id
    )
    try:
        durable_outcome = await persistence_service.prepare_durable_evidence(
            app.state.db,
            organization_id=organization_id,
            investigation_id=str(scan_id),
            entity=req.brand,
            records=durable_records,
            artifacts=durable_artifacts,
            reference=_durable_reference(
                reference_registry, req.brand, organization_id
            ),
            tenant_id=str(organization_id),
        )
    except Exception:  # noqa: BLE001 - durable failure never fails a scan
        logger.exception("Durable evidence write failed for scan %s", scan_id)
        durable_outcome = persistence_service.DurableOutcome(
            False, "durable_write_unavailable"
        )
    # Project the bounded durable outcome onto each finding so the existing
    # investigation UI can show history without widening persistence contracts.
    temporal_map = durable_outcome.temporal if isinstance(durable_outcome.temporal, Mapping) else {}
    timeline_entries: list[dict[str, Any]] = []
    if durable_outcome.available:
        first_seen = temporal_map.get("proteus_first_observed_at")
        last_seen = temporal_map.get("proteus_last_observed_at") or first_seen
        for rec in durable_records[:10]:
            rec_params = rec.get("comparison_parameters") if isinstance(rec.get("comparison_parameters"), Mapping) else {}
            rec_source_reported = (
                rec.get("observed_at")
                or rec_params.get("registration_created_at")
            )
            rec_prov = str(rec.get("provenance") or "LEGACY_UNKNOWN")
            timeline_entries.append({
                "time": rec.get("collected_at") or first_seen,
                "investigation_timestamp": rec.get("collected_at") or first_seen,
                "first_seen_at": first_seen,
                "last_seen_at": last_seen,
                "source_reported_at": rec_source_reported,
                "observation_type": rec.get("evidence_type") or "OBSERVATION",
                "kind": str(rec.get("evidence_type") or "durable_observation").lower(),
                "event": rec.get("value") or "observation persisted",
                "availability": rec.get("collection_outcome") or rec.get("status") or "OBSERVED",
                "status": rec.get("status"),
                "source": rec.get("upstream_source") or rec.get("provider_id") or "PROTEUS",
                "provenance": rec_prov,
                "synthetic": rec_prov in {"FIXTURE", "SYNTHETIC_DISPLAY"},
                "uncertainty": "; ".join(rec.get("uncertainty") or []) or None,
            })
        if not timeline_entries:
            timeline_entries.append({
                "time": first_seen,
                "investigation_timestamp": first_seen,
                "first_seen_at": first_seen,
                "last_seen_at": last_seen,
                "kind": "durable_observation",
                "observation_type": "DURABLE_EVIDENCE",
                "event": "observation persisted",
                "availability": "AVAILABLE",
                "source": "PROTEUS",
                "provenance": "DIRECT_OBSERVATION",
            })
    historical = HistoricalIntelligenceSchema(
        status="available" if durable_outcome.available else "unavailable",
        reason=durable_outcome.reason,
        timeline=timeline_entries,
        change_summary=[durable_outcome.comparison] if durable_outcome.comparison else [],
        reference_management=(
            {
                "status": "available",
                "active_profile": {
                    "profile_id": _durable_reference(
                        reference_registry, req.brand, organization_id
                    ).get("reference_id"),
                    "version": _durable_reference(
                        reference_registry, req.brand, organization_id
                    ).get("version"),
                },
            }
            if _durable_reference(reference_registry, req.brand, organization_id)
            else {"status": "unavailable", "reason": "no approved reference profile"}
        ),
    )
    for finding in finding_schemas:
        finding.historical_intelligence = historical
    logger.info(
        "DIE-09 outcome for scan %s: %s (%s observations)",
        scan_id, durable_outcome.reason, durable_outcome.accepted_observations,
    )

    # DIE-11: associations are derived ONLY from evidence already collected by
    # this investigation. No expansion scan, no provider call, no budget change
    # and no shadow-to-authoritative promotion. Failure stays additive.
    relationship_records = [
        observation for group in observations_by_domain.values()
        for observation in group
    ]
    if not relationship_records:
        relationship_records = [
            observation for finding in finding_schemas
            for observation in (finding.evidence_observations or [])
        ]
    try:
        relationship_outcome = await persistence_service.run_relationship_observe(
            app.state.db,
            tenant_id=organization_id,
            investigation_id=scan_id,
            records=relationship_records,
            context={"evaluated_at": datetime.now(timezone.utc).isoformat()},
        )
    except Exception:  # noqa: BLE001 - additive intelligence never fails a scan
        logger.exception("Relationship integration failed for scan %s", scan_id)
        relationship_outcome = {"available": False, "reason": "relationship_unavailable"}
    logger.info(
        "DIE-11 outcome for scan %s: %s (%s edges)",
        scan_id, relationship_outcome.get("reason", "ok"),
        relationship_outcome.get("edges_observed", 0),
    )
    results.relationship_associations = RelationshipAssociationSummary(
        algorithm_version=str(relationship_outcome.get("algorithm_version") or ""),
        enforcement="SHADOW_EXPERIMENTAL",
        edges_observed=int(relationship_outcome.get("edges_observed") or 0),
        associations=list(relationship_outcome.get("associations") or [])[:100],
        excluded_evidence=list(relationship_outcome.get("excluded_evidence") or [])[:20],
        persistence=(
            "stored" if relationship_outcome.get("available") else "unavailable"
        ),
    )

    await progress(step="persisting results", pct=99, force=True)
    await persistence_service.persist_results(
        app.state.db,
        scan_id=scan_id,
        organization_id=organization_id,
        worker_id=worker_id,
        results=results,
    )
    # DIE-12 monitoring reuses these already-collected results for alert
    # evaluation. Returning them is additive and changes no scan behaviour.
    return results


_LIVE_TLD_ORDER = (
    "com", "net", "org", "io", "co", "info", "tr", "az", "biz", "shop",
    "online", "site", "xyz", "top", "icu", "live", "pro", "app", "dev", "me",
)


def _prioritize_live_candidates(candidates):
    """Spend the bounded live-verification budget on variants most likely to exist.

    Lexical similarity alone put homoglyphs first; those are usually unregistered,
    so the scan exhausted its 8-request budget without touching the TLD variants
    that actually resolve. Keep a small homoglyph sample, then lead with the most
    common TLD substitutions. Discovery candidates and their total are unchanged;
    only the order presented to the verification scheduler changes.
    """
    tld = [c for c in candidates if getattr(c, "technique", None) == "tld_substitution"]

    def tld_rank(candidate):
        provenance = getattr(candidate, "provenance_dict", {}) or {}
        value = str(provenance.get("to_tld", ""))
        return _LIVE_TLD_ORDER.index(value) if value in _LIVE_TLD_ORDER else len(_LIVE_TLD_ORDER)

    tld = sorted(tld, key=tld_rank)
    homoglyph = [
        c for c in candidates
        if getattr(c, "technique", None) in ("homoglyph", "homoglyph_context", "idn_punycode")
    ]
    picked = tld[:6] + homoglyph[:2]
    seen = {candidate.domain for candidate in picked}
    return picked + [candidate for candidate in candidates if candidate.domain not in seen]


async def run_scan_job(scan_id: UUID, organization_id: UUID, worker_id: str):
    """Run a scan and always leave a terminal DB state if it fails unexpectedly."""
    try:
        await _run_scan_job(scan_id, organization_id, worker_id)
    except Exception as exc:  # noqa: BLE001 - surface unexpected scan failures
        logger.exception("Scan %s failed", scan_id)
        code = (
            "persistence_error"
            if isinstance(exc, persistence_service.PersistenceError)
            else "engine_error"
        )
        message = (
            "Scan failed while persisting results. Please retry."
            if code == "persistence_error"
            else "Scan failed unexpectedly. Please retry."
        )
        manager = getattr(app.state, "db", None)
        if manager is not None:
            try:
                await persistence_service.mark_failed(
                    manager,
                    scan_id=scan_id,
                    organization_id=organization_id,
                    worker_id=worker_id,
                    failure_code=code,
                    failure_message=message,
                )
            except Exception:  # noqa: BLE001 - preserve original failure
                logger.exception("Could not persist failure for scan %s", scan_id)


def _schedule_scan(scan_id: UUID, organization_id: UUID) -> None:
    task = asyncio.create_task(
        run_scan_job(scan_id, organization_id, WORKER_ID)
    )
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def _monitoring_type(module: str, name: str):
    """Defensive access to parallel-authored DIE-12 components."""
    try:
        import importlib
        return getattr(importlib.import_module(module), name)
    except Exception:  # noqa: BLE001 - absent seam means explicitly unavailable
        return None


async def run_monitoring_target(
    *,
    manager,
    tenant_id: UUID,
    item_id: str,
    activation,
    context=None,
) -> dict[str, Any]:
    """Execute one explicitly activated monitoring target end to end.

    No scheduler endpoint calls this and no background worker starts it. The
    caller must supply an explicit activation context; without one the target
    is denied and no collection occurs. The investigation engine is the same
    function used by ``/api/scan``, and its already-collected observations are
    the only input to alert evaluation.
    """
    summary: dict[str, Any] = {
        "executed": False, "reason": "monitoring_target_denied",
        "scan_id": None, "job_id": None, "alerts": [],
    }
    ctx = dict(context or {})
    tenant = str(tenant_id)
    verification = await persistence_service.verify_monitoring_target(
        manager, tenant_id=tenant_id, item_id=item_id, activation=activation
    )
    if not verification.get("allowed"):
        summary["reason"] = str(verification.get("reason") or "monitoring_target_denied")
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="MONITORING_TARGET_DENIED",
            category="operational", detail={"item_id": item_id, "reason": summary["reason"]},
        )
        return summary

    item = dict(verification.get("item") or {})
    entity = str(item.get("entity") or "")
    if not entity:
        summary["reason"] = "monitoring_target_has_no_entity"
        return summary
    components = persistence_service.monitoring_components(manager)
    quotas = components.get("quotas")
    quota_kind = _monitoring_type("core.monitoring.quotas", "QuotaKind")
    if quotas is None or quota_kind is None:
        summary["reason"] = "monitoring_quota_unavailable"
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="QUOTA_UNAVAILABLE",
            category="operational", detail={"item_id": item_id},
        )
        return summary
    decision = quotas.reserve(tenant, quota_kind.SCHEDULED_DAY)
    if not getattr(decision, "allowed", False):
        summary["reason"] = "monitoring_quota_denied"
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="BUDGET_EXHAUSTED",
            category="operational",
            detail={"item_id": item_id, "reason": getattr(decision, "reason", "")},
        )
        return summary

    job = None
    claimer = components.get("claimer")
    store = components.get("store")
    job_cls = _monitoring_type("core.monitoring.scheduler", "Job")
    now = datetime.now(timezone.utc)
    try:
        if job_cls is not None and store is not None and claimer is not None:
            job_id = "mj-" + hashlib.sha256(
                f"{tenant}|{item_id}|{now.isoformat()}".encode("utf-8")
            ).hexdigest()[:20]
            job = job_cls(
                job_id=job_id, tenant_id=tenant, item_id=item_id, target=entity,
                schedule_id=str(item.get("schedule_id") or ""),
                due_at=now,
                policy_version=str(item.get("policy_version") or ""),
            )
            creator = getattr(store, "create_job", None)
            if callable(creator):
                created = creator(job)
                if getattr(inspect, "isawaitable", None) and inspect.isawaitable(created):
                    created = await created
                if created:
                    claim = claimer.claim()
                    summary["job_id"] = getattr(claim, "job_id", None)
            if summary["job_id"] is None:
                job = None  # no durable job: never report a fabricated one
    except Exception:  # noqa: BLE001 - durable job is additive to the investigation
        logger.exception("Monitoring job creation failed for %s", item_id)
        job = None
        summary["job_id"] = None

    user_raw = ctx.get("user_id")
    try:
        user_id = user_raw if isinstance(user_raw, UUID) else UUID(str(user_raw))
    except (TypeError, ValueError):
        summary["reason"] = "monitoring_actor_required"
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="MONITORING_ACTOR_REQUIRED",
            category="operational", detail={"item_id": item_id},
        )
        return summary

    try:
        async with manager.session() as db:
            scan = await persistence_service.create_scan(
                db,
                organization_id=tenant_id,
                created_by_user_id=user_id,
                request=ScanRequest(
                    brand=entity[:120], scan_pass=ScanPass.BASELINE,
                    online_enrich=False, inspect_websites=False,
                    allowlist=[entity[:253]],
                ),
            )
            await db.commit()
        summary["scan_id"] = str(scan.id)
        results = await _run_scan_job(scan.id, tenant_id, WORKER_ID)
    except Exception:  # noqa: BLE001 - failure is operational, never a threat alert
        logger.exception("Monitoring investigation failed for %s", item_id)
        summary["reason"] = "monitoring_investigation_failed"
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="JOB_FAILURE",
            category="operational", detail={"item_id": item_id},
        )
        return summary

    # A second authorization/activation check at execution time: a target
    # paused or revoked while the investigation ran cannot emit alerts.
    recheck = await persistence_service.verify_monitoring_target(
        manager, tenant_id=tenant_id, item_id=item_id, activation=activation
    )
    if not recheck.get("allowed"):
        summary["reason"] = str(recheck.get("reason") or "monitoring_target_revoked")
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="MONITORING_TARGET_REVOKED",
            category="operational", detail={"item_id": item_id, "scan_id": summary["scan_id"]},
        )
        return summary

    # Reuse the observations the investigation already collected. No provider
    # call, second scan or cluster-size inference happens here.
    current: list[dict[str, Any]] = []
    for finding in getattr(results, "findings", []) or []:
        for observation in getattr(finding, "evidence_observations", []) or []:
            payload = (
                observation.model_dump(mode="json")
                if hasattr(observation, "model_dump") else dict(observation)
            )
            payload.setdefault("entity", entity)
            current.append(payload)
    associations = getattr(getattr(results, "relationship_associations", None), "associations", None)
    for association in list(associations or [])[:20]:
        record = dict(association) if isinstance(association, Mapping) else {}
        record.setdefault("kind", "RELATIONSHIP")
        record.setdefault("entity", entity)
        current.append(record)
    history = await persistence_service.entity_observation_history(
        manager, organization_id=tenant_id, entity_type="domain", entity=entity, limit=20
    )
    previous = history.get("items") or []
    evaluation = await persistence_service.evaluate_monitoring_alerts(
        manager, tenant_id=tenant_id, item_id=item_id, entity=entity,
        previous_observations=previous, current_observations=current,
        context={
            "tenant_id": tenant, "entity": entity, "entity_scope": item.get("scope") or "DOMAIN",
            "observed_at": now.isoformat(), "item_id": item_id,
            "scan_id": summary["scan_id"], "evidence_available": bool(current),
        },
    )
    if not evaluation.get("available"):
        summary["reason"] = str(evaluation.get("reason") or "alert_evaluation_unavailable")
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id, event_type="ALERT_EVALUATION_UNAVAILABLE",
            category="operational", detail={"item_id": item_id},
        )
        return summary
    summary["alerts"] = evaluation.get("alerts") or []
    for alert in summary["alerts"]:
        await persistence_service.record_monitoring_history(
            manager, tenant_id=tenant_id,
            event_type=str(alert.get("event_type") or "ALERT"), category="security",
            detail={"item_id": item_id, "alert_id": alert.get("alert_id"),
                    "scan_id": summary["scan_id"]},
        )
    if job is not None and claimer is not None:
        try:
            claimer.complete(job)
        except Exception:  # noqa: BLE001 - job completion is best-effort
            logger.debug("Monitoring job completion failed", exc_info=True)
    summary["executed"] = True
    summary["reason"] = "monitoring_executed"
    return summary


async def _cancel_background_tasks() -> None:
    tasks = list(_background_tasks)
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    _background_tasks.clear()


def _scan_status(status: str) -> ScanStatus:
    if status == "queued":
        return ScanStatus.PENDING
    if status == "running":
        return ScanStatus.RUNNING
    if status == "completed":
        return ScanStatus.COMPLETE
    return ScanStatus.FAILED


@app.post("/api/scan", response_model=ScanResponse)
async def start_scan(
    req: ScanRequest,
    background_tasks: BackgroundTasks,
    tenant=Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
):
    require_scan_creator(tenant.role)
    if not await SCAN_CREATE_LIMITER.allow(tenant.db, f"user:{tenant.user.id}"):
        raise HTTPException(
            status_code=429, detail="Scan creation limit reached. Please wait and retry."
        )
    scan = await persistence_service.create_scan(
        tenant.db,
        organization_id=tenant.organization.id,
        created_by_user_id=tenant.user.id,
        request=req,
    )
    await tenant.db.commit()
    background_tasks.add_task(
        run_scan_job, scan.id, tenant.organization.id, WORKER_ID
    )
    return ScanResponse(
        scan_id=scan.id,
        status=ScanStatus.PENDING,
        message="Scan started. Poll /api/scan/{scan_id}/status for progress.",
    )


@app.get("/api/scan/{scan_id}/status", response_model=ScanProgress)
async def get_scan_status(scan_ctx=Depends(get_scan_context)):
    scan = scan_ctx.scan
    return ScanProgress(
        scan_id=scan.id,
        organization_id=scan.organization_id,
        status=_scan_status(scan.status),
        progress_pct=scan.progress_pct,
        current_step=scan.current_step,
        domains_total=scan.domains_total,
        domains_processed=scan.domains_processed,
        findings_so_far=scan.findings_so_far,
        started_at=scan.started_at or scan.created_at,
        updated_at=scan.updated_at or scan.created_at,
        error=scan.failure_message if scan.status in ("failed", "cancelled") else None,
    )


@app.get("/api/scan/{scan_id}/results", response_model=ScanResults)
async def get_scan_results(scan_ctx=Depends(get_scan_context)):
    scan = scan_ctx.scan
    if scan.status != "completed":
        raise HTTPException(
            status_code=409,
            detail=f"Scan not complete (state: {_scan_status(scan.status).value})",
        )
    try:
        return await persistence_service.load_results(scan_ctx.db, scan)
    except persistence_service.PersistenceError:
        logger.exception("Stored results for scan %s are unreadable", scan.id)
        raise HTTPException(
            status_code=500, detail="Stored scan results cannot be read"
        ) from None


async def _completed_results(scan_ctx):
    if scan_ctx.scan.status != "completed":
        raise HTTPException(status_code=409, detail="Scan is not complete")
    try:
        return await persistence_service.load_results(scan_ctx.db, scan_ctx.scan)
    except persistence_service.PersistenceError:
        logger.exception("Stored results for scan %s are unreadable", scan_ctx.scan.id)
        raise HTTPException(
            status_code=500, detail="Stored scan results cannot be read"
        ) from None


@app.get("/api/export/csv")
async def get_csv(scan_ctx=Depends(get_scan_context_query)):
    results = await _completed_results(scan_ctx)
    return Response(
        export_csv(results.findings),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=proteus_triage_{scan_ctx.scan.id}.csv"
        },
    )


@app.get("/api/export/json")
async def get_json(scan_ctx=Depends(get_scan_context_query)):
    results = await _completed_results(scan_ctx)
    context = _durable_context(
        results.findings, operation=DownstreamOperation.EXPORT,
        tenant_id=str(scan_ctx.scan.organization_id),
    )
    return Response(
        _json_with_durable_context(
            export_json(results.findings, results.brand, clusters=results.clusters),
            context,
        ),
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=proteus_triage_{scan_ctx.scan.id}.json"
        },
    )


@app.get("/api/export/misp/{domain}")
async def get_misp(domain: str, scan_ctx=Depends(get_scan_context_query)):
    results = await _completed_results(scan_ctx)
    for f in results.findings:
        # Match by either Unicode domain or ASCII form (Punycode)
        if f.candidate.domain == domain or f.candidate.ascii_form == domain:
            # CP9.1E: export the persisted finding itself so MISP tags reflect
            # the same verification and evidence-aware assessment as the API.
            try:
                misp = generate_misp_event(f)
            except Exception:  # noqa: BLE001
                logger.exception("MISP export failed for scan %s", scan_ctx.scan.id)
                raise HTTPException(
                    status_code=500, detail="MISP export could not be generated"
                ) from None
            import json as _json
            safe_domain = f.candidate.ascii_form.replace(".", "_")
            return Response(
                _json.dumps(misp, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=proteus_misp_{safe_domain}.json"
                },
            )
    raise HTTPException(status_code=404, detail="Domain not found in current scan")


@app.get("/api/takedown/{domain}")
async def get_takedown(
    domain: str,
    channel: str = "Domain Registrar",
    scan_ctx=Depends(get_scan_context_query),
):
    results = await _completed_results(scan_ctx)
    for f in results.findings:
        if f.candidate.domain == domain:
            if not f.facts or not f.facts.is_live:
                return {"error": "No active hosting observed. Takedown not applicable."}
            # CP9.1E: use the persisted finding so reports carry the same
            # verification, provenance and assessment version as the API.
            context = _durable_context(
                [f], operation=DownstreamOperation.REPORT_GENERATION,
                tenant_id=str(scan_ctx.scan.organization_id),
            )
            return {
                "report": generate_takedown_report(f, channel),
                "misp": generate_misp_event(f),
                "durable_evidence_context": context[:20],
            }
    raise HTTPException(status_code=404, detail="Domain not found in current scan")


@app.get("/api/screenshot/{scan_id}/{reference_id}")
async def get_screenshot(reference_id: str, scan_ctx=Depends(get_scan_context)):
    """Retrieve an authorized screenshot by opaque reference.

    The digest persisted with the investigation is the identity: the durable
    artifact is resolved first by deterministic tenant-scoped content identity,
    and the process-local path is only a fallback for legacy scans.
    """
    results = await _completed_results(scan_ctx)
    authorized_ref = next(
        (
            ref
            for f in results.findings
            if f.inspection
            for _kind, ref in f.inspection.screenshots.items()
            if getattr(ref, "path", "") == reference_id
        ),
        None,
    )
    if authorized_ref is None:
        raise HTTPException(status_code=404, detail="Screenshot not found")

    tenant_id = str(scan_ctx.scan.organization_id)
    digest = str(getattr(authorized_ref, "sha256", "") or "").strip().lower()
    lookup_id = reference_id
    if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest):
        try:
            from core.artifacts.storage import artifact_id_for

            lookup_id = str(artifact_id_for(tenant_id, digest))
        except Exception:  # noqa: BLE001 - fall back to the opaque reference
            lookup_id = reference_id
    try:
        durable = await persistence_service.get_historical_artifact(
            app.state.db,
            organization_id=scan_ctx.scan.organization_id,
            artifact_id=lookup_id,
            tenant_id=tenant_id,
        )
        if durable.get("available") and durable.get("content_base64"):
            content = base64.b64decode(durable["content_base64"])
            metadata = durable.get("metadata") or {}
            stored_digest = str(metadata.get("sha256") or "").lower()
            if (
                hashlib.sha256(content).hexdigest() == digest
                and (not stored_digest or stored_digest == digest)
            ):
                return Response(
                    content=content,
                    media_type=str(durable.get("content_type") or "image/png"),
                    headers={"Cache-Control": "private, no-store"},
                )
    except Exception:  # noqa: BLE001 - fall back to process-local path
        logger.debug("Durable screenshot retrieval unavailable", exc_info=True)

    if browser_service is None:
        raise HTTPException(status_code=503, detail="Inspection service unavailable")

    file_path = browser_service.get_screenshot_path(reference_id)
    if file_path is None or not file_path.exists():
        raise HTTPException(status_code=404, detail="Screenshot file not found")

    screenshot_dir = Path(browser_service._config.screenshot_dir).resolve()
    try:
        file_path.resolve().relative_to(screenshot_dir)
    except ValueError:
        raise HTTPException(
            status_code=403, detail="Screenshot path outside authorized directory"
        )
    # A process-local fallback must still be the bytes named by the scan.
    if hashlib.sha256(file_path.read_bytes()).hexdigest() != digest:
        raise HTTPException(status_code=404, detail="Screenshot digest mismatch")

    return FileResponse(
        path=str(file_path),
        media_type="image/png",
        filename=f"{reference_id}.png",
    )


def _client_key(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def _ai_http_status(upstream_status: int) -> int:
    if upstream_status == 429:
        return 429
    if upstream_status == 404:
        return 404
    if upstream_status == 504:
        return 504
    if upstream_status in (400, 401, 403):
        return 503
    return 502


def _ai_http_detail(upstream_status: int) -> str:
    if upstream_status == 429:
        return "AI provider quota or rate limit reached. Please wait a moment and retry."
    if upstream_status == 404:
        return "The configured AI model is unavailable for this API key."
    if upstream_status in (400, 401, 403):
        return "The AI service is not configured correctly. Check GEMINI_API_KEY on the server."
    if upstream_status == 504:
        return "The AI provider did not respond in time. Please retry."
    return "The AI provider returned an error. Please retry."


@app.post("/api/inspect-url", response_model=UrlRiskEvaluation)
async def inspect_url(
    req: UrlInspectRequest,
    request: Request,
    tenant=Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
):
    """Evaluate a URL, persist the result for the active organization, return it."""
    require_scan_creator(tenant.role)
    if not await URL_RISK_LIMITER.allow(tenant.db, f"ip:{_client_key(request)}"):
        raise HTTPException(
            status_code=429,
            detail="URL evaluation limit reached. Please wait a moment and retry.",
        )
    if not await URL_RISK_LIMITER.allow(tenant.db, f"user:{tenant.user.id}"):
        raise HTTPException(
            status_code=429,
            detail="URL evaluation limit reached. Please wait a moment and retry.",
        )

    organization_id = tenant.organization.id
    user_id = tenant.user.id
    manager = app.state.db
    # Do not hold a database transaction open across external network I/O.
    await tenant.db.rollback()

    # Share the scan's collection-level decision and infrastructure projection:
    # the same resolver/policy/budget construction drives both paths. Website
    # inspection stays on its existing browser path; no visual intelligence.
    url_resolver = _build_progressive_resolver(
        online=True,
        cache=EnrichmentCache(source_ttl_overrides={"rdap": 86400, "crt.sh": 604800}),
        eligibility=CollectionEligibility(
            candidate_eligible=True,
            website_inspection_enabled=browser_service is not None,
        ),
        budget=BudgetLedger(),
        organization_id=str(organization_id),
        investigation_id=None,
    )
    evaluation_kwargs: dict[str, Any] = {
        "browser_service": browser_service, "resolver": url_resolver
    }
    # Keep injected/test evaluators that predate the progressive resolver
    # seam working without weakening the production call path.
    try:
        params = inspect.signature(evaluate_url_risk).parameters
        if "resolver" not in params and not any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        ):
            evaluation_kwargs.pop("resolver")
    except (TypeError, ValueError):
        pass
    try:
        evaluation = await evaluate_url_risk(req.url, req.brand, **evaluation_kwargs)
    except UrlRiskError as exc:
        try:
            async with manager.session() as db:
                await set_organization_context(db, organization_id)
                await persistence_service.persist_url_failure(
                    db,
                    organization_id=organization_id,
                    created_by_user_id=user_id,
                    submitted_url=req.url,
                    failure_code="evaluation_error",
                    failure_message="URL evaluation could not be completed.",
                )
                await db.commit()
        except Exception:  # noqa: BLE001 - preserve the 422 response
            logger.exception("Could not persist failed URL inspection")
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # DIE-10: derive canonical observations once from the evidence already
    # collected by evaluate_url_risk; the shadow engine adds no collection and
    # the same records are reused by the durable pipeline below.
    durable_records = observations_from_url_evaluation(
        evaluation, tenant_id=str(organization_id)
    )
    evaluation.unified_assessment = _shadow_assessment_for_url(
        evaluation, durable_records, organization_id=str(organization_id)
    )

    try:
        async with manager.session() as db:
            await set_organization_context(db, organization_id)
            row = await persistence_service.persist_url_success(
                db,
                organization_id=organization_id,
                created_by_user_id=user_id,
                evaluation=evaluation,
                max_bytes=PERSISTENCE_SETTINGS.url_max_bytes,
            )
            await db.commit()
            evaluation.inspection_id = row.id
    except persistence_service.PayloadTooLarge:
        try:
            async with manager.session() as db:
                await set_organization_context(db, organization_id)
                await persistence_service.persist_url_failure(
                    db,
                    organization_id=organization_id,
                    created_by_user_id=user_id,
                    submitted_url=req.url,
                    failure_code="payload_too_large",
                    failure_message="URL evaluation result is too large to store.",
                )
                await db.commit()
        except Exception:  # noqa: BLE001
            logger.exception("Could not persist oversized URL inspection failure")
        raise HTTPException(
            status_code=422,
            detail="URL evaluation result is too large to store",
        ) from None
    except Exception:  # noqa: BLE001
        logger.exception("Could not persist URL inspection")
        raise HTTPException(
            status_code=500, detail="URL evaluation could not be saved"
        ) from None

    # DIE-09: URL inspections use the same durable pipeline. The investigation
    # id is the persisted inspection id, so history and comparison stay scoped.
    # DIE-10: durable_records were derived above for the shadow projection too.
    for record in durable_records:
        evidence_type = str(record.get("evidence_type") or "").upper()
        kind, fields = None, {}
        if evidence_type == "RDAP_REGISTRATION":
            kind = "rdap"
            fields = {"registrar": evaluation.registration.registrar}
        elif evidence_type == "CERTIFICATE_OBSERVATION":
            kind = "tls"
            fields = {
                "fingerprint": evaluation.infrastructure.tls_fingerprint,
                "issuer": evaluation.infrastructure.tls_issuer,
                "san": list(
                    getattr(evaluation.infrastructure, "tls_sans", None)
                    or getattr(evaluation.infrastructure, "san_list", None)
                    or []
                ),
            }
        elif evidence_type == "WEBSITE_INSPECTION":
            kind = "behavioral"
            fields = {
                "form_categories": [
                    form.form_type for form in evaluation.inspection.forms
                    if form.form_type
                ],
                "redirect_count": len(evaluation.inspection.redirects or []),
            }
        record["comparison_kind"] = kind
        record["comparison_fields"] = {
            key: value for key, value in fields.items()
            if value not in (None, "", [])
        }
    try:
        durable_outcome = await persistence_service.prepare_durable_evidence(
            manager,
            organization_id=organization_id,
            investigation_id=str(row.id),
            entity=evaluation.hostname,
            records=durable_records,
            tenant_id=str(organization_id),
        )
    except Exception:  # noqa: BLE001 - durable failure never fails a URL result
        logger.exception("Durable evidence write failed for inspection %s", row.id)
        durable_outcome = persistence_service.DurableOutcome(
            False, "durable_write_unavailable"
        )
    evaluation.durable_evidence = DurableEvidenceStatusSchema(
        **durable_outcome.to_dict()
    )

    # DIE-11: URL investigations reuse the same normalized observations; there
    # is no second collection, no expansion crawl and no budget change.
    try:
        relationship_outcome = await persistence_service.run_relationship_observe(
            manager,
            tenant_id=organization_id,
            investigation_id=row.id,
            records=durable_records,
            context={"evaluated_at": datetime.now(timezone.utc).isoformat()},
        )
        evaluation.relationship_associations = RelationshipAssociationSummary(
            algorithm_version=str(relationship_outcome.get("algorithm_version") or ""),
            edges_observed=int(relationship_outcome.get("edges_observed") or 0),
            associations=list(relationship_outcome.get("associations") or [])[:100],
            excluded_evidence=list(relationship_outcome.get("excluded_evidence") or [])[:20],
            persistence=(
                "stored" if relationship_outcome.get("available") else "unavailable"
            ),
        )
    except Exception:  # noqa: BLE001 - additive, never fails a URL result
        logger.exception("Relationship integration failed for URL %s", row.id)

    try:
        await persistence_service.cleanup_url_inspections(
            manager, PERSISTENCE_SETTINGS
        )
    except Exception:  # noqa: BLE001 - retention is best-effort
        logger.exception("URL inspection retention cleanup failed")
    return evaluation


@app.post("/api/ai/explain-domain", response_model=DomainAiExplanation)
async def ai_explain_domain(
    req: AiExplainRequest, request: Request, response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
):
    """Grounded explanation of one finding. AI output, not observed evidence.

    A scan_id is a lookup selector: provenance is derived only from authorized
    persisted scan state. Without it, provenance is explicitly unverified.
    """
    await _enforce_ai_rate_limit(
        limiter=AI_EXPLAIN_LIMITER,
        ledger=ledger,
        key=f"ai:explain:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )
    # DIE-10 boundary: a caller-supplied unified assessment is never evidence.
    # Strip it before any processing; only a server-generated envelope read
    # from an authorized persisted scan may reach the AI context builder.
    finding = dict(req.finding) if isinstance(req.finding, dict) else req.finding
    if isinstance(finding, dict):
        finding.pop("unified_assessment", None)
    server_unified_assessment = None
    provenance = unverified_provenance()
    persist_ctx = None
    if req.scan_id is not None:
        tenant = getattr(ledger, "tenant", None)
        if tenant is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        scan_ctx = await load_authorized_scan(
            db=tenant.db, auth=tenant.auth, scan_id=req.scan_id
        )
        if scan_ctx.scan.status != "completed":
            raise HTTPException(status_code=409, detail="Scan is not complete")
        try:
            results = await persistence_service.load_results(tenant.db, scan_ctx.scan)
        except persistence_service.PersistenceError:
            raise HTTPException(
                status_code=500, detail="Stored scan results cannot be read"
            ) from None
        matches = [
            item for item in results.findings
            if item.candidate.domain == req.domain or item.candidate.ascii_form == req.domain
        ]
        if not matches:
            raise HTTPException(status_code=404, detail="Finding not found")
        persisted = matches[0]
        persist_ctx = (tenant, scan_ctx, persisted)
        finding = persisted.model_dump(mode="json")
        # Server-generated only; the submitted copy was stripped above.
        # Test doubles and legacy rows may predate this additive field.
        persisted_envelope = getattr(persisted, "unified_assessment", None)
        if hasattr(persisted_envelope, "model_dump"):
            server_unified_assessment = persisted_envelope.model_dump(mode="json")
        elif isinstance(persisted_envelope, dict):
            server_unified_assessment = dict(persisted_envelope)
        inspection = finding.get("inspection") or {}
        inspection_ok = (
            True if not scan_ctx.scan.inspect_websites
            else bool(inspection.get("final_url") or inspection.get("title"))
            and not inspection.get("errors")
        )
        provenance = trusted_provenance(
            scan_status=scan_ctx.scan.status,
            online_enrich=scan_ctx.scan.online_enrich,
            finding_status=getattr(persisted.status, "value", persisted.status),
            synthetic=bool(
                (finding.get("dna") or {}).get("synthetic")
                or (finding.get("drift_data") or {}).get("synthetic")
            ),
            inspection_ok=inspection_ok,
            observed_at=(finding.get("facts") or {}).get("observed_at"),
        )
    # DIE-11: only server-generated relationship explanations from authorized
    # persisted edges may reach the prompt. Caller-supplied relationship data is
    # never accepted, and no additional provider/AI call is made here.
    relationship_explanations: list[dict[str, Any]] = []
    _ai_tenant = getattr(ledger, "tenant", None)
    _ai_org = getattr(_ai_tenant, "organization_id", None)
    if req.scan_id is not None and _ai_tenant is not None and _ai_org is not None:
        try:
            relationship_explanations = (
                await persistence_service.relationship_explanations_for_entity(
                    _ai_tenant.db,
                    tenant_id=_ai_org,
                    entity=req.domain,
                )
            )
        except Exception:  # noqa: BLE001 - relationship context is additive
            logger.exception("Relationship explanation read failed")
            relationship_explanations = []
    safe_finding = _external_ai_safe_finding(
        finding, tenant_id=str(getattr(ledger, "organization_id", "") or "")
    )
    if safe_finding is None:
        # No permitted evidence may be forwarded, so no provider call is made
        # and no external AI quota is consumed.
        raise HTTPException(
            status_code=422, detail="Finding has no externally shareable evidence"
        )
    finding = safe_finding
    try:
        result = await explain_domain(
            client_key=_client_key(request),
            domain=req.domain,
            finding=finding,
            question=req.question,
            history=[item.model_dump() for item in req.history],
            ledger=ledger,
            trusted_provenance=provenance,
            unified_assessment=server_unified_assessment,
            relationship_explanations=relationship_explanations,
        )
        # UIX-05R: durable assessment persistence (best-effort). Reopening the
        # panel restores this validated assessment without new inference;
        # failures here never fail a delivered assessment.
        result["assessment_persisted"] = False
        # DEMO-04: deterministic stub responses are never persisted as saved
        # provider assessments.
        if persist_ctx is not None and result.get("in_scope") and result.get("execution") != "stub":
            try:
                tenant_p, scan_ctx_p, persisted_p = persist_ctx
                manager = getattr(request.app.state, "db", None)
                if manager is not None:
                    from sqlalchemy import select as _select

                    observation_ids = sorted(
                        str(obs.observation_id)
                        for obs in (persisted_p.evidence_observations or [])
                    )
                    scan_updated_at = scan_ctx_p.scan.updated_at
                    # UIX-FINAL: fingerprint covers observation CONTENT (value,
                    # status, timestamps), not just ids — a changed value under
                    # an unchanged observation id must read as new evidence.
                    obs_payload = [
                        obs.model_dump(mode="json")
                        for obs in sorted(
                            persisted_p.evidence_observations or [],
                            key=lambda o: str(o.observation_id),
                        )
                    ]
                    fingerprint = hashlib.sha256(
                        json.dumps(
                            {
                                "domain": req.domain,
                                "observations": obs_payload,
                                "scan_updated_at": scan_updated_at.isoformat() if scan_updated_at else None,
                            },
                            sort_keys=True,
                            default=str,
                        ).encode()
                    ).hexdigest()
                    async with manager.session() as db:
                        await set_user_context(db, tenant_p.user.id)
                        await set_organization_context(db, tenant_p.organization.id)
                        existing = (
                            await db.execute(
                                _select(AiDomainAssessment).where(
                                    AiDomainAssessment.organization_id == tenant_p.organization.id,
                                    AiDomainAssessment.investigation_id == req.scan_id,
                                    AiDomainAssessment.domain == req.domain,
                                )
                            )
                        ).scalar_one_or_none()
                        if existing is None:
                            existing = AiDomainAssessment(
                                organization_id=tenant_p.organization.id,
                                investigation_id=req.scan_id,
                                domain=req.domain,
                            )
                            db.add(existing)
                        existing.provider = str(result.get("provider") or "unknown")
                        existing.model = str(result.get("model") or "unknown")
                        existing.assessment = result
                        existing.evidence_refs = observation_ids
                        existing.evidence_fingerprint = fingerprint
                        existing.scan_updated_at = scan_updated_at
                        await db.commit()
                        result["assessment_persisted"] = True
            except Exception:
                logger.warning("ai_assessment_persist_failed domain=%s", req.domain)
        return result
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail) from None
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers=exc.headers) from None
    except AccountingError:
        raise HTTPException(status_code=503, detail="AI accounting is unavailable") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AiRateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except AiConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AiUpstreamError as exc:
        raise HTTPException(
            status_code=_ai_http_status(exc.status),
            detail=_ai_http_detail(exc.status),
        ) from exc


@app.post("/api/ai/assistant", response_model=ProteusAssistantResponse)
async def ai_assistant(
    req: AiAssistantRequest, request: Request, response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
):
    """Product assistant. AI output, not observed evidence."""
    await _enforce_ai_rate_limit(
        limiter=AI_ASSISTANT_LIMITER,
        ledger=ledger,
        key=f"ai:assistant:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )
    route = req.context.route if req.context is not None else None
    try:
        return await ask_assistant(
            client_key=_client_key(request),
            message=req.message,
            history=[item.model_dump() for item in req.history],
            route=route,
            ledger=ledger,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail) from None
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers=exc.headers) from None
    except AccountingError:
        raise HTTPException(status_code=503, detail="AI accounting is unavailable") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AiRateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except AiConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AiUpstreamError as exc:
        raise HTTPException(
            status_code=_ai_http_status(exc.status),
            detail=_ai_http_detail(exc.status),
        ) from exc


# ---------------------------------------------------------------------------
# DIE-13: evidence-grounded AI operations.
#
# The only inputs accepted from the caller are opaque identifiers. Evidence is
# rebuilt from this tenant's persisted storage; nothing caller-supplied is
# admitted to the context. This loader is the single trusted retrieval seam and
# is intentionally monkeypatchable for controlled-fixture tests.
# ---------------------------------------------------------------------------


def _die13_section(items: Any, section: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            out.append({**item, "section": section, "tenant_id": str(item.get("tenant_id") or "")})
    return out


def _finding_is_synthetic(finding: Any) -> bool:
    """True only for an explicit synthetic/fixture finding provenance marker."""
    from core.ai_privacy import APPROVED_SYNTHETIC_MARKERS

    candidate = getattr(finding, "candidate", None)
    provenance = getattr(candidate, "provenance", None) if candidate is not None else None
    values: list[str] = []
    # Only the explicit server-side provenance field is trusted. Arbitrary
    # provenance dictionary values (brand names, methods, notes) must not be
    # able to promote a real finding into anonymous demo inference.
    if isinstance(provenance, Mapping):
        explicit = provenance.get("data_provenance")
        if explicit is not None:
            values.append(str(explicit))
    elif provenance is not None:
        values.append(str(provenance))
    for attribute in ("data_provenance", "synthetic", "is_synthetic"):
        value = getattr(candidate, attribute, None)
        if value is not None:
            values.append(str(value))
    return any(
        value.strip().lower() in APPROVED_SYNTHETIC_MARKERS
        for value in values
    )


def _case_service(request: Request) -> CaseService:
    """Build the tenant-bound DIE-14 case service for a request."""
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return CaseService(CaseStore(manager))


def _case_http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, case_models.CaseError):
        return HTTPException(
            status_code=getattr(exc, "status", 400),
            detail=getattr(exc, "code", "case_error"),
        )
    return HTTPException(status_code=503, detail="case service unavailable")


def _legacy_assessment_data(legacy: Any) -> Any:
    """Normalize a finding's legacy assessment to plain data.

    DEMO-03: ThreatAssessmentSchema is a pydantic model (model_dump, no
    instance to_dict); the previous hasattr(..., "to_dict") guard in the
    evidence loader silently dropped every legacy assessment from AI
    context and report evidence.
    """
    if legacy is None:
        return None
    if hasattr(legacy, "model_dump"):
        return legacy.model_dump(mode="json")
    if hasattr(legacy, "to_dict"):
        return legacy.to_dict()
    if isinstance(legacy, Mapping):
        return dict(legacy)
    return None


async def _die13_load_evidence(
    *,
    request: Request,
    tenant: Any,
    investigation_id: Any = None,
    investigation_b_id: Any = None,
    entity: str | None = None,
    cluster_id: str | None = None,
    alert_id: str | None = None,
    case_id: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Tenant-scoped retrieval of permitted stored evidence, by identifier only."""
    from sqlalchemy import select
    from db.models import Scan

    manager = getattr(request.app.state, "db", None)
    if manager is None:
        return {}
    tenant_id = tenant.organization.id
    # The AI ledger dependency commits the tenant session before the endpoint
    # body runs, which clears the transaction-local RLS context. Re-apply the
    # already-authorized tenant context so persisted evidence stays readable.
    try:
        from tenancy.db_context import set_organization_context, set_user_context

        user_id = getattr(getattr(tenant, "auth", None), "user", None)
        if user_id is not None:
            await set_user_context(tenant.db, user_id.id)
        await set_organization_context(tenant.db, tenant_id)
    except Exception:  # noqa: BLE001 - fail closed below if context cannot bind
        logger.debug("DIE-13 tenant context rebind failed", exc_info=True)
    sections: dict[str, list[dict[str, Any]]] = {
        key: [] for key in (
            "identity", "network", "visual", "behavioral", "historical",
            "monitoring", "ownership", "relationships", "clusters",
            "legacy_assessment", "unified_assessment",
            "case_metadata", "case_assignment", "case_task", "case_activity",
            "case_linked_investigation", "case_linked_alert",
            "case_linked_finding", "case_linked_entity", "case_linked_evidence",
            "case_comment", "case_investigation_note",
            "case_unavailable_evidence",
        )
    }

    if investigation_id is not None:
        try:
            scan = (
                await tenant.db.execute(
                    select(Scan).where(
                        Scan.id == investigation_id,
                        Scan.organization_id == tenant_id,
                    )
                )
            ).scalar_one_or_none()
            if scan is not None:
                # The persisted investigation itself is authoritative context
                # even when its optional durable-evidence status is missing.
                status: dict[str, Any] = {}
                try:
                    status = await persistence_service.investigation_evidence_status(
                        manager, organization_id=tenant_id, db=tenant.db,
                        investigation_id=str(investigation_id),
                    )
                except Exception:  # noqa: BLE001 - optional status, not identity
                    logger.debug("DIE-13 durable status unavailable", exc_info=True)
                identity_record = {
                    "evidence_id": f"investigation:{investigation_id}",
                    "source": "persisted_investigation",
                    "scope": str(investigation_id),
                    "brand": str(getattr(scan, "brand", "") or ""),
                    "outcome": getattr(scan, "status", None),
                    "observed_at": str(scan.created_at) if getattr(scan, "created_at", None) else None,
                    "accepted_observations": status.get("accepted_observations"),
                    "observation_ids": status.get("observation_ids") or [],
                    "restrictions": status.get("denied") or [],
                    "provenance": "DIRECT_OBSERVATION",
                    "data_provenance": "unknown",
                }
                sections["identity"].append(identity_record)
                results = await persistence_service.load_results(tenant.db, scan)
                synthetic_scan = False
                finding_domains: list[str] = []
                for finding in results.findings:
                    synthetic_scan = synthetic_scan or _finding_is_synthetic(finding)
                    candidate = getattr(finding, "candidate", None)
                    domain = str(getattr(candidate, "domain", "") or "")
                    if entity and domain.lower() != entity.lower():
                        continue
                    legacy = getattr(finding, "threat_assessment", None)
                    legacy_data = _legacy_assessment_data(legacy)
                    if legacy_data is not None:
                        sections["legacy_assessment"].append({
                            "evidence_id": f"assessment:{investigation_id}:{domain}",
                            "source": "server_generated_legacy_assessment",
                            "scope": domain,
                            "outcome": "AUTHORITATIVE_LEGACY",
                            "value": legacy_data,
                            "restrictions": ["advisory_context_only"],
                        })
                    envelope = getattr(finding, "unified_assessment", None)
                    if envelope is not None:
                        payload = (
                            envelope.model_dump(mode="json")
                            if hasattr(envelope, "model_dump") else dict(envelope)
                        )
                        sections["unified_assessment"].append({
                            "evidence_id": f"shadow:{investigation_id}:{domain}",
                            "source": "server_generated_unified_assessment",
                            "scope": domain,
                            "outcome": payload.get("status"),
                            "value": payload,
                            "restrictions": ["SHADOW_EXPERIMENTAL", "not_an_authority"],
                        })
                    if domain and domain not in finding_domains:
                        finding_domains.append(domain)
                    # DEMO-02: embedded finding observations are authoritative
                    # stored evidence. Previously only assessments were loaded,
                    # so DNS/registration/website observations present in the
                    # finding payloads never reached AI context or reports
                    # (the shadow assessment being unavailable erased them).
                    # Only accepted/observed statuses become facts; failures
                    # stay excluded rather than becoming negatives.
                    def _obs_section(obs: Mapping[str, Any]) -> str:
                        kind = str(
                            obs.get("dimension") or obs.get("evidence_type") or ""
                        ).lower()
                        if any(w in kind for w in ("visual", "screenshot", "logo")):
                            return "visual"
                        if any(w in kind for w in ("behavior", "website", "http", "form")):
                            return "behavioral"
                        if any(w in kind for w in ("relation", "shared", "cluster")):
                            return "relationships"
                        if any(w in kind for w in ("histor", "threat", "feed", "reputation")):
                            return "historical"
                        if any(w in kind for w in ("rdap", "regist", "owner", "identity")):
                            return "identity"
                        return "network"

                    def _append_embedded(obs_list: Any, *, force_section: str | None = None) -> None:
                        for obs in obs_list or []:
                            data = (
                                obs.model_dump(mode="json")
                                if hasattr(obs, "model_dump") else dict(obs)
                            ) if isinstance(obs, Mapping) or hasattr(obs, "model_dump") else {}
                            if not isinstance(data, Mapping) or not data:
                                continue
                            state = str(data.get("status") or "").upper()
                            if state in {"ERROR", "TIMEOUT", "NOT_COLLECTED", "FAILED", "UNAVAILABLE", ""}:
                                continue
                            obs_id = str(
                                data.get("observation_id") or data.get("fingerprint") or "obs"
                            )[:96]
                            value = data.get("value")
                            if isinstance(value, str):
                                try:
                                    value = json.loads(value)
                                except Exception:  # noqa: BLE001 - keep raw text value
                                    value = {"value": value}
                            sections[force_section or _obs_section(data)].append({
                                "evidence_id": f"obs:{domain}:{obs_id}",
                                "tenant_id": str(tenant_id),
                                "investigation_id": str(investigation_id),
                                "source": str(data.get("source") or data.get("provider_id") or "finding_payload"),
                                "provider_id": str(data.get("provider_id") or ""),
                                "upstream_source": str(data.get("upstream_source") or ""),
                                "scope": domain,
                                "domain": domain,
                                "evidence_type": str(data.get("evidence_type") or data.get("dimension") or ""),
                                "outcome": state,
                                "status": state,
                                "observed_at": str(data.get("observed_at") or ""),
                                "value": value if isinstance(value, Mapping) else {"value": value},
                                "provenance": str(data.get("provenance") or ""),
                                "data_provenance": (
                                    str(data.get("data_provenance") or "")
                                    or ("synthetic_fixture"
                                        if "synthetic" in str(data.get("provenance") or "").lower()
                                        else "unknown")
                                ),
                                "restrictions": [],
                            })

                    _append_embedded(getattr(finding, "evidence_observations", None))
                    _hist = getattr(finding, "historical_intelligence", None)
                    if _hist is not None:
                        _hist_data = (
                            _hist.model_dump(mode="json") if hasattr(_hist, "model_dump")
                            else dict(_hist) if isinstance(_hist, Mapping) else {}
                        )
                        if isinstance(_hist_data, Mapping):
                            _append_embedded(
                                _hist_data.get("observations"), force_section="historical"
                            )
                identity_record["domains"] = finding_domains
                identity_record["domain"] = finding_domains[0] if finding_domains else ""
                if synthetic_scan:
                    # Demo/fixture investigations are explicitly synthetic. Only
                    # these may ever be used for anonymous demonstration
                    # inference; collected investigations stay "unknown" here
                    # and are rejected by that gate. The marker is assigned by
                    # this trusted loader, never by a client request field.
                    identity_record["data_provenance"] = "synthetic_fixture"
                    for record in (
                        sections["legacy_assessment"] + sections["unified_assessment"]
                    ):
                        record["data_provenance"] = "synthetic_fixture"
                    # DEMO-02: embedded observations lose data_provenance when
                    # the finding payload is parsed into schemas; the trusted
                    # loader re-attaches the synthetic marker it derived from
                    # the finding provenance (never from client input).
                    for _sec in ("network", "visual", "behavioral", "historical",
                                 "relationships", "ownership"):
                        for record in sections[_sec]:
                            if str(record.get("evidence_id") or "").startswith("obs:"):
                                record["data_provenance"] = "synthetic_fixture"
                    # Other sections retain their own server-recorded provenance.
                    # A case note or linked real record must never inherit the
                    # synthetic marker merely because it is shown beside a demo
                    # investigation.
        except Exception:  # noqa: BLE001 - missing investigation is unavailable evidence
            logger.exception("DIE-13 investigation evidence read failed")

    if investigation_b_id is not None and investigation_id is not None:
        try:
            comparison = await persistence_service.compare_investigations(
                manager, organization_id=tenant_id, db=tenant.db,
                investigation_a=str(investigation_id),
                investigation_b=str(investigation_b_id),
            )
            for index, change in enumerate(comparison.get("changes") or []):
                sections["historical"].append({
                    "evidence_id": f"change:{investigation_id}:{investigation_b_id}:{index}",
                    "source": "server_generated_comparison",
                    "scope": f"{investigation_id}..{investigation_b_id}",
                    "value": change,
                })
        except Exception:  # noqa: BLE001
            logger.exception("DIE-13 comparison evidence read failed")

    if entity:
        try:
            history = await persistence_service.entity_observation_history(
                manager, organization_id=tenant_id, entity_type="domain",
                entity=entity, tenant_id=str(tenant_id),
            )
            for record in history.get("items") or []:
                kind = str(record.get("evidence_type") or "").lower()
                if any(word in kind for word in ("dns", "rdap", "tls", "cert", "infra", "network")):
                    target = "network"
                elif any(word in kind for word in ("visual", "screenshot", "logo", "favicon")):
                    target = "visual"
                elif any(word in kind for word in ("behavior", "form", "redirect", "http")):
                    target = "behavioral"
                elif any(word in kind for word in ("owner", "registrant")):
                    target = "ownership"
                else:
                    target = "historical"
                sections[target].append(record)
        except Exception:  # noqa: BLE001
            logger.exception("DIE-13 entity observation read failed")
        try:
            edges = await persistence_service.relationship_explanations_for_entity(
                manager, tenant_id=tenant_id, entity=entity,
            )
            sections["relationships"].extend(_die13_section(edges, "relationships"))
        except Exception:  # noqa: BLE001
            logger.exception("DIE-13 relationship read failed")

    if cluster_id is not None:
        try:
            evidence = await persistence_service.list_cluster_supporting_evidence(
                tenant.db, tenant_id=tenant_id, cluster_id=cluster_id,
            )
            sections["clusters"].extend(
                _die13_section(evidence.get("items") or [], "clusters")
            )
        except Exception:  # noqa: BLE001
            logger.exception("DIE-13 cluster evidence read failed")

    if alert_id is not None:
        try:
            detail = await persistence_service.alert_detail(
                manager, tenant_id=tenant_id, alert_id=str(alert_id)[:128],
            )
            alert = detail.get("alert") if isinstance(detail, dict) else None
            if isinstance(alert, dict):
                sections["monitoring"].append({
                    **alert, "evidence_id": f"alert:{alert_id}", "section": "monitoring",
                })
            links = await persistence_service.alert_links(
                manager, tenant_id=tenant_id, alert_id=str(alert_id)[:128],
            )
            for key, value in (links or {}).items():
                if isinstance(value, list):
                    sections["monitoring"].extend(_die13_section(value, "monitoring"))
        except Exception:  # noqa: BLE001
            logger.exception("DIE-13 alert evidence read failed")

    if case_id is not None:
        try:
            service = _case_service(request)
            loaded = await service.ai_sections(
                org=tenant.organization.id, actor=tenant.user.id,
                case_id=UUID(str(case_id)),
            )
            for section, items in loaded.items():
                sections.setdefault(section, []).extend(items)
        except Exception:  # noqa: BLE001 - unreadable case is unavailable evidence
            logger.debug("DIE-14 case evidence read failed", exc_info=True)
            sections["case_unavailable_evidence"].append({
                "evidence_id": f"case:{str(case_id)[:128]}",
                "case_id": str(case_id)[:128],
                "tenant_id": str(tenant.organization.id),
                "source": "case_store",
                "availability": "unavailable",
                "detail": "case_evidence_read_failed",
            })
    return sections


async def _die13_context(
    *, req: AiOperationRequest, request: Request, tenant: Any,
) -> dict[str, Any]:
    """Build the permission-checked, prompt-ready context for an operation."""
    def loader(**selectors: Any) -> Any:
        # The builder supplies a tenant marker for its own permission checks;
        # the trusted loader is already tenant-bound and does not accept it.
        selectors.pop("tenant_id", None)
        return _die13_load_evidence(
            request=request,
            tenant=tenant,
            investigation_b_id=(
                str(req.investigation_b_id) if req.investigation_b_id else None
            ),
            **selectors,
        )

    source = CallableEvidenceSource(loader)
    permissions = ContextPermissions(
        tenant_id=str(tenant.organization.id),
        role=getattr(tenant, "role", None),
        runtime_mode=os.environ.get("PROTEUS_RUNTIME_MODE"),
    )
    identifiers = EvidenceIdentifiers(
        investigation_id=str(req.investigation_id) if req.investigation_id else None,
        entity=req.entity,
        cluster_id=str(req.cluster_id) if req.cluster_id else None,
        alert_id=str(req.alert_id) if req.alert_id else None,
        case_id=str(req.case_id) if req.case_id else None,
    )
    builder = EvidenceContextBuilder(
        source=source, permissions=permissions, identifiers=identifiers,
        # DEMO-02: report/chat generation over multi-domain investigations
        # legitimately carries more than the default 40 items; the identity
        # record must not be truncated away (see _scan_identity below).
        max_total_items=96, max_context_chars=24000,
    )
    context = await builder.build()
    return builder.for_transmission(context)


def _execution_kind_for(provider_id: Any, model_id: Any) -> str:
    """DEMO-04: deterministic fixture executions must never masquerade as
    genuine provider-generated output."""
    provider = str(provider_id or "").strip().lower()
    model = str(model_id or "").strip().lower()
    if provider in {"controlled", "controlled-provider", "fixture", "stub"} or model == "controlled-provider":
        return "fixture"
    return "provider"


async def _scan_identity(tenant: Any, investigation_id: Any) -> tuple[str, list[str]]:
    """Authoritative (brand, finding domains) for an investigation.

    DEMO-02: identity must not depend on the truncated AI context; read the
    persisted scan + finding domains directly, tenant-scoped.
    """
    if investigation_id is None:
        return "", []
    try:
        from sqlalchemy import select
        from db.models import Scan, ScanFinding

        brand = ""
        scan = (
            await tenant.db.execute(
                select(Scan).where(
                    Scan.id == investigation_id,
                    Scan.organization_id == tenant.organization.id,
                )
            )
        ).scalar_one_or_none()
        if scan is None:
            return "", []
        brand = str(getattr(scan, "brand", "") or "")
        rows = (
            await tenant.db.execute(
                select(ScanFinding.domain)
                .where(
                    ScanFinding.scan_id == investigation_id,
                    ScanFinding.organization_id == tenant.organization.id,
                )
                .order_by(ScanFinding.position)
            )
        ).scalars().all()
        domains: list[str] = []
        for row in rows:
            value = str(row or "")
            if value and value not in domains:
                domains.append(value)
        return brand, domains
    except Exception:  # noqa: BLE001 - identity fallback must not mask evidence errors
        logger.debug("scan identity lookup unavailable", exc_info=True)
        return "", []


def _investigation_summary_fixture_reply(package: EvidencePackage) -> str:
    """Build a valid, evidence-grounded fixture reply for the controlled provider.

    Every factual assertion cites an evidence id from the package; no numerical
    confidence or confirmed-threat conclusion is emitted.
    """
    refs = [item.evidence_id for item in package.items]
    facts = [f"{item.section}: {json.dumps(dict(item.facts), sort_keys=True)}" for item in package.items]
    payload = {
        "executive_summary": "Collected evidence requires analyst review.",
        "observed_facts": facts,
        "suspicious_indicators": ["External form destination was collected."],
        "legitimate_or_contradictory_indicators": ["Visual similarity is not proof of impersonation."],
        "possible_threat_scenario": "A lookalike scenario remains unverified.",
        "brand_candidates": [package.monitored_brand] if package.monitored_brand else [],
        "potential_business_impact": "No financial loss is established.",
        "evidence_gaps": ["Registration evidence is stale."],
        "recommended_analyst_actions": ["Verify current DNS with authorized sources."],
        "evidence_references": refs,
    }
    return json.dumps(payload)


def _report_summary_fixture_reply(package: EvidencePackage) -> str:
    """Build a valid, evidence-grounded report-format fixture reply for the controlled provider.

    Returns report-schema JSON matching REPORT_REQUIRED_FIELDS. Every factual
    assertion cites an evidence id from the package; no numerical confidence or
    confirmed-threat conclusion is emitted.
    """
    refs = [item.evidence_id for item in package.items]
    facts = [f"{item.section}: {json.dumps(dict(item.facts), sort_keys=True)}" for item in package.items]
    payload = {
        "executive_summary": "Collected evidence requires analyst review.",
        "threat_assessment": "No confirmed threat; indicators remain unverified.",
        "domain_intelligence": f"Domain {package.domain} observed with monitored brand {package.monitored_brand or 'none'}.",
        "infrastructure_findings": facts,
        "website_inspection_findings": ["External form destination was collected."],
        "visual_brand_evidence": ["Visual similarity is not proof of impersonation."],
        "threat_intelligence_findings": [],
        "related_domains_and_historical_observations": [],
        "potential_business_impact": "No financial loss is established.",
        "evidence_limitations": ["Registration evidence is stale."],
        "recommended_actions": ["Verify current DNS with authorized sources."],
        "evidence_references": refs,
    }
    return json.dumps(payload)


def _text_items(value: Any, limit: int = 8) -> list[str]:
    """Normalize a provider field to a bounded list of strings.

    A provider may return a scalar string for a schema field that the response
    contract models as a list. Iterating that string would emit one item per
    character and fail response validation, so scalar values become one item.
    """
    if value is None:
        return []
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, Mapping):
        values = [value]
    elif isinstance(value, (list, tuple)):
        values = list(value)
    else:
        values = [value]
    return [str(item) for item in values if str(item).strip()][:limit]


def _gateway_result_to_response(
    result: GatewayAnalysisResult, operation: AiOperation,
) -> dict[str, Any]:
    """Map a gateway investigation result to the AiOperationResponse contract.

    The final (validated) analysis is returned; the raw provider response and
    validation findings are kept out of the analyst-facing payload.
    """
    analysis = result.analysis
    refs = _text_items(analysis.get("evidence_references"))
    return {
        "provider": "controlled-provider",
        "model": result.model_id,
        "model_label": "Controlled Provider",
        "operation": operation,
        "ai_generated": True,
        "authoritative": False,
        "advisory_only": True,
        "in_scope": result.validation.valid,
        "summary": str(analysis.get("executive_summary") or ""),
        "claims": [{"text": item, "support_ids": refs[:8], "basis": "observed"}
                   for item in _text_items(analysis.get("observed_facts"))],
        "unsupported_claims": [],
        "inferences": _text_items(analysis.get("suspicious_indicators")),
        "contradictions": [],
        "missing_information": _text_items(analysis.get("evidence_gaps")),
        "limitations": ["Analyzer output is advisory; not an independent threat verdict."],
        "next_steps": _text_items(analysis.get("recommended_analyst_actions")),
        "unsupported_references": list(result.validation.unsupported_references),
        "assessment_policy_context": {},
        "evidence_context": {
            "snapshot_id": result.evidence_snapshot_id,
            "generated_at": result.generated_at,
            "fresh": result.validation.valid,
        },
    }


async def _ai_investigation_summary(
    *, req: AiOperationRequest, request: Request, response: Response,
    ledger: UsageLedger, tenant: Any,
) -> dict[str, Any]:
    """Execute an investigation report through the AI gateway.

    Path: authenticated API -> organization authorization -> quota enforcement
    -> tenant-scoped evidence package -> AI gateway -> controlled provider ->
    evidence-grounded validation -> persistence -> report response.

    Uses the report-specific pipeline (REPORT_SYSTEM_PROMPT, build_report_prompt,
    validate_report_narrative, repair_report_narrative) rather than the
    investigation analysis pipeline.
    """
    context = await _die13_context(req=req, request=request, tenant=tenant)
    evidence_items: list[dict[str, Any]] = []
    for section in ("observed_facts", "derived_associations", "verdicts"):
        for item in context.get(section) or []:
            if isinstance(item, Mapping):
                evidence_items.append({**dict(item), "facts": item.get("facts") or item.get("value") or {}})
    untrusted = [
        str(item) for item in (context.get("untrusted_user_content") or [])
        if isinstance(item, str)
    ]
    if not evidence_items:
        raise HTTPException(
            status_code=422, detail="No permitted stored evidence for the supplied selector"
        )
    # DEMO-02: investigation identity comes from the authoritative persisted
    # scan (loaded server-side into the identity record), never from empty
    # request fields. Previously domain="" and monitored_brand=None were
    # hardcoded, producing "unknown / Not specified" reports.
    _identity = next(
        (i for i in evidence_items
         if str(i.get("evidence_id") or "").startswith("investigation:")), {}
    )
    _identity_facts = _identity.get("facts") if isinstance(_identity.get("facts"), Mapping) else {}
    _brand = str(_identity_facts.get("brand") or "")
    _domains = _identity_facts.get("domains") or []
    _db_brand, _db_domains = await _scan_identity(tenant, req.investigation_id)
    if _db_brand:
        _brand = _db_brand
    if _db_domains:
        _domains = _db_domains
    package = build_package(
        tenant_id=str(tenant.organization.id),
        investigation_id=str(req.investigation_id),
        domain=str(req.entity or (_domains[0] if _domains else "")),
        monitored_brand=_brand or None,
        evidence=evidence_items,
        untrusted_content=untrusted,
        context_truncation=(context.get("truncation") if isinstance(context, Mapping) else None),
    )
    try:
        await ledger.admit()
    except IdempotencyConflict as exc:
        # DEMO-02: same replay mapping as the chat path (DEMO-01 fix);
        # previously a replayed report submission surfaced as HTTP 500.
        raise HTTPException(status_code=409, detail=str(exc) or "duplicate AI request") from exc
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=f"AI quota exceeded: {exc}") from exc
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    # Build provider registry with available adapters. The gateway will use
    # the registry when available, falling back to the controlled provider
    # for deterministic/fixture execution.
    from core.providers.adapter import ProviderSelection
    from core.providers.registry import ProviderRegistry
    from core.providers.config import provider_config_from_env
    from core.providers.security import validate_provider_endpoint
    
    registry = ProviderRegistry()

    # PEEP-05-DEMO: Demo mode uses Kilo's free model with anonymous access.
    # Only applies to explicitly designated demo organizations when
    # PROTEUS_AI_DEMO_MODE=true. The organization's own credentials and
    # provider settings remain unchanged in the database.
    demo_mode = (
        is_demo_mode_enabled()
        and is_demo_organization(tenant.organization.id)
    )
    demo_strict = demo_mode and is_demo_strict_synthetic_enabled()

    if demo_strict and not package.synthetic_only:
        # An organization allowlist is not proof that its data is synthetic.
        # Unknown or mixed provenance must fail closed before any provider call.
        raise HTTPException(
            status_code=403,
            detail="Anonymous demo inference requires approved synthetic evidence",
        )
    if demo_strict:
        from core.ai_privacy import DemoInteractionRefused, enforce_demo_interaction_policy
        try:
            enforce_demo_interaction_policy(req.question, field="question")
            for note in untrusted:
                enforce_demo_interaction_policy(note, field="note", max_chars=1200)
        except DemoInteractionRefused as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
    if demo_mode:
        # Wire a real anonymous HTTP transport to the Kilo adapter so demo
        # organizations can reach Kilo's free tier without API keys.
        from core.providers.kilo_adapter import KiloProviderAdapter
        import httpx
        from core.providers.registry import ProviderRegistry as PR

        async def _kilo_transport(method, url, *, headers=None, json_body=None, timeout_seconds=30.0):
            import sys
            import httpx
            import asyncio
            # Kilo's free tier with reasoning models can be slow; use a longer
            # transport timeout than the gateway's attempt ceiling.
            transport_timeout = 120.0
            last_error = None
            for attempt in range(1):
                try:
                    async with httpx.AsyncClient(timeout=transport_timeout) as client:
                        resp = await client.request(
                            method=method, url=url,
                            headers=headers or {},
                            json=json_body,
                        )
                        return resp.status_code, dict(resp.headers), resp.text
                except httpx.HTTPStatusError as e:
                    return e.response.status_code, dict(e.response.headers), e.response.text
                except Exception as e:
                    last_error = e
                    if attempt < 2:
                        await asyncio.sleep(1)
                    else:
                        raise
            raise last_error

        kilo_adapter = KiloProviderAdapter(
            model_id=PROTEUS_AI_DEMO_MODEL,
            transport=_kilo_transport,
            allow_anonymous=True,
        )
        demo_registry = PR()
        demo_registry.register(kilo_adapter)
        gateway = AIGateway(
            provider=None,
            org_ai_resolver=DemoOrgAiResolver(),
            quota=InMemoryQuota(),
            provider_registry=demo_registry,
        )
    else:
        from core.org_ai.crypto import CredentialCrypto
        crypto = CredentialCrypto.from_env()
        gateway = AIGateway(
            provider=None,
            org_ai_resolver=OrgAiResolver(
                store=OrgAiStore(manager),
                crypto=crypto,
            ),
            quota=InMemoryQuota(),
            provider_registry=registry,
        )
    result = await run_report_analysis_via_gateway(
        package=package, gateway=gateway,
        actor_id=tenant.user.id, org_ai_db=tenant.db,
        question=req.question,
        require_synthetic_provenance=demo_strict,
    )
    # Persist the admitted request outcome as an AiReport.
    attempt_finalized = False
    try:
        attempt = await ledger.start_attempt(result.model_id or "controlled-provider", result.model_id or "controlled-provider")
        attempt.status = "succeeded"
        attempt.completed_at = datetime.now(timezone.utc)
        await ledger.finalize(succeeded=True)
        attempt_finalized = True
    except Exception:  # noqa: BLE001 - accounting must not fabricate or block a result
        if not attempt_finalized:
            # start_attempt internally finalized via _best_effort; don't double-finalize.
            pass
        else:
            try:
                await ledger.finalize(succeeded=False, failure_category="persistence_error")
            except Exception:  # noqa: BLE001
                pass

    # Persist report in the database.
    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        report = AiReport(
            organization_id=tenant.organization.id,
            investigation_id=req.investigation_id,
            created_by_user_id=tenant.user.id,
            title=f"Investigation Report: {req.entity or req.investigation_id}",
            status="draft",
            version=1,
            model_id=result.model_id,
            model_label=result.model_id or "Controlled Provider",
            prompt_version=result.prompt_version,
            evidence_snapshot_id=result.evidence_snapshot_id,
            generated_at=datetime.fromisoformat(result.generated_at) if result.generated_at else datetime.now(timezone.utc),
            narrative=result.analysis,
            validated_claims=[
                {"ref": ref, "permitted": True}
                for ref in (result.analysis.get("evidence_references") or [])
            ],
            rejected_claims=[
                {"ref": ref, "reason": "fabricated_or_unsupported"}
                for ref in (result.validation.fabricated_references
                            + result.validation.unsupported_references)
            ],
            raw_tokens_in=None,
            raw_tokens_out=None,
            raw_cost_micros=0,
            cost_source="unavailable",
        )
        db.add(report)
        await db.flush()
        from core.reporting.snapshots import capture, append_version
        await capture(db, report, package=package, provider=result.receipt.usage.provider_id)
        append_version(db, report, tenant.user.id)
        # Refresh while the transaction-local tenant context is still set. A
        # post-commit refresh would be filtered by FORCE RLS for proteus_app.
        # DEMO-03: flush first — refresh() otherwise expires and discards the
        # unflushed snapshot assignment (verified: ai_reports.snapshot NULL).
        await db.flush()
        await db.refresh(report)
        await db.commit()

    report_view = to_report_view(result)

    return {
        "provider": result.receipt.usage.provider_id or "kilo",
        "model": result.model_id,
        "model_label": result.model_id,
        "execution": _execution_kind_for(result.receipt.usage.provider_id, result.model_id),
        "operation": "investigation_summary",
        "report_id": str(report.id),
        "investigation_id": str(report.investigation_id),
        "title": report.title,
        "status": report.status,
        "version": report.version,
        "ai_generated": result.ai_generated,
        "authoritative": result.authoritative,
        "advisory_only": True,
        "in_scope": result.validation.valid,
        "summary": report_view.get("executive_summary", ""),
        "claims": [],
        "unsupported_claims": result.validation.unsupported_references,
        "inferences": [],
        "contradictions": [],
        "missing_information": report_view.get("evidence_limitations", []),
        "limitations": report_view.get("evidence_limitations", []),
        "next_steps": report_view.get("recommended_actions", []),
        "unsupported_references": result.validation.unsupported_references,
        "assessment_policy_context": {},
        "evidence_context": report_view.get("evidence_context", {}),
        "conversation_id": None,
        "narrative": report.narrative,
    }


@app.post("/api/ai/operations", response_model=AiOperationResponse)
async def ai_operation(
    req: AiOperationRequest,
    request: Request,
    response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
    tenant: Any = Depends(get_header_tenant_context),
):
    """Evidence-grounded, advisory AI operation over authorized stored evidence."""
    await _enforce_ai_rate_limit(
        limiter=AI_OPERATIONS_LIMITER,
        ledger=ledger,
        key=f"ai:operations:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )
    # DIE-13 investigation summary flows through the consolidated AI gateway
    # (organization authorization, quota enforcement, controlled provider
    # transport, response validation and accounting) rather than calling a
    # provider client directly. When no investigation is selected, fall through
    # to the existing operation handler to preserve prior behavior.
    if req.operation == AiOperation.INVESTIGATION_SUMMARY and req.investigation_id is not None:
        try:
            return await _ai_investigation_summary(
                req=req, request=request, response=response,
                ledger=ledger, tenant=tenant,
            )
        except IdempotencyConflict as exc:
            raise HTTPException(status_code=409, detail=exc.detail) from None
        except QuotaExceeded as exc:
            raise HTTPException(status_code=429, detail=str(exc), headers=exc.headers) from None
        except AccountingError:
            raise HTTPException(status_code=503, detail="AI accounting is unavailable") from None
        except GatewayDeniedError as exc:
            raise HTTPException(
                status_code=403,
                detail=str(exc) or "AI investigation is not authorized for this organization",
            ) from None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    # The shared ledger already labels this path "assistant", the valid CP5
    # operation value for advisory assistant requests. The specific operation
    # type is carried in the response contract, not in the constrained column.
    case_operation = req.operation.value in getattr(
        ai_analyst_module, "CASE_OPERATIONS", ()
    )
    if case_operation:
        if not req.case_id:
            raise HTTPException(
                status_code=422, detail="case_id is required for case assistance"
            )
        try:
            case_selector = UUID(str(req.case_id))
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=422, detail="case_id must be a UUID") from None
        # Fail before any context build if the caller cannot read this case.
        try:
            await _case_service(request).get_case(
                org=tenant.organization.id, actor=tenant.user.id,
                case_id=case_selector,
            )
        except case_models.CaseError as exc:
            raise _case_http_error(exc) from None

    context = await _die13_context(req=req, request=request, tenant=tenant)
    evidence_sections = ("observed_facts", "derived_associations", "verdicts")
    if case_operation:
        evidence_sections += ("untrusted_user_content",)
        if str(context.get("identifiers", {}).get("case_id") or "") != str(req.case_id).strip():
            raise HTTPException(
                status_code=422, detail="case_id selector does not match the authorized context"
            )
    if not any(context.get(section) for section in evidence_sections):
        raise HTTPException(
            status_code=422, detail="No permitted stored evidence for the supplied selector"
        )

    handler = None
    if case_operation:
        # Resolve by exported name at request time; a missing handler fails
        # closed instead of falling back to an unrelated operation.
        handler = getattr(ai_analyst_module, req.operation.value, None)
        if not callable(handler):
            raise HTTPException(
                status_code=503, detail="case AI handler is unavailable"
            )
    try:
        if handler is not None:
            return await handler(
                context=context,
                client_key=_client_key(request),
                question=req.question,
                report_format=req.report_format,
                ledger=ledger,
                case_id=str(req.case_id).strip(),
                operation=req.operation,
            )
        return await run_operation(
            operation=req.operation,
            context=context,
            client_key=_client_key(request),
            question=req.question,
            report_format=req.report_format,
            ledger=ledger,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail) from None
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers=exc.headers) from None
    except AccountingError:
        raise HTTPException(status_code=503, detail="AI accounting is unavailable") from None
    except (PermissionError, ProviderPolicyViolation):
        raise HTTPException(status_code=403, detail="Evidence is not permitted for AI analysis") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AiRateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except AiConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AiUpstreamError as exc:
        raise HTTPException(
            status_code=_ai_http_status(exc.status),
            detail=_ai_http_detail(exc.status),
        ) from exc


    return _gateway_result_to_response(result, req.operation)

# ---------------------------------------------------------------------------
# PEEP-05C: AI-Generated Investigation Report Narrative
# ---------------------------------------------------------------------------


@app.post("/api/ai/report-summary", response_model=AiOperationResponse)
async def ai_report_summary(
    req: AiOperationRequest,
    request: Request,
    response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
    tenant: Any = Depends(get_header_tenant_context),
):
    """Generate an AI-grounded investigation analysis report narrative."""

    await _enforce_ai_rate_limit(
        limiter=AI_OPERATIONS_LIMITER,
        ledger=ledger,
        key=f"ai:report-summary:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )
    if not req.investigation_id:
        raise HTTPException(
            status_code=422, detail="investigation_id is required for investigation summary report"
        )
    try:
        return await _ai_investigation_summary(
            req=req, request=request, response=response,
            ledger=ledger, tenant=tenant,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=exc.detail) from None
    except QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers=exc.headers) from None
    except AccountingError:
        raise HTTPException(status_code=503, detail="AI accounting is unavailable") from None
    except GatewayDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=str(exc) or "AI investigation is not authorized for this organization",
        ) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _get_or_create_conversation(
    conversation_store: AiConversationStore,
    org_id: uuid.UUID,
    actor_id: uuid.UUID,
    investigation_id: uuid.UUID,
    conversation_id: str | None = None,
    title: str | None = None,
) -> Any:
    """Get an existing conversation or create a new one.

    The persistence store returns dict DTOs; convert them to the immutable
    ``Conversation`` object ``run_conversation_turn`` expects.
    """
    def _to_conversation(data: dict[str, Any], actor: uuid.UUID) -> Any:
        turns = tuple(
            ConversationTurn(
                turn_id=str(t.get("turn_id", "")),
                role=t.get("role", "assistant"),
                text=str(t.get("text", "")),
                timestamp=str(t.get("timestamp") or t.get("created_at") or ""),
                evidence_ids=tuple(str(e) for e in (t.get("evidence_ids") or [])),
                validated=bool(t.get("validated", True)),
                citations=tuple(str(c) for c in (t.get("citations") or [])),
            )
            for t in (data.get("turns") or [])
        )
        return Conversation(
            conversation_id=str(data["conversation_id"]),
            investigation_id=str(data["investigation_id"]),
            tenant_id=str(data.get("organization_id") or data.get("tenant_id") or ""),
            actor_id=str(actor),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or data.get("created_at") or ""),
            version=int(data.get("version", 1)),
            turns=turns,
        )

    if conversation_id:
        existing = await conversation_store.get_conversation(
            org_id, actor_id, UUID(conversation_id)
        )
        if existing:
            return _to_conversation(existing, actor_id)
    created = await conversation_store.create_conversation(
        org_id, actor_id, investigation_id, title or f"Investigation {str(investigation_id)[:8]}"
    )
    return _to_conversation(created, actor_id)


@app.post("/api/ai/chat")
async def ai_chat(
    request: Request,
    response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
    tenant: Any = Depends(get_header_tenant_context),
):
    """Conversational AI over authorized investigation evidence.

    Conversation turns are persisted per-organization and per-investigation.
    Each turn reuses the AI gateway (authorization, quota enforcement, controlled
    provider transport, evidence-grounded validation, repair, re-validation).
    """
    await _enforce_ai_rate_limit(
        limiter=AI_OPERATIONS_LIMITER,
        ledger=ledger,
        key=f"ai:chat:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )

    # Parse request body (frontend sends AiChatRequestDto: investigation_id,
    # optional conversation_id, question).
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid request body") from None

    investigation_id = body.get("investigation_id")
    conversation_id = body.get("conversation_id")
    question = body.get("question")

    if not investigation_id:
        raise HTTPException(
            status_code=422, detail="investigation_id is required for AI conversation"
        )
    if not question:
        raise HTTPException(
            status_code=422, detail="question is required for AI conversation"
        )

    # Build the authorized evidence context for this investigation.
    ai_req = AiOperationRequest(
        operation=AiOperation.INVESTIGATION_SUMMARY,
        investigation_id=investigation_id,
        conversation_id=conversation_id,
        question=question,
    )
    # Conversation turn logic refers to this request as `req`.
    req = ai_req
    context = await _die13_context(req=ai_req, request=request, tenant=tenant)

    # Extract evidence items from authorized context sections.
    evidence_items: list[dict[str, Any]] = []
    for section in ("observed_facts", "derived_associations", "verdicts"):
        for item in context.get(section) or []:
            if isinstance(item, Mapping):
                evidence_items.append(
                    {
                        **dict(item),
                        "facts": item.get("facts") or item.get("value") or {},
                    }
                )

    untrusted = [
        str(item)
        for item in (context.get("untrusted_user_content") or [])
        if isinstance(item, str)
    ]

    if not evidence_items:
        raise HTTPException(
            status_code=422,
            detail="No permitted stored evidence for the supplied selector",
        )

    # DEMO-02: same authoritative identity propagation as report generation.
    _identity = next(
        (i for i in evidence_items
         if str(i.get("evidence_id") or "").startswith("investigation:")), {}
    )
    _identity_facts = _identity.get("facts") if isinstance(_identity.get("facts"), Mapping) else {}
    _domains = _identity_facts.get("domains") or []
    _db_brand, _db_domains = await _scan_identity(tenant, investigation_id)
    if _db_domains:
        _domains = _db_domains
    package = build_package(
        tenant_id=str(tenant.organization.id),
        investigation_id=str(investigation_id),
        domain=str(_domains[0] if _domains else ""),
        monitored_brand=str(_identity_facts.get("brand") or _db_brand or "") or None,
        evidence=evidence_items,
        untrusted_content=untrusted,
        context_truncation=(context.get("truncation") if isinstance(context, Mapping) else None),
    )

    try:
        await ledger.admit()
    except IdempotencyConflict as exc:
        # UIX-FINAL: replayed submission key — no duplicate inference.
        raise HTTPException(status_code=409, detail=str(exc) or "duplicate AI request") from exc
    except QuotaExceeded as exc:
        raise HTTPException(
            status_code=429,
            detail=f"AI quota exceeded: {exc}",
        ) from exc
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    conversation_store = AiConversationStore(manager)

    # Build the AI gateway with provider registry (same pattern as
    # _ai_investigation_summary). The registry selects Kilo/Gemini adapters
    # based on org AI config; ControlledProvider is the fallback for
    # engineering acceptance and deterministic test transport.
    from core.providers.registry import ProviderRegistry

    registry = ProviderRegistry()

    # PEEP-05-DEMO: Demo mode uses Kilo's free model with anonymous access.
    # Only applies to explicitly designated demo organizations. Non-demo
    # organizations use their own configured provider through the registry.
    demo_mode = (
        is_demo_mode_enabled()
        and is_demo_organization(tenant.organization.id)
    )
    demo_strict = demo_mode and is_demo_strict_synthetic_enabled()

    if demo_strict and not package.synthetic_only:
        # The organization allowlist alone does not establish synthetic data.
        raise HTTPException(
            status_code=403,
            detail="Anonymous demo inference requires approved synthetic evidence",
        )

    if demo_strict:
        from core.ai_privacy import DemoInteractionRefused, enforce_demo_interaction_policy
        try:
            enforce_demo_interaction_policy(req.question, field="question")
            for note in untrusted:
                enforce_demo_interaction_policy(note, field="note", max_chars=1200)
        except DemoInteractionRefused as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None

    if demo_mode:
        # Wire a real anonymous HTTP transport to the Kilo adapter so demo
        # organizations can reach Kilo's free tier without API keys.
        from core.providers.kilo_adapter import KiloProviderAdapter
        import httpx
        from core.providers.registry import ProviderRegistry as PR

        async def _kilo_transport(method, url, *, headers=None, json_body=None, timeout_seconds=30.0):
            import sys
            import httpx
            import asyncio
            # Kilo's free tier with reasoning models can be slow; use a longer
            # transport timeout than the gateway's attempt ceiling.
            transport_timeout = 120.0
            last_error = None
            for attempt in range(1):
                try:
                    async with httpx.AsyncClient(timeout=transport_timeout) as client:
                        resp = await client.request(
                            method=method, url=url,
                            headers=headers or {},
                            json=json_body,
                        )
                        return resp.status_code, dict(resp.headers), resp.text
                except httpx.HTTPStatusError as e:
                    return e.response.status_code, dict(e.response.headers), e.response.text
                except Exception as e:
                    last_error = e
                    if attempt < 2:
                        await asyncio.sleep(1)
                    else:
                        raise
            raise last_error

        kilo_adapter = KiloProviderAdapter(
            model_id=PROTEUS_AI_DEMO_MODEL,
            transport=_kilo_transport,
            allow_anonymous=True,
        )
        demo_registry = PR()
        demo_registry.register(kilo_adapter)
        gateway = AIGateway(
            provider=None,
            org_ai_resolver=DemoOrgAiResolver(),
            quota=InMemoryQuota(),
            provider_registry=demo_registry,
        )
    else:
        from core.org_ai.crypto import CredentialCrypto
        crypto = CredentialCrypto.from_env()
        gateway = AIGateway(
            provider=None,
            org_ai_resolver=OrgAiResolver(
                store=OrgAiStore(manager),
                crypto=crypto,
            ),
            quota=InMemoryQuota(),
            provider_registry=registry,
        )

    # Add the package to the context for run_conversation_turn, which builds
    # its own GatewayRequest from context["package"].
    conversation_context = dict(context)
    conversation_context["package"] = package

    # Get or create the conversation (tenant-scoped).
    try:
        conv = await _get_or_create_conversation(
            conversation_store,
            tenant.organization.id,
            tenant.user.id,
            req.investigation_id,
            req.conversation_id,
            f"Investigation {str(req.investigation_id)[:8]}",
        )
    except (ValueError, AttributeError, TypeError) as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid conversation or investigation id: {exc}"
        ) from None

    # Prior turns are untrusted data. Demo inference additionally refuses real
    # URLs, public domains, e-mail addresses and non-documentation IPs anywhere
    # in the bounded history.
    history_turns = tuple(conv.turns[-8:])
    if demo_strict:
        from core.ai_privacy import DemoInteractionRefused, enforce_demo_interaction_policy
        try:
            for turn in history_turns:
                enforce_demo_interaction_policy(
                    getattr(turn, "text", ""), field="conversation turn", max_chars=1200,
                )
        except DemoInteractionRefused as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
    conversation_context["conversation_history"] = "\n".join(
        f"{getattr(turn, 'role', 'unknown')}: {getattr(turn, 'text', '')}"
        for turn in history_turns
    ) or "None"

    # Call the conversation turn through the gateway.
    result = await run_conversation_turn(
        conversation=conv,
        question=req.question,
        context=conversation_context,
        gateway=gateway,
        actor_id=tenant.user.id,
        org_ai_db=tenant.db,
        require_synthetic_provenance=demo_strict,
    )

    # Account for the live inference attempt (matches _ai_investigation_summary).
    attempt_finalized = False
    try:
        attempt = await ledger.start_attempt(
            result.result.usage.provider_id or "kilo",
            result.result.usage.model_id or "nvidia/nemotron-3.5-super-vl:free",
        )
        attempt.status = "succeeded"
        attempt.completed_at = datetime.now(timezone.utc)
        await ledger.finalize(succeeded=True)
        attempt_finalized = True
    except Exception:  # noqa: BLE001 - accounting must not block a delivered result
        if not attempt_finalized:
            # start_attempt internally finalized via _best_effort; don't double-finalize.
            pass
        else:
            try:
                await ledger.finalize(succeeded=False, failure_category="persistence_error")
            except Exception:  # noqa: BLE001
                pass

    # Persist both turns (user question + assistant answer).
    await conversation_store.add_turn(
        org=tenant.organization.id,
        actor=tenant.user.id,
        conversation_id=result.conversation.conversation_id,
        role="user",
        text=req.question,
    )
    await conversation_store.add_turn(
        org=tenant.organization.id,
        actor=tenant.user.id,
        conversation_id=result.conversation.conversation_id,
        role="assistant",
        text=result.turn.text,
        evidence_ids=list(result.turn.evidence_ids),
        validated=result.turn.validated,
        citations=list(result.turn.citations),
    )

    # Build citation DTOs.
    citation_refs = list(result.turn.citations or [])
    citations = [
        {"observation_id": ref, "permitted": True} for ref in citation_refs
    ]

    return {
        "provider": result.result.usage.provider_id or "kilo",
        "model": result.result.usage.model_id or "nvidia/nemotron-3.5-super-vl:free",
        "model_label": result.result.usage.model_id or "nvidia/nemotron-3.5-super-vl:free",
        "execution": _execution_kind_for(
            result.result.usage.provider_id, result.result.usage.model_id),
        "operation": "investigation_summary",
        "ai_generated": True,
        "authoritative": False,
        "advisory_only": True,
        "in_scope": result.validation.valid,
        "summary": result.turn.text,
        "claims": [],
        "unsupported_claims": [],
        "inferences": [],
        "contradictions": [],
        "missing_information": [],
        "limitations": [],
        "next_steps": [],
        "unsupported_references": [],
        "assessment_policy_context": {},
        "evidence_context": {
            "snapshot_id": package.snapshot_id,
            "generated_at": result.conversation.updated_at,
            "fresh": result.validation.valid,
        },
        "conversation_id": result.conversation.conversation_id,
        "turn": {
            "turn_id": result.turn.turn_id,
            "role": "assistant",
            "text": result.turn.text,
            "timestamp": result.turn.timestamp,
            "evidence_ids": list(result.turn.evidence_ids),
            "validated": result.turn.validated,
            "citations": citations,
        },
    }

@app.get("/api/organizations/{organization_id}/ai/conversations")
async def list_conversations(
    organization_id: UUID,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    investigation_id: UUID | None = None,
):
    """List conversations for an organization, optionally filtered by investigation."""
    if organization_id != tenant.organization.id:
        raise HTTPException(status_code=404, detail="Organization not found")
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    store = AiConversationStore(manager)
    conversations = await store.list_conversations(
        tenant.organization.id, tenant.user.id, investigation_id
    )
    return {"conversations": conversations}


@app.post("/api/organizations/{organization_id}/ai/conversations")
async def create_conversation(
    organization_id: UUID,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    body: dict = None,
):
    """Create a new conversation."""
    if organization_id != tenant.organization.id:
        raise HTTPException(status_code=404, detail="Organization not found")
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    store = AiConversationStore(manager)
    body = body or {}
    investigation_id = body.get("investigation_id")
    title = body.get("title")
    if not investigation_id:
        raise HTTPException(status_code=422, detail="investigation_id is required")
    result = await store.create_conversation(
        tenant.organization.id, tenant.user.id, UUID(investigation_id), title
    )
    return result


@app.get("/api/organizations/{organization_id}/ai/conversations/{conversation_id}/turns")
async def get_conversation_turns(
    organization_id: UUID,
    conversation_id: UUID,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
):
    """Get turns for a conversation."""
    if organization_id != tenant.organization.id:
        raise HTTPException(status_code=404, detail="Organization not found")
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    store = AiConversationStore(manager)
    # Verify conversation belongs to this org
    report = await store.get_conversation(
        tenant.organization.id, tenant.user.id, conversation_id
    )
    if not report:
        raise HTTPException(status_code=404, detail="Conversation not found")
    # Turns are embedded in the conversation response
    return {"turns": report.get("turns", [])}


@app.get("/api/organizations/{organization_id}/ai/assessments")
async def get_domain_assessment(
    organization_id: UUID,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    investigation_id: UUID | None = None,
    domain: str | None = None,
):
    """Latest durable AI domain assessment (UIX-05R); restoring it never infers."""
    if organization_id != tenant.organization.id:
        raise HTTPException(status_code=404, detail="Organization not found")
    if not investigation_id or not domain:
        return {"assessment": None}
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    from sqlalchemy import select

    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        row = (
            await db.execute(
                select(AiDomainAssessment).where(
                    AiDomainAssessment.organization_id == tenant.organization.id,
                    AiDomainAssessment.investigation_id == investigation_id,
                    AiDomainAssessment.domain == domain,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            return {"assessment": None}
        stale = False
        scan = (
            await db.execute(
                select(Scan).where(
                    Scan.id == investigation_id,
                    Scan.organization_id == tenant.organization.id,
                )
            )
        ).scalar_one_or_none()
        if scan is not None and row.scan_updated_at is not None:
            stale = scan.updated_at != row.scan_updated_at
        assessment = dict(row.assessment or {})
        assessment["provider"] = row.provider
        assessment["model"] = row.model
        return {
            "assessment": assessment,
            "provider": row.provider,
            "model": row.model,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "evidence_refs": row.evidence_refs or [],
            "stale": stale,
        }


@app.delete("/api/organizations/{organization_id}/ai/conversations/{conversation_id}")
async def delete_conversation(
    organization_id: UUID,
    conversation_id: UUID,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
):
    """Delete a conversation."""
    if organization_id != tenant.organization.id:
        raise HTTPException(status_code=404, detail="Organization not found")
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    store = AiConversationStore(manager)
    success = await store.delete_conversation(
        tenant.organization.id, tenant.user.id, conversation_id
    )
    if not success:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return {"status": "deleted"}


@app.get("/api/reports/{report_id}")
async def get_ai_report(
    report_id: UUID,
    request: Request,
    version: int | None = None,
    tenant: Any = Depends(get_header_tenant_context),
):
    """Get an AI investigation report by ID."""
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        report = await db.get(AiReport, report_id)
        if not report or report.organization_id != tenant.organization.id:
            raise HTTPException(status_code=404, detail="Report not found")
        from core.reporting.snapshots import selected, revision
        if version is not None and version < 1:
            raise HTTPException(422, "Version must be positive")
        chosen = await selected(db, report, version if version is not None else report.version)
        snapshot = chosen.snapshot or {}
        from sqlalchemy import select
        history = (await db.execute(select(AiReportVersion).where(
            AiReportVersion.report_id == report.id,
            AiReportVersion.organization_id == tenant.organization.id,
        ).order_by(AiReportVersion.version.desc()))).scalars().all()
        return {
            "report_id": str(report.id),
            "investigation_id": str(report.investigation_id),
            "title": snapshot.get("title", "Legacy investigation report"),
            "status": snapshot.get("status", "legacy"),
            "version": chosen.version,
            "latest_version": report.version,
            "editable": report.status == "draft" and chosen.version == report.version
                        and tenant.role in ("owner", "admin", "analyst"),
            "stale": snapshot.get("source_revision") != await revision(
                db, report.organization_id, report.investigation_id),
            "limitations": [] if snapshot else ["Original snapshot unavailable; legacy export is limited."],
            "history": [{"version": v.version, "created_at": v.created_at.isoformat(),
                         "status": (v.snapshot or {}).get("status", "legacy")} for v in history],
            "model_id": chosen.model_id,
            "generated_at": chosen.generated_at.isoformat() if chosen.generated_at else None,
            "narrative": chosen.narrative,
        }


@app.patch("/api/reports/{report_id}")
async def update_ai_report(
    report_id: UUID,
    body: dict,
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
):
    """Update an AI investigation report (e.g., edit narrative)."""
    if tenant.role not in ("owner", "admin", "analyst"):
        raise HTTPException(403, "Report editing requires analyst permission")
    if body.get("finalize") and tenant.role not in ("owner", "admin"):
        raise HTTPException(403, "Finalization requires owner or administrator permission")
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        report = await db.get(AiReport, report_id, with_for_update=True)
        if not report or report.organization_id != tenant.organization.id:
            raise HTTPException(status_code=404, detail="Report not found")
        if report.status != "draft":
            raise HTTPException(status_code=409, detail="Cannot modify a finalized report")
        if body.get("expected_version") != report.version:
            raise HTTPException(409, "Report changed; reload before saving")
        from copy import deepcopy
        from core.reporting.snapshots import bounded, capture, append_version, selected
        # The report row does not hydrate its snapshot. Load the selected
        # version before editing so a new version retains the frozen evidence.
        if report.snapshot is None:
            current = await selected(db, report, report.version)
            if current.snapshot:
                report.snapshot = deepcopy(current.snapshot)
            if report.narrative is None:
                report.narrative = deepcopy(current.narrative)
            if report.evidence_snapshot_id is None:
                report.evidence_snapshot_id = current.evidence_snapshot_id
        # Preserve a legacy version without inventing its original evidence.
        from sqlalchemy import select
        existing = await db.scalar(select(AiReportVersion.id).where(
            AiReportVersion.report_id == report.id, AiReportVersion.version == report.version,
            AiReportVersion.organization_id == tenant.organization.id))
        if existing is None:
            append_version(db, report, tenant.user.id)
        if "narrative" in body:
            if not isinstance(body["narrative"], dict):
                raise HTTPException(422, "Narrative must be an object")
            report.narrative = bounded(body["narrative"])
        if "title" in body:
            if not isinstance(body["title"], str) or not 1 <= len(body["title"]) <= 255:
                raise HTTPException(422, "Title must contain 1–255 characters")
            report.title = body["title"]
        if body.get("refresh_snapshot"):
            # A demo organization's evidence is synthetic by construction. Keep
            # that marking when an existing report snapshot predates the flag.
            if (report.snapshot and is_demo_mode_enabled()
                    and is_demo_organization(report.organization_id)):
                report.snapshot = {**report.snapshot, "synthetic": True}
            await capture(db, report)
        if body.get("finalize"):
            if not report.snapshot:
                raise HTTPException(409, "Capture evidence before finalizing a legacy report")
            report.status = "finalized"
        report.version += 1
        report.updated_at = datetime.now(timezone.utc)
        append_version(db, report, tenant.user.id)
        await db.commit()
        return {"report_id": str(report.id), "version": report.version, "status": report.status}


@app.get("/api/reports/{report_id}/pdf")
async def export_ai_report_pdf(
    report_id: UUID,
    request: Request,
    mode: str = "detailed",
    version: int | None = None,
    tenant: Any = Depends(get_header_tenant_context),
):
    """Export an AI investigation report as a professional PDF.

    PEEP-05C-PDF: ``mode`` selects executive or detailed presentation.
    ``version`` optionally selects a historical AiReportVersion snapshot.
    Both modes use the same persisted report and evidence snapshot; no AI
    inference is performed during export.
    """
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    if mode not in ("executive", "detailed"):
        raise HTTPException(status_code=422, detail="mode must be 'executive' or 'detailed'")
    from tenancy.db_context import set_user_context, set_organization_context
    from sqlalchemy import select
    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        report = await db.get(AiReport, report_id)
        if not report or report.organization_id != tenant.organization.id:
            raise HTTPException(status_code=404, detail="Report not found")
        # UIX-05R: display title from canonical scan metadata (brand). The
        # stored title is never mutated; identifiers stay in metadata fields.
        scan_row = (
            await db.execute(
                select(Scan).where(
                    Scan.id == report.investigation_id,
                    Scan.organization_id == tenant.organization.id,
                )
            )
        ).scalar_one_or_none()
        export_brand = scan_row.brand if scan_row is not None else ""
        narrative = report.narrative or {}
        export_version = report.version
        export_model_id = report.model_id or ""
        export_model_label = ""
        export_prompt = report.prompt_version or ""
        export_snapshot = report.evidence_snapshot_id or ""
        export_generated_at = report.generated_at
        snapshot = report.snapshot
        # DEMO-02: ai_reports.snapshot is not reliably persisted by the
        # generation path (observed NULL while the version row holds the
        # frozen snapshot). Always resolve the version snapshot when no
        # explicit version is requested; fall back to the report snapshot.
        if version is None:
            version = report.version
        if version is not None:
            from sqlalchemy import select
            vr = (await db.execute(
                select(AiReportVersion).where(
                    AiReportVersion.report_id == report.id,
                    AiReportVersion.organization_id == tenant.organization.id,
                    AiReportVersion.version == version,
                )
            )).scalars().first()
            if vr is None:
                raise HTTPException(status_code=404, detail="Report version not found")
            # A historical export uses the version's own narrative and
            # provenance; nothing is taken from newer report state.
            narrative = vr.narrative or {}
            export_version = vr.version
            export_model_id = vr.model_id or ""
            export_model_label = ""
            export_prompt = vr.prompt_version or ""
            export_snapshot = vr.evidence_snapshot_id or ""
            export_generated_at = vr.generated_at
            snapshot = vr.snapshot or snapshot
        from core.reporting.snapshots import bounded, screenshot_bytes, verify_snapshot
        verify_snapshot(snapshot, export_snapshot, narrative)
        from core.reporting.snapshots import check_export
        from core.integrations.protocol import DeliveryPolicyError
        narrative = bounded(narrative)
        evidence = (snapshot or {}).get("evidence", [])
        # Revalidation gates disclosure; never replace frozen values with live values.
        if evidence:
            try:
                await check_export(db, tenant.organization.id, report.investigation_id, evidence, snapshot)
            except DeliveryPolicyError:
                raise HTTPException(409, "Snapshot evidence is no longer export-permitted")
        images = []
        for ref in (snapshot or {}).get("screenshots", []):
            images.append({**ref, "content": await screenshot_bytes(
                manager, db, tenant.organization.id, report.investigation_id, ref)})
    from core.reporting.threat_report import build_report_data, render_report
    from fastapi.responses import Response
    stored_title = (snapshot or {}).get("title", "Legacy investigation report")
    display_title = f"{export_brand} — Investigation Report" if export_brand else stored_title
    data = build_report_data(
        title=display_title,
        domain=str((snapshot or {}).get("domain") or narrative.get("domain") or export_brand or ""),
        monitored_brand=str((snapshot or {}).get("brand") or narrative.get("brand") or ""),
        investigation_id=str(report.investigation_id), report_id=str(report.id),
        version=export_version, status=(snapshot or {}).get("status", "legacy"), generated_at=export_generated_at,
        narrative=narrative, evidence=evidence,
        model_id=(snapshot or {}).get("requested_model") or export_model_id,
        returned_model=(snapshot or {}).get("returned_model") or "",
        prompt_version=export_prompt, evidence_snapshot_id=export_snapshot,
        context_truncation=(snapshot or {}).get("context_truncation") or {},
    )
    data["provider"] = (snapshot or {}).get("provider") or "Not recorded"
    data["stored_title"] = stored_title
    data["screenshots"] = images
    if (snapshot or {}).get("synthetic"):
        data["confidentiality"] = "SYNTHETIC DEMONSTRATION — NOT REAL INVESTIGATION DATA"
    if not snapshot:
        data["limitations"] += (
            "; LEGACY REPORT: Original evidence snapshot unavailable. "
            "No current evidence or screenshots substituted. Historical conclusions cannot be reverified."
        )
    content = render_report(data, mode=mode)
    return Response(
        content=content, media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=proteus_ai_report_{report_id}_{mode}_v{export_version}.pdf"},
    )


@app.get("/api/reports")
async def list_ai_reports(
    request: Request,
    tenant: Any = Depends(get_header_tenant_context),
):
    """List AI investigation reports for the organization."""
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    async with manager.session() as db:
        await set_user_context(db, tenant.user.id)
        await set_organization_context(db, tenant.organization.id)
        from sqlalchemy import select
        reports = await db.execute(
            select(AiReport).where(
                AiReport.organization_id == tenant.organization.id
            ).order_by(AiReport.created_at.desc())
        )
        reports_list = reports.scalars().all()
        return [
            {
                "report_id": str(r.id),
                "investigation_id": str(r.investigation_id),
                "title": r.title,
                "status": r.status,
                "version": r.version,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in reports_list
        ]


@app.post("/api/reports")
async def create_ai_report(
    req: dict,
    request: Request,
    response: Response,
    ledger: UsageLedger = Depends(get_ai_ledger),
    tenant: Any = Depends(get_header_tenant_context),
):
    """Create an AI investigation report from an investigation.

    Accepts the same parameters as /api/ai/operations (operation,
    investigation_id, entity, question) and generates a persisted
    evidence-grounded report through the report-specific AI pipeline.
    """
    await _enforce_ai_rate_limit(
        limiter=AI_OPERATIONS_LIMITER,
        ledger=ledger,
        key=f"ai:reports:create:{getattr(ledger, 'organization_id', 'unknown')}:{getattr(ledger, 'user_id', 'unknown')}",
        response=response,
    )
    investigation_id = req.get("investigation_id")
    if not investigation_id:
        raise HTTPException(
            status_code=422, detail="investigation_id is required for report creation"
        )
    entity = req.get("entity")
    question = req.get("question")

    # Build an AiOperationRequest to reuse the report generation pipeline.
    op_req = AiOperationRequest(
        operation=AiOperation.INVESTIGATION_SUMMARY,
        investigation_id=investigation_id,
        entity=entity,
        question=question,
    )
    try:
        result = await _ai_investigation_summary(
            req=op_req, request=request, response=response,
            ledger=ledger, tenant=tenant,
        )
    except GatewayDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=str(exc) or "AI investigation is not authorized for this organization",
        ) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return {
        "report_id": result["report_id"],
        "investigation_id": result["investigation_id"],
        "title": result["title"],
        "status": result["status"],
        "version": result["version"],
    }


# ---------------------------------------------------------------------------
# DIE-14 analyst cases. Tenant-scoped by the existing header context, ordered
# and bounded. Writes require a trusted origin and CSRF; every operation
# rechecks the actor's live membership and explicit permission.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# DIE-14 analyst cases. Tenant-scoped by the existing header context, ordered
# and bounded. Writes require a trusted origin and CSRF; every operation
# rechecks the actor's live membership and explicit permission.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# DIE-14 analyst cases. Tenant-scoped by the existing header context, ordered
# and bounded. Writes require a trusted origin and CSRF; every operation
# rechecks the actor's live membership and explicit permission.
# ---------------------------------------------------------------------------


def _case_uuid(value: str, *, field: str = "case_id") -> UUID:
    try:
        return UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=422, detail=f"{field} must be a UUID") from None


async def _run_case(service: CaseService, method: str, kwargs: dict[str, Any]) -> Any:
    try:
        return await getattr(service, method)(**kwargs)
    except case_models.CaseError as exc:
        raise _case_http_error(exc) from None


@app.post("/api/cases", response_model=CaseCreateResponse)
async def create_case(
    req: CaseCreateRequest,
    request: Request,
    idempotency_key: str | None = Header(
        default=None, alias="Idempotency-Key", max_length=128
    ),
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseCreateResponse:
    payload = req.model_dump()
    if idempotency_key and not payload.get("idempotency_key"):
        payload["idempotency_key"] = idempotency_key.strip()
    result = await _run_case(_case_service(request), "create_case",
                             {"org": tenant.organization.id,
                              "actor": tenant.user.id, "payload": payload})
    if not result["created"]:
        raise HTTPException(status_code=409, detail="duplicate_case_request")
    return CaseCreateResponse(**result)


@app.get("/api/cases", response_model=CaseListResponse)
async def list_cases(
    request: Request,
    status: str | None = Query(default=None, max_length=24),
    priority: str | None = Query(default=None, max_length=16),
    assignee: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseListResponse:
    result = await _run_case(_case_service(request), "list_cases", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "status": status, "priority": priority,
        "assignee": _case_uuid(assignee, field="assignee") if assignee else None,
        "limit": limit, "offset": offset,
    })
    return CaseListResponse(**result)


@app.get("/api/cases/{case_id}", response_model=CaseResponse)
async def get_case(
    case_id: str, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseResponse:
    result = await _run_case(_case_service(request), "get_case", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id),
    })
    return CaseResponse(**result["case"])


@app.patch("/api/cases/{case_id}", response_model=CaseResponse)
async def patch_case(
    case_id: str, req: CaseUpdateRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseResponse:
    result = await _run_case(_case_service(request), "patch_case", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "expected_version": req.version,
        "payload": req.model_dump(exclude_none=True, exclude={"version"}),
    })
    return CaseResponse(**result["case"])


@app.post("/api/cases/{case_id}/assign", response_model=CaseResponse)
async def assign_case(
    case_id: str, req: CaseAssignRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseResponse:
    result = await _run_case(_case_service(request), "assign_case", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "expected_version": req.version,
        "assignee_id": req.assignee_id,
    })
    return CaseResponse(**result["case"])


@app.post("/api/cases/{case_id}/transitions", response_model=CaseResponse)
async def transition_case(
    case_id: str, req: CaseTransitionRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseResponse:
    result = await _run_case(_case_service(request), "transition_case", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "expected_version": req.version,
        "payload": req.model_dump(exclude_none=True, exclude={"version"}),
    })
    return CaseResponse(**result["case"])


@app.post("/api/cases/{case_id}/comments", response_model=CaseCommentResponse)
async def add_case_comment(
    case_id: str, req: CaseCommentRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseCommentResponse:
    result = await _run_case(_case_service(request), "add_comment", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "body": req.body,
    })
    return CaseCommentResponse(**result["comment"])


@app.get("/api/cases/{case_id}/comments", response_model=CaseCommentListResponse)
async def list_case_comments(
    case_id: str, request: Request,
    limit: int = Query(default=20, ge=1, le=100),
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseCommentListResponse:
    result = await _run_case(_case_service(request), "list_comments", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "limit": limit,
    })
    return CaseCommentListResponse(**result)


@app.post("/api/cases/{case_id}/tasks", response_model=CaseTaskResponse)
async def add_case_task(
    case_id: str, req: CaseTaskRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseTaskResponse:
    result = await _run_case(_case_service(request), "add_task", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id),
        "payload": req.model_dump(exclude_none=True),
    })
    return CaseTaskResponse(**result["task"])


@app.patch("/api/cases/{case_id}/tasks/{task_id}", response_model=CaseTaskResponse)
async def complete_case_task(
    case_id: str, task_id: str, req: CaseTaskCompletionRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseTaskResponse:
    result = await _run_case(_case_service(request), "complete_task", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id),
        "task_id": _case_uuid(task_id, field="task_id"),
        "payload": req.model_dump(exclude_none=True),
    })
    return CaseTaskResponse(**result["task"])


@app.get("/api/cases/{case_id}/tasks", response_model=CaseTaskListResponse)
async def list_case_tasks(
    case_id: str, request: Request,
    limit: int = Query(default=20, ge=1, le=100),
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseTaskListResponse:
    result = await _run_case(_case_service(request), "list_tasks", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "limit": limit,
    })
    return CaseTaskListResponse(**result)


@app.post("/api/cases/{case_id}/evidence", response_model=CaseEvidenceResponse)
async def add_case_evidence(
    case_id: str, req: CaseEvidenceRequest, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseEvidenceResponse:
    result = await _run_case(_case_service(request), "add_evidence", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "payload": req.model_dump(exclude_none=True),
    })
    return CaseEvidenceResponse(**result["evidence"])


@app.get("/api/cases/{case_id}/evidence", response_model=CaseEvidenceListResponse)
async def list_case_evidence(
    case_id: str, request: Request,
    limit: int = Query(default=20, ge=1, le=32),
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseEvidenceListResponse:
    result = await _run_case(_case_service(request), "list_evidence", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "limit": limit,
    })
    return CaseEvidenceListResponse(**result)


@app.delete("/api/cases/{case_id}/evidence/{evidence_id}",
            response_model=CaseAckResponse)
async def delete_case_evidence(
    case_id: str, evidence_id: str, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseAckResponse:
    result = await _run_case(_case_service(request), "remove_evidence", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id),
        "evidence_id": _case_uuid(evidence_id, field="evidence_id"),
    })
    return CaseAckResponse(**result)


@app.post("/api/cases/{case_id}/archive", response_model=CaseResponse)
async def archive_case(
    case_id: str, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> CaseResponse:
    result = await _run_case(_case_service(request), "archive_case", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id),
    })
    return CaseResponse(**result["case"])


@app.get("/api/cases/{case_id}/activity", response_model=CaseActivityListResponse)
async def list_case_activity(
    case_id: str, request: Request,
    limit: int = Query(default=20, ge=1, le=200),
    tenant: Any = Depends(get_header_tenant_context),
) -> CaseActivityListResponse:
    result = await _run_case(_case_service(request), "list_activity", {
        "org": tenant.organization.id, "actor": tenant.user.id,
        "case_id": _case_uuid(case_id), "limit": limit,
    })
    return CaseActivityListResponse(**result)


@app.get("/health/live")
def health_live() -> dict[str, str]:
    """Liveness: the process is running. No dependency checks, no secrets."""
    return {"status": "ok", "service": "proteus"}


@app.get("/health/ready")
async def health_ready() -> JSONResponse:
    """Readiness: essential database dependency is usable.

    Deliberately performs no browser navigation, scan, AI provider call or
    external network request, and leaks no connection details.
    """
    manager = getattr(app.state, "db", None)
    if manager is None or not getattr(manager, "available", False):
        return JSONResponse(
            {"status": "unavailable", "database": "unavailable"}, status_code=503
        )
    return JSONResponse({"status": "ready", "database": "ok"})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
# DEMO-FINAL: built shells may reference /assets/... (Vite default base).
# Serve them as assets too; never let the SPA fallback return HTML for JS/CSS.
_assets_dir = STATIC_DIR / "assets"
if _assets_dir.is_dir():
    app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")


@app.get("/")
def read_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/{full_path:path}", include_in_schema=False)
def spa_fallback(full_path: str):
    """Serve the SPA shell for client-side routes; keep API/health 404s JSON."""
    if full_path.startswith(("api/", "static/", "assets/", "health/", "openapi.json", "docs", "redoc")):
        raise HTTPException(status_code=404, detail="Not Found")
    index = STATIC_DIR / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(index)
