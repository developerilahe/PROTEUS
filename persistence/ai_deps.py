"""Authenticated AI request context; close auth transaction before provider I/O."""
from fastapi import Depends, HTTPException, Request

from auth.deps import require_csrf, require_trusted_origin
from core.org_ai import OrgAiDenied, OrgAiResolver
from persistence.org_ai_store import OrgAiStore
from persistence.ai_usage import DATABASE_ERRORS, UsageLedger, validate_idempotency_key
from persistence.deps import get_header_tenant_context
from tenancy.context import TenantContext


async def get_ai_ledger(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _csrf: None = Depends(require_csrf),
    _origin: None = Depends(require_trusted_origin),
) -> UsageLedger:
    if tenant.role not in ("owner", "admin", "member"):
        raise HTTPException(403, "Your role cannot create AI requests")
    raw_key = request.headers.get("Idempotency-Key")
    try:
        idempotency_key_hash = validate_idempotency_key(raw_key)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    ledger = UsageLedger(
        request.app.state.db, tenant.organization.id, tenant.user.id,
        "explain_domain" if request.url.path.endswith("/explain-domain") else "assistant",
        idempotency_key_hash=idempotency_key_hash,
    )
    # Carry the already-authorized tenant context so provenance lookups reuse the
    # same auth/RLS path instead of introducing a second, eager DB dependency.
    ledger.tenant = tenant
    try:
        await tenant.db.commit()
    except DATABASE_ERRORS:
        raise HTTPException(503, "AI accounting is unavailable") from None
    ledger.org_ai_required = True
    try:
        await OrgAiResolver(store=OrgAiStore(request.app.state.db)).resolve(
            tenant.organization.id, db=tenant.db, actor_id=tenant.user.id,
        )
    except OrgAiDenied as exc:
        raise HTTPException(403, exc.reason) from None
    except DATABASE_ERRORS:
        raise HTTPException(503, "Organization AI configuration unavailable") from None
    return ledger
