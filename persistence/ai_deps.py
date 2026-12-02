"""Authenticated AI request context; close auth transaction before provider I/O."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import uuid
from fastapi import Depends, HTTPException, Request

from auth.deps import require_csrf, require_trusted_origin
from core.ai_provider import ProviderUsage
from core.org_ai import OrgAiDenied, OrgAiResolver
from persistence.org_ai_store import OrgAiStore
from persistence.ai_usage import DATABASE_ERRORS, UsageLedger, validate_idempotency_key
from persistence.deps import get_header_tenant_context
from tenancy.context import TenantContext


@dataclass
class _LocalAttempt:
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    number: int = 1
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    price: object | None = None
    status: str = "started"
    failure_category: str | None = None
    usage: ProviderUsage = field(default_factory=ProviderUsage)
    completed_at: datetime | None = None


class _LocalNoDbLedger:
    local_no_db = True
    request_id = "local-dev-request"
    organization_id = "local-dev"
    user_id = "local-user"
    org_ai_required = False
    ai_selection = None
    tenant = None

    async def admit(self) -> None:
        return None

    async def start_attempt(self, provider: str, model: str) -> _LocalAttempt:
        return _LocalAttempt()

    async def pre_provider(self, outcome: str) -> None:
        return None

    async def finalize(self, succeeded: bool, failure_category: str | None = None) -> None:
        return None


async def _get_db_ai_ledger(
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


async def get_ai_ledger(request: Request):
    db = getattr(request.app.state, "db", None)
    if db is None or getattr(db, "engine", None) is None:
        return _LocalNoDbLedger()
    return await _get_db_ai_ledger(request)
