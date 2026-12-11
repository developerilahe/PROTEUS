"""Authenticated AI request context; close auth transaction before provider I/O."""
from fastapi import Depends, HTTPException, Request

from auth.config import AuthSettings
from auth.deps import get_auth_settings, require_csrf, require_trusted_origin
from core.org_ai import OrgAiDenied, OrgAiResolver
from persistence.org_ai_store import OrgAiStore
from persistence.ai_usage import DATABASE_ERRORS, UsageLedger, validate_idempotency_key
from persistence.deps import get_header_tenant_context
from tenancy.context import TenantContext


class _NoDbLedger:
    def __init__(self, organization_id: str, user_id: str, operation: str) -> None:
        self.organization_id = organization_id
        self.user_id = user_id
        self.operation = operation
        self.tenant = None
        self.org_ai_required = False
        self.ai_selection = None
        self.request_id = "local-req"

    async def pre_provider(self, *_args, **_kwargs) -> None:
        return None

    async def start_attempt(self, *_args, **_kwargs):
        return None

    async def finalize(self, *_args, **_kwargs) -> None:
        return None

    async def admit(self, *_args, **_kwargs) -> None:
        return None

    async def commit(self, *_args, **_kwargs) -> None:
        return None

    def __getattr__(self, _name: str):
        async def _noop(*_args, **_kwargs):
            return None
        return _noop


async def get_ai_ledger(
    request: Request,
    settings: AuthSettings = Depends(get_auth_settings),
):
    """Yield the request-scoped ledger, owning the tenant session lifecycle.

    DEMO-04: previously this used ``async for db in get_db_session(...):
    break``, leaking the async generator; its finalizer later raced session
    close against in-progress commits (IllegalStateChangeError at teardown,
    chat attempt finalization lost locally). The db generator is now closed
    deterministically in ``finally`` after the handler completes.
    """
    raw_key = request.headers.get("Idempotency-Key")
    try:
        idempotency_key_hash = validate_idempotency_key(raw_key)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    op = "explain_domain" if request.url.path.endswith("/explain-domain") else "assistant"
    if getattr(getattr(request.app.state, "db", None), "available", False) is not True:
        yield _NoDbLedger("local", "local", op)  # type: ignore[return-value]
        return
    from auth.deps import get_current_session
    from persistence.deps import get_db_session

    db_gen = get_db_session(request)
    try:
        db = await db_gen.__anext__()
    except StopAsyncIteration:
        raise HTTPException(503, "Database is unavailable") from None
    try:
        auth = await get_current_session(request, db, settings=settings)
        tenant = await get_header_tenant_context(request, auth=auth, db=db)
        if tenant.role not in ("owner", "admin", "member"):
            raise HTTPException(403, "Your role cannot create AI requests")
        from core.ai_config import is_demo_mode_enabled, is_demo_organization
        demo_mode = (
            is_demo_mode_enabled()
            and is_demo_organization(tenant.organization.id)
        )
        ledger = UsageLedger(
            request.app.state.db, tenant.organization.id, tenant.user.id,
            op,
            idempotency_key_hash=idempotency_key_hash,
            demo_mode=demo_mode,
        )
        ledger.tenant = tenant
        try:
            await tenant.db.commit()
        except DATABASE_ERRORS:
            raise HTTPException(503, "AI accounting is unavailable") from None
        ledger.org_ai_required = True
        if not demo_mode:
            try:
                await OrgAiResolver(store=OrgAiStore(request.app.state.db)).resolve(
                    tenant.organization.id, db=tenant.db, actor_id=tenant.user.id,
                )
            except OrgAiDenied as exc:
                raise HTTPException(403, exc.reason) from None
            except DATABASE_ERRORS:
                raise HTTPException(503, "Organization AI configuration unavailable") from None
        yield ledger
    finally:
        await db_gen.aclose()
