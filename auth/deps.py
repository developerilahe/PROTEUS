"""Authentication dependencies: current session/user, CSRF, and origin checks."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from db.deps import get_db_session
from db.models import User, UserSession

from . import rate_limit
from .config import AuthSettings
from .service import get_session_by_raw_token, now_utc
from .tokens import token_matches_hash, tokens_equal


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: UserSession
    settings: AuthSettings


def get_auth_settings() -> AuthSettings:
    return AuthSettings.from_env()


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="Authentication required")


async def get_current_session(
    request: Request,
    db: AsyncSession = Depends(get_db_session),
    settings: AuthSettings = Depends(get_auth_settings),
) -> AuthContext:
    raw_token = request.cookies.get(settings.session_cookie)
    if not raw_token:
        raise _unauthorized()
    session = await get_session_by_raw_token(db, raw_token)
    if session is None or session.user is None:
        raise _unauthorized()

    now = now_utc()
    if (
        session.revoked_at is not None
        or session.expires_at <= now
        or session.idle_expires_at <= now
        or session.user.status != "active"
    ):
        raise _unauthorized()

    # Touch at most once per minute to limit write amplification.
    if now - session.last_seen_at > timedelta(seconds=60):
        session.last_seen_at = now
        session.idle_expires_at = now + timedelta(
            minutes=settings.session_idle_minutes
        )
        await db.commit()

    return AuthContext(user=session.user, session=session, settings=settings)


async def get_current_user(
    context: AuthContext = Depends(get_current_session),
) -> User:
    return context.user


async def require_csrf(
    request: Request,
    context: AuthContext = Depends(get_current_session),
) -> None:
    header = request.headers.get("x-csrf-token")
    cookie = request.cookies.get(context.settings.csrf_cookie)
    if not header or not cookie or not tokens_equal(header, cookie):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    if not token_matches_hash(header, context.session.csrf_token_hash):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


async def require_trusted_origin(
    request: Request,
    settings: AuthSettings = Depends(get_auth_settings),
) -> None:
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if not origin or origin not in settings.allowed_origins:
        raise HTTPException(status_code=403, detail="Untrusted request origin")


def get_client_ip(request: Request) -> str:
    return rate_limit.client_ip(request)
