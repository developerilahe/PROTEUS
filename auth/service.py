"""Authentication persistence services."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from db.models import Invitation, PasswordResetToken, User, UserSession
from tenancy.service import create_personal_workspace

from .config import AuthSettings
from .passwords import hash_password
from .tokens import generate_token, hash_token, normalize_email


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


async def get_user_by_email(db: AsyncSession, email_normalized: str) -> User | None:
    return (
        await db.execute(select(User).where(User.email_normalized == email_normalized))
    ).scalar_one_or_none()


async def get_session_by_raw_token(
    db: AsyncSession, raw_token: str
) -> UserSession | None:
    return (
        await db.execute(
            select(UserSession)
            .options(joinedload(UserSession.user))
            .where(UserSession.token_hash == hash_token(raw_token))
        )
    ).scalar_one_or_none()


async def create_user(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    display_name: str | None = None,
    email_verified: bool = True,
) -> User:
    normalized = normalize_email(email)
    now = now_utc()
    user = User(
        email=normalized,
        email_normalized=normalized,
        password_hash=hash_password(password),
        display_name=display_name.strip() if display_name else None,
        email_verified_at=now if email_verified else None,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    await db.flush()
    await create_personal_workspace(db, user)
    return user


async def create_session(
    db: AsyncSession,
    *,
    user: User,
    settings: AuthSettings,
    ip: str | None,
    user_agent: str | None,
) -> tuple[str, str, UserSession]:
    raw_token = generate_token()
    raw_csrf = generate_token()
    now = now_utc()
    session = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        csrf_token_hash=hash_token(raw_csrf),
        last_seen_at=now,
        idle_expires_at=now + timedelta(minutes=settings.session_idle_minutes),
        expires_at=now + timedelta(days=settings.session_absolute_days),
        ip=ip,
        user_agent=(user_agent or "")[:512] or None,
    )
    db.add(session)
    await db.flush()
    return raw_token, raw_csrf, session


async def revoke_session(
    db: AsyncSession, session: UserSession, reason: str
) -> None:
    session.revoked_at = now_utc()
    session.revoked_reason = reason[:32]
    await db.flush()


async def revoke_all_sessions(
    db: AsyncSession, user_id: uuid.UUID, reason: str
) -> None:
    await db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now_utc(), revoked_reason=reason[:32])
    )


async def create_invitation(
    db: AsyncSession,
    *,
    email: str,
    created_by_user_id: uuid.UUID | None = None,
    expires_in_hours: int = 168,
) -> tuple[Invitation, str]:
    normalized = normalize_email(email)
    raw_token = generate_token()
    invitation = Invitation(
        email=normalized,
        email_normalized=normalized,
        token_hash=hash_token(raw_token),
        created_by_user_id=created_by_user_id,
        expires_at=now_utc() + timedelta(hours=expires_in_hours),
    )
    db.add(invitation)
    await db.flush()
    return invitation, raw_token


async def create_password_reset(
    db: AsyncSession,
    *,
    user: User,
    requested_ip: str | None,
    expires_in_minutes: int = 45,
) -> tuple[PasswordResetToken, str]:
    # Invalidate any outstanding token before issuing a new one.
    await db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        )
        .values(used_at=now_utc())
    )
    raw_token = generate_token()
    reset = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=now_utc() + timedelta(minutes=expires_in_minutes),
        requested_ip=requested_ip,
    )
    db.add(reset)
    await db.flush()
    return reset, raw_token
