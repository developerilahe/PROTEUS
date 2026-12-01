"""First-party authentication routes (CP2)."""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.schemas import (
    AuthResponse,
    InvitationAcceptRequest,
    LoginRequest,
    MessageResponse,
    PasswordResetConfirm,
    PasswordResetRequest,
    SessionPublic,
    UserPublic,
)
from db.deps import get_db_session
from db.models import Invitation, PasswordResetToken, User, UserSession

from . import rate_limit
from .config import AuthSettings
from .cookies import clear_auth_cookies, set_auth_cookies, set_csrf_cookie
from .deps import (
    AuthContext,
    get_auth_settings,
    get_client_ip,
    get_current_session,
    require_csrf,
    require_trusted_origin,
)
from .mailer import MailerUnavailable, get_mailer
from .passwords import (
    hash_password,
    needs_rehash,
    verify_dummy_password,
    verify_password,
)
from .service import (
    create_password_reset,
    create_session,
    create_user,
    get_user_by_email,
    get_session_by_raw_token,
    now_utc,
    revoke_all_sessions,
    revoke_session,
)
from .tokens import email_rate_key, generate_token, hash_token, normalize_email, token_matches_hash

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_INVALID_LOGIN = "Invalid email or password"
_INVALID_INVITE = "Invitation is invalid or expired"
_INVALID_RESET = "Invalid or expired reset token"


def _user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        status=user.status,
        email_verified_at=user.email_verified_at,
        created_at=user.created_at,
    )


def _session_public(session: UserSession) -> SessionPublic:
    return SessionPublic(
        expires_at=session.expires_at,
        idle_expires_at=session.idle_expires_at,
    )


def _auth_response(user: User, csrf_token: str, session: UserSession) -> AuthResponse:
    return AuthResponse(
        user=_user_public(user),
        csrf_token=csrf_token,
        session=_session_public(session),
    )


def _request_meta(request: Request) -> tuple[str, str | None]:
    ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    return ip, (user_agent[:512] if user_agent else None)


@router.post("/login", response_model=AuthResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db_session),
    settings: AuthSettings = Depends(get_auth_settings),
    _origin: None = Depends(require_trusted_origin),
) -> AuthResponse:
    ip, user_agent = _request_meta(request)
    await rate_limit.enforce(rate_limit.LOGIN_IP, db, ip)
    await rate_limit.enforce(
        rate_limit.LOGIN_ACCOUNT, db, f"{ip}:{email_rate_key(payload.email)}"
    )

    try:
        normalized = normalize_email(payload.email)
    except ValueError:
        verify_dummy_password(payload.password)
        raise HTTPException(status_code=401, detail=_INVALID_LOGIN) from None

    user = await get_user_by_email(db, normalized)
    if user is None:
        verify_dummy_password(payload.password)
        raise HTTPException(status_code=401, detail=_INVALID_LOGIN)
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail=_INVALID_LOGIN)
    if user.status != "active":
        raise HTTPException(status_code=401, detail=_INVALID_LOGIN)

    # Prevent session fixation: a session presented at login is not reused.
    existing_raw = request.cookies.get(settings.session_cookie)
    if existing_raw:
        existing = await get_session_by_raw_token(db, existing_raw)
        if existing is not None and existing.revoked_at is None:
            await revoke_session(db, existing, "login_rotation")

    # Upgrade the stored hash if the Argon2id policy changed since signup.
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    raw_session, raw_csrf, session = await create_session(
        db, user=user, settings=settings, ip=ip, user_agent=user_agent
    )
    user.last_login_at = now_utc()
    await db.commit()

    set_auth_cookies(
        response,
        settings,
        session_token=raw_session,
        csrf_token=raw_csrf,
        expires_at=session.expires_at,
    )
    return _auth_response(user, raw_csrf, session)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response,
    ctx: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> Response:
    await revoke_session(db, ctx.session, "logout")
    await db.commit()
    clear_auth_cookies(response, ctx.settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=AuthResponse)
async def me(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> AuthResponse:
    csrf_raw = request.cookies.get(ctx.settings.csrf_cookie)
    if not token_matches_hash(csrf_raw, ctx.session.csrf_token_hash):
        csrf_raw = generate_token()
        ctx.session.csrf_token_hash = hash_token(csrf_raw)
        await db.commit()
        set_csrf_cookie(
            response,
            ctx.settings,
            csrf_token=csrf_raw,
            expires_at=ctx.session.expires_at,
        )
    return _auth_response(ctx.user, csrf_raw or "", ctx.session)


@router.post(
    "/invitations/accept",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
)
async def accept_invitation(
    payload: InvitationAcceptRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db_session),
    settings: AuthSettings = Depends(get_auth_settings),
    _origin: None = Depends(require_trusted_origin),
) -> AuthResponse:
    ip, user_agent = _request_meta(request)
    await rate_limit.enforce(rate_limit.INVITATION_ACCEPT, db, ip)

    try:
        normalized = normalize_email(payload.email)
    except ValueError:
        raise HTTPException(status_code=400, detail=_INVALID_INVITE) from None

    token_hash = hash_token(payload.token)
    try:
        async with db.begin():
            invitation = (
                await db.execute(
                    select(Invitation)
                    .where(Invitation.token_hash == token_hash)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            now = now_utc()
            if (
                invitation is None
                or invitation.revoked_at is not None
                or invitation.used_at is not None
                or invitation.expires_at <= now
                or invitation.email_normalized != normalized
            ):
                raise HTTPException(status_code=400, detail=_INVALID_INVITE)

            existing = await get_user_by_email(db, normalized)
            if existing is not None:
                raise HTTPException(
                    status_code=409,
                    detail="An account with this email already exists",
                )

            user = await create_user(
                db,
                email=normalized,
                password=payload.password,
                display_name=payload.display_name,
                email_verified=True,
            )
            invitation.used_at = now
            invitation.used_by_user_id = user.id
            raw_session, raw_csrf, session = await create_session(
                db, user=user, settings=settings, ip=ip, user_agent=user_agent
            )
            user.last_login_at = now
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Account already exists or invitation was already used",
        ) from None

    set_auth_cookies(
        response,
        settings,
        session_token=raw_session,
        csrf_token=raw_csrf,
        expires_at=session.expires_at,
    )
    return _auth_response(user, raw_csrf, session)


@router.post(
    "/password-reset/request",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def request_password_reset(
    payload: PasswordResetRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
    settings: AuthSettings = Depends(get_auth_settings),
    _origin: None = Depends(require_trusted_origin),
) -> MessageResponse:
    ip, _user_agent = _request_meta(request)
    await rate_limit.enforce(
        rate_limit.RESET_REQUEST, db, f"{ip}:{email_rate_key(payload.email)}"
    )
    message = "If an account exists, a reset link has been sent."

    try:
        normalized = normalize_email(payload.email)
    except ValueError:
        return MessageResponse(message=message)

    user = await get_user_by_email(db, normalized)
    if user is not None and user.status == "active":
        reset, raw_token = await create_password_reset(
            db, user=user, requested_ip=ip
        )
        await db.commit()
        link = f"{settings.public_base_url}/reset-password#token={raw_token}"
        body = (
            "A password reset was requested for your PROTEUS account.\n\n"
            f"Reset link (valid for 45 minutes):\n{link}\n\n"
            "If you did not request this, ignore this message."
        )
        try:
            get_mailer(settings).send(
                to=user.email,
                subject="PROTEUS password reset",
                body=body,
            )
        except MailerUnavailable:
            logger.warning("Password reset requested but email delivery is not configured")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Password reset email failed (%s)", type(exc).__name__)

    return MessageResponse(message=message)


@router.post(
    "/password-reset/confirm",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def confirm_password_reset(
    payload: PasswordResetConfirm,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db_session),
    settings: AuthSettings = Depends(get_auth_settings),
    _origin: None = Depends(require_trusted_origin),
) -> Response:
    ip, _user_agent = _request_meta(request)
    await rate_limit.enforce(rate_limit.RESET_CONFIRM, db, ip)

    token_hash = hash_token(payload.token)
    try:
        async with db.begin():
            reset = (
                await db.execute(
                    select(PasswordResetToken)
                    .where(PasswordResetToken.token_hash == token_hash)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            now = now_utc()
            if (
                reset is None
                or reset.used_at is not None
                or reset.expires_at <= now
            ):
                raise HTTPException(status_code=400, detail=_INVALID_RESET)

            user = (
                await db.execute(select(User).where(User.id == reset.user_id))
            ).scalar_one_or_none()
            if user is None:
                raise HTTPException(status_code=400, detail=_INVALID_RESET)

            user.password_hash = hash_password(payload.new_password)
            reset.used_at = now
            await revoke_all_sessions(db, user.id, "password_reset")
    except HTTPException:
        raise
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=400, detail=_INVALID_RESET) from None

    clear_auth_cookies(response, settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
