"""Cookie helpers for opaque session and CSRF tokens."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import Response

from .config import AuthSettings


def _max_age(expires_at: datetime) -> int:
    remaining = int((expires_at - datetime.now(timezone.utc)).total_seconds())
    return max(1, remaining)


def set_auth_cookies(
    response: Response,
    settings: AuthSettings,
    *,
    session_token: str,
    csrf_token: str,
    expires_at: datetime,
) -> None:
    max_age = _max_age(expires_at)
    response.set_cookie(
        settings.session_cookie,
        session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.same_site,
        path="/",
    )
    # Double-submit cookie: readable by first-party JavaScript, never HttpOnly.
    response.set_cookie(
        settings.csrf_cookie,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.same_site,
        path="/",
    )


def set_csrf_cookie(
    response: Response,
    settings: AuthSettings,
    *,
    csrf_token: str,
    expires_at: datetime,
) -> None:
    response.set_cookie(
        settings.csrf_cookie,
        csrf_token,
        max_age=_max_age(expires_at),
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.same_site,
        path="/",
    )


def clear_auth_cookies(response: Response, settings: AuthSettings) -> None:
    response.delete_cookie(
        settings.session_cookie,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite=settings.same_site,
    )
    response.delete_cookie(
        settings.csrf_cookie,
        path="/",
        secure=settings.cookie_secure,
        httponly=False,
        samesite=settings.same_site,
    )
