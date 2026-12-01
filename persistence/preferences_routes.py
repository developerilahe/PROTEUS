"""Authenticated user-preferences API (CP6.2).

GET is safe and returns validated defaults when the preferences table has not
been deployed yet. PUT fails closed with 503 until the owner applies migration
0010; it never writes to localStorage as a substitute for server persistence.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from auth.deps import (
    AuthContext,
    get_current_session,
    require_csrf,
    require_trusted_origin,
)
from core.schemas import UserPreferences, UserPreferencesResponse
from db.deps import get_db_session
from tenancy.db_context import set_user_context

from . import preferences

router = APIRouter(prefix="/api", tags=["preferences"])


def _missing_table(exc: Exception) -> bool:
    text = str(exc).lower()
    return "user_preferences" in text and (
        "does not exist" in text or "undefined table" in text
    )


@router.get("/preferences", response_model=UserPreferencesResponse)
async def read_preferences(
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> UserPreferencesResponse:
    await set_user_context(db, auth.user.id)
    try:
        return await preferences.get_preferences(db, user_id=auth.user.id)
    except Exception as exc:  # noqa: BLE001 - deployed-schema compatibility gate
        if not _missing_table(exc):
            raise
        result = preferences._defaults()
        result.storage_available = False
        return result


@router.put("/preferences", response_model=UserPreferencesResponse)
async def update_preferences(
    payload: UserPreferences,
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> UserPreferencesResponse:
    await set_user_context(db, auth.user.id)
    try:
        return await preferences.save_preferences(
            db, user_id=auth.user.id, preferences=payload
        )
    except Exception as exc:  # noqa: BLE001 - deployed-schema compatibility gate
        if not _missing_table(exc):
            raise
        raise HTTPException(
            status_code=503,
            detail="Preference storage is unavailable; migration 0010 is pending.",
        ) from exc
