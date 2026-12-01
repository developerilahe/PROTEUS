"""Typed user preference storage (CP6.2).

All reads/writes are user-scoped by primary key and by RLS. The tenant context
is set by the route dependency via ``app.current_user_id`` before these calls.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from core.schemas import UserPreferences, UserPreferencesResponse
from db.models import UserPreference
from tenancy.db_context import set_user_context

DEFAULT_PREFERENCES = UserPreferences()


def _defaults(version: int = 0) -> UserPreferencesResponse:
    return UserPreferencesResponse(
        preferences=UserPreferences(),
        version=version,
        updated_at=datetime.now(timezone.utc),
        storage_available=True,
    )


async def get_preferences(
    db: AsyncSession, *, user_id
) -> UserPreferencesResponse:
    row = (
        await db.execute(
            select(UserPreference).where(UserPreference.user_id == user_id)
        )
    ).scalar_one_or_none()
    if row is None:
        return _defaults()
    try:
        preferences = UserPreferences.model_validate(row.preferences)
    except Exception:  # noqa: BLE001 - corrupt/outdated values fall back safely
        preferences = UserPreferences()
    return UserPreferencesResponse(
        preferences=preferences,
        version=row.version,
        updated_at=row.updated_at,
        storage_available=True,
    )


async def save_preferences(
    db: AsyncSession, *, user_id, preferences: UserPreferences
) -> UserPreferencesResponse:
    payload = preferences.model_dump(mode="json")
    statement = (
        insert(UserPreference)
        .values(
            user_id=user_id,
            preferences=payload,
            version=1,
            updated_at=func.now(),
        )
        .on_conflict_do_update(
            index_elements=[UserPreference.user_id],
            set_={
                "preferences": payload,
                "version": UserPreference.version + 1,
                "updated_at": func.now(),
            },
        )
    )
    await db.execute(statement)
    await db.commit()
    # The GUC is transaction-local; restore it after the commit before the
    # confirmation read so RLS still sees the same user.
    await set_user_context(db, user_id)
    return await get_preferences(db, user_id=user_id)
