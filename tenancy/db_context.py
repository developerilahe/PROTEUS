"""Transaction-local PostgreSQL context helpers.

These helpers must run inside the session's transaction. ``set_config`` with
``is_local=true`` is transaction-scoped, so closing, committing, or rolling back
the transaction clears the organization context before a pooled connection is
reused.
"""
from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def set_user_context(db: AsyncSession, user_id: uuid.UUID) -> None:
    await db.execute(
        text("SELECT set_config('app.current_user_id', :user_id, true)"),
        {"user_id": str(user_id)},
    )


async def set_organization_context(
    db: AsyncSession, organization_id: uuid.UUID | None
) -> None:
    await db.execute(
        text("SELECT set_config('app.current_organization_id', :organization_id, true)"),
        {"organization_id": str(organization_id) if organization_id else ""},
    )
