"""FastAPI database dependency (reserved for later checkpoints)."""
from __future__ import annotations

from typing import AsyncIterator

from fastapi import HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from .engine import DatabaseManager, DatabaseUnavailableError


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    manager: DatabaseManager | None = getattr(request.app.state, "db", None)
    if manager is None or not manager.available:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    try:
        async with manager.session() as session:
            yield session
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable") from exc
