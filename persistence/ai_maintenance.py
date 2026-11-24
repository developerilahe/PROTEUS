"""Bounded per-organization maintenance entry point; never imported by HTTP routes.

Run periodically (or once at deployment startup) under the maintenance identity:
python -m persistence.ai_maintenance ORGANIZATION_UUID --batch 100
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import random
import time
import uuid

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from core.ai_config import AiSettings
from db.config import DatabaseSettings

logger = logging.getLogger(__name__)


async def reconcile(
    engine: AsyncEngine, organization_id: uuid.UUID, settings: AiSettings, *, batch: int = 100,
) -> int:
    if not isinstance(organization_id, uuid.UUID) or not 1 <= batch <= 100:
        raise ValueError("A single organization UUID and batch 1..100 are required")
    started = time.monotonic()
    for retry in range(3):
        try:
            async with engine.begin() as conn:
                await conn.execute(text("SET LOCAL statement_timeout = '5s'"))
                await conn.execute(text("SET LOCAL idle_in_transaction_session_timeout = '5s'"))
                result = await conn.scalar(text("""
                    SELECT public.reconcile_stale_ai_usage_events(
                        :org, :admission, :deadline, :grace, :batch)
                """), dict(
                    org=organization_id, admission=settings.admission_grace_seconds,
                    deadline=settings.logical_deadline_seconds,
                    grace=settings.reconciliation_grace_seconds, batch=batch,
                ))
            logger.info(
                "ai_reconciliation org=%s batch=%s count=%s duration_ms=%s",
                organization_id, batch, result, int((time.monotonic() - started) * 1000),
            )
            return result
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) not in ("40001", "40P01") or retry == 2:
                logger.error("ai_reconciliation_failed org=%s", organization_id)
                raise
            await asyncio.sleep(random.uniform(0.01, 0.05))
    raise AssertionError("unreachable")


async def _main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("organization_id", type=uuid.UUID)
    parser.add_argument("--batch", type=int, default=100)
    args = parser.parse_args()
    settings = AiSettings.from_env()
    # No app/migration credential fallback: the definer also checks session_user.
    database = DatabaseSettings.from_url(os.environ.get("PROTEUS_MAINT_DATABASE_URL", ""))
    engine = create_async_engine(database.url, connect_args={"timeout": 5})
    try:
        await reconcile(engine, args.organization_id, settings, batch=args.batch)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(_main())
