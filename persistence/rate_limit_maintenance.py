"""Bounded cleanup for CP5.5 shared rate-limit counters.

Run periodically under the maintenance identity (never from HTTP handlers):

    python -m persistence.rate_limit_maintenance --batch 100

The database function is SECURITY DEFINER, validates its caller, uses SKIP
LOCKED, and deletes only expired counters.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import time

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from db.config import DatabaseSettings

logger = logging.getLogger(__name__)


async def cleanup_rate_limits(engine: AsyncEngine, *, batch: int = 100) -> int:
    if not 1 <= batch <= 100:
        raise ValueError("batch must be between 1 and 100")
    started = time.monotonic()
    try:
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            deleted = await conn.scalar(
                text("SELECT public.cleanup_rate_limit_counters(:batch)"),
                {"batch": batch},
            )
    except DBAPIError:
        logger.error("rate_limit_cleanup_failed batch=%s", batch)
        raise
    logger.info(
        "rate_limit_cleanup batch=%s deleted=%s duration_ms=%s",
        batch, deleted, int((time.monotonic() - started) * 1000),
    )
    return int(deleted or 0)


async def _main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=int, default=100)
    args = parser.parse_args()
    database = DatabaseSettings.from_url(
        __import__("os").environ.get("PROTEUS_MAINT_DATABASE_URL", "")
    )
    engine = create_async_engine(database.url, connect_args={"timeout": 5})
    try:
        await cleanup_rate_limits(engine, batch=args.batch)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(_main())
