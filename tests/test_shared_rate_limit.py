"""CP5.5 shared PostgreSQL rate limiter (real disposable PG16 required)."""
from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from core.ratelimit import SharedRateLimiter

APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(not APP_URL, reason="set PROTEUS_TEST_DATABASE_URL")


@pytest.mark.asyncio
async def test_shared_limiter_enforces_limit_per_hashed_key(monkeypatch):
    monkeypatch.setenv("PROTEUS_RATE_LIMIT_SECRET", "cp55-test-secret")
    limiter = SharedRateLimiter("operation", 3, 60)
    key = "user:" + uuid.uuid4().hex
    engine = create_async_engine(APP_URL)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            assert await limiter.allow(db, key) is True
            assert await limiter.allow(db, key) is True
            assert await limiter.allow(db, key) is True
            decision = await limiter.check(db, key)
            assert decision.admitted is False
            assert decision.remaining == 0
            assert decision.retry_after_seconds is not None

            other = "user:" + uuid.uuid4().hex
            assert await limiter.allow(db, other) is True
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_shared_limiter_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("PROTEUS_RATE_LIMIT_SECRET", raising=False)
    limiter = SharedRateLimiter("ip", 5, 60)
    engine = create_async_engine(APP_URL)
    try:
        async with engine.connect() as db:
            with pytest.raises(RuntimeError, match="secret"):
                await limiter.allow(db, "test-key")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_bounded_counter_cleanup(monkeypatch):
    from sqlalchemy.ext.asyncio import create_async_engine
    from persistence.rate_limit_maintenance import cleanup_rate_limits
    maint = os.environ.get("PROTEUS_TEST_MAINT_DATABASE_URL", "").strip()
    if not maint:
        pytest.skip("set PROTEUS_TEST_MAINT_DATABASE_URL")
    monkeypatch.setenv("PROTEUS_RATE_LIMIT_SECRET", "cp55-test-secret")
    engine = create_async_engine(maint)
    try:
        with pytest.raises(ValueError):
            await cleanup_rate_limits(engine, batch=0)
        deleted = await cleanup_rate_limits(engine, batch=1)
        assert isinstance(deleted, int)
    finally:
        await engine.dispose()


def test_invalid_scope_or_window_rejected():
    with pytest.raises(ValueError):
        SharedRateLimiter("bogus", 5, 60)
    with pytest.raises(ValueError):
        SharedRateLimiter("ip", 5, 0)
