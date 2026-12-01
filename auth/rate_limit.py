"""Shared PostgreSQL-backed authentication rate limiting (CP5.5).

Keys are HMAC-hashed before storage; raw emails and IPs are never persisted.
All tiers are evaluated through the narrow ``consume_rate_limit`` definer and
fail closed on database or configuration errors.
"""
from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from core.ratelimit import SharedRateLimiter

LOGIN_ACCOUNT = SharedRateLimiter("operation", 10, 900)
LOGIN_IP = SharedRateLimiter("ip", 30, 900)
INVITATION_ACCEPT = SharedRateLimiter("ip", 10, 60)
RESET_REQUEST = SharedRateLimiter("operation", 5, 3600)
RESET_CONFIRM = SharedRateLimiter("ip", 10, 3600)

_GENERIC_LIMIT = "Too many attempts. Please wait and try again."


def client_ip(request) -> str:
    return request.client.host if request.client is not None else "unknown"


async def enforce(limiter: SharedRateLimiter, db: AsyncSession, key: str) -> None:
    if not await limiter.allow(db, key):
        raise HTTPException(status_code=429, detail=_GENERIC_LIMIT)
