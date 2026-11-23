"""Temporary authentication rate limiting.

This is process-local and therefore not a distributed production control.
CP5 replaces it with shared infrastructure. Keys never contain raw emails.
"""
from __future__ import annotations

from fastapi import HTTPException, Request

from core.ratelimit import SlidingWindowLimiter

LOGIN_ACCOUNT = SlidingWindowLimiter(10, 900)
LOGIN_IP = SlidingWindowLimiter(30, 900)
INVITATION_ACCEPT = SlidingWindowLimiter(10, 60)
RESET_REQUEST = SlidingWindowLimiter(5, 3600)
RESET_CONFIRM = SlidingWindowLimiter(10, 3600)

_GENERIC_LIMIT = "Too many attempts. Please wait and try again."


def client_ip(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def enforce(limiter: SlidingWindowLimiter, key: str) -> None:
    if not limiter.allow(key):
        raise HTTPException(status_code=429, detail=_GENERIC_LIMIT)
