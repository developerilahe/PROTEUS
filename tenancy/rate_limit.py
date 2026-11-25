"""Shared PostgreSQL-backed rate limits for tenancy operations (CP5.5).

These are availability controls, not authorization boundaries.
"""
from __future__ import annotations

from core.ratelimit import SharedRateLimiter

ORGANIZATION_CREATE = SharedRateLimiter("user", 5, 3600)
INVITATION_CREATE = SharedRateLimiter("user", 20, 3600)
INVITATION_ACCEPT = SharedRateLimiter("user", 20, 3600)
