"""Shared PostgreSQL-backed rate limits for domain management (availability only)."""
from __future__ import annotations

from core.ratelimit import SharedRateLimiter

DOMAIN_CREATE = SharedRateLimiter("user", 10, 3600)
CHALLENGE_CREATE = SharedRateLimiter("user", 10, 3600)
VERIFY_ATTEMPT = SharedRateLimiter("user", 20, 3600)
DOMAIN_MUTATE = SharedRateLimiter("user", 10, 3600)
