"""Process-local rate limits for tenancy operations.

CP5 replaces these with shared infrastructure. They are availability controls,
not authorization boundaries.
"""
from __future__ import annotations

from core.ratelimit import SlidingWindowLimiter

ORGANIZATION_CREATE = SlidingWindowLimiter(5, 3600)
INVITATION_CREATE = SlidingWindowLimiter(20, 3600)
INVITATION_ACCEPT = SlidingWindowLimiter(20, 3600)
